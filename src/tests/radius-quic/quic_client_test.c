/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/**
 * $Id$
 * @file src/tests/radius-quic/quic_client_test.c
 * @brief A RADIUS/QUIC client which sends what a scenario says, including malformed input.
 *
 * radclient only sends well-formed requests.  This program sends what a real client must not, so that the
 * tests can check how proto_radius_quic handles it.  It uses OpenSSL directly, so that nothing in the
 * server's own QUIC code can hide a mistake on either side.
 *
 * The program opens one connection, runs one scenario, and prints one line saying what the server did:
 *
 *	OUTCOME response <code>		the server answered, and sent the FIN.
 *	OUTCOME responses <count>	the server sent more than one response on the stream, and then the FIN.
 *	OUTCOME fin <bytes>		the server sent the FIN after something which is not whole packets.
 *	OUTCOME reset <error>		the server reset the stream.
 *	OUTCOME close <error>		the server closed the connection.
 *	OUTCOME timeout 0		the server did none of those.
 *	OUTCOME handshake 0		the handshake failed.
 *	OUTCOME cancelled 0		we reset the stream, or left the connection, as the scenario says.
 *	OUTCOME unsupported 0		this OpenSSL can't do what the options ask, e.g. `-W`.
 *
 * Each run uses Tokens from a random base, so that two runs do not send the same requests.  `-b` sets the
 * base, so that a test can send a copy of a request from an earlier run, as a client which resends a
 * request on a new connection does.
 * The test script checks the line.  The program exits with 0 when it ran the scenario, and 1 on a usage or
 * setup error.
 *
 * @copyright 2026 Alister Winfield (alister@ticklers.org)
 */
RCSID("$Id$")

#include <freeradius-devel/util/nbo.h>
#include <freeradius-devel/util/rand.h>
#include <freeradius-devel/radius/radius.h>
#include <freeradius-devel/radius/quic.h>
#include <freeradius-devel/tls/openssl_user_macros.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <inttypes.h>
#include <time.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(OPENSSL_NO_QUIC) || (OPENSSL_VERSION_NUMBER < 0x40000000L)
int main(UNUSED int argc, UNUSED char *argv[])
{
	printf("OUTCOME unsupported 0\n");
	return 0;
}
#else

#define MAX_STREAMS	(8)

static uint32_t		token_base;		//!< Added to every Token which a scenario uses.
static char const	*user_name;		//!< User-Name for the scenarios which take one.

typedef struct {
	SSL		*ssl;
	uint8_t		buffer[4096];
	size_t		received;
} test_stream_t;

typedef struct {
	SSL_CTX		*ctx;
	SSL		*conn;
	int		fd;
	int		timeout;		//!< Seconds to wait for the server.
	uint64_t	window;			//!< If set, our flow control windows for the connection and
						///< for each stream, so that a few responses fill them.
	test_stream_t	s[MAX_STREAMS];		//!< Streams which we opened, freed before the connection.
} test_client_t;

/** Run OpenSSL for at most 10ms, or until the socket is readable
 *
 */
static void client_poll(test_client_t *c)
{
	fd_set		fds;
	struct timeval	tv = { .tv_sec = 0, .tv_usec = 10000 };

	FD_ZERO(&fds);
	FD_SET(c->fd, &fds);
	(void) select(c->fd + 1, &fds, NULL, NULL, &tv);
	(void) SSL_handle_events(c->conn);
	ERR_clear_error();
}

/** Write a RADIUS/1.1 header into buf
 *
 */
static size_t packet_header(uint8_t *buf, uint8_t code, uint32_t token, uint16_t length)
{
	memset(buf, 0, RADIUS_HEADER_LENGTH);
	buf[0] = code;
	fr_nbo_from_uint16(buf + 2, length);
	fr_nbo_from_uint32(buf + 4, token_base + token);
	return RADIUS_HEADER_LENGTH;
}

static size_t packet_attr(uint8_t *buf, uint8_t type, char const *value)
{
	size_t len = strlen(value);

	buf[0] = type;
	buf[1] = len + 2;
	memcpy(buf + 2, value, len);
	return len + 2;
}

/** An Access-Request with User-Name and User-Password
 *
 */
static size_t packet_access_request(uint8_t *buf, uint32_t token, char const *user)
{
	size_t len = RADIUS_HEADER_LENGTH;

	len += packet_attr(buf + len, 1, user);
	len += packet_attr(buf + len, 2, "hello");
	packet_header(buf, FR_RADIUS_CODE_ACCESS_REQUEST, token, len);
	return len;
}

static int stream_open(test_client_t *c, test_stream_t *s, bool uni)
{
	memset(s, 0, sizeof(*s));
	s->ssl = SSL_new_stream(c->conn, uni ? SSL_STREAM_FLAG_UNI : 0);
	if (!s->ssl) {
		fprintf(stderr, "Failed opening a stream\n");
		return -1;
	}
	return 0;
}

/** Write all of data to a stream, and the FIN if asked
 *
 * A failure is not fatal, as the server may already have closed the connection.  The caller finds out
 * what happened from stream_outcome().
 */
static void stream_write(test_client_t *c, test_stream_t *s, uint8_t const *data, size_t len, bool fin)
{
	size_t		done = 0, sent;
	time_t		end = time(NULL) + c->timeout;

	while (time(NULL) < end) {
		if (SSL_write_ex2(s->ssl, data + done, len - done, fin ? SSL_WRITE_FLAG_CONCLUDE : 0, &sent) == 1) {
			done += sent;
			if (done == len) break;
			continue;
		}
		if (SSL_get_error(s->ssl, 0) != SSL_ERROR_WANT_WRITE) break;
		client_poll(c);
	}
	ERR_clear_error();
	(void) SSL_handle_events(c->conn);
}

/** Wait for the server to answer, reset the stream, or close the connection, and print which
 *
 * @param[in] c		the connection.
 * @param[in] s		the streams to watch.
 * @param[in] num	how many streams.
 * @param[in] want_reset	if > 0, only a reset with this code counts, so that other streams may be reset
 *			with other codes first.
 */
static void stream_outcome(test_client_t *c, test_stream_t *s, int num, uint64_t want_reset)
{
	time_t			end = time(NULL) + c->timeout;
	SSL_CONN_CLOSE_INFO	info;
	int			i;

	while (time(NULL) < end) {
		for (i = 0; i < num; i++) {
			size_t		got;
			uint64_t	code;

			if (!s[i].ssl || SSL_get_stream_type(s[i].ssl) == SSL_STREAM_TYPE_WRITE) continue;

			if (SSL_read_ex(s[i].ssl, s[i].buffer + s[i].received,
					sizeof(s[i].buffer) - s[i].received, &got) == 1) {
				s[i].received += got;
				continue;
			}

			switch (SSL_get_error(s[i].ssl, 0)) {
			case SSL_ERROR_ZERO_RETURN:
			{
				size_t		off = 0, count = 0;

				/*
				 *	Count the whole packets.  Anything left over is reported as "fin".
				 */
				while ((s[i].received - off) >= RADIUS_HEADER_LENGTH) {
					size_t plen = (s[i].buffer[off + 2] << 8) | s[i].buffer[off + 3];

					if ((plen < RADIUS_HEADER_LENGTH) || (plen > (s[i].received - off))) break;
					off += plen;
					count++;
				}

				if ((count == 0) || (off != s[i].received)) {
					printf("OUTCOME fin %zu\n", s[i].received);
				} else if (count == 1) {
					printf("OUTCOME response %u\n", s[i].buffer[0]);
				} else {
					printf("OUTCOME responses %zu\n", count);
				}
				return;
			}

			default:
				break;
			}
			ERR_clear_error();

			if ((SSL_get_stream_read_state(s[i].ssl) == SSL_STREAM_STATE_RESET_REMOTE) &&
			    (SSL_get_stream_read_error_code(s[i].ssl, &code) == 1)) {
				if (!want_reset || (code == want_reset)) {
					printf("OUTCOME reset %" PRIu64 "\n", code);
					return;
				}
				SSL_free(s[i].ssl);
				s[i].ssl = NULL;
			}
		}

		if (SSL_get_conn_close_info(c->conn, &info, sizeof(info)) == 1) {
			printf("OUTCOME close %" PRIu64 "\n", info.error_code);
			return;
		}

		client_poll(c);
	}

	printf("OUTCOME timeout 0\n");
}

static int client_connect(test_client_t *c, char const *addr, int port, char const *ca, char const *cert,
			  char const *key, char const *key_password, char const *server_name, char const *alpn)
{
	struct sockaddr_in	sin = { .sin_family = AF_INET, .sin_port = htons(port) };
	BIO_ADDR		*peer;
	unsigned char		alpn_wire[64];
	size_t			alpn_len = strlen(alpn);
	time_t			end;

	if ((alpn_len == 0) || (alpn_len >= sizeof(alpn_wire))) return -1;
	alpn_wire[0] = alpn_len;
	memcpy(alpn_wire + 1, alpn, alpn_len);

	if (inet_pton(AF_INET, addr, &sin.sin_addr) != 1) {
		fprintf(stderr, "Invalid IPv4 address %s\n", addr);
		return -1;
	}

	c->ctx = SSL_CTX_new(OSSL_QUIC_client_method());
	if (!c->ctx) return -1;

	SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);
	if (SSL_CTX_load_verify_locations(c->ctx, ca, NULL) != 1) {
		fprintf(stderr, "Failed loading %s\n", ca);
		return -1;
	}

	if (cert) {
		if (key_password) SSL_CTX_set_default_passwd_cb_userdata(c->ctx, UNCONST(char *, key_password));
		if ((SSL_CTX_use_certificate_chain_file(c->ctx, cert) != 1) ||
		    (SSL_CTX_use_PrivateKey_file(c->ctx, key, SSL_FILETYPE_PEM) != 1)) {
			fprintf(stderr, "Failed loading %s or %s\n", cert, key);
			return -1;
		}
	}

	c->fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (c->fd < 0) return -1;
	if (connect(c->fd, (struct sockaddr *) &sin, sizeof(sin)) < 0) return -1;

	c->conn = SSL_new(c->ctx);
	if (!c->conn) return -1;

	/*
	 *	Small flow control windows, so that a client which does not read is stuck after a few
	 *	responses.  Only OpenSSL 4.1 and later can set them.
	 */
	if (c->window) {
#ifdef SSL_VALUE_QUIC_WINDOWCON
		if ((SSL_set_feature_request_uint(c->conn, SSL_VALUE_QUIC_WINDOWCON, c->window) != 1) ||
		    (SSL_set_feature_request_uint(c->conn, SSL_VALUE_QUIC_WINDOWBSTR, c->window) != 1)) {
			fprintf(stderr, "Failed setting the flow control windows\n");
			return -1;
		}
#else
		printf("OUTCOME unsupported 0\n");
		return 1;
#endif
	}

	peer = BIO_ADDR_new();
	if (!peer) return -1;
	BIO_ADDR_rawmake(peer, AF_INET, &sin.sin_addr, sizeof(sin.sin_addr), sin.sin_port);

	if ((SSL_set_fd(c->conn, c->fd) != 1) ||
	    (SSL_set1_initial_peer_addr(c->conn, peer) != 1) ||
	    (SSL_set_alpn_protos(c->conn, alpn_wire, alpn_len + 1) != 0) ||
	    (SSL_set_tlsext_host_name(c->conn, UNCONST(char *, server_name)) != 1) ||
	    (X509_VERIFY_PARAM_set1_host(SSL_get0_param(c->conn), server_name, 0) != 1) ||
	    (SSL_set_default_stream_mode(c->conn, SSL_DEFAULT_STREAM_MODE_NONE) != 1) ||
	    (SSL_set_blocking_mode(c->conn, 0) != 1)) {
		BIO_ADDR_free(peer);
		return -1;
	}
	BIO_ADDR_free(peer);

	end = time(NULL) + c->timeout;
	while (time(NULL) < end) {
		if (SSL_connect(c->conn) == 1) return 0;

		switch (SSL_get_error(c->conn, 0)) {
		case SSL_ERROR_WANT_READ:
		case SSL_ERROR_WANT_WRITE:
			break;

		default:
			ERR_print_errors_fp(stderr);
			printf("OUTCOME handshake 0\n");
			return 1;
		}
		client_poll(c);
	}

	printf("OUTCOME handshake 0\n");
	return 1;
}

/** Each scenario sends something on new streams, and then waits for the outcome
 *
 */
static int scenario_run(test_client_t *c, char const *name)
{
	test_stream_t	*s = c->s;
	uint8_t		buf[4096];
	size_t		len;
	int		i;

	/*
	 *	A well-formed request, to show that the setup works.
	 */
	if (strcmp(name, "good") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = packet_access_request(buf, 1, user_name ? user_name : "bob");
		stream_write(c, &s[0], buf, len, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	A client which gives up on a request before the server answers, as rlm_radius does.  It
	 *	resets the stream with REQUEST_CANCELLED, which fails once OpenSSL has sent the FIN, and frees
	 *	the stream, so that OpenSSL tells the server to stop sending.  The default user is "slow", so
	 *	the server is still working on the request.
	 */
	if (strcmp(name, "cancel") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = packet_access_request(buf, 1, user_name ? user_name : "slow");
		stream_write(c, &s[0], buf, len, true);

		(void) SSL_stream_reset(s[0].ssl, &(SSL_STREAM_RESET_ARGS){ .quic_error_code = FR_RADIUS_QUIC_REQUEST_CANCELLED },
					sizeof(SSL_STREAM_RESET_ARGS));
		ERR_clear_error();
		SSL_free(s[0].ssl);
		s[0].ssl = NULL;

		/*
		 *	Give OpenSSL time to send the reset.  The server is still working on the request when we
		 *	finish.
		 */
		for (i = 0; i < 20; i++) client_poll(c);

		printf("OUTCOME cancelled 0\n");
		return 0;
	}

	/*
	 *	A client whose connection fails: it sends a request, and then goes away without closing the
	 *	connection, so the server still thinks the request is wanted.
	 */
	if (strcmp(name, "abandon") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = packet_access_request(buf, 1, user_name ? user_name : "slow");
		stream_write(c, &s[0], buf, len, true);

		for (i = 0; i < 20; i++) client_poll(c);

		printf("OUTCOME cancelled 0\n");
		return 0;
	}

	/*
	 *	The server discards the request, and so resets the stream.
	 */
	if (strcmp(name, "drop") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = packet_access_request(buf, 1, "drop");
		stream_write(c, &s[0], buf, len, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	A Length field which is less than the header.
	 */
	if (strcmp(name, "short_length") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = packet_header(buf, FR_RADIUS_CODE_ACCESS_REQUEST, 1, RADIUS_HEADER_LENGTH - 1);
		stream_write(c, &s[0], buf, len, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	The FIN in the middle of the packet.
	 */
	if (strcmp(name, "early_fin") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = packet_access_request(buf, 1, "bob");
		stream_write(c, &s[0], buf, len - 5, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	Data after the request.
	 */
	if (strcmp(name, "trailing_data") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = packet_access_request(buf, 1, "bob");
		memcpy(buf + len, "junk", 4);
		stream_write(c, &s[0], buf, len + 4, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	Two whole requests on one stream.
	 */
	if (strcmp(name, "two_requests") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = packet_access_request(buf, 1, "bob");
		len += packet_access_request(buf + len, 2, "bob");
		stream_write(c, &s[0], buf, len, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	Three requests on one stream, all answered on the same stream.
	 */
	if (strcmp(name, "multi") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = 0;
		for (i = 1; i <= 3; i++) len += packet_access_request(buf + len, i, "bob");
		stream_write(c, &s[0], buf, len, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	Three requests on one stream, and the server discards the second one.  On a multi-request
	 *	stream it discards silently, and answers the others.
	 */
	if (strcmp(name, "multi_drop") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = packet_access_request(buf, 1, "bob");
		len += packet_access_request(buf + len, 2, "drop");
		len += packet_access_request(buf + len, 3, "bob");
		stream_write(c, &s[0], buf, len, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	Three slow requests on one stream, with max_requests = 2 in the test configuration.  The
	 *	server answers two, and discards the third silently.
	 */
	if (strcmp(name, "multi_max_requests") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = 0;
		for (i = 1; i <= 3; i++) len += packet_access_request(buf + len, i, "slow");
		stream_write(c, &s[0], buf, len, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	Three slow requests, each on its own stream, with max_requests = 2 in the test configuration.
	 *	The server resets the third stream with EXCESSIVE_LOAD.
	 */
	if (strcmp(name, "max_requests") == 0) {
		for (i = 0; i < 3; i++) {
			if (stream_open(c, &s[i], false) < 0) return 1;
			len = packet_access_request(buf, i + 1, "slow");
			stream_write(c, &s[i], buf, len, true);
		}
		stream_outcome(c, s, 3, FR_RADIUS_QUIC_EXCESSIVE_LOAD);
		return 0;
	}

	/*
	 *	An attribute whose length runs past the end of the packet.
	 */
	if (strcmp(name, "bad_attribute") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = RADIUS_HEADER_LENGTH;
		buf[len++] = 1;
		buf[len++] = 10;
		buf[len++] = 'x';
		packet_header(buf, FR_RADIUS_CODE_ACCESS_REQUEST, 1, len);
		stream_write(c, &s[0], buf, len, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	A unidirectional stream, which RADIUS/QUIC does not use.
	 */
	if (strcmp(name, "unidirectional") == 0) {
		if (stream_open(c, &s[0], true) < 0) return 1;
		len = packet_access_request(buf, 1, "bob");
		stream_write(c, &s[0], buf, len, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	A packet larger than max_packet_size, which is 1024 in the test configuration.  The server
	 *	reads and discards it.
	 */
	if (strcmp(name, "oversize") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = 2000;
		memset(buf, 0, len);
		for (i = RADIUS_HEADER_LENGTH; (size_t) (i + 250) <= len; i += 250) {
			buf[i] = 26;	/* Vendor-Specific, with no valid content.  The server never decodes it. */
			buf[i + 1] = 250;
		}
		packet_header(buf, FR_RADIUS_CODE_ACCESS_REQUEST, 1, len);
		stream_write(c, &s[0], buf, len, true);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	Part of a header, and then nothing.  The server times out the partial request.
	 */
	if (strcmp(name, "partial") == 0) {
		if (stream_open(c, &s[0], false) < 0) return 1;
		len = packet_access_request(buf, 1, "bob");
		stream_write(c, &s[0], buf, 10, false);
		stream_outcome(c, s, 1, 0);
		return 0;
	}

	/*
	 *	More streams than max_streams, which is 4 in the test configuration.  Each stream holds part
	 *	of a request, so the server can't finish any of them.  The fifth is reset with EXCESSIVE_LOAD.
	 */
	if (strcmp(name, "max_streams") == 0) {
		len = packet_access_request(buf, 1, "bob");
		for (i = 0; i < 5; i++) {
			if (stream_open(c, &s[i], false) < 0) return 1;
			stream_write(c, &s[i], buf, 10, false);
		}
		stream_outcome(c, s, 5, FR_RADIUS_QUIC_EXCESSIVE_LOAD);
		return 0;
	}

	/*
	 *	Requests on every stream, and then never read the responses.  With small flow control windows
	 *	(`-W`), the server can't send them, and closes the connection with EXCESSIVE_LOAD.  OpenSSL
	 *	still runs, so the client acknowledges what does arrive, and the connection stays up.
	 */
	if (strcmp(name, "no_read") == 0) {
		SSL_CONN_CLOSE_INFO	info;
		time_t			end;
		int			j;

		for (i = 0; i < MAX_STREAMS; i++) {
			if (stream_open(c, &s[i], false) < 0) return 1;
			len = 0;
			for (j = 0; j < 30; j++) len += packet_access_request(buf + len, (i * 100) + j, "bob");
			stream_write(c, &s[i], buf, len, true);
		}

		end = time(NULL) + c->timeout;
		while (time(NULL) < end) {
			if (SSL_get_conn_close_info(c->conn, &info, sizeof(info)) == 1) {
				printf("OUTCOME close %" PRIu64 "\n", info.error_code);
				return 0;
			}
			client_poll(c);
		}

		printf("OUTCOME timeout 0\n");
		return 0;
	}

	fprintf(stderr, "Unknown scenario %s\n", name);
	return 1;
}

static NEVER_RETURNS void usage(void)
{
	fprintf(stderr, "Usage: quic_client_test -s <scenario> -p <port> -C <ca_file> [options]\n"
		"  -a <ipv4addr>    Server address (default 127.0.0.1).\n"
		"  -A <alpn>        ALPN identifier (default radius/1.1-quic).\n"
		"  -b <token>       Add this to every Token (default random).\n"
		"  -c <cert_file>   Client certificate.\n"
		"  -k <key_file>    Client private key.\n"
		"  -K <password>    Password for the private key.\n"
		"  -n <name>        Server name (default radius.example.org).\n"
		"  -t <seconds>     How long to wait for the server (default 10).\n"
		"  -u <user>        User-Name for good, cancel and abandon.\n"
		"  -W <bytes>       Our flow control windows, for the connection and each stream.\n"
		"Scenarios: good drop short_length early_fin trailing_data two_requests bad_attribute\n"
		"           unidirectional oversize partial max_streams cancel abandon no_read\n");
	exit(1);
}

int main(int argc, char *argv[])
{
	test_client_t	c = { .fd = -1, .timeout = 10 };
	char const	*addr = "127.0.0.1", *alpn = "radius/1.1-quic", *server_name = "radius.example.org";
	char const	*scenario = NULL, *ca = NULL, *cert = NULL, *key = NULL, *key_password = NULL;
	int		port = 0, ret, opt;

	token_base = fr_rand();

	while ((opt = getopt(argc, argv, "a:A:b:c:C:k:K:n:p:s:t:u:W:")) != -1) switch (opt) {
	case 'a':
		addr = optarg;
		break;

	case 'A':
		alpn = optarg;
		break;

	case 'b':
		token_base = (uint32_t) strtoul(optarg, NULL, 0);
		break;

	case 'c':
		cert = optarg;
		break;

	case 'C':
		ca = optarg;
		break;

	case 'k':
		key = optarg;
		break;

	case 'K':
		key_password = optarg;
		break;

	case 'n':
		server_name = optarg;
		break;

	case 'p':
		port = atoi(optarg);
		break;

	case 's':
		scenario = optarg;
		break;

	case 't':
		c.timeout = atoi(optarg);
		break;

	case 'u':
		user_name = optarg;
		break;

	case 'W':
		c.window = strtoull(optarg, NULL, 0);
		break;

	default:
		usage();
	}

	if (!scenario || !ca || (port <= 0) || (port > 65535) || (c.timeout <= 0) || (cert && !key)) usage();

	ret = client_connect(&c, addr, port, ca, cert, key, key_password, server_name, alpn);
	if (ret == 0) ret = scenario_run(&c, scenario);

	if (ret < 0) {
		ERR_print_errors_fp(stderr);
		ret = 1;
	}

	/*
	 *	Each stream holds a reference to its connection, so the streams go first.
	 */
	for (opt = 0; opt < MAX_STREAMS; opt++) {
		if (c.s[opt].ssl) SSL_free(c.s[opt].ssl);
	}
	if (c.conn) SSL_free(c.conn);
	if (c.ctx) SSL_CTX_free(c.ctx);
	if (c.fd >= 0) close(c.fd);

	return ret;
}
#endif
