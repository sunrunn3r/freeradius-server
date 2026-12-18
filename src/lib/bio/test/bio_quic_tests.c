/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or (at
 *   your option) any later version.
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

/** Tests for the QUIC client bio
 *
 * Each test runs a QUIC server in the same process, on 127.0.0.1, made with
 * OpenSSL's own QUIC server API rather than with any FreeRADIUS code.  The
 * server answers each stream as the test tells it to: it echoes the request,
 * resets the stream, sends too much, and so on.  The bio and the server share
 * one event loop, so the tests need no threads and no other programs.
 *
 * The certificates are made when the test runs, see tls_test_certs.h.
 *
 * Messages are at least 8 bytes long.  The first 4 bytes identify the
 * request, and the bio checks that a response echoes them.  On a
 * multi-request stream, the next 2 bytes are the length of the message, and
 * the server answers each message as soon as it has all of it.
 *
 * @file src/lib/bio/test/bio_quic_tests.c
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
#include <freeradius-devel/util/test/acutest_common_init.h>
#include <freeradius-devel/util/test/acutest_helpers.h>

#include <freeradius-devel/bio/fd.h>
#include <freeradius-devel/bio/quic.h>
#include <freeradius-devel/util/syserror.h>

#ifdef WITH_TLS_QUIC
#include "../../tls/test/tls_test_certs.h"

#include <fcntl.h>

/*
 *	The ALPN which both ends use, in wire format.
 */
#define TEST_ALPN		"\x04" "test"
#define TEST_ALPN_LEN		(sizeof(TEST_ALPN) - 1)

#define TEST_MAX_MESSAGE	(1024)
#define TEST_MATCH_LEN		(4)
#define TEST_LENGTH_OFFSET	(4)
#define TEST_MIN_FRAMED		(8)

#define ERROR_PROTOCOL		(0x02)
#define ERROR_DISCARDED		(0x03)
#define ERROR_CANCELLED		(0x04)
#define ERROR_REFUSED		(0x07)

/** What the test server does with each request
 *
 */
typedef enum {
	SRV_ECHO = 0,			//!< Send the request back, and end the stream.
	SRV_RESET,			//!< Reset the stream with ERROR_DISCARDED.
	SRV_OVERSIZE,			//!< Send a response one byte larger than the client accepts.
	SRV_MISMATCH,			//!< Send the request back, with the first byte changed.
	SRV_SHORT,			//!< Send only the first two bytes of the request back.
	SRV_SILENT,			//!< Read the request, and never answer.
	SRV_HOLD,			//!< Don't accept streams at all, so that the client runs out of them.
	SRV_PUSH_BIDI,			//!< Echo, and also open a bidirectional stream to the client.
	SRV_PUSH_UNI,			//!< Echo, and also open a unidirectional stream to the client.
	SRV_CLOSE,			//!< Close the connection when a request arrives.
	SRV_REVERSE,			//!< Framed only: answer each `batch` messages in reverse order.
	SRV_FIN				//!< Framed only: echo, and end the stream after the first message.
} srv_mode_t;

typedef struct srv_stream_s srv_stream_t;

struct srv_stream_s {
	fr_dlist_t	entry;
	SSL		*ssl;
	uint8_t		data[TEST_MAX_MESSAGE * 2];
	size_t		used;
	bool		answered;
	bool		pushed;			//!< We opened it.
	bool		fin;			//!< We ended our side of the stream.
};

/** The test server
 *
 */
typedef struct {
	int		fd;
	uint16_t	port;

	SSL_CTX		*ctx;
	SSL		*listener;
	SSL		*conn;			//!< The tests use one connection at a time.

	fr_dlist_head_t	streams;

	srv_mode_t	mode;
	uint8_t const	*alpn;			//!< What the server accepts.
	size_t		alpn_len;

	unsigned int	requests;		//!< Complete requests seen.
	unsigned int	accepted;		//!< Streams accepted.
	bool		framed;			//!< Streams carry messages framed by their length, and may
						///< carry many.
	unsigned int	batch;			//!< For SRV_REVERSE.
	bool		pushed;
	uint64_t	push_reset_code;	//!< Which the client reset our bidirectional stream with.
	bool		push_reset;
	bool		closed;			//!< The connection has closed.
	uint64_t	close_code;
} test_server_t;

/** One test: the server, the bio, and what the callbacks saw
 *
 */
typedef struct {
	TALLOC_CTX		*ctx;
	fr_event_list_t		*el;

	test_server_t		srv;

	fr_tls_conf_t		*conf;
	SSL_CTX			*ssl_ctx;
	fr_bio_fd_config_t	fd_cfg;
	fr_bio_t		*fd;
	fr_bio_quic_t		*quic;
	fr_bio_quic_config_t	cfg;

	int			connected;
	int			failed;
	int			read_resume;
	int			write_blocked;
	int			write_resume;
	int			stream_reset;

	uint64_t		reset_code;
	uint8_t			reset_match[TEST_MATCH_LEN];

	bool			read_in_resume;	//!< read_resume reads the responses.
	bool			free_in_resume;	//!< read_resume frees the bio.
	size_t			read_size;	//!< How large a buffer read_resume reads into.  0 for the largest.
	ssize_t			reads[8];	//!< What each read in read_resume returned.
	unsigned int		num_reads;
	unsigned int		responses;
	uint8_t			seen[256];	//!< How many responses each request ID got.
	uint8_t			last[TEST_MAX_MESSAGE];
	size_t			last_len;
} test_t;

static tls_test_pki_t	pki;
static bool		pki_done = false;

static void pki_free(void)
{
	if (!pki_done) return;

	tls_test_pki_free(&pki);
	pki_done = false;
}

static void pki_init(void)
{
	if (pki_done) return;

	TEST_ASSERT(tls_test_pki_init(&pki));
	pki_done = true;
	atexit(pki_free);
}

/*
 *	The server.
 */
static int srv_alpn_select(UNUSED SSL *ssl, unsigned char const **out, unsigned char *outlen,
			   unsigned char const *in, unsigned int inlen, void *arg)
{
	test_server_t	*srv = arg;
	unsigned char	*selected;

	if (SSL_select_next_proto(&selected, outlen, srv->alpn, srv->alpn_len, in, inlen) != OPENSSL_NPN_NEGOTIATED) {
		return SSL_TLSEXT_ERR_ALERT_FATAL;
	}
	*out = selected;

	return SSL_TLSEXT_ERR_OK;
}

/** Start the server, with a certificate, and the CA for client certificates
 *
 */
static bool srv_init(test_server_t *srv, X509 *cert, EVP_PKEY *key)
{
	struct sockaddr_in	sin = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t		len = sizeof(sin);
	X509_STORE		*store;

	if (!srv->alpn) {
		srv->alpn = (uint8_t const *) TEST_ALPN;
		srv->alpn_len = TEST_ALPN_LEN;
	}
	fr_dlist_init(&srv->streams, srv_stream_t, entry);

	srv->fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (srv->fd < 0) return false;
	if (bind(srv->fd, (struct sockaddr *) &sin, sizeof(sin)) < 0) return false;
	if (getsockname(srv->fd, (struct sockaddr *) &sin, &len) < 0) return false;
	srv->port = ntohs(sin.sin_port);
	if (fcntl(srv->fd, F_SETFL, fcntl(srv->fd, F_GETFL) | O_NONBLOCK) < 0) return false;

	srv->ctx = SSL_CTX_new(OSSL_QUIC_server_method());
	if (!srv->ctx) return false;

	if (SSL_CTX_use_certificate(srv->ctx, cert) != 1) return false;
	if (SSL_CTX_use_PrivateKey(srv->ctx, key) != 1) return false;

	store = X509_STORE_new();
	if (!store) return false;
	if (X509_STORE_add_cert(store, pki.ca) != 1) {
		X509_STORE_free(store);
		return false;
	}
	SSL_CTX_set0_verify_cert_store(srv->ctx, store);
	SSL_CTX_set_verify(srv->ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
	SSL_CTX_set_alpn_select_cb(srv->ctx, srv_alpn_select, srv);

	srv->listener = SSL_new_listener(srv->ctx, 0);
	if (!srv->listener) return false;
	if (!SSL_set_fd(srv->listener, srv->fd)) return false;
	if (!SSL_set_blocking_mode(srv->listener, 0)) return false;
	if (!SSL_listen(srv->listener)) return false;

	return true;
}

static void srv_stream_free(test_server_t *srv, srv_stream_t *st)
{
	fr_dlist_remove(&srv->streams, st);
	SSL_free(st->ssl);
	talloc_free(st);
}

static void srv_free(test_server_t *srv)
{
	srv_stream_t *st;

	while ((st = fr_dlist_head(&srv->streams)) != NULL) srv_stream_free(srv, st);

	if (srv->conn) SSL_free(srv->conn);
	if (srv->listener) SSL_free(srv->listener);
	if (srv->ctx) SSL_CTX_free(srv->ctx);
	if (srv->fd >= 0) close(srv->fd);

	ERR_clear_error();
	memset(srv, 0, sizeof(*srv));
	srv->fd = -1;
}

/** Answer a complete request, as the mode says
 *
 */
static void srv_answer(test_server_t *srv, srv_stream_t *st)
{
	size_t	written;
	uint8_t	big[TEST_MAX_MESSAGE + 1];

	st->answered = true;
	srv->requests++;

	switch (srv->mode) {
	case SRV_ECHO:
	case SRV_PUSH_BIDI:
	case SRV_PUSH_UNI:
		(void) SSL_write_ex2(st->ssl, st->data, st->used, SSL_WRITE_FLAG_CONCLUDE, &written);
		break;

	case SRV_RESET:
		(void) SSL_stream_reset(st->ssl, &(SSL_STREAM_RESET_ARGS){ .quic_error_code = ERROR_DISCARDED },
					sizeof(SSL_STREAM_RESET_ARGS));
		break;

	case SRV_OVERSIZE:
		memset(big, 0, sizeof(big));
		memcpy(big, st->data, st->used < sizeof(big) ? st->used : sizeof(big));
		(void) SSL_write_ex2(st->ssl, big, sizeof(big), SSL_WRITE_FLAG_CONCLUDE, &written);
		break;

	case SRV_MISMATCH:
		st->data[0] ^= 0xff;
		(void) SSL_write_ex2(st->ssl, st->data, st->used, SSL_WRITE_FLAG_CONCLUDE, &written);
		break;

	case SRV_SHORT:
		(void) SSL_write_ex2(st->ssl, st->data, 2, SSL_WRITE_FLAG_CONCLUDE, &written);
		break;

	case SRV_SILENT:
	case SRV_HOLD:
	case SRV_REVERSE:
	case SRV_FIN:
		break;

	case SRV_CLOSE:
		(void) SSL_shutdown_ex(srv->conn, SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_BLOCK,
				       &(SSL_SHUTDOWN_EX_ARGS){ .quic_error_code = 0x42, .quic_reason = "bye\x01" },
				       sizeof(SSL_SHUTDOWN_EX_ARGS));
		break;
	}
}

static size_t framed_length(uint8_t const *data)
{
	return (data[TEST_LENGTH_OFFSET] << 8) | data[TEST_LENGTH_OFFSET + 1];
}

/** Answer one message on a stream which carries messages framed by their length
 *
 */
static void srv_framed_answer(test_server_t *srv, srv_stream_t *st, uint8_t *msg, size_t len)
{
	size_t	written;
	uint8_t	big[TEST_MAX_MESSAGE + 1];

	srv->requests++;

	switch (srv->mode) {
	case SRV_ECHO:
		(void) SSL_write_ex(st->ssl, msg, len, &written);
		break;

	case SRV_FIN:
		(void) SSL_write_ex2(st->ssl, msg, len, SSL_WRITE_FLAG_CONCLUDE, &written);
		st->fin = true;
		break;

	case SRV_RESET:
		(void) SSL_stream_reset(st->ssl, &(SSL_STREAM_RESET_ARGS){ .quic_error_code = ERROR_DISCARDED },
					sizeof(SSL_STREAM_RESET_ARGS));
		st->answered = true;
		break;

	case SRV_OVERSIZE:
		/*
		 *	Only the first answer is too large, so that the client can show that it skips it.
		 */
		if (srv->requests == 1) {
			memset(big, 0, sizeof(big));
			memcpy(big, msg, len);
			big[TEST_LENGTH_OFFSET] = sizeof(big) >> 8;
			big[TEST_LENGTH_OFFSET + 1] = sizeof(big) & 0xff;
			(void) SSL_write_ex(st->ssl, big, sizeof(big), &written);
			break;
		}
		(void) SSL_write_ex(st->ssl, msg, len, &written);
		break;

	case SRV_MISMATCH:
		msg[0] ^= 0xff;
		(void) SSL_write_ex(st->ssl, msg, len, &written);
		break;

	case SRV_SHORT:
		msg[TEST_LENGTH_OFFSET] = 0;
		msg[TEST_LENGTH_OFFSET + 1] = 2;
		(void) SSL_write_ex(st->ssl, msg, len, &written);
		break;

	default:
		break;
	}
}

/** Answer the complete messages on a framed stream
 *
 */
static void srv_framed_process(test_server_t *srv, srv_stream_t *st)
{
	size_t	offset = 0, len, num = 0, i;
	size_t	offsets[16];

	while (!st->answered && !st->fin && ((st->used - offset) >= TEST_MIN_FRAMED)) {
		len = framed_length(st->data + offset);
		if ((len < TEST_MIN_FRAMED) || ((st->used - offset) < len)) break;

		if (srv->mode != SRV_REVERSE) {
			srv_framed_answer(srv, st, st->data + offset, len);
		} else if (num < NUM_ELEMENTS(offsets)) {
			offsets[num++] = offset;
		}
		offset += len;
	}

	/*
	 *	Answer a batch in reverse order, once we have all of it.
	 */
	if (srv->mode == SRV_REVERSE) {
		size_t written;

		if (num < srv->batch) return;

		for (i = num; i > 0; i--) {
			len = framed_length(st->data + offsets[i - 1]);
			srv->requests++;
			(void) SSL_write_ex(st->ssl, st->data + offsets[i - 1], len, &written);
		}
	}

	memmove(st->data, st->data + offset, st->used - offset);
	st->used -= offset;
}

/** Read what has arrived on one stream
 *
 */
static void srv_stream_read(test_server_t *srv, srv_stream_t *st)
{
	if (srv->framed && !st->pushed) {
		while (!st->answered) {
			size_t	got = 0;
			int	ret;

			ret = SSL_read_ex(st->ssl, st->data + st->used, sizeof(st->data) - st->used, &got);
			if (ret) {
				st->used += got;
				srv_framed_process(srv, st);
				if (st->used == sizeof(st->data)) {
					srv_stream_free(srv, st);
					return;
				}
				continue;
			}

			/*
			 *	The client has finished.  So do we.
			 */
			if (SSL_get_error(st->ssl, ret) == SSL_ERROR_ZERO_RETURN) {
				if (!st->fin) (void) SSL_stream_conclude(st->ssl, 0);
				st->answered = true;
			}
			return;
		}
		return;
	}

	while (!st->answered) {
		size_t	got = 0;
		int	ret;

		ret = SSL_read_ex(st->ssl, st->data + st->used, sizeof(st->data) - st->used, &got);
		if (ret) {
			st->used += got;
			if (st->used == sizeof(st->data)) {
				srv_stream_free(srv, st);
				return;
			}
			continue;
		}

		if (SSL_get_error(st->ssl, ret) == SSL_ERROR_ZERO_RETURN) {
			srv_answer(srv, st);
			return;
		}

		if (st->pushed && (SSL_get_stream_read_state(st->ssl) == SSL_STREAM_STATE_RESET_REMOTE)) {
			(void) SSL_get_stream_read_error_code(st->ssl, &srv->push_reset_code);
			srv->push_reset = true;
			st->answered = true;
		}
		return;
	}
}

/** Run the server: accept the connection and its streams, and answer requests
 *
 */
static void srv_process(test_server_t *srv)
{
	SSL *ssl;

	if (!srv->listener) return;

	(void) SSL_handle_events(srv->listener);

	if (!srv->conn) {
		srv->conn = SSL_accept_connection(srv->listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
		if (srv->conn) {
			(void) SSL_set_blocking_mode(srv->conn, 0);
			(void) SSL_set_default_stream_mode(srv->conn, SSL_DEFAULT_STREAM_MODE_NONE);
			(void) SSL_set_incoming_stream_policy(srv->conn, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);
		}
	}
	if (!srv->conn) goto done;

	(void) SSL_handle_events(srv->conn);

	if (!srv->closed) {
		SSL_CONN_CLOSE_INFO info;

		if (SSL_get_conn_close_info(srv->conn, &info, sizeof(info))) {
			srv->closed = true;
			srv->close_code = info.error_code;
		}
	}
	if (srv->closed) goto done;

	if (srv->mode != SRV_HOLD) {
		while ((ssl = SSL_accept_stream(srv->conn, SSL_ACCEPT_STREAM_NO_BLOCK)) != NULL) {
			srv_stream_t *st;

			MEM(st = talloc_zero(NULL, srv_stream_t));
			st->ssl = ssl;
			fr_dlist_insert_tail(&srv->streams, st);
			srv->accepted++;
		}
	}

	/*
	 *	Open a stream to the client, which it must refuse.
	 */
	if (!srv->pushed && (srv->requests > 0) &&
	    ((srv->mode == SRV_PUSH_BIDI) || (srv->mode == SRV_PUSH_UNI))) {
		ssl = SSL_new_stream(srv->conn, SSL_STREAM_FLAG_NO_BLOCK |
				     ((srv->mode == SRV_PUSH_UNI) ? SSL_STREAM_FLAG_UNI : 0));
		if (ssl) {
			size_t		written;
			srv_stream_t	*st;

			srv->pushed = true;
			(void) SSL_write_ex(ssl, "push", 4, &written);

			MEM(st = talloc_zero(NULL, srv_stream_t));
			st->ssl = ssl;
			st->pushed = true;
			fr_dlist_insert_tail(&srv->streams, st);
		}
	}

	fr_dlist_foreach(&srv->streams, srv_stream_t, st) {
		if (st->pushed && (srv->mode == SRV_PUSH_UNI)) continue;
		srv_stream_read(srv, st);
	}

done:
	ERR_clear_error();
}

/*
 *	The client callbacks.
 */
static void cb_connected(fr_bio_t *bio)
{
	test_t *t = bio->uctx;

	t->connected++;
}

static void cb_failed(fr_bio_t *bio)
{
	test_t *t = bio->uctx;

	t->failed++;
}

static int cb_write_blocked(fr_bio_t *bio)
{
	test_t *t = bio->uctx;

	t->write_blocked++;
	return 1;
}

static int cb_write_resume(fr_bio_t *bio)
{
	test_t *t = bio->uctx;

	t->write_resume++;
	return 1;
}

static int cb_read_resume(fr_bio_t *bio)
{
	test_t	*t = bio->uctx;
	ssize_t	slen;
	uint8_t	buffer[TEST_MAX_MESSAGE];

	t->read_resume++;

	if (t->free_in_resume) {
		TALLOC_FREE(t->quic);
		return 0;
	}

	if (!t->read_in_resume) return 0;

	while ((slen = fr_bio_read(bio, NULL, buffer, t->read_size ? t->read_size : sizeof(buffer))) != 0) {
		if (t->num_reads < NUM_ELEMENTS(t->reads)) t->reads[t->num_reads++] = slen;

		/*
		 *	A response which doesn't fit is lost, and the next one can be read.
		 */
		if (slen == fr_bio_error(BUFFER_TOO_SMALL)) continue;
		if (slen < 0) break;

		t->responses++;
		if ((slen >= TEST_MATCH_LEN) && (buffer[0] == 0) && (buffer[1] == 0) && (buffer[2] == 0)) {
			t->seen[buffer[3]]++;
		}
		memcpy(t->last, buffer, slen);
		t->last_len = slen;
	}

	return 0;
}

static void cb_stream_reset(fr_bio_t *bio, uint8_t const *match, uint64_t error_code)
{
	test_t *t = bio->uctx;

	t->stream_reset++;
	t->reset_code = error_code;
	memcpy(t->reset_match, match, TEST_MATCH_LEN);
}

/** Run the server and the event loop once
 *
 */
static void run_once(test_t *t)
{
	srv_process(&t->srv);
	if (fr_event_corral(t->el, fr_time(), false) >= 0) fr_event_service(t->el);
	srv_process(&t->srv);
}

/** Run the server and the event loop until a condition is true, or for at most 5 seconds
 *
 * @return true if the condition became true.
 */
#define RUN_UNTIL(_t, _cond) ({ \
	fr_time_t	_deadline = fr_time_add(fr_time(), fr_time_delta_from_sec(5)); \
	bool		_ok = true; \
	while (!(_cond)) { \
		if (fr_time_gt(fr_time(), _deadline)) { _ok = false; break; } \
		run_once(_t); \
		if (!(_cond)) usleep(200); \
	} \
	_ok; \
})

/** Run the loop for a while, for checking that something does not happen
 *
 */
static void run_for(test_t *t, fr_time_delta_t delay)
{
	fr_time_t end = fr_time_add(fr_time(), delay);

	while (fr_time_lt(fr_time(), end)) {
		run_once(t);
		usleep(200);
	}
}

/** Set up a test: the server, a client SSL_CTX, and the fd bio
 *
 * @param[out] t	the test.
 * @param[in] mode	what the server does.
 * @param[in] server_cert	which the server presents, or NULL for the usual one.
 * @param[in] server_key	for `server_cert`.
 * @param[in] client_cert	whether the client presents a certificate.
 */
static void test_init_full(test_t *t, srv_mode_t mode, X509 *server_cert, EVP_PKEY *server_key, bool client_cert)
{
	fr_tls_chain_conf_t *chain;

	pki_init();

	memset(t, 0, sizeof(*t));
	t->srv.fd = -1;
	t->srv.mode = mode;

	t->ctx = talloc_init_const("bio_quic_test");
	TEST_ASSERT(t->ctx != NULL);

	t->el = fr_event_list_alloc(t->ctx, NULL, NULL);
	TEST_ASSERT(t->el != NULL);

	TEST_ASSERT(srv_init(&t->srv, server_cert ? server_cert : pki.server, server_cert ? server_key : pki.server_key));

	t->conf = talloc_zero(t->ctx, fr_tls_conf_t);
	t->conf->ca_file = pki.ca_file;
	t->conf->max_cert_list = 102400;	/* the default which the configuration parser sets */
	if (client_cert) {
		chain = talloc_zero(t->conf, fr_tls_chain_conf_t);
		chain->verify_mode = FR_TLS_CHAIN_VERIFY_NONE;
		chain->leaf = pki.client;
		chain->private_key = pki.client_key;
		t->conf->chains = talloc_array(t->conf, fr_tls_chain_conf_t *, 1);
		t->conf->chains[0] = chain;
	}

	t->ssl_ctx = fr_tls_ctx_alloc_quic(t->conf, true, false);
	TEST_ASSERT(t->ssl_ctx != NULL);

	t->fd_cfg = (fr_bio_fd_config_t) {
		.type = FR_BIO_FD_CONNECTED,
		.socket_type = SOCK_DGRAM,
		.transport = "udp",
		.transport_type = FR_BIO_FD_TRANSPORT_UDP,
		.src_ipaddr = { .af = AF_INET, .addr.v4.s_addr = htonl(INADDR_LOOPBACK), .prefix = 32 },
		.dst_ipaddr = { .af = AF_INET, .addr.v4.s_addr = htonl(INADDR_LOOPBACK), .prefix = 32 },
		.dst_port = t->srv.port,
		.async = true,
	};

	t->fd = fr_bio_fd_alloc(t->ctx, &t->fd_cfg, 0);
	TEST_ASSERT(t->fd != NULL);

	t->cfg = (fr_bio_quic_config_t) {
		.alpn = (uint8_t const *) TEST_ALPN,
		.alpn_len = TEST_ALPN_LEN,
		.max_message_size = TEST_MAX_MESSAGE,
		.match_offset = 0,
		.match_len = TEST_MATCH_LEN,
		.error_protocol = ERROR_PROTOCOL,
		.error_cancelled = ERROR_CANCELLED,
		.error_stream_refused = ERROR_REFUSED,
		.stream_reset = cb_stream_reset,
	};
}

static void test_init(test_t *t, srv_mode_t mode)
{
	test_init_full(t, mode, NULL, NULL, true);
}

/** Allocate the QUIC bio, and start the handshake
 *
 */
static bool test_connect(test_t *t)
{
	t->quic = fr_bio_quic_client_alloc(t->ctx, t->fd, t->ssl_ctx, t->el, &t->cfg);
	TEST_CHECK(t->quic != NULL);
	TEST_MSG("fr_bio_quic_client_alloc failed: %s", fr_strerror());
	if (!t->quic) return false;

	((fr_bio_t *) t->quic)->uctx = t;
	fr_bio_cb_set((fr_bio_t *) t->quic, &(fr_bio_cb_funcs_t) {
			.connected = cb_connected,
			.failed = cb_failed,
			.write_blocked = cb_write_blocked,
			.write_resume = cb_write_resume,
			.read_resume = cb_read_resume,
		      });

	TEST_CHECK(fr_bio_quic_connect(t->quic) == 0);

	/*
	 *	The callbacks are never called from inside fr_bio_quic_connect().
	 */
	TEST_CHECK(t->connected == 0);
	TEST_CHECK(t->failed == 0);

	if (!RUN_UNTIL(t, t->connected || t->failed)) return false;


	return true;
}

static void test_free(test_t *t)
{
	TALLOC_FREE(t->quic);
	if (t->ssl_ctx) SSL_CTX_free(t->ssl_ctx);
	srv_free(&t->srv);
	talloc_free(t->ctx);
	memset(t, 0, sizeof(*t));
}

/** Make a request: 4 bytes of ID, then filler
 *
 */
static size_t request_make(uint8_t *buffer, uint32_t id, size_t len)
{
	size_t i;

	buffer[0] = id >> 24;
	buffer[1] = id >> 16;
	buffer[2] = id >> 8;
	buffer[3] = id;
	for (i = TEST_MATCH_LEN; i < len; i++) buffer[i] = (uint8_t) (i + id);

	return len;
}

static ssize_t request_send(test_t *t, uint32_t id, size_t len)
{
	uint8_t buffer[TEST_MAX_MESSAGE];

	request_make(buffer, id, len);
	return fr_bio_write((fr_bio_t *) t->quic, NULL, buffer, len);
}

/** Make a request which carries its own length, for a multi-request stream
 *
 */
static ssize_t framed_send(test_t *t, uint32_t id, size_t len)
{
	uint8_t buffer[TEST_MAX_MESSAGE];

	request_make(buffer, id, len);
	buffer[TEST_LENGTH_OFFSET] = len >> 8;
	buffer[TEST_LENGTH_OFFSET + 1] = len & 0xff;
	return fr_bio_write((fr_bio_t *) t->quic, NULL, buffer, len);
}

/** Set up a test for a multi-request stream
 *
 */
static void test_init_multi(test_t *t, srv_mode_t mode, fr_bio_quic_stream_mode_t stream_mode)
{
	test_init(t, mode);
	t->srv.framed = true;
	t->cfg.stream_mode = stream_mode;
	t->cfg.length_offset = TEST_LENGTH_OFFSET;
	t->cfg.length_len = 2;
	t->cfg.min_message_size = TEST_MIN_FRAMED;
	t->cfg.max_outstanding = 256;
	t->read_in_resume = true;
}


/*
 *	The tests.
 */

/** The configuration and the next bio are checked
 *
 */
static void test_alloc_checks(void)
{
	test_t			t;
	fr_bio_quic_config_t	cfg;
	fr_bio_t		*udp;
	fr_bio_fd_config_t	udp_cfg;

	test_init(&t, SRV_ECHO);

	TEST_CASE("ALPN must be exactly one protocol");
	cfg = t.cfg;
	cfg.alpn = (uint8_t const *) "\x04" "test" "\x03" "two";
	cfg.alpn_len = 9;
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &cfg) == NULL);

	cfg.alpn = (uint8_t const *) "\x05" "test";	/* length octet past the end */
	cfg.alpn_len = 5;
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &cfg) == NULL);

	cfg.alpn = NULL;
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &cfg) == NULL);

	TEST_CASE("Message size must be set");
	cfg = t.cfg;
	cfg.max_message_size = 0;
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &cfg) == NULL);

	TEST_CASE("Match bytes must fit in a message");
	cfg = t.cfg;
	cfg.match_offset = TEST_MAX_MESSAGE;
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &cfg) == NULL);

	TEST_CASE("The next bio must be a connected UDP socket");
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, (fr_bio_t *) t.conf, t.ssl_ctx, t.el, &t.cfg) == NULL);

	udp_cfg = t.fd_cfg;
	udp_cfg.type = FR_BIO_FD_UNCONNECTED;
	udp_cfg.dst_port = 0;
	udp = fr_bio_fd_alloc(t.ctx, &udp_cfg, 0);
	TEST_ASSERT(udp != NULL);
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, udp, t.ssl_ctx, t.el, &t.cfg) == NULL);
	talloc_free(udp);

	TEST_CASE("A good configuration works, and connect can't be called twice");
	TEST_CHECK(test_connect(&t));
	TEST_CHECK(fr_bio_quic_connect(t.quic) < 0);

	test_free(&t);
}

/** Handshake, then one request and its response
 *
 */
static void test_round_trip(void)
{
	test_t	t;
	uint8_t	expected[100];
	uint8_t	buffer[TEST_MAX_MESSAGE];

	test_init(&t, SRV_ECHO);

	TEST_CASE("Before the handshake, reads return nothing, and writes would block");
	t.quic = fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &t.cfg);
	TEST_ASSERT(t.quic != NULL);
	TEST_CHECK(fr_bio_read((fr_bio_t *) t.quic, NULL, buffer, sizeof(buffer)) == 0);
	TEST_CHECK(request_send(&t, 1, 100) == fr_bio_error(IO_WOULD_BLOCK));

	/*
	 *	Freeing the QUIC bio shuts down the fd bio, too.
	 */
	TALLOC_FREE(t.quic);
	TALLOC_FREE(t.fd);
	t.fd = fr_bio_fd_alloc(t.ctx, &t.fd_cfg, 0);
	TEST_ASSERT(t.fd != NULL);

	TEST_CASE("Handshake");
	TEST_ASSERT(test_connect(&t));
	TEST_CHECK(t.connected == 1);
	TEST_CHECK(t.failed == 0);

	TEST_CASE("One request");
	t.read_in_resume = true;
	TEST_CHECK(request_send(&t, 1, 100) == 100);
	TEST_CHECK(RUN_UNTIL(&t, t.responses == 1));

	request_make(expected, 1, 100);
	TEST_CHECK(t.last_len == 100);
	TEST_CHECK(memcmp(t.last, expected, 100) == 0);

	TEST_CASE("A request too short to hold the match bytes is refused");
	TEST_CHECK(request_send(&t, 2, TEST_MATCH_LEN - 1) < 0);

	TEST_CASE("A flush does nothing");
	TEST_CHECK(fr_bio_write((fr_bio_t *) t.quic, NULL, NULL, 0) == 0);

	test_free(&t);
}

/** Many requests at once, more than the server's initial stream limit of 100
 *
 * Writes which find no stream return IO_WOULD_BLOCK, and call `write_blocked`.
 * `write_resume` is called when the server grants more streams.
 */
static void test_many_streams(void)
{
	test_t		t;
	uint32_t	sent = 0;
	unsigned int	i;

	test_init(&t, SRV_ECHO);
	t.read_in_resume = true;
	TEST_ASSERT(test_connect(&t));

	for (i = 0; i < 1000 && sent < 300; i++) {
		ssize_t slen;

		while (sent < 300) {
			slen = request_send(&t, sent, 64);
			if (slen == fr_bio_error(IO_WOULD_BLOCK)) break;
			TEST_ASSERT(slen == 64);
			sent++;
		}

		if (sent < 300) {
			int resumes = t.write_resume;

			TEST_CHECK(RUN_UNTIL(&t, (t.write_resume > resumes) || t.failed));
			TEST_MSG("sent = %u, responses = %u, failure = %s", sent, t.responses,
				 t.failed ? fr_bio_quic_failure(t.quic) : "none");
			TEST_ASSERT(!t.failed);
		}
	}

	TEST_CHECK(sent == 300);
	TEST_CHECK(RUN_UNTIL(&t, t.responses == 300));
	TEST_MSG("responses = %u", t.responses);
	TEST_CHECK(t.write_blocked == t.write_resume);
	TEST_CHECK(t.srv.requests == 300);

	test_free(&t);
}

/** A server which grants no more streams blocks writes, until it does
 *
 */
static void test_write_blocked(void)
{
	test_t		t;
	uint32_t	sent = 0;

	test_init(&t, SRV_HOLD);
	t.read_in_resume = true;
	TEST_ASSERT(test_connect(&t));

	while (sent < 1000) {
		ssize_t slen = request_send(&t, sent, 32);

		if (slen == fr_bio_error(IO_WOULD_BLOCK)) break;
		TEST_ASSERT(slen == 32);
		sent++;
	}

	TEST_CHECK(sent > 0);
	TEST_CHECK(sent < 1000);
	TEST_MSG("sent = %u", sent);
	TEST_CHECK(t.write_blocked == 1);

	TEST_CASE("Writes stay blocked, and write_blocked is called only once");
	TEST_CHECK(request_send(&t, sent, 32) == fr_bio_error(IO_WOULD_BLOCK));
	run_for(&t, fr_time_delta_from_msec(100));
	TEST_CHECK(t.write_blocked == 1);
	TEST_CHECK(t.write_resume == 0);

	TEST_CASE("The server accepts streams, and writes resume");
	t.srv.mode = SRV_ECHO;
	TEST_CHECK(RUN_UNTIL(&t, (t.write_resume == 1) && (t.responses == sent)));
	TEST_MSG("write_resume = %d, responses = %u of %u", t.write_resume, t.responses, sent);

	test_free(&t);
}

/** A server reset calls `stream_reset` with the request's match bytes
 *
 */
static void test_server_reset(void)
{
	test_t t;

	test_init(&t, SRV_RESET);
	t.read_in_resume = true;
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(request_send(&t, 0x01020304, 50) == 50);
	TEST_CHECK(RUN_UNTIL(&t, t.stream_reset == 1));
	TEST_CHECK(t.reset_code == ERROR_DISCARDED);
	TEST_CHECK(memcmp(t.reset_match, "\x01\x02\x03\x04", TEST_MATCH_LEN) == 0);
	TEST_CHECK(t.responses == 0);

	TEST_CASE("The connection is still usable");
	t.srv.mode = SRV_ECHO;
	TEST_CHECK(request_send(&t, 2, 50) == 50);
	TEST_CHECK(RUN_UNTIL(&t, t.responses == 1));
	TEST_CHECK(t.failed == 0);

	test_free(&t);
}

/** A response larger than `max_message_size` is discarded, and the connection survives
 *
 */
static void test_oversize_response(void)
{
	test_t t;

	test_init(&t, SRV_OVERSIZE);
	t.read_in_resume = true;
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(request_send(&t, 1, 50) == 50);
	TEST_CHECK(RUN_UNTIL(&t, t.srv.requests == 1));
	run_for(&t, fr_time_delta_from_msec(100));
	TEST_CHECK(t.responses == 0);

	t.srv.mode = SRV_ECHO;
	TEST_CHECK(request_send(&t, 2, 50) == 50);
	TEST_CHECK(RUN_UNTIL(&t, t.responses == 1));
	TEST_CHECK(t.last[3] == 2);
	TEST_CHECK(t.failed == 0);

	test_free(&t);
}

/** A response which does not echo its request's match bytes is discarded
 *
 */
static void test_mismatched_response(void)
{
	test_t t;

	test_init(&t, SRV_MISMATCH);
	t.read_in_resume = true;
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(request_send(&t, 1, 50) == 50);
	TEST_CHECK(RUN_UNTIL(&t, t.srv.requests == 1));
	run_for(&t, fr_time_delta_from_msec(100));
	TEST_CHECK(t.responses == 0);
	TEST_CHECK(t.failed == 0);

	test_free(&t);
}

/** A response shorter than the match bytes is discarded
 *
 */
static void test_short_response(void)
{
	test_t t;

	test_init(&t, SRV_SHORT);
	t.read_in_resume = true;
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(request_send(&t, 1, 12) == 12);
	TEST_CHECK(RUN_UNTIL(&t, t.srv.requests == 1));
	run_for(&t, fr_time_delta_from_msec(100));
	TEST_CHECK(t.responses == 0);
	TEST_CHECK(t.failed == 0);

	test_free(&t);
}

/** A cancelled request's response is never read
 *
 */
static void test_cancel(void)
{
	test_t		t;
	size_t		written;

	test_init(&t, SRV_SILENT);
	t.read_in_resume = true;
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(request_send(&t, 0x0a0b0c0d, 40) == 40);
	TEST_CHECK(request_send(&t, 2, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.srv.requests == 2));

	fr_bio_quic_cancel(t.quic, (uint8_t const *) "\x0a\x0b\x0c\x0d");

	TEST_CASE("Cancelling an unknown request does nothing");
	fr_bio_quic_cancel(t.quic, (uint8_t const *) "\xff\xff\xff\xff");

	/*
	 *	Now answer both requests.
	 */
	fr_dlist_foreach(&t.srv.streams, srv_stream_t, s) {
		(void) SSL_write_ex2(s->ssl, s->data, s->used, SSL_WRITE_FLAG_CONCLUDE, &written);
	}

	TEST_CHECK(RUN_UNTIL(&t, t.responses == 1));
	run_for(&t, fr_time_delta_from_msec(100));
	TEST_CHECK(t.responses == 1);
	TEST_CHECK(t.last[3] == 2);

	test_free(&t);
}

/** A response which arrived, but was not read, is thrown away by fr_bio_quic_cancel()
 *
 */
static void test_cancel_unread(void)
{
	test_t	t;
	uint8_t	buffer[TEST_MAX_MESSAGE];

	test_init(&t, SRV_ECHO);
	TEST_ASSERT(test_connect(&t));

	t.read_in_resume = false;
	TEST_CHECK(request_send(&t, 7, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.srv.requests == 1));
	TEST_CHECK(RUN_UNTIL(&t, t.read_resume == 1));

	/*
	 *	read_resume read nothing, so the bio threw the response away, rather than asking again
	 *	and again.
	 */
	TEST_CHECK(fr_bio_read((fr_bio_t *) t.quic, NULL, buffer, sizeof(buffer)) == 0);
	run_for(&t, fr_time_delta_from_msec(50));
	TEST_CHECK(t.read_resume == 1);

	test_free(&t);
}

/** A read with a buffer which is too small fails, and loses only that response
 *
 */
static void test_read_buffer_too_small(void)
{
	test_t t;

	test_init(&t, SRV_SILENT);
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(request_send(&t, 1, 200) == 200);
	TEST_CHECK(request_send(&t, 2, 20) == 20);
	TEST_CHECK(RUN_UNTIL(&t, t.srv.requests == 2));

	/*
	 *	Answer both at once, so that one read_resume sees both responses.
	 */
	t.read_in_resume = true;
	t.read_size = 100;
	t.srv.mode = SRV_ECHO;
	fr_dlist_foreach(&t.srv.streams, srv_stream_t, st) {
		size_t written;

		(void) SSL_write_ex2(st->ssl, st->data, st->used, SSL_WRITE_FLAG_CONCLUDE, &written);
	}

	TEST_CHECK(RUN_UNTIL(&t, t.num_reads == 2));
	TEST_CHECK(t.reads[0] == fr_bio_error(BUFFER_TOO_SMALL));
	TEST_CHECK(t.reads[1] == 20);
	TEST_CHECK(t.responses == 1);
	TEST_CHECK(t.last[3] == 2);
	TEST_CHECK(t.failed == 0);

	test_free(&t);
}

/** The server closes the connection.  `failed` is called once, and reads and writes fail
 *
 */
static void test_server_close(void)
{
	test_t	t;
	uint8_t	buffer[TEST_MAX_MESSAGE];

	test_init(&t, SRV_CLOSE);
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(request_send(&t, 1, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.failed == 1));

	TEST_CHECK(strstr(fr_bio_quic_failure(t.quic), "Connection closed by server") != NULL);
	TEST_CHECK(strstr(fr_bio_quic_failure(t.quic), "error code 66") != NULL);
	TEST_MSG("failure = %s", fr_bio_quic_failure(t.quic));

	/*
	 *	The reason came from the network.  Anything which isn't printable is replaced.
	 */
	TEST_CHECK(strstr(fr_bio_quic_failure(t.quic), "bye.") != NULL);

	TEST_CHECK(fr_bio_read((fr_bio_t *) t.quic, NULL, buffer, sizeof(buffer)) < 0);
	TEST_CHECK(request_send(&t, 2, 40) < 0);

	run_for(&t, fr_time_delta_from_msec(50));
	TEST_CHECK(t.failed == 1);

	test_free(&t);
}

/** We close the connection, and the server sees our error code
 *
 */
static void test_client_close(void)
{
	test_t t;

	test_init(&t, SRV_ECHO);
	t.read_in_resume = true;
	TEST_ASSERT(test_connect(&t));

	/*
	 *	A round trip first, so that both ends have finished the handshake.
	 */
	TEST_CHECK(request_send(&t, 1, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.responses == 1));

	fr_bio_quic_close(t.quic, 0x21, "test");
	TEST_CHECK(request_send(&t, 1, 40) < 0);
	TEST_CHECK(RUN_UNTIL(&t, t.srv.closed && (t.failed == 1)));
	TEST_CHECK(t.srv.close_code == 0x21);

	TEST_CASE("Closing again does nothing");
	fr_bio_quic_close(t.quic, 0x22, NULL);
	run_for(&t, fr_time_delta_from_msec(20));
	TEST_CHECK(t.failed == 1);

	test_free(&t);
}

/** A bidirectional stream from the server is refused, and the connection survives
 *
 */
static void test_server_bidi_stream(void)
{
	test_t t;

	test_init(&t, SRV_PUSH_BIDI);
	t.read_in_resume = true;
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(request_send(&t, 1, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.srv.push_reset));
	TEST_CHECK(t.srv.push_reset_code == ERROR_REFUSED);
	TEST_CHECK(RUN_UNTIL(&t, t.responses == 1));
	TEST_CHECK(t.failed == 0);

	test_free(&t);
}

/** A unidirectional stream from the server is a protocol error
 *
 */
static void test_server_uni_stream(void)
{
	test_t t;

	test_init(&t, SRV_PUSH_UNI);
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(request_send(&t, 1, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.failed == 1));
	TEST_CHECK(RUN_UNTIL(&t, t.srv.closed));
	TEST_CHECK(t.srv.close_code == ERROR_PROTOCOL);

	test_free(&t);
}

/** The server must select our ALPN
 *
 * OpenSSL's QUIC server fails the handshake, but sends nothing which tells the
 * client so.  The client's handshake then never finishes, and the application
 * gives up on it with its own timeout, by freeing the bio.  OpenSSL's idle
 * timeout only applies once the handshake has finished.
 */
static void test_alpn_mismatch(void)
{
	test_t t;

	test_init(&t, SRV_ECHO);
	t.srv.alpn = (uint8_t const *) "\x05" "other";
	t.srv.alpn_len = 6;

	t.quic = fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &t.cfg);
	TEST_ASSERT(t.quic != NULL);
	fr_bio_cb_set((fr_bio_t *) t.quic, &(fr_bio_cb_funcs_t) { .connected = cb_connected, .failed = cb_failed });
	((fr_bio_t *) t.quic)->uctx = &t;
	TEST_CHECK(fr_bio_quic_connect(t.quic) == 0);

	TEST_CHECK(RUN_UNTIL(&t, t.srv.closed));
	run_for(&t, fr_time_delta_from_msec(200));
	TEST_CHECK(t.connected == 0);
	TEST_CHECK(t.srv.requests == 0);

	test_free(&t);
}

/** A server certificate from a CA which we don't trust fails the handshake
 *
 */
static void test_untrusted_server(void)
{
	test_t		t;
	EVP_PKEY	*key, *ca_key;
	X509		*ca, *cert;

	pki_init();

	ca_key = tls_test_key_alloc();
	ca = tls_test_cert_alloc(ca_key, "other CA", NULL, NULL, true, NULL, NULL, 1);
	key = tls_test_key_alloc();
	cert = tls_test_cert_alloc(key, "server", ca, ca_key, false, "IP:127.0.0.1", "serverAuth", 1);
	TEST_ASSERT(cert != NULL);

	test_init_full(&t, SRV_ECHO, cert, key, true);
	TEST_CHECK(test_connect(&t));
	TEST_CHECK(t.connected == 0);
	TEST_CHECK(t.failed == 1);
	TEST_CHECK(strstr(fr_bio_quic_failure(t.quic), "unable to get local issuer certificate") != NULL);
	TEST_MSG("failure = %s", fr_bio_quic_failure(t.quic));

	test_free(&t);
	X509_free(cert);
	EVP_PKEY_free(key);
	X509_free(ca);
	EVP_PKEY_free(ca_key);
}

/** The server certificate must be for the server name, or for its address
 *
 */
static void test_server_identity(void)
{
	test_t		t;
	EVP_PKEY	*key;
	X509		*cert;

	TEST_CASE("The right name");
	test_init(&t, SRV_ECHO);
	t.cfg.server_name = "localhost";
	TEST_CHECK(test_connect(&t));
	TEST_CHECK(t.connected == 1);
	test_free(&t);

	TEST_CASE("The wrong name");
	test_init(&t, SRV_ECHO);
	t.cfg.server_name = "other.example.com";
	TEST_CHECK(test_connect(&t));
	TEST_CHECK(t.connected == 0);
	TEST_CHECK(t.failed == 1);
	test_free(&t);

	TEST_CASE("No name, and a certificate without our address");
	pki_init();
	key = tls_test_key_alloc();
	cert = tls_test_cert_alloc(key, "server", pki.ca, pki.ca_key, false, "IP:192.0.2.1,DNS:localhost",
				   "serverAuth", 1);
	TEST_ASSERT(cert != NULL);

	test_init_full(&t, SRV_ECHO, cert, key, true);
	TEST_CHECK(test_connect(&t));
	TEST_CHECK(t.connected == 0);
	TEST_CHECK(t.failed == 1);
	test_free(&t);

	X509_free(cert);
	EVP_PKEY_free(key);
}

/** A client without a certificate is refused by a server which requires one
 *
 */
static void test_no_client_cert(void)
{
	test_t t;

	test_init_full(&t, SRV_ECHO, NULL, NULL, false);

	/*
	 *	With TLS 1.3, the client finishes its side of the handshake before the server checks the
	 *	client certificate.  So the client may see the connection open, and then closed.
	 */
	TEST_CHECK(test_connect(&t));
	TEST_CHECK(request_send(&t, 1, 40) == 40 || t.failed);
	TEST_CHECK(RUN_UNTIL(&t, t.failed == 1));
	TEST_CHECK(t.srv.requests == 0);

	test_free(&t);
}

/** The bio may be freed with requests in progress, and from inside its callbacks
 *
 */
static void test_free_with_requests(void)
{
	test_t		t;
	TALLOC_CTX	*ctx;

	TEST_CASE("Free with requests in progress");
	test_init(&t, SRV_SILENT);
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(request_send(&t, 1, 40) == 40);
	TEST_CHECK(request_send(&t, 2, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.srv.requests == 2));

	ctx = t.ctx;
	TALLOC_FREE(t.quic);
	TALLOC_FREE(t.fd);
	TEST_CHECK(talloc_total_blocks(ctx) > 0);

	/*
	 *	The server sees the connection close.
	 */
	TEST_CHECK(RUN_UNTIL(&t, t.srv.closed));
	test_free(&t);

	TEST_CASE("Free from inside read_resume");
	test_init(&t, SRV_ECHO);
	TEST_ASSERT(test_connect(&t));

	t.free_in_resume = true;
	TEST_CHECK(request_send(&t, 1, 40) == 40);
	TEST_CHECK(request_send(&t, 2, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.quic == NULL));
	TEST_CHECK(t.read_resume == 1);
	run_for(&t, fr_time_delta_from_msec(50));

	test_free(&t);
}
#endif

/** The framing of a multi-request stream is checked
 *
 */
static void test_multi_alloc_checks(void)
{
	test_t			t;
	fr_bio_quic_config_t	cfg;

	test_init_multi(&t, SRV_ECHO, FR_BIO_QUIC_STREAM_MULTI);

	TEST_CASE("A multi-request stream needs a length field");
	cfg = t.cfg;
	cfg.length_len = 0;
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &cfg) == NULL);

	cfg.length_len = 5;
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &cfg) == NULL);

	TEST_CASE("A multi-request stream needs match bytes");
	cfg = t.cfg;
	cfg.match_len = 0;
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &cfg) == NULL);

	TEST_CASE("The smallest message must hold the length and the match bytes");
	cfg = t.cfg;
	cfg.min_message_size = TEST_LENGTH_OFFSET + 1;
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &cfg) == NULL);

	cfg.min_message_size = TEST_MAX_MESSAGE + 1;
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &cfg) == NULL);

	TEST_CASE("max_outstanding must be set");
	cfg = t.cfg;
	cfg.max_outstanding = 0;
	TEST_CHECK(fr_bio_quic_client_alloc(t.ctx, t.fd, t.ssl_ctx, t.el, &cfg) == NULL);

	TEST_CASE("A good configuration works");
	TEST_CHECK(test_connect(&t));

	test_free(&t);
}

/** Many requests on one stream, and their responses
 *
 */
static void test_multi_round_trip(void)
{
	test_t		t;
	unsigned int	i;

	test_init_multi(&t, SRV_ECHO, FR_BIO_QUIC_STREAM_MULTI);
	TEST_ASSERT(test_connect(&t));

	for (i = 0; i < 20; i++) TEST_CHECK(framed_send(&t, i, 32 + i) == (ssize_t) (32 + i));

	TEST_CHECK(RUN_UNTIL(&t, t.responses >= 20));
	TEST_MSG("responses = %u, server requests %u", t.responses, t.srv.requests);
	for (i = 0; i < 20; i++) TEST_CHECK(t.seen[i] == 1);

	TEST_CASE("All of the requests went on one stream");
	TEST_CHECK(t.srv.accepted == 1);
	TEST_CHECK(t.srv.requests == 20);

	TEST_CASE("A message whose length field is wrong is refused");
	{
		uint8_t buffer[64];

		request_make(buffer, 99, sizeof(buffer));
		buffer[TEST_LENGTH_OFFSET] = 0;
		buffer[TEST_LENGTH_OFFSET + 1] = sizeof(buffer) - 1;
		TEST_CHECK(fr_bio_write((fr_bio_t *) t.quic, NULL, buffer, sizeof(buffer)) < 0);
		TEST_CHECK(fr_bio_write((fr_bio_t *) t.quic, NULL, buffer, TEST_MIN_FRAMED - 1) < 0);
	}

	test_free(&t);
}

/** Responses which come back in a different order are matched to their requests
 *
 */
static void test_multi_out_of_order(void)
{
	test_t		t;
	unsigned int	i;

	test_init_multi(&t, SRV_REVERSE, FR_BIO_QUIC_STREAM_MULTI);
	t.srv.batch = 4;
	TEST_ASSERT(test_connect(&t));

	for (i = 0; i < 4; i++) TEST_CHECK(framed_send(&t, i, 40) == 40);

	TEST_CHECK(RUN_UNTIL(&t, t.responses >= 4));
	for (i = 0; i < 4; i++) TEST_CHECK(t.seen[i] == 1);

	test_free(&t);
}

/** A response which matches no request is thrown away
 *
 */
static void test_multi_mismatch(void)
{
	test_t		t;

	test_init_multi(&t, SRV_MISMATCH, FR_BIO_QUIC_STREAM_MULTI);
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(framed_send(&t, 1, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.srv.requests == 1));
	run_for(&t, fr_time_delta_from_msec(100));

	TEST_CHECK(t.responses == 0);
	TEST_CHECK(t.failed == 0);

	test_free(&t);
}

/** A response which is too large is skipped, and the next one is read
 *
 */
static void test_multi_oversize(void)
{
	test_t		t;

	test_init_multi(&t, SRV_OVERSIZE, FR_BIO_QUIC_STREAM_MULTI);
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(framed_send(&t, 1, 40) == 40);
	TEST_CHECK(framed_send(&t, 2, 40) == 40);

	TEST_CHECK(RUN_UNTIL(&t, t.responses >= 1));
	run_for(&t, fr_time_delta_from_msec(100));

	TEST_CHECK(t.responses == 1);
	TEST_CHECK(t.seen[1] == 0);
	TEST_CHECK(t.seen[2] == 1);
	TEST_CHECK(t.failed == 0);

	test_free(&t);
}

/** A length field which is too small means that the framing is lost, which closes the connection
 *
 */
static void test_multi_bad_length(void)
{
	test_t t;

	test_init_multi(&t, SRV_SHORT, FR_BIO_QUIC_STREAM_MULTI);
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(framed_send(&t, 1, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.failed == 1));
	TEST_CHECK(RUN_UNTIL(&t, t.srv.closed));
	TEST_CHECK(t.srv.close_code == ERROR_PROTOCOL);

	test_free(&t);
}

/** The server must not end the multi-request stream
 *
 */
static void test_multi_server_fin(void)
{
	test_t t;

	test_init_multi(&t, SRV_FIN, FR_BIO_QUIC_STREAM_MULTI);
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(framed_send(&t, 1, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.failed == 1));
	TEST_CHECK(RUN_UNTIL(&t, t.srv.closed));
	TEST_CHECK(t.srv.close_code == ERROR_PROTOCOL);

	test_free(&t);
}

/** A reset of the multi-request stream fails every request on it, and the next write opens a new one
 *
 */
static void test_multi_reset(void)
{
	test_t		t;

	test_init_multi(&t, SRV_RESET, FR_BIO_QUIC_STREAM_MULTI);
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(framed_send(&t, 1, 40) == 40);
	TEST_CHECK(framed_send(&t, 2, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.stream_reset == 2));
	TEST_CHECK(t.reset_code == ERROR_DISCARDED);
	TEST_CHECK(t.failed == 0);

	TEST_CASE("The next request opens a new stream");
	t.srv.mode = SRV_ECHO;
	TEST_CHECK(framed_send(&t, 3, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, t.responses >= 1));
	TEST_CHECK(t.seen[3] == 1);
	TEST_CHECK(t.srv.accepted == 2);

	test_free(&t);
}

/** At most max_outstanding requests wait for responses
 *
 */
static void test_multi_max_outstanding(void)
{
	test_t		t;
	unsigned int	i;

	test_init_multi(&t, SRV_REVERSE, FR_BIO_QUIC_STREAM_MULTI);
	t.cfg.max_outstanding = 4;
	t.srv.batch = 5;		/* never reached, until the client sends a fifth */
	TEST_ASSERT(test_connect(&t));

	for (i = 0; i < 4; i++) TEST_CHECK(framed_send(&t, i, 40) == 40);
	TEST_CHECK(framed_send(&t, 4, 40) == fr_bio_error(IO_WOULD_BLOCK));
	TEST_CHECK(t.write_blocked == 1);

	TEST_CASE("Writes resume when responses arrive");
	t.srv.batch = 4;
	TEST_CHECK(RUN_UNTIL(&t, t.write_resume == 1));
	TEST_CHECK(RUN_UNTIL(&t, t.responses >= 4));
	TEST_CHECK(framed_send(&t, 4, 40) == 40);

	test_free(&t);
}

/** A cancelled request on the multi-request stream is forgotten, and its response thrown away
 *
 */
static void test_multi_cancel(void)
{
	test_t		t;
	uint8_t		match[TEST_MATCH_LEN];

	test_init_multi(&t, SRV_REVERSE, FR_BIO_QUIC_STREAM_MULTI);
	t.srv.batch = 2;
	TEST_ASSERT(test_connect(&t));

	TEST_CHECK(framed_send(&t, 1, 40) == 40);
	request_make(match, 1, TEST_MATCH_LEN);
	fr_bio_quic_cancel(t.quic, match);
	TEST_CHECK(framed_send(&t, 2, 40) == 40);

	TEST_CHECK(RUN_UNTIL(&t, t.responses >= 1));
	run_for(&t, fr_time_delta_from_msec(100));

	TEST_CHECK(t.responses == 1);
	TEST_CHECK(t.seen[1] == 0);
	TEST_CHECK(t.seen[2] == 1);

	test_free(&t);
}

/** In auto mode, requests have their own streams until the server runs out, then share one
 *
 * The server holds every stream until the client has sent all of the requests.  OpenSSL gives
 * the client 100 streams to start with, and the bio keeps the last one for the shared stream.
 */
static void test_auto(void)
{
	test_t		t;
	unsigned int	i;

	test_init_multi(&t, SRV_HOLD, FR_BIO_QUIC_STREAM_AUTO);
	TEST_ASSERT(test_connect(&t));

	for (i = 0; i < 150; i++) {
		TEST_CHECK(framed_send(&t, i, 32) == 32);
		TEST_MSG("request %u", i);
	}
	TEST_CHECK(t.write_blocked == 0);

	t.srv.mode = SRV_ECHO;
	TEST_CHECK(RUN_UNTIL(&t, t.responses >= 150));
	TEST_MSG("responses = %u", t.responses);
	for (i = 0; i < 150; i++) TEST_CHECK(t.seen[i] == 1);

	TEST_CASE("99 streams with one request, and one shared stream");
	TEST_CHECK(t.srv.accepted == 100);
	TEST_MSG("streams = %u", t.srv.accepted);

	test_free(&t);
}

/** Freeing the bio with requests waiting on the multi-request stream
 *
 */
static void test_multi_free_with_requests(void)
{
	test_t		t;
	unsigned int	i;

	test_init_multi(&t, SRV_SILENT, FR_BIO_QUIC_STREAM_MULTI);
	TEST_ASSERT(test_connect(&t));

	for (i = 0; i < 10; i++) TEST_CHECK(framed_send(&t, i, 40) == 40);
	TEST_CHECK(RUN_UNTIL(&t, (t.srv.requests == 10) && (t.srv.accepted == 1)));
	run_for(&t, fr_time_delta_from_msec(50));

	TALLOC_FREE(t.quic);
	TEST_CHECK(RUN_UNTIL(&t, t.srv.closed));
	TEST_CHECK(t.stream_reset == 0);

	test_free(&t);
}

TEST_LIST = {
#ifdef WITH_TLS_QUIC
	{ "alloc_checks",		test_alloc_checks },
	{ "round_trip",			test_round_trip },
	{ "many_streams",		test_many_streams },
	{ "write_blocked",		test_write_blocked },
	{ "server_reset",		test_server_reset },
	{ "oversize_response",		test_oversize_response },
	{ "mismatched_response",	test_mismatched_response },
	{ "short_response",		test_short_response },
	{ "cancel",			test_cancel },
	{ "cancel_unread",		test_cancel_unread },
	{ "read_buffer_too_small",	test_read_buffer_too_small },
	{ "server_close",		test_server_close },
	{ "client_close",		test_client_close },
	{ "server_bidi_stream",		test_server_bidi_stream },
	{ "server_uni_stream",		test_server_uni_stream },
	{ "alpn_mismatch",		test_alpn_mismatch },
	{ "untrusted_server",		test_untrusted_server },
	{ "server_identity",		test_server_identity },
	{ "no_client_cert",		test_no_client_cert },
	{ "free_with_requests",		test_free_with_requests },
	{ "multi_alloc_checks",		test_multi_alloc_checks },
	{ "multi_round_trip",		test_multi_round_trip },
	{ "multi_out_of_order",		test_multi_out_of_order },
	{ "multi_mismatch",		test_multi_mismatch },
	{ "multi_oversize",		test_multi_oversize },
	{ "multi_bad_length",		test_multi_bad_length },
	{ "multi_server_fin",		test_multi_server_fin },
	{ "multi_reset",		test_multi_reset },
	{ "multi_max_outstanding",	test_multi_max_outstanding },
	{ "multi_cancel",		test_multi_cancel },
	{ "auto",			test_auto },
	{ "multi_free_with_requests",	test_multi_free_with_requests },
#endif
	TEST_TERMINATOR
};
