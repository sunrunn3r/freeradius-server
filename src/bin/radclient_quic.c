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
 *
 * @file src/bin/radclient_quic.c
 * @brief RADIUS/QUIC transport for radclient (experimental, draft-local-radext-radius-quic).
 *
 * All requests go over one QUIC connection, using the QUIC client bio from src/lib/bio/quic.c, the same
 * as rlm_radius.  Each request is sent on its own stream (or on the multi-request stream, when the
 * server does not allow enough streams), and the response is matched by the RADIUS/1.1 Token.
 *
 * @copyright 2026 Alister Winfield (alister@ticklers.org)
 */
RCSID("$Id$")

#include <freeradius-devel/util/debug.h>
#include <freeradius-devel/util/strerror.h>
#include <freeradius-devel/util/syserror.h>

#ifdef HAVE_OPENSSL_SSL_H
#include <freeradius-devel/bio/quic.h>
#endif

#include "radclient_quic.h"

#ifdef WITH_TLS_QUIC
#include <freeradius-devel/bio/fd.h>
#include <freeradius-devel/radius/defs.h>
#include <freeradius-devel/util/net.h>
#include <freeradius-devel/radius/quic.h>
#include <freeradius-devel/tls/log.h>
#include <freeradius-devel/tls/strerror.h>
#include <freeradius-devel/util/event.h>
#include <freeradius-devel/util/nbo.h>
#include <freeradius-devel/util/table.h>
#include <openssl/x509v3.h>

/*
 *	From '-T <item>=<value>'.  The names are the same as in the "tls" and "quic" sections of rlm_radius.
 */
static char const		*ca_file = NULL;
static char const		*ca_path = NULL;
static char const		*certificate_file = NULL;
static char const		*private_key_file = NULL;
static char const		*private_key_password = NULL;
static char const		*server_name = NULL;
static fr_bio_quic_stream_mode_t stream_mode = FR_BIO_QUIC_STREAM_AUTO;
static bool			configured = false;

static fr_event_list_t		*el = NULL;
static SSL_CTX			*ssl_ctx = NULL;
static fr_bio_t			*fd_bio = NULL;
static fr_bio_quic_t		*quic_bio = NULL;
static rc_quic_reset_t		reset_cb = NULL;
static rc_quic_reply_t		reply_cb = NULL;
static bool			connected = false;
static bool			failed = false;
static TALLOC_CTX		*quic_ctx = NULL;	//!< Everything for the connection is allocated here.

static fr_table_num_sorted_t const multiplex_names[] = {
	{ L("auto"),	FR_BIO_QUIC_STREAM_AUTO },
	{ L("no"),	FR_BIO_QUIC_STREAM_SINGLE },
	{ L("yes"),	FR_BIO_QUIC_STREAM_MULTI },
};
static size_t multiplex_names_len = NUM_ELEMENTS(multiplex_names);

/** Whether radclient was built with RADIUS/QUIC
 *
 */
bool rc_quic_available(void)
{
	return true;
}

/** Parse one '-T <item>=<value>'
 *
 * @param[in] arg	from the command line.  It is not copied, so it must last as long as the program.
 * @return
 *	- 0 on success.
 *	- -1 on error, with fr_strerror() set.
 */
int rc_quic_option(char const *arg)
{
	char const	*value = strchr(arg, '=');
	size_t		len;

	if (!value || (value == arg) || !value[1]) {
		fr_strerror_printf("Invalid '-T %s'.  It must be '-T <item>=<value>'", arg);
		return -1;
	}

	len = value - arg;
	value++;

#define ITEM(_name) ((len == (sizeof(_name) - 1)) && (memcmp(arg, _name, len) == 0))
	if (ITEM("ca_file")) {
		ca_file = value;

	} else if (ITEM("ca_path")) {
		ca_path = value;

	} else if (ITEM("certificate_file")) {
		certificate_file = value;

	} else if (ITEM("private_key_file")) {
		private_key_file = value;

	} else if (ITEM("private_key_password")) {
		private_key_password = value;

	} else if (ITEM("server_name")) {
		server_name = value;

	} else if (ITEM("multiplex")) {
		int mode = fr_table_value_by_str(multiplex_names, value, -1);

		if (mode < 0) {
			fr_strerror_printf("Invalid '-T multiplex=%s'.  It must be 'no', 'yes' or 'auto'", value);
			return -1;
		}
		stream_mode = (fr_bio_quic_stream_mode_t) mode;

	} else {
		fr_strerror_printf("Unknown item in '-T %s'", arg);
		return -1;
	}
#undef ITEM

	configured = true;

	return 0;
}

/** Whether any '-T' was given
 *
 */
bool rc_quic_configured(void)
{
	return configured;
}

/** Check that the options are enough for a connection
 *
 */
int rc_quic_check(void)
{
	/*
	 *	The system CAs are not trusted.  The server certificate is from a private CA, and any public CA
	 *	could otherwise issue a certificate for the server name.
	 */
	if (!ca_file && !ca_path) {
		fr_strerror_const("'-P quic' requires '-T ca_file=<file>' or '-T ca_path=<dir>' to verify the server");
		return -1;
	}

	if ((private_key_file || private_key_password) && !certificate_file) {
		fr_strerror_const("'-T private_key_file' and '-T private_key_password' require '-T certificate_file'");
		return -1;
	}

	return 0;
}

/** Create the TLS context
 *
 *  This follows fr_tls_ctx_alloc_quic(), which needs a parsed "tls" section, which radclient does not have.
 *  TLS 1.3 only, and no session resumption, so there is no early data.
 */
static SSL_CTX *quic_ssl_ctx_alloc(void)
{
	SSL_CTX *ctx;

	fr_tls_log_clear();

	ctx = SSL_CTX_new(OSSL_QUIC_client_method());
	if (!ctx) {
		fr_tls_strerror_printf("Failed creating QUIC TLS context");
		return NULL;
	}

	if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)) {
		fr_tls_strerror_printf("Failed setting TLS minimum version");
		goto error;
	}

	SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
	SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);

	if (!SSL_CTX_load_verify_locations(ctx, ca_file, ca_path)) {
		fr_tls_strerror_printf("Failed reading CA certificates from \"%s\"", ca_file ? ca_file : ca_path);
		goto error;
	}

	/*
	 *	The peer is a server, so its certificate has to be valid for a TLS server.
	 */
	if (!SSL_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER)) {
		fr_tls_strerror_printf("Failed setting certificate purpose");
		goto error;
	}

	if (certificate_file) {
		char const *key_file = private_key_file ? private_key_file : certificate_file;

		/*
		 *	OpenSSL's default password callback uses this as the password, instead of asking for one
		 *	on the terminal.  OpenSSL does not copy it, and it lasts as long as the program.
		 */
		if (private_key_password) SSL_CTX_set_default_passwd_cb_userdata(ctx, UNCONST(char *, private_key_password));

		if (SSL_CTX_use_certificate_chain_file(ctx, certificate_file) != 1) {
			fr_tls_strerror_printf("Failed reading client certificate from \"%s\"", certificate_file);
			goto error;
		}

		if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1) {
			fr_tls_strerror_printf("Failed reading client private key from \"%s\"", key_file);
			goto error;
		}

		if (SSL_CTX_check_private_key(ctx) != 1) {
			fr_tls_strerror_printf("Client private key does not match the client certificate");
			goto error;
		}
	}

	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

	fr_tls_log_clear();

	return ctx;

error:
	SSL_CTX_free(ctx);
	return NULL;
}

static void _quic_connected(UNUSED fr_bio_t *bio)
{
	connected = true;
}

static void _quic_failed(UNUSED fr_bio_t *bio)
{
	failed = true;
}

/** Read every response which is waiting, and give each to radclient
 *
 * @return
 *	- 0 on success.
 *	- -1 the connection failed.
 */
static int quic_read_all(void)
{
	static uint8_t	buffer[FR_RADIUS_QUIC_MAX_PACKET_SIZE];
	ssize_t		slen;

	while ((slen = fr_bio_read((fr_bio_t *) quic_bio, NULL, buffer, sizeof(buffer))) > 0) {
		if (reply_cb(buffer, slen) < 0) {
			fr_bio_quic_close(quic_bio, FR_RADIUS_QUIC_PROTOCOL_ERROR, "Received a malformed response");
			return -1;
		}
	}

	return (slen < 0) ? -1 : 0;
}

/** Responses are waiting in the bio
 *
 *  The bio throws away any responses which are not read here, so they have to be read now.
 */
static int _quic_read_resume(UNUSED fr_bio_t *bio)
{
	if (quic_read_all() < 0) failed = true;

	return 1;
}

static void _quic_stream_reset(UNUSED fr_bio_t *bio, uint8_t const *match, uint64_t error_code)
{
	if (reset_cb) reset_cb(fr_nbo_to_uint32(match), error_code);
}

static void _quic_wakeup(UNUSED fr_timer_list_t *tl, UNUSED fr_time_t now, UNUSED void *uctx)
{
}

/** Run the events of the connection, waiting for at most `wait_time`
 *
 */
static void quic_events(fr_time_delta_t wait_time)
{
	fr_timer_t	*ev = NULL;
	bool		wait = fr_time_delta_ispos(wait_time);

	if (wait && (fr_timer_in(quic_ctx, el->tl, &ev, wait_time, false, _quic_wakeup, NULL) < 0)) wait = false;

	if (fr_event_corral(el, fr_time(), wait) > 0) fr_event_service(el);

	FR_TIMER_DELETE(&ev);
}

/** Open the QUIC connection, and wait for the handshake to finish
 *
 * @return
 *	- 0 on success.
 *	- -1 on error, with fr_strerror() set.
 */
int rc_quic_connect(fr_ipaddr_t *src_ipaddr, uint16_t *src_port,
		    fr_ipaddr_t const *dst_ipaddr, uint16_t dst_port,
		    fr_time_delta_t timeout, rc_quic_reply_t reply, rc_quic_reset_t reset)
{
	static fr_bio_fd_config_t	fd_cfg;		/* the fd bio keeps a pointer to it */
	fr_time_t			deadline;

	reply_cb = reply;
	reset_cb = reset;

	ssl_ctx = quic_ssl_ctx_alloc();
	if (!ssl_ctx) return -1;

	MEM(quic_ctx = talloc_init_const("radclient_quic"));
	MEM(el = fr_event_list_alloc(quic_ctx, NULL, NULL));

	fd_cfg = (fr_bio_fd_config_t) {
		.type = FR_BIO_FD_CONNECTED,
		.socket_type = SOCK_DGRAM,
		.transport = "udp",
		.transport_type = FR_BIO_FD_TRANSPORT_UDP,
		.src_ipaddr = *src_ipaddr,
		.src_port = *src_port,
		.dst_ipaddr = *dst_ipaddr,
		.dst_port = dst_port,
		.async = true,
	};

	fd_bio = fr_bio_fd_alloc(quic_ctx, &fd_cfg, 0);
	if (!fd_bio) {
		fr_strerror_const_push("Failed opening UDP socket");
		return -1;
	}

	quic_bio = fr_bio_quic_client_alloc(quic_ctx, fd_bio, ssl_ctx, el,
					    &(fr_bio_quic_config_t) {
						    .server_name = server_name,
						    .alpn = (uint8_t const *) FR_RADIUS_QUIC_ALPN,
						    .alpn_len = FR_RADIUS_QUIC_ALPN_LEN,
						    .max_message_size = FR_RADIUS_QUIC_MAX_PACKET_SIZE,
						    .match_offset = 4,		/* the RADIUS/1.1 Token */
						    .match_len = 4,
						    .stream_mode = stream_mode,
						    .length_offset = 2,		/* the RADIUS Length field */
						    .length_len = 2,
						    .min_message_size = RADIUS_HEADER_LENGTH,
						    .max_outstanding = FR_RADIUS_QUIC_MAX_OUTSTANDING,
						    .idle_timeout = fr_time_delta_from_sec(600),
						    .error_protocol = FR_RADIUS_QUIC_PROTOCOL_ERROR,
						    .error_cancelled = FR_RADIUS_QUIC_REQUEST_CANCELLED,
						    .error_stream_refused = FR_RADIUS_QUIC_STREAM_REFUSED,
						    .stream_reset = _quic_stream_reset,
					    });
	if (!quic_bio) return -1;

	fr_bio_cb_set((fr_bio_t *) quic_bio, &(fr_bio_cb_funcs_t) {
			.connected = _quic_connected,
			.failed = _quic_failed,
			.read_resume = _quic_read_resume,
		      });

	if (fr_bio_quic_connect(quic_bio) < 0) return -1;

	deadline = fr_time_add(fr_time(), timeout);
	while (!connected && !failed) {
		fr_time_t now = fr_time();

		if (fr_time_gteq(now, deadline)) {
			fr_strerror_const("Timed out waiting for the QUIC handshake");
			return -1;
		}

		quic_events(fr_time_sub(deadline, now));
	}

	if (failed) {
		fr_strerror_printf("QUIC handshake failed - %s", fr_bio_quic_failure(quic_bio));
		return -1;
	}

	/*
	 *	So that radclient prints the address and port which we really use.
	 */
	{
		struct sockaddr_storage	ss;
		socklen_t		ss_len = sizeof(ss);

		if ((getsockname(fr_bio_fd_info(fd_bio)->socket.fd, (struct sockaddr *) &ss, &ss_len) == 0)) {
			(void) fr_ipaddr_from_sockaddr(src_ipaddr, src_port, &ss, ss_len);
		}
	}

	return 0;
}

/** Send one request
 *
 * @return
 *	- 1 the request was sent.
 *	- 0 the server does not allow another stream yet.  Try again later.
 *	- -1 on error, with fr_strerror() set.
 */
int rc_quic_send(uint8_t const *data, size_t data_len)
{
	ssize_t slen;

	slen = fr_bio_write((fr_bio_t *) quic_bio, NULL, data, data_len);
	if (slen == fr_bio_error(IO_WOULD_BLOCK)) return 0;
	if (slen < 0) return -1;

	return 1;
}

/** Run the connection for at most `wait_time`, and give any responses to radclient
 *
 * @return
 *	- 0 on success.
 *	- -1 the connection failed, with fr_strerror() set.
 */
int rc_quic_recv(fr_time_delta_t wait_time)
{
	quic_events(wait_time);

	if (!failed && (quic_read_all() == 0)) return 0;

	failed = true;
	fr_strerror_printf("%s", fr_bio_quic_failure(quic_bio));
	return -1;
}

/** Tell the server that we no longer want the response to a request
 *
 */
void rc_quic_cancel(uint32_t token)
{
	uint8_t match[4];

	if (!quic_bio) return;

	fr_nbo_from_uint32(match, token);
	fr_bio_quic_cancel(quic_bio, match);
}

/** Close the connection, and free everything
 *
 *  This MUST NOT be called from the callbacks.
 */
void rc_quic_close(void)
{
	if (quic_bio) {
		fr_bio_cb_set((fr_bio_t *) quic_bio, NULL);
		fr_bio_quic_close(quic_bio, FR_RADIUS_QUIC_NO_ERROR, NULL);

		/*
		 *	Let OpenSSL send CONNECTION_CLOSE.
		 */
		quic_events(fr_time_delta_wrap(0));
		TALLOC_FREE(quic_bio);
	}
	TALLOC_FREE(fd_bio);
	TALLOC_FREE(el);
	TALLOC_FREE(quic_ctx);

	if (ssl_ctx) {
		SSL_CTX_free(ssl_ctx);
		ssl_ctx = NULL;
	}
}

#else
/*
 *	Without OpenSSL 4.0 or later, there is no RADIUS/QUIC.
 */
bool rc_quic_available(void)
{
	return false;
}

int rc_quic_option(UNUSED char const *arg)
{
	fr_strerror_const("radclient was built without RADIUS/QUIC, which requires OpenSSL 4.0 or later");
	return -1;
}

bool rc_quic_configured(void)
{
	return false;
}

int rc_quic_check(void)
{
	fr_strerror_const("radclient was built without RADIUS/QUIC, which requires OpenSSL 4.0 or later");
	return -1;
}

int rc_quic_connect(UNUSED fr_ipaddr_t *src_ipaddr, UNUSED uint16_t *src_port,
		    UNUSED fr_ipaddr_t const *dst_ipaddr, UNUSED uint16_t dst_port,
		    UNUSED fr_time_delta_t timeout, UNUSED rc_quic_reply_t reply, UNUSED rc_quic_reset_t reset)
{
	fr_strerror_const("radclient was built without RADIUS/QUIC");
	return -1;
}

int rc_quic_send(UNUSED uint8_t const *data, UNUSED size_t data_len)
{
	fr_strerror_const("radclient was built without RADIUS/QUIC");
	return -1;
}

int rc_quic_recv(UNUSED fr_time_delta_t wait_time)
{
	fr_strerror_const("radclient was built without RADIUS/QUIC");
	return -1;
}

void rc_quic_cancel(UNUSED uint32_t token)
{
}

void rc_quic_close(void)
{
}
#endif
