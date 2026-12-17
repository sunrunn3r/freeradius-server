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

/**
 * $Id$
 * @file lib/bio/quic.c
 * @brief Binary IO abstraction for a QUIC client, with one message per stream, or many.
 *
 *  The QUIC bio is a client for protocols which send one request on a new bidirectional stream, and
 *  receive one response on the same stream, e.g. RADIUS over QUIC.  It can also send many requests on one
 *  long-lived stream (a "multi-request stream"), when the server allows only a few streams.
 *
 *  - A write opens a new stream, writes the message, and ends the stream with FIN.  The write either sends
 *    the whole message, or nothing.
 *  - A read returns one complete response, i.e. everything which the server sent on one stream, up to the
 *    FIN.  A response which is larger than `max_message_size` is discarded, and its stream is reset.
 *  - A response must echo `match_len` bytes of its request, starting at `match_offset`.  This ties the
 *    response to the request which was sent on the same stream, so the application can match responses to
 *    requests using those bytes.  Other responses are discarded.
 *  - On the multi-request stream, a write sends the message, and leaves the stream open.  The responses
 *    arrive on the same stream in any order, each with its length at `length_offset`.  A response is
 *    matched to a request by the `match` bytes.  A response which matches no request is discarded.  When
 *    the bio may use the multi-request stream, it limits the requests in progress on all streams to
 *    `max_outstanding`.  If the server resets the
 *    stream, every request on it fails through the `stream_reset` callback, and the next write opens a new
 *    stream.
 *
 *  The next bio MUST be a connected UDP fd bio.  OpenSSL does its own network IO, on a dup() of the fd of
 *  the next bio, so the bio never reads or writes the next bio.  OpenSSL closes its fd when the connection
 *  is freed, which means that it can never write to a later socket which happens to reuse the number of the
 *  fd.
 *
 *  The bio owns a read event on its fd, and a timer for the QUIC timers.  When either fires, the bio
 *  processes the connection, and calls the application callbacks:
 *
 *  - `connected` when the handshake has finished, and the server certificate and the ALPN are good.
 *  - `failed` when the handshake fails, or the connection is closed.  Then reads and writes return errors.
 *  - `read_resume` when responses are waiting to be read.
 *  - `write_blocked` when a write cannot open a stream, as the server has not given us enough streams, or
 *    when the multi-request stream has `max_outstanding` requests in progress.
 *  - `write_resume` when a request can be sent again.
 *
 *  The callbacks are never called from inside of a read or a write, other than `write_blocked`.  A callback
 *  may free the bio.
 *
 *  Reads and writes may also process the connection, e.g. when the application has its own read event for
 *  the socket.  Both events see the same datagrams, and whichever runs first reads them.
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
RCSID("$Id$")

#include <freeradius-devel/util/debug.h>
#include <freeradius-devel/util/dlist.h>
#include <freeradius-devel/util/syserror.h>
#include <freeradius-devel/util/timer.h>

#include <freeradius-devel/tls/base.h>
#include <freeradius-devel/tls/log.h>
#include <freeradius-devel/tls/strerror.h>

#include <openssl/x509v3.h>

#include <freeradius-devel/bio/bio_priv.h>
#include <freeradius-devel/bio/fd.h>
#include <freeradius-devel/bio/quic.h>

#ifdef WITH_TLS_QUIC
/*
 *	How long we wait at most between runs of the QUIC state machine.  OpenSSL gives us the time of its next
 *	timer, but we also check for blocked writes and connection closure.
 */
#define QUIC_MAX_SLEEP		fr_time_delta_from_sec(1)

/*
 *	The most data which we buffer for the multi-request stream, when OpenSSL will not take more.  OpenSSL
 *	only refuses data when the server does not read the stream.
 */
#define QUIC_MAX_PENDING	(1 << 20)

typedef enum {
	FR_BIO_QUIC_INIT = 0,		//!< Allocated, but fr_bio_quic_connect() has not been called.
	FR_BIO_QUIC_HANDSHAKE,		//!< The handshake is running.
	FR_BIO_QUIC_OPEN,		//!< Requests can be sent.
	FR_BIO_QUIC_CLOSED		//!< The connection failed or was closed.  It cannot be used.
} fr_bio_quic_state_t;

typedef struct fr_bio_quic_stream_s fr_bio_quic_stream_t;

struct fr_bio_quic_s {
	FR_BIO_COMMON;

	fr_bio_quic_config_t	cfg;			//!< Our copy of the configuration.

	fr_event_list_t		*el;			//!< For the read event and the timer.
	int			fd;			//!< OpenSSL's dup() of the socket.
	bool			fd_owned;		//!< OpenSSL owns `fd`, and closes it when the connection is
							///< freed.
	bool			events;			//!< We have a read event on `fd`.

	SSL			*conn;			//!< The QUIC connection.
	fr_bio_quic_state_t	state;

	fr_timer_t		*ev;			//!< Runs the QUIC state machine.

	fr_dlist_head_t		streams;		//!< Streams which are waiting for a response.
	fr_dlist_head_t		done;			//!< Complete responses, waiting to be read.
	fr_dlist_head_t		reset;			//!< Requests whose streams the server reset, waiting for the
							///< `stream_reset` callback.

	fr_bio_quic_stream_t	*mux;			//!< The multi-request stream, once we have opened it.
	fr_dlist_head_t		waiting;		//!< Requests sent on `mux`, waiting for their responses.
	uint8_t			*out;			//!< Data for `mux`, which OpenSSL has not yet taken.
	size_t			out_len;

	bool			write_blocked;		//!< We told the application that writes are blocked.
	bool			failed_called;		//!< We have called the `failed` callback.

	bool			*alive;			//!< Set to false when the bio is freed.  Lets a function which
							///< calls the application callbacks know whether `my` is
							///< still valid.

	char			*failure;		//!< Why the connection failed, or was closed.
};

struct fr_bio_quic_stream_s {
	fr_dlist_t		entry;			//!< In `streams`, `done`, `reset`, or `waiting`.
	SSL			*ssl;			//!< NULL once the response is complete, and for requests
							///< sent on `mux`.
	uint64_t		id;			//!< QUIC stream ID, for logging.

	uint8_t			*match;			//!< The bytes of the request which the response must echo.
	uint64_t		error_code;		//!< Which the server reset the stream with.

	uint8_t			*data;			//!< The response.
	size_t			used;			//!< How much of the response has been received.

	size_t			want;			//!< `mux` only: the length of the response which is
							///< being read, or 0 until we have read its length.
	bool			skip;			//!< `mux` only: the response is too large, and we are
							///< reading it only to throw it away.
};

static ssize_t fr_bio_quic_read(fr_bio_t *bio, void *packet_ctx, void *buffer, size_t size);
static ssize_t fr_bio_quic_write(fr_bio_t *bio, void *packet_ctx, void const *buffer, size_t size);
static void fr_bio_quic_timer_reset(fr_bio_quic_t *my, bool now);

/** Free a stream
 *
 *  If the response is not complete, the stream is reset, so that the server stops sending, and frees its
 *  resources.
 */
static int _fr_bio_quic_stream_free(fr_bio_quic_stream_t *s)
{
	if (s->ssl) {
		fr_tls_log_clear();
		SSL_free(s->ssl);
		s->ssl = NULL;
	}

	return 0;
}

/** Reset a stream with an error code, and free it.
 *
 *  The stream may be in `streams` or in `done`.
 */
static void fr_bio_quic_stream_reset(fr_bio_quic_t *my, fr_bio_quic_stream_t *s, uint64_t error_code)
{
	if (s->ssl) {
		SSL_STREAM_RESET_ARGS	args = { .quic_error_code = error_code };

		/*
		 *	Once we have sent the FIN, OpenSSL refuses to reset our side of the stream, and the reset
		 *	fails harmlessly.  Freeing the stream then sends STOP_SENDING, which tells the server that
		 *	we will not read the response.  OpenSSL always sends STOP_SENDING with error code 0, and
		 *	has no way to send it with `error_code`.
		 */
		fr_tls_log_clear();
		(void) SSL_stream_reset(s->ssl, &args, sizeof(args));
		fr_tls_log_clear();
	}

	if (fr_dlist_entry_in_list(&s->entry)) {
		if (s->ssl) {
			fr_dlist_remove(&my->streams, s);
		} else {
			fr_dlist_remove(&my->done, s);
		}
	}

	talloc_free(s);
}

/** Free the multi-request stream, and fail every request on it
 *
 *  The requests go to the `reset` list, so that the application hears about them from the timer.
 *
 * @param[in] my		the bio.
 * @param[in] error_code	which we reset the stream with, and which the requests fail with.
 */
static void fr_bio_quic_mux_fail(fr_bio_quic_t *my, uint64_t error_code)
{
	fr_bio_quic_stream_t *s;

	if (my->mux) {
		SSL_STREAM_RESET_ARGS args = { .quic_error_code = error_code };

		fr_tls_log_clear();
		(void) SSL_stream_reset(my->mux->ssl, &args, sizeof(args));
		fr_tls_log_clear();

		TALLOC_FREE(my->mux);
	}

	TALLOC_FREE(my->out);
	my->out_len = 0;

	while ((s = fr_dlist_pop_head(&my->waiting)) != NULL) {
		if (!my->cfg.stream_reset) {
			talloc_free(s);
			continue;
		}

		s->error_code = error_code;
		fr_dlist_insert_tail(&my->reset, s);
	}

	fr_bio_quic_timer_reset(my, true);
}

/** Mark the connection as closed, and save the reason
 *
 *  Reads and writes return errors from now on.  The `failed` callback is called later, from an event,
 *  and never from inside of a read or a write.
 */
static void fr_bio_quic_closed(fr_bio_quic_t *my, char const *reason)
{
	if (my->state == FR_BIO_QUIC_CLOSED) return;

	my->state = FR_BIO_QUIC_CLOSED;

	if (!my->failure) MEM(my->failure = talloc_strdup(my, reason ? reason : "Connection closed"));

	/*
	 *	Run the timer soon, so that the application hears about the closure.
	 */
	fr_bio_quic_timer_reset(my, true);
}

/** Check whether the connection has been closed, either by the server or by OpenSSL
 *
 * @return
 *	- true if the connection is closed.
 *	- false if the connection is still usable.
 */
static bool fr_bio_quic_check_closed(fr_bio_quic_t *my)
{
	SSL_CONN_CLOSE_INFO	info;
	char			text[64];
	size_t			i, len;
	char			*reason;

	if (my->state == FR_BIO_QUIC_CLOSED) return true;

	if (!SSL_get_conn_close_info(my->conn, &info, sizeof(info))) return false;

	/*
	 *	The reason text comes from the network.  OpenSSL does not ensure that it has a trailing NUL, and
	 *	it can contain anything.  So we copy at most a little of it, and replace anything which isn't
	 *	printable.
	 */
	len = 0;
	if (info.reason) {
		len = info.reason_len;
		if (len >= sizeof(text)) len = sizeof(text) - 1;

		for (i = 0; i < len; i++) {
			text[i] = isprint((uint8_t) info.reason[i]) ? info.reason[i] : '.';
		}
	}
	text[len] = '\0';

	MEM(reason = talloc_typed_asprintf(my, "Connection closed by %s, %s error code %" PRIu64 "%s%s",
					   (info.flags & SSL_CONN_CLOSE_FLAG_LOCAL) ? "us" : "server",
					   (info.flags & SSL_CONN_CLOSE_FLAG_TRANSPORT) ? "transport" : "application",
					   info.error_code, len ? " - " : "", text));
	fr_bio_quic_closed(my, reason);
	talloc_free(reason);

	return true;
}

/** Move a complete response to the `done` list, if it echoes its request.
 *
 */
static void fr_bio_quic_stream_complete(fr_bio_quic_t *my, fr_bio_quic_stream_t *s)
{
	if (my->cfg.match_len &&
	    ((s->used < (my->cfg.match_offset + my->cfg.match_len)) ||
	     (memcmp(s->data + my->cfg.match_offset, s->match, my->cfg.match_len) != 0))) {
		DEBUG2("QUIC stream %" PRIu64 " - Discarding response which does not match its request", s->id);
		fr_bio_quic_stream_reset(my, s, my->cfg.error_protocol);
		return;
	}

	fr_dlist_remove(&my->streams, s);

	fr_tls_log_clear();
	SSL_free(s->ssl);
	s->ssl = NULL;

	fr_dlist_insert_tail(&my->done, s);
}

/** Read whatever data has arrived on one stream
 *
 */
static void fr_bio_quic_stream_read(fr_bio_quic_t *my, fr_bio_quic_stream_t *s)
{
	while (true) {
		size_t	got = 0;
		uint8_t	extra;
		int	ret;

		fr_tls_log_clear();

		/*
		 *	Once the buffer is full, the only thing which we can accept is the FIN.  Any more data
		 *	means that the response is too large.
		 */
		if (s->used < my->cfg.max_message_size) {
			ret = SSL_read_ex(s->ssl, s->data + s->used, my->cfg.max_message_size - s->used, &got);
		} else {
			ret = SSL_read_ex(s->ssl, &extra, sizeof(extra), &got);
			if (ret && got) {
				DEBUG2("QUIC stream %" PRIu64 " - Discarding response which is larger than %zu bytes",
				       s->id, my->cfg.max_message_size);
				fr_bio_quic_stream_reset(my, s, my->cfg.error_cancelled);
				return;
			}
		}

		if (ret) {
			fr_assert(got <= (my->cfg.max_message_size - s->used));
			s->used += got;
			continue;
		}

		switch (SSL_get_error(s->ssl, ret)) {
		case SSL_ERROR_WANT_READ:
		case SSL_ERROR_WANT_WRITE:
			return;

		/*
		 *	The server ended the stream with FIN.  The response is complete.
		 */
		case SSL_ERROR_ZERO_RETURN:
			fr_bio_quic_stream_complete(my, s);
			return;

		default:
			break;
		}

		switch (SSL_get_stream_read_state(s->ssl)) {
		case SSL_STREAM_STATE_RESET_REMOTE:
		{
			uint64_t code = 0;

			(void) SSL_get_stream_read_error_code(s->ssl, &code);
			DEBUG2("QUIC stream %" PRIu64 " - Server reset the stream with error code %" PRIu64,
			       s->id, code);

			/*
			 *	Tell the application from the timer, so that it doesn't wait for a timeout.
			 */
			if (my->cfg.stream_reset && s->match) {
				fr_dlist_remove(&my->streams, s);

				fr_tls_log_clear();
				SSL_free(s->ssl);
				s->ssl = NULL;
				TALLOC_FREE(s->data);
				s->error_code = code;

				fr_dlist_insert_tail(&my->reset, s);
				fr_bio_quic_timer_reset(my, true);
				return;
			}
		}
			break;

		case SSL_STREAM_STATE_CONN_CLOSED:
			(void) fr_bio_quic_check_closed(my);
			return;

		default:
			DEBUG2("QUIC stream %" PRIu64 " - Failed reading the stream", s->id);
			break;
		}

		fr_bio_quic_stream_reset(my, s, my->cfg.error_protocol);
		return;
	}
}

/** Decode the length of a message on the multi-request stream
 *
 */
static size_t fr_bio_quic_mux_length(fr_bio_quic_t *my, uint8_t const *data)
{
	size_t	i, len = 0;

	for (i = 0; i < my->cfg.length_len; i++) len = (len << 8) | data[my->cfg.length_offset + i];

	return len;
}

/** Give a complete response from the multi-request stream to the request which it matches
 *
 */
static void fr_bio_quic_mux_complete(fr_bio_quic_t *my, uint8_t const *data, size_t len)
{
	fr_assert(len >= (my->cfg.match_offset + my->cfg.match_len));

	fr_dlist_foreach(&my->waiting, fr_bio_quic_stream_t, s) {
		if (memcmp(data + my->cfg.match_offset, s->match, my->cfg.match_len) != 0) continue;

		fr_dlist_remove(&my->waiting, s);

		MEM(s->data = talloc_memdup(s, data, len));
		s->used = len;

		fr_dlist_insert_tail(&my->done, s);
		return;
	}

	DEBUG2("QUIC stream %" PRIu64 " - Discarding response which matches no request", my->mux->id);
}

/** Read whatever data has arrived on the multi-request stream
 *
 *  Each response is read into `mux->data`, which has room for `max_message_size` bytes.  A response
 *  which is larger is read and thrown away, a little at a time.  A length which is less than
 *  `min_message_size` means that we have lost the framing, which is a protocol error.
 */
static void fr_bio_quic_mux_read(fr_bio_quic_t *my)
{
	fr_bio_quic_stream_t	*s = my->mux;
	size_t			header = my->cfg.length_offset + my->cfg.length_len;
	uint8_t			skip[256];

	while (my->mux && (my->state == FR_BIO_QUIC_OPEN)) {
		size_t	got = 0, want;
		uint8_t	*dst;
		int	ret;

		fr_tls_log_clear();

		if (s->want == 0) {
			fr_assert(s->used < header);
			dst = s->data + s->used;
			want = header - s->used;

		} else if (!s->skip) {
			fr_assert(s->used < s->want);
			dst = s->data + s->used;
			want = s->want - s->used;

		} else {
			dst = skip;
			want = s->want - s->used;
			if (want > sizeof(skip)) want = sizeof(skip);
		}

		ret = SSL_read_ex(s->ssl, dst, want, &got);
		if (ret) {
			fr_assert(got <= want);
			s->used += got;

			if (s->want == 0) {
				if (s->used < header) continue;

				s->want = fr_bio_quic_mux_length(my, s->data);
				if (s->want < my->cfg.min_message_size) {
					fr_bio_quic_close(my, my->cfg.error_protocol, "invalid message length");
					return;
				}

				if (s->want > my->cfg.max_message_size) {
					DEBUG2("QUIC stream %" PRIu64 " - Discarding response which is larger than "
					       "%zu bytes", s->id, my->cfg.max_message_size);
					s->skip = true;
				}
			}

			if (s->used < s->want) continue;

			if (!s->skip) fr_bio_quic_mux_complete(my, s->data, s->want);

			s->used = 0;
			s->want = 0;
			s->skip = false;
			continue;
		}

		switch (SSL_get_error(s->ssl, ret)) {
		case SSL_ERROR_WANT_READ:
		case SSL_ERROR_WANT_WRITE:
			return;

		/*
		 *	The server must not end the stream before we do, and we never do.
		 */
		case SSL_ERROR_ZERO_RETURN:
			fr_bio_quic_close(my, my->cfg.error_protocol, "server ended the multi-request stream");
			return;

		default:
			break;
		}

		switch (SSL_get_stream_read_state(s->ssl)) {
		case SSL_STREAM_STATE_RESET_REMOTE:
		{
			uint64_t code = 0;

			(void) SSL_get_stream_read_error_code(s->ssl, &code);
			DEBUG2("QUIC stream %" PRIu64 " - Server reset the multi-request stream with error code %"
			       PRIu64, s->id, code);
			fr_bio_quic_mux_fail(my, code);
			return;
		}

		case SSL_STREAM_STATE_CONN_CLOSED:
			(void) fr_bio_quic_check_closed(my);
			return;

		default:
			DEBUG2("QUIC stream %" PRIu64 " - Failed reading the multi-request stream", s->id);
			break;
		}

		fr_bio_quic_mux_fail(my, my->cfg.error_protocol);
		return;
	}
}

/** Write data to the multi-request stream
 *
 *  OpenSSL takes as much as its stream buffer and flow control allow.  We keep the rest, after any data
 *  which we already have, so that messages are never interleaved.
 *
 * @return
 *	- 0 on success.
 *	- -1 the stream has failed.
 */
static int fr_bio_quic_mux_write(fr_bio_quic_t *my, uint8_t const *data, size_t len)
{
	size_t sent = 0;

	fr_assert(my->mux != NULL);

	if (my->out_len == 0) {
		fr_tls_log_clear();

		if (!SSL_write_ex(my->mux->ssl, data, len, &sent)) {
			if (SSL_get_error(my->mux->ssl, 0) != SSL_ERROR_WANT_WRITE) {
				fr_tls_log_clear();
				DEBUG2("QUIC stream %" PRIu64 " - Failed writing to the multi-request stream",
				       my->mux->id);
				fr_bio_quic_mux_fail(my, my->cfg.error_protocol);
				return -1;
			}
			sent = 0;
		}
		fr_tls_log_clear();
		fr_assert(sent <= len);
	}

	if (sent < len) {
		MEM(my->out = talloc_realloc(my, my->out, uint8_t, my->out_len + (len - sent)));
		memcpy(my->out + my->out_len, data + sent, len - sent);
		my->out_len += len - sent;
	}

	return 0;
}

/** Give OpenSSL the data for the multi-request stream which it would not take before
 *
 */
static void fr_bio_quic_mux_flush(fr_bio_quic_t *my)
{
	size_t sent = 0;

	if (!my->mux || (my->out_len == 0)) return;

	fr_tls_log_clear();

	if (!SSL_write_ex(my->mux->ssl, my->out, my->out_len, &sent)) {
		if (SSL_get_error(my->mux->ssl, 0) == SSL_ERROR_WANT_WRITE) {
			fr_tls_log_clear();
			return;
		}

		fr_tls_log_clear();
		DEBUG2("QUIC stream %" PRIu64 " - Failed writing to the multi-request stream", my->mux->id);
		fr_bio_quic_mux_fail(my, my->cfg.error_protocol);
		return;
	}
	fr_tls_log_clear();

	fr_assert(sent <= my->out_len);

	if (sent < my->out_len) {
		memmove(my->out, my->out + sent, my->out_len - sent);
		my->out_len -= sent;
		return;
	}

	TALLOC_FREE(my->out);
	my->out_len = 0;
}

/** How many requests are waiting for responses, on all streams
 *
 */
static inline CC_HINT(always_inline) uint32_t fr_bio_quic_in_progress(fr_bio_quic_t *my)
{
	return fr_dlist_num_elements(&my->waiting) + fr_dlist_num_elements(&my->streams);
}

/** Whether a write could send a request now
 *
 */
static bool fr_bio_quic_writable(fr_bio_quic_t *my)
{
	uint64_t	avail = 0;
	bool		have_stream;

	have_stream = SSL_get_value_uint(my->conn, SSL_VALUE_CLASS_GENERIC, SSL_VALUE_QUIC_STREAM_BIDI_LOCAL_AVAIL,
					 &avail) && (avail > 0);
	fr_tls_log_clear();

	if (my->cfg.stream_mode == FR_BIO_QUIC_STREAM_SINGLE) return have_stream;

	if (fr_bio_quic_in_progress(my) >= my->cfg.max_outstanding) return false;

	/*
	 *	Below half of the limit, any message fits.
	 */
	if (my->out_len > (QUIC_MAX_PENDING / 2)) {
		return have_stream && (my->cfg.stream_mode == FR_BIO_QUIC_STREAM_AUTO);
	}

	return have_stream || (my->mux != NULL);
}

/** Refuse every stream which the server opened
 *
 *  A bidirectional stream from the server is a request, which we did not ask for, so we refuse it.  A
 *  unidirectional stream is a protocol error, and closes the connection.
 */
static void fr_bio_quic_accept_streams(fr_bio_quic_t *my)
{
	SSL *stream;

	while (my->state == FR_BIO_QUIC_OPEN) {
		fr_tls_log_clear();

		stream = SSL_accept_stream(my->conn, SSL_ACCEPT_STREAM_NO_BLOCK);
		if (!stream) break;

		if (SSL_get_stream_type(stream) != SSL_STREAM_TYPE_BIDI) {
			SSL_free(stream);
			fr_bio_quic_close(my, my->cfg.error_protocol, "unidirectional stream");
			break;
		}

		DEBUG2("QUIC stream %" PRIu64 " - Refusing stream opened by the server", SSL_get_stream_id(stream));

		(void) SSL_stream_reset(stream, &(SSL_STREAM_RESET_ARGS){ .quic_error_code = my->cfg.error_stream_refused },
					sizeof(SSL_STREAM_RESET_ARGS));
		SSL_free(stream);
	}

	fr_tls_log_clear();
}

/** Run the QUIC state machine, and read every stream which has data
 *
 */
static void fr_bio_quic_process(fr_bio_quic_t *my)
{
	if (my->state != FR_BIO_QUIC_OPEN) return;

	fr_tls_log_clear();
	(void) SSL_handle_events(my->conn);
	fr_tls_log_clear();

	if (fr_bio_quic_check_closed(my)) return;

	fr_bio_quic_accept_streams(my);

	fr_dlist_foreach(&my->streams, fr_bio_quic_stream_t, s) {
		if (my->state != FR_BIO_QUIC_OPEN) break;

		fr_bio_quic_stream_read(my, s);
	}

	if (my->state != FR_BIO_QUIC_OPEN) return;

	fr_bio_quic_mux_flush(my);
	fr_bio_quic_mux_read(my);
}

/** Check that the handshake gave us what we asked for
 *
 * @return
 *	- 0 if the connection can be used.
 *	- -1 on error, with the reason in `my->failure`.
 */
static int fr_bio_quic_handshake_check(fr_bio_quic_t *my)
{
	unsigned char const	*alpn = NULL;
	unsigned int		alpn_len = 0;
	long			verify;
	X509			*cert;

	/*
	 *	SSL_VERIFY_PEER makes the handshake fail when the certificate is bad.  But we check again, as
	 *	the result of the verification is everything which the connection relies on.
	 */
	cert = SSL_get1_peer_certificate(my->conn);
	if (!cert) {
		MEM(my->failure = talloc_strdup(my, "Server did not send a certificate"));
		return -1;
	}
	X509_free(cert);

	verify = SSL_get_verify_result(my->conn);
	if (verify != X509_V_OK) {
		MEM(my->failure = talloc_typed_asprintf(my, "Server certificate failed verification - %s",
							X509_verify_cert_error_string(verify)));
		return -1;
	}

	/*
	 *	We send exactly one protocol, so the server must have chosen it.
	 */
	SSL_get0_alpn_selected(my->conn, &alpn, &alpn_len);
	if (!alpn || ((alpn_len + 1) != my->cfg.alpn_len) ||
	    (memcmp(alpn, my->cfg.alpn + 1, alpn_len) != 0)) {
		MEM(my->failure = talloc_strdup(my, "Server did not select our ALPN protocol"));
		return -1;
	}

	return 0;
}

/** Run one step of the handshake
 *
 */
static void fr_bio_quic_handshake(fr_bio_quic_t *my)
{
	int ret;

	fr_tls_log_clear();
	(void) SSL_handle_events(my->conn);

	fr_tls_log_clear();

	ret = SSL_connect(my->conn);
	if (ret == 1) {
		if (fr_bio_quic_handshake_check(my) < 0) {
			fr_bio_quic_close(my, my->cfg.error_protocol, NULL);
			return;
		}

		my->state = FR_BIO_QUIC_OPEN;
		my->bio.read = fr_bio_quic_read;
		my->bio.write = fr_bio_quic_write;
		return;
	}

	switch (SSL_get_error(my->conn, ret)) {
	case SSL_ERROR_WANT_READ:
	case SSL_ERROR_WANT_WRITE:
		fr_tls_log_clear();

		/*
		 *	When the server closes the connection during the handshake, e.g. because it does not
		 *	support our ALPN, SSL_connect() keeps on asking for more data.
		 */
		(void) fr_bio_quic_check_closed(my);
		return;

	default:
		break;
	}

	fr_tls_strerror_printf("QUIC handshake failed");
	MEM(my->failure = talloc_strdup(my, fr_strerror()));

	if (SSL_get_verify_result(my->conn) != X509_V_OK) {
		char *p;

		MEM(p = talloc_typed_asprintf(my, "%s - %s", my->failure,
					      X509_verify_cert_error_string(SSL_get_verify_result(my->conn))));
		talloc_free(my->failure);
		my->failure = p;
	}
	fr_tls_log_clear();

	fr_bio_quic_closed(my, NULL);
}

/** Run the state machine, and tell the application what changed
 *
 *  This is called from the read event and from the timer, never from the application.
 */
static void fr_bio_quic_event(fr_bio_quic_t *my)
{
	bool			alive = true;
	fr_bio_quic_state_t	old_state = my->state;

	my->alive = &alive;

	switch (my->state) {
	case FR_BIO_QUIC_HANDSHAKE:
		fr_bio_quic_handshake(my);
		break;

	case FR_BIO_QUIC_OPEN:
		fr_bio_quic_process(my);
		break;

	default:
		break;
	}

	fr_bio_quic_timer_reset(my, false);

	/*
	 *	The callbacks may free the bio, so after each one we check that the bio still exists.
	 */
	if (my->state == FR_BIO_QUIC_CLOSED) {
		if (my->failed_called) goto done;
		my->failed_called = true;

		if (my->events) {
			(void) fr_event_fd_delete(my->el, my->fd, FR_EVENT_FILTER_IO);
			my->events = false;
		}

		if (my->cb.failed) my->cb.failed(&my->bio);
		if (!alive) return;
		goto done;
	}

	if ((old_state == FR_BIO_QUIC_HANDSHAKE) && (my->state == FR_BIO_QUIC_OPEN)) {
		if (my->cb.connected) my->cb.connected(&my->bio);
		if (!alive) return;
	}

	if (my->state != FR_BIO_QUIC_OPEN) goto done;

	if (my->write_blocked && fr_bio_quic_writable(my)) {
		my->write_blocked = false;

		if (my->cb.write_resume) (void) my->cb.write_resume(&my->bio);
		if (!alive) return;
	}

	while (fr_dlist_num_elements(&my->reset) > 0) {
		fr_bio_quic_stream_t *s = fr_dlist_pop_head(&my->reset);

		/*
		 *	The callback may free the bio, which would free the stream, too.
		 */
		talloc_steal(NULL, s);

		my->cfg.stream_reset(&my->bio, s->match, s->error_code);
		talloc_free(s);
		if (!alive) return;

		if (my->state != FR_BIO_QUIC_OPEN) goto done;
	}

	if (fr_dlist_num_elements(&my->done) > 0) {
		fr_bio_quic_stream_t *first = fr_dlist_head(&my->done);

		if (my->cb.read_resume) (void) my->cb.read_resume(&my->bio);
		if (!alive) return;

		/*
		 *	If the application read nothing, then it doesn't want the responses.  Throw them away,
		 *	instead of asking again, and again.
		 */
		if (fr_dlist_head(&my->done) == first) {
			DEBUG2("QUIC - Discarding %u responses which nothing read",
			       fr_dlist_num_elements(&my->done));
			fr_dlist_talloc_free(&my->done);
		}
	}

done:
	my->alive = NULL;
}

static void fr_bio_quic_timer(UNUSED fr_timer_list_t *tl, UNUSED fr_time_t now, void *uctx)
{
	fr_bio_quic_t *my = talloc_get_type_abort(uctx, fr_bio_quic_t);

	fr_bio_quic_event(my);
}

/** Arm the timer for the next QUIC timeout
 *
 * @param[in] my	the bio.
 * @param[in] now	run the timer as soon as possible, e.g. to send data which we just wrote.
 */
static void fr_bio_quic_timer_reset(fr_bio_quic_t *my, bool now)
{
	fr_time_delta_t	delay = QUIC_MAX_SLEEP;

	if (!now && (my->state != FR_BIO_QUIC_CLOSED) && my->conn) {
		struct timeval	tv;
		int		infinite = 1;

		if (SSL_get_event_timeout(my->conn, &tv, &infinite) && !infinite) {
			fr_time_delta_t	when = fr_time_delta_add(fr_time_delta_from_sec(tv.tv_sec),
								 fr_time_delta_from_usec(tv.tv_usec));

			if (fr_time_delta_lt(when, delay)) delay = when;
		}
		fr_tls_log_clear();

	} else if (now) {
		delay = fr_time_delta_wrap(0);

	} else if (my->failed_called) {
		/*
		 *	Closed, and the application knows.  There is nothing more to do.
		 */
		FR_TIMER_DISARM(my->ev);
		return;
	}

	if (fr_timer_in(my, my->el->tl, &my->ev, delay, false, fr_bio_quic_timer, my) < 0) {
		/*
		 *	Without a timer, the connection stalls.  Tell the application through the read event,
		 *	which will see that the connection is closed.
		 */
		fr_strerror_const_push("Failed adding QUIC timer");
		my->state = FR_BIO_QUIC_CLOSED;
		if (!my->failure) MEM(my->failure = talloc_strdup(my, "Failed adding QUIC timer"));
	}
}

static void fr_bio_quic_el_read(UNUSED fr_event_list_t *el, UNUSED int fd, UNUSED int flags, void *uctx)
{
	fr_bio_quic_t *my = talloc_get_type_abort(uctx, fr_bio_quic_t);

	fr_bio_quic_event(my);
}

static void fr_bio_quic_el_error(UNUSED fr_event_list_t *el, UNUSED int fd, UNUSED int flags, int fd_errno, void *uctx)
{
	fr_bio_quic_t *my = talloc_get_type_abort(uctx, fr_bio_quic_t);

	my->events = false;	/* the event loop has removed the event */

	if (!my->failure) MEM(my->failure = talloc_typed_asprintf(my, "Socket error - %s", fr_syserror(fd_errno)));
	fr_bio_quic_closed(my, NULL);
}

/** Return one complete response
 *
 * @return
 *	- >0 the length of the response.
 *	- 0 no response is available.
 *	- <0 on error.  The connection cannot be used.
 */
static ssize_t fr_bio_quic_read(fr_bio_t *bio, UNUSED void *packet_ctx, void *buffer, size_t size)
{
	fr_bio_quic_t		*my = talloc_get_type_abort(bio, fr_bio_quic_t);
	fr_bio_quic_stream_t	*s;
	size_t			len;

	if (fr_dlist_num_elements(&my->done) == 0) fr_bio_quic_process(my);

	s = fr_dlist_head(&my->done);
	if (!s) {
		if (my->state != FR_BIO_QUIC_CLOSED) return 0;

		fr_strerror_printf("%s", my->failure ? my->failure : "QUIC connection is closed");
		errno = ECONNRESET;
		return fr_bio_error(IO);
	}

	fr_dlist_remove(&my->done, s);

	len = s->used;
	if (len > size) {
		talloc_free(s);
		fr_strerror_printf("Response of %zu bytes does not fit into a buffer of %zu bytes", len, size);
		return fr_bio_error(BUFFER_TOO_SMALL);
	}

	memcpy(buffer, s->data, len);
	talloc_free(s);

	/*
	 *	The application may stop reading before it has read everything, e.g. when the next layer
	 *	discards a response.  The timer then tells the application to read again.
	 */
	if (fr_dlist_num_elements(&my->done) > 0) fr_bio_quic_timer_reset(my, true);

	return len;
}

/** Send a request on a new stream
 *
 * @return
 *	- size, when the whole request has been written.
 *	- fr_bio_error(IO_WOULD_BLOCK) when the server does not allow another stream yet.
 *	- <0 on error.
 */
static ssize_t fr_bio_quic_write(fr_bio_t *bio, UNUSED void *packet_ctx, void const *buffer, size_t size)
{
	fr_bio_quic_t		*my = talloc_get_type_abort(bio, fr_bio_quic_t);
	fr_bio_quic_stream_t	*s;
	SSL			*stream;
	size_t			written = 0;

	/*
	 *	A flush.  OpenSSL keeps the data, so there is nothing for us to do.
	 */
	if (!buffer) return 0;

	if (my->state != FR_BIO_QUIC_OPEN) {
		fr_strerror_printf("%s", my->failure ? my->failure : "QUIC connection is not open");
		errno = ENOTCONN;
		return fr_bio_error(IO);
	}

	if (fr_bio_quic_check_closed(my)) {
		fr_strerror_printf("%s", my->failure);
		errno = ENOTCONN;
		return fr_bio_error(IO);
	}

	if (my->cfg.match_len && (size < (my->cfg.match_offset + my->cfg.match_len))) {
		fr_strerror_printf("Message of %zu bytes is too short", size);
		errno = EINVAL;
		return fr_bio_error(IO);
	}

	/*
	 *	On the multi-request stream, each message must carry its own length.
	 */
	if ((my->cfg.stream_mode != FR_BIO_QUIC_STREAM_SINGLE) &&
	    ((size < my->cfg.min_message_size) || (fr_bio_quic_mux_length(my, buffer) != size))) {
		fr_strerror_printf("Message of %zu bytes has an invalid length field", size);
		errno = EINVAL;
		return fr_bio_error(IO);
	}

	fr_tls_log_clear();

	/*
	 *	Once we may use the multi-request stream, we limit the requests in progress, as the server
	 *	limits them.  Without it, the server's stream limit is the limit.
	 */
	if ((my->cfg.stream_mode != FR_BIO_QUIC_STREAM_SINGLE) &&
	    (fr_bio_quic_in_progress(my) >= my->cfg.max_outstanding)) goto blocked;

	if (my->cfg.stream_mode == FR_BIO_QUIC_STREAM_MULTI) goto multi;

	/*
	 *	We need a stream for the multi-request stream, too.  So we keep the last one which the server
	 *	gives us for it.
	 */
	if ((my->cfg.stream_mode == FR_BIO_QUIC_STREAM_AUTO) && !my->mux) {
		uint64_t avail = 0;

		if (SSL_get_value_uint(my->conn, SSL_VALUE_CLASS_GENERIC, SSL_VALUE_QUIC_STREAM_BIDI_LOCAL_AVAIL,
				       &avail) && (avail <= 1)) {
			fr_tls_log_clear();
			goto multi;
		}
		fr_tls_log_clear();
	}

	stream = SSL_new_stream(my->conn, SSL_STREAM_FLAG_NO_BLOCK);
	if (!stream) {
		fr_tls_log_clear();

		if (fr_bio_quic_check_closed(my)) {
			fr_strerror_printf("%s", my->failure);
			errno = ENOTCONN;
			return fr_bio_error(IO);
		}

		/*
		 *	The server has not given us another stream.  Use the multi-request stream, if we have
		 *	one, or if we can open one later.
		 */
		if (my->cfg.stream_mode == FR_BIO_QUIC_STREAM_AUTO) goto multi;

		goto blocked;
	}

	/*
	 *	A new stream has plenty of room in its send buffer for one message.  If it doesn't, we can't
	 *	send part of a message and come back later, as the next write is a different message.
	 */
	if (!SSL_write_ex2(stream, buffer, size, SSL_WRITE_FLAG_CONCLUDE, &written) || (written != size)) {
		fr_tls_strerror_printf("Failed writing %zu bytes to QUIC stream", size);
		(void) SSL_stream_reset(stream, &(SSL_STREAM_RESET_ARGS){ .quic_error_code = my->cfg.error_cancelled },
					sizeof(SSL_STREAM_RESET_ARGS));
		SSL_free(stream);
		fr_tls_log_clear();
		errno = EMSGSIZE;
		return fr_bio_error(IO);
	}

	MEM(s = talloc_zero(my, fr_bio_quic_stream_t));
	s->ssl = stream;
	s->id = SSL_get_stream_id(stream);
	MEM(s->data = talloc_array(s, uint8_t, my->cfg.max_message_size));
	if (my->cfg.match_len) {
		MEM(s->match = talloc_memdup(s, ((uint8_t const *) buffer) + my->cfg.match_offset, my->cfg.match_len));
	}
	talloc_set_destructor(s, _fr_bio_quic_stream_free);

	fr_dlist_insert_tail(&my->streams, s);

	/*
	 *	Send the data on the next pass through the event loop.  If the application writes more requests
	 *	before then, they share datagrams.
	 */
	fr_bio_quic_timer_reset(my, true);

	return size;

multi:
	/*
	 *	The server is not reading the multi-request stream.  Wait until it does.
	 */
	if ((my->out_len + size) > QUIC_MAX_PENDING) goto blocked;

	if (!my->mux) {
		stream = SSL_new_stream(my->conn, SSL_STREAM_FLAG_NO_BLOCK);
		if (!stream) {
			fr_tls_log_clear();

			if (fr_bio_quic_check_closed(my)) {
				fr_strerror_printf("%s", my->failure);
				errno = ENOTCONN;
				return fr_bio_error(IO);
			}
			goto blocked;
		}

		/*
		 *	Partial writes, so that a full stream buffer never leaves OpenSSL holding part of a
		 *	message which it wants us to write again.
		 */
		(void) SSL_set_mode(stream, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

		MEM(my->mux = talloc_zero(my, fr_bio_quic_stream_t));
		my->mux->ssl = stream;
		my->mux->id = SSL_get_stream_id(stream);
		MEM(my->mux->data = talloc_array(my->mux, uint8_t, my->cfg.max_message_size));
		talloc_set_destructor(my->mux, _fr_bio_quic_stream_free);

		DEBUG3("QUIC stream %" PRIu64 " - Opened the multi-request stream", my->mux->id);
	}

	if (fr_bio_quic_mux_write(my, buffer, size) < 0) {
		fr_strerror_const("Failed writing to the multi-request stream");
		errno = EIO;
		return fr_bio_error(IO);
	}

	MEM(s = talloc_zero(my, fr_bio_quic_stream_t));
	MEM(s->match = talloc_memdup(s, ((uint8_t const *) buffer) + my->cfg.match_offset, my->cfg.match_len));
	fr_dlist_insert_tail(&my->waiting, s);

	fr_bio_quic_timer_reset(my, true);

	return size;

blocked:
	/*
	 *	The timer checks for MAX_STREAMS from the server, and for responses on the multi-request stream,
	 *	and calls the `write_resume` callback.
	 */
	if (!my->write_blocked) {
		my->write_blocked = true;
		if (my->cb.write_blocked) (void) my->cb.write_blocked(&my->bio);
	}
	return fr_bio_error(IO_WOULD_BLOCK);
}

/** Reads and writes before the handshake has finished
 *
 */
static ssize_t fr_bio_quic_read_wait(UNUSED fr_bio_t *bio, UNUSED void *packet_ctx, UNUSED void *buffer, UNUSED size_t size)
{
	return 0;
}

static ssize_t fr_bio_quic_write_wait(UNUSED fr_bio_t *bio, UNUSED void *packet_ctx, UNUSED void const *buffer, UNUSED size_t size)
{
	return fr_bio_error(IO_WOULD_BLOCK);
}

/** Close the connection with an error code
 *
 *  The streams are reset, and CONNECTION_CLOSE is sent to the server.  The `failed` callback is called
 *  later, from the timer.
 *
 * @param[in] my		the bio.
 * @param[in] error_code	the application error code, e.g. 0 for "no error".
 * @param[in] reason		short text which is sent to the server, or NULL.
 */
static void fr_bio_quic_shutdown_conn(fr_bio_quic_t *my, uint64_t error_code, char const *reason)
{
	SSL_SHUTDOWN_EX_ARGS args = {
		.quic_error_code = error_code,
		.quic_reason = reason,
	};

	fr_dlist_talloc_free(&my->streams);
	fr_dlist_talloc_free(&my->done);
	fr_dlist_talloc_free(&my->reset);
	fr_dlist_talloc_free(&my->waiting);
	TALLOC_FREE(my->mux);
	TALLOC_FREE(my->out);
	my->out_len = 0;

	/*
	 *	We don't wait for the server, so the result of the shutdown doesn't matter.  But the server must
	 *	get the CONNECTION_CLOSE, or it only learns that the connection has gone when its idle timeout
	 *	fires.
	 *
	 *	- Without NO_STREAM_FLUSH, OpenSSL holds CONNECTION_CLOSE back until the server has acknowledged
	 *	  all of the data on every stream, including the streams which we have just freed.  RAPID does
	 *	  not change that.  We free the connection next, so it would never be sent.
	 *	- Before the client has read HANDSHAKE_DONE, OpenSSL sends CONNECTION_CLOSE only in a Handshake
	 *	  packet, which a server that has finished the handshake throws away.  So we first read anything
	 *	  which the server has sent.
	 *	- With explicit event handling, OpenSSL only reads and sends when its engine runs.  The bio stops
	 *	  running the engine once the connection is closed, so we run it here.
	 */
	fr_tls_log_clear();
	(void) SSL_handle_events(my->conn);
	(void) SSL_shutdown_ex(my->conn, SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_STREAM_FLUSH |
			       SSL_SHUTDOWN_FLAG_NO_BLOCK, &args, sizeof(args));
	(void) SSL_handle_events(my->conn);
	fr_tls_log_clear();
}

void fr_bio_quic_close(fr_bio_quic_t *my, uint64_t error_code, char const *reason)
{
	if (!my->conn || (my->state == FR_BIO_QUIC_CLOSED)) return;

	if (!my->failure) {
		MEM(my->failure = talloc_typed_asprintf(my, "Connection closed by us with error code %" PRIu64 "%s%s",
							error_code, reason ? " - " : "", reason ? reason : ""));
	}

	fr_bio_quic_shutdown_conn(my, error_code, reason);

	fr_bio_quic_closed(my, NULL);
}

/** Reset the stream for a request which no longer wants a response
 *
 * @param[in] my	the bio.
 * @param[in] match	the `match_len` bytes of the request.
 */
void fr_bio_quic_cancel(fr_bio_quic_t *my, uint8_t const *match)
{
	if (!my->cfg.match_len) return;

	fr_dlist_foreach(&my->streams, fr_bio_quic_stream_t, s) {
		if (memcmp(s->match, match, my->cfg.match_len) != 0) continue;

		DEBUG3("QUIC stream %" PRIu64 " - Cancelling the request", s->id);
		fr_bio_quic_stream_reset(my, s, my->cfg.error_cancelled);
		return;
	}

	/*
	 *	On the multi-request stream, we can only forget the request.  The response is discarded when it
	 *	arrives, as it matches no request.
	 */
	fr_dlist_foreach(&my->waiting, fr_bio_quic_stream_t, s) {
		if (memcmp(s->match, match, my->cfg.match_len) != 0) continue;

		DEBUG3("QUIC - Forgetting a request on the multi-request stream");
		fr_dlist_remove(&my->waiting, s);
		talloc_free(s);
		return;
	}

	/*
	 *	The response may have arrived, but not been read.  Throw it away.
	 */
	fr_dlist_foreach(&my->done, fr_bio_quic_stream_t, s) {
		if (memcmp(s->match, match, my->cfg.match_len) != 0) continue;

		fr_dlist_remove(&my->done, s);
		talloc_free(s);
		return;
	}
}

/** Why the connection failed
 *
 */
char const *fr_bio_quic_failure(fr_bio_quic_t const *my)
{
	return my->failure ? my->failure : "unknown error";
}

/** Shut down the bio, e.g. when the application found a bad response
 *
 */
static int fr_bio_quic_shutdown(fr_bio_t *bio)
{
	fr_bio_quic_t *my = talloc_get_type_abort(bio, fr_bio_quic_t);

	fr_bio_quic_close(my, 0, NULL);

	return 0;
}

/** Free the bio
 *
 *  The streams are freed before the connection, as OpenSSL requires.  Freeing the connection closes
 *  OpenSSL's fd.
 */
static int fr_bio_quic_destructor(fr_bio_quic_t *my)
{
	if (my->alive) *my->alive = false;

	my->cb = (fr_bio_cb_funcs_t) {};

	if (my->events) {
		(void) fr_event_fd_delete(my->el, my->fd, FR_EVENT_FILTER_IO);
		my->events = false;
	}

	FR_TIMER_DELETE(&my->ev);

	fr_dlist_talloc_free(&my->streams);
	fr_dlist_talloc_free(&my->done);
	fr_dlist_talloc_free(&my->reset);
	fr_dlist_talloc_free(&my->waiting);
	TALLOC_FREE(my->mux);

	if (my->conn) {
		/*
		 *	Don't call fr_bio_quic_close(), as it arms the timer.
		 */
		if (my->state == FR_BIO_QUIC_OPEN) fr_bio_quic_shutdown_conn(my, 0, NULL);

		fr_tls_log_clear();
		SSL_free(my->conn);
		my->conn = NULL;
		fr_tls_log_clear();

	}

	if (!my->fd_owned && (my->fd >= 0)) close(my->fd);
	my->fd = -1;

	return fr_bio_destructor((fr_bio_t *) my);
}

/** Allocate a QUIC client bio
 *
 *  After allocating the bio, set the callbacks with fr_bio_cb_set(), and then call fr_bio_quic_connect().
 *
 * @param[in] ctx	to allocate the bio from.
 * @param[in] next	a connected UDP fd bio.
 * @param[in] ssl_ctx	from fr_tls_ctx_alloc_quic(), for a client.
 * @param[in] el	the event list for the read event and the timer.
 * @param[in] cfg	the configuration, which is copied.
 * @return
 *	- the bio.
 *	- NULL on error.
 */
fr_bio_quic_t *fr_bio_quic_client_alloc(TALLOC_CTX *ctx, fr_bio_t *next, SSL_CTX *ssl_ctx,
					fr_event_list_t *el, fr_bio_quic_config_t const *cfg)
{
	fr_bio_quic_t		*my;
	fr_bio_fd_info_t const	*info;
	BIO			*net;

	if (!talloc_check_name(next, "fr_bio_fd_t")) {
		fr_strerror_const("The next bio must be an fd bio");
		return NULL;
	}

	info = fr_bio_fd_info(next);
	if ((info->socket.type != SOCK_DGRAM) || (info->type != FR_BIO_FD_CONNECTED) ||
	    (info->state != FR_BIO_FD_STATE_OPEN)) {
		fr_strerror_const("The next bio must be a connected UDP socket");
		return NULL;
	}

	if (!cfg->alpn || (cfg->alpn_len < 2) || ((size_t) cfg->alpn[0] + 1 != cfg->alpn_len)) {
		fr_strerror_const("QUIC requires exactly one ALPN protocol");
		return NULL;
	}

	if (cfg->max_message_size == 0) {
		fr_strerror_const("Invalid maximum message size");
		return NULL;
	}

	if (cfg->match_len && ((cfg->match_offset + cfg->match_len) > cfg->max_message_size)) {
		fr_strerror_const("Invalid match bytes");
		return NULL;
	}

	if ((cfg->stream_mode != FR_BIO_QUIC_STREAM_SINGLE) &&
	    (!cfg->match_len || !cfg->length_len || (cfg->length_len > 4) || !cfg->max_outstanding ||
	     (cfg->min_message_size < (cfg->length_offset + cfg->length_len)) ||
	     (cfg->min_message_size < (cfg->match_offset + cfg->match_len)) ||
	     (cfg->min_message_size > cfg->max_message_size))) {
		fr_strerror_const("Invalid framing for a multi-request stream");
		return NULL;
	}

	MEM(my = talloc_zero(ctx, fr_bio_quic_t));
	my->fd = -1;
	my->el = el;
	my->cfg = *cfg;
	fr_dlist_talloc_init(&my->streams, fr_bio_quic_stream_t, entry);
	fr_dlist_talloc_init(&my->done, fr_bio_quic_stream_t, entry);
	fr_dlist_talloc_init(&my->reset, fr_bio_quic_stream_t, entry);
	fr_dlist_talloc_init(&my->waiting, fr_bio_quic_stream_t, entry);

	/*
	 *	Our own copies, so the caller's configuration can go away.
	 */
	MEM(my->cfg.alpn = talloc_memdup(my, cfg->alpn, cfg->alpn_len));
	if (cfg->server_name) MEM(my->cfg.server_name = talloc_strdup(my, cfg->server_name));

	my->bio.read = fr_bio_quic_read_wait;
	my->bio.write = fr_bio_quic_write_wait;
	my->priv_cb.shutdown = fr_bio_quic_shutdown;

	talloc_set_destructor(my, fr_bio_quic_destructor);

	/*
	 *	OpenSSL gets its own fd, so that the lifetime of the fd is the lifetime of the connection.
	 */
	my->fd = dup(info->socket.fd);
	if (my->fd < 0) {
		fr_strerror_printf("Failed duplicating socket - %s", fr_syserror(errno));
	error:
		talloc_free(my);
		return NULL;
	}

	fr_tls_log_clear();

	my->conn = SSL_new(ssl_ctx);
	if (!my->conn) {
		fr_tls_strerror_printf("Failed creating QUIC connection");
		goto error;
	}

	/*
	 *	BIO_new_dgram() sees that the socket is connected, and uses its peer as the server address.
	 *	The BIO closes the fd when it is freed.
	 */
	net = BIO_new_dgram(my->fd, BIO_CLOSE);
	if (!net) {
		fr_tls_strerror_printf("Failed creating QUIC network BIO");
		goto error;
	}
	SSL_set_bio(my->conn, net, net);
	my->fd_owned = true;

	if (!SSL_set_blocking_mode(my->conn, 0)) {
		fr_tls_strerror_printf("Failed setting QUIC connection to non-blocking");
		goto error;
	}

	/*
	 *	OpenSSL runs only when we call SSL_handle_events(), in fr_bio_quic_process() and
	 *	fr_bio_quic_handshake().  Otherwise every read and write on a stream would run it, too.
	 */
	if (!SSL_set_event_handling_mode(my->conn, SSL_VALUE_EVENT_HANDLING_MODE_EXPLICIT)) {
		fr_tls_strerror_printf("Failed setting QUIC event handling mode");
		goto error;
	}

	/*
	 *	No default stream.  Each request has its own stream.
	 */
	if (!SSL_set_default_stream_mode(my->conn, SSL_DEFAULT_STREAM_MODE_NONE)) {
		fr_tls_strerror_printf("Failed disabling the QUIC default stream");
		goto error;
	}

	/*
	 *	We accept streams from the server only so that we can refuse them, see
	 *	fr_bio_quic_accept_streams().
	 */
	if (!SSL_set_incoming_stream_policy(my->conn, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0)) {
		fr_tls_strerror_printf("Failed setting QUIC incoming stream policy");
		goto error;
	}

	if (SSL_set_alpn_protos(my->conn, my->cfg.alpn, my->cfg.alpn_len) != 0) {
		fr_tls_strerror_printf("Failed setting QUIC ALPN");
		goto error;
	}

	/*
	 *	The server certificate must be for the server which we meant to connect to.  With a name, the
	 *	name is checked against the subjectAltName of the certificate, and wildcards match only one whole
	 *	label.  Without a name, the certificate must contain the IP address which we connected to.
	 */
	{
		X509_VERIFY_PARAM *param = SSL_get0_param(my->conn);

		if (my->cfg.server_name) {
			char *sni;

			/*
			 *	SSL_set_tlsext_host_name() is a macro which casts the name to (void *).
			 *	OpenSSL copies it, so dropping const here is safe.
			 */
			memcpy(&sni, &my->cfg.server_name, sizeof(sni));

			X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);

			if (!SSL_set_tlsext_host_name(my->conn, sni) ||
			    !X509_VERIFY_PARAM_set1_host(param, my->cfg.server_name, 0)) {
				fr_tls_strerror_printf("Failed setting QUIC server name");
				goto error;
			}

		} else {
			struct sockaddr_storage	ss;
			socklen_t		ss_len = sizeof(ss);
			int			ret = 0;

			if (getpeername(my->fd, (struct sockaddr *) &ss, &ss_len) < 0) {
				fr_strerror_printf("Failed getting the server address - %s", fr_syserror(errno));
				goto error;
			}

			switch (ss.ss_family) {
			case AF_INET:
				ret = X509_VERIFY_PARAM_set1_ip(param,
								(unsigned char const *) &((struct sockaddr_in *) &ss)->sin_addr, 4);
				break;

			case AF_INET6:
				ret = X509_VERIFY_PARAM_set1_ip(param,
								(unsigned char const *) &((struct sockaddr_in6 *) &ss)->sin6_addr, 16);
				break;

			default:
				break;
			}

			if (!ret) {
				fr_tls_strerror_printf("Failed setting the server address to check in its certificate");
				goto error;
			}
		}
	}

	if (fr_time_delta_ispos(my->cfg.idle_timeout) &&
	    !SSL_set_value_uint(my->conn, SSL_VALUE_CLASS_FEATURE_REQUEST, SSL_VALUE_QUIC_IDLE_TIMEOUT,
				fr_time_delta_to_msec(my->cfg.idle_timeout))) {
		fr_tls_strerror_printf("Failed setting QUIC idle timeout");
		goto error;
	}

	fr_tls_log_clear();

	fr_bio_chain(&my->bio, next);

	return my;
}

/** Start the handshake
 *
 *  The `connected` or `failed` callback is called when the handshake has finished.  This function never
 *  calls either callback.
 *
 * @return
 *	- 0 the handshake has started.
 *	- <0 on error.
 */
int fr_bio_quic_connect(fr_bio_quic_t *my)
{
	if (my->state != FR_BIO_QUIC_INIT) {
		fr_strerror_const("QUIC connection has already been started");
		return -1;
	}

	if (fr_event_fd_insert(my, NULL, my->el, my->fd, fr_bio_quic_el_read, NULL, fr_bio_quic_el_error, my) < 0) {
		fr_strerror_const_push("Failed adding QUIC read event");
		return -1;
	}
	my->events = true;

	my->state = FR_BIO_QUIC_HANDSHAKE;

	/*
	 *	Send the Initial packet from the timer, so that the callbacks are never called from inside of
	 *	this function.
	 */
	fr_bio_quic_timer_reset(my, true);
	if (my->state == FR_BIO_QUIC_CLOSED) return -1;

	return 0;
}
#endif
