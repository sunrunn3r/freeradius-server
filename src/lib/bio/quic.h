#pragma once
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
 * @file lib/bio/quic.h
 * @brief Binary IO abstraction for a QUIC client, with one message per stream, or many.
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
RCSIDH(lib_bio_quic_h, "$Id$")

#include <freeradius-devel/tls/base.h>

#ifdef WITH_TLS_QUIC
#include <freeradius-devel/bio/base.h>
#include <freeradius-devel/util/event.h>

typedef struct fr_bio_quic_s fr_bio_quic_t;

/** How requests are put onto streams
 *
 */
typedef enum {
	FR_BIO_QUIC_STREAM_SINGLE = 0,		//!< One request per stream.
	FR_BIO_QUIC_STREAM_MULTI,		//!< All requests on one long-lived stream, framed by their
						///< length, and matched by their `match` bytes.
	FR_BIO_QUIC_STREAM_AUTO			//!< One request per stream, and the long-lived stream when the
						///< server has not given us enough streams.
} fr_bio_quic_stream_mode_t;

/** Configuration for a QUIC client bio
 *
 *  With single-request streams, each write opens a new bidirectional stream, sends the message, and ends
 *  the stream.  Each read returns one complete response, i.e. everything which the peer sent on one stream
 *  before ending it.
 *
 *  With a multi-request stream, each write sends the message on one stream which stays open.  The server
 *  sends the responses on the same stream, one after another, in any order.  Each message carries its own
 *  length, at `length_offset`.
 */
typedef struct {
	char const	*server_name;		//!< Sent as SNI, and checked against the server certificate.
						///< NULL for no name check.
	uint8_t const	*alpn;			//!< ALPN protocol list, in wire format.  Required.
	size_t		alpn_len;		//!< Length of `alpn`.

	size_t		max_message_size;	//!< Largest response which we accept.

	size_t		match_offset;		//!< A response must echo `match_len` bytes of its request,
	size_t		match_len;		//!< starting at `match_offset`.  Zero `match_len` for no check.

	fr_bio_quic_stream_mode_t stream_mode;	//!< How requests are put onto streams.  Anything other than
						///< FR_BIO_QUIC_STREAM_SINGLE needs `match_len` and `length_len`.
	size_t		length_offset;		//!< Where the length of a message is, in network byte order,
	size_t		length_len;		//!< and how many bytes it has (1 to 4).
	size_t		min_message_size;	//!< The smallest valid message.  It must contain the length and
						///< the match bytes.
	uint32_t	max_outstanding;	//!< The most requests waiting for responses, on all streams,
						///< when the multi-request stream may be used.

	fr_time_delta_t	idle_timeout;		//!< QUIC max_idle_timeout which we ask for.  0 for the default.

	uint64_t	error_protocol;		//!< Application error code for protocol errors.
	uint64_t	error_cancelled;	//!< Application error code for streams which we no longer want.
	uint64_t	error_stream_refused;	//!< Application error code for streams which the peer opened.

	/** Called when the server resets the stream of a request, i.e. it will not send a response
	 *
	 *  The application can then give up on the request at once, instead of waiting for a timeout.
	 *  It is called from the events of the bio, like the other callbacks, and may free the bio.
	 *
	 * @param[in] bio		the QUIC bio.  `bio->uctx` is the application context.
	 * @param[in] match		the `match_len` bytes of the request.
	 * @param[in] error_code	the application error code which the server sent.
	 */
	void		(*stream_reset)(fr_bio_t *bio, uint8_t const *match, uint64_t error_code);
} fr_bio_quic_config_t;

fr_bio_quic_t	*fr_bio_quic_client_alloc(TALLOC_CTX *ctx, fr_bio_t *next, SSL_CTX *ssl_ctx,
					  fr_event_list_t *el, fr_bio_quic_config_t const *cfg) CC_HINT(nonnull);

int		fr_bio_quic_connect(fr_bio_quic_t *my) CC_HINT(nonnull);

void		fr_bio_quic_cancel(fr_bio_quic_t *my, uint8_t const *match) CC_HINT(nonnull);

void		fr_bio_quic_close(fr_bio_quic_t *my, uint64_t error_code, char const *reason) CC_HINT(nonnull(1));

char const	*fr_bio_quic_failure(fr_bio_quic_t const *my) CC_HINT(nonnull);
#endif
