#pragma once
/*
 *   This library is free software; you can redistribute it and/or
 *   modify it under the terms of the GNU Lesser General Public
 *   License as published by the Free Software Foundation; either
 *   version 2.1 of the License, or (at your option) any later version.
 *
 *   This library is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *   Lesser General Public License for more details.
 *
 *   You should have received a copy of the GNU Lesser General Public
 *   License along with this library; if not, write to the Free Software
 *   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/**
 * $Id$
 *
 * @file protocols/radius/quic.h
 * @brief Constants for RADIUS over QUIC (draft-local-radext-radius-quic).
 *
 * RADIUS/QUIC carries one RADIUS/1.1 (RFC 9765) packet per client-initiated bidirectional QUIC stream.  The
 * request is followed by a FIN, and the response is sent on the same stream, again followed by a FIN.
 *
 * The protocol is experimental.  The port and the ALPN identifier are not assigned by IANA.
 */
RCSIDH(radius_quic_h, "$Id$")

/** The ALPN identifier, in the wire format which OpenSSL takes, i.e. a length octet then the name.
 *
 * "radius/1.1-quic" is 15 octets.
 */
#define FR_RADIUS_QUIC_ALPN		"\x0f" "radius/1.1-quic"

/** The length of #FR_RADIUS_QUIC_ALPN in wire format, including the length octet.
 */
#define FR_RADIUS_QUIC_ALPN_LEN		(sizeof(FR_RADIUS_QUIC_ALPN) - 1)

/** The default port, which is only for local testing until IANA assigns one.
 */
#define FR_RADIUS_QUIC_PORT		(2084)

/** The largest RADIUS packet which RADIUS/QUIC carries.  This is the largest value of the Length field.
 */
#define FR_RADIUS_QUIC_MAX_PACKET_SIZE	(65535)

/** The most requests which a client has in progress on a multi-request stream
 *
 *  The same as the 256 requests per connection of RADIUS/TLS.
 */
#define FR_RADIUS_QUIC_MAX_OUTSTANDING	(256)

/** QUIC application error codes for RADIUS/QUIC
 *
 * These are sent in RESET_STREAM, STOP_SENDING and CONNECTION_CLOSE frames.
 */
typedef enum {
	FR_RADIUS_QUIC_NO_ERROR			= 0x00,	//!< Graceful close.
	FR_RADIUS_QUIC_INTERNAL_ERROR		= 0x01,	//!< Implementation failure.
	FR_RADIUS_QUIC_PROTOCOL_ERROR		= 0x02,	//!< Framing, stream use, or packet format error.
	FR_RADIUS_QUIC_REQUEST_DISCARDED	= 0x03,	//!< The server silently discarded the request.
	FR_RADIUS_QUIC_REQUEST_CANCELLED	= 0x04,	//!< The client no longer wants the response.
	FR_RADIUS_QUIC_EXCESSIVE_LOAD		= 0x05,	//!< The peer is overloaded.
	FR_RADIUS_QUIC_UNKNOWN_CLIENT		= 0x06,	//!< The peer is not an authorised RADIUS client.
	FR_RADIUS_QUIC_STREAM_REFUSED		= 0x07,	//!< The stream type was not negotiated.
} fr_radius_quic_error_t;
