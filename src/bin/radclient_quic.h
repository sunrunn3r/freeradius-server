#pragma once
/*
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/**
 * $Id$
 *
 * @file radclient_quic.h
 * @brief RADIUS/QUIC transport for radclient (experimental, draft-local-radext-radius-quic).
 *
 * The TLS headers cannot be included into radclient.c, as they bring in the server headers.  So the
 * QUIC connection is kept here, behind a small API which moves complete RADIUS packets.
 *
 * @copyright 2026 Alister Winfield (alister@ticklers.org)
 */
RCSIDH(radclient_quic_h, "$Id$")

#include <freeradius-devel/util/inet.h>
#include <freeradius-devel/util/time.h>

/** Called when the server resets the stream of a request, i.e. it will not answer the request
 *
 * @param[in] token		the RADIUS/1.1 Token of the request.
 * @param[in] error_code	the RADIUS/QUIC error code which the server sent.
 */
typedef void (*rc_quic_reset_t)(uint32_t token, uint64_t error_code);

/** Called for each response
 *
 * @param[in] data		the response, which is exactly what the server sent for one request.
 * @param[in] data_len		the length of the response.
 * @return
 *	- 0 on success.
 *	- -1 the response is malformed.  The connection is closed with RADQ_PROTOCOL_ERROR.
 */
typedef int (*rc_quic_reply_t)(uint8_t const *data, size_t data_len);

bool	rc_quic_available(void);

int	rc_quic_option(char const *arg) CC_HINT(nonnull);

bool	rc_quic_configured(void);

int	rc_quic_check(void);

int	rc_quic_connect(fr_ipaddr_t *src_ipaddr, uint16_t *src_port,
			fr_ipaddr_t const *dst_ipaddr, uint16_t dst_port,
			fr_time_delta_t timeout, rc_quic_reply_t reply, rc_quic_reset_t reset) CC_HINT(nonnull);

int	rc_quic_send(uint8_t const *data, size_t data_len) CC_HINT(nonnull);

int	rc_quic_recv(fr_time_delta_t wait_time);

void	rc_quic_cancel(uint32_t token);

void	rc_quic_close(void);
