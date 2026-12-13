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
 * @file proto_radius_quic.c
 * @brief RADIUS handler for QUIC (experimental, draft-local-radext-radius-quic).
 *
 * RADIUS/QUIC carries one RADIUS/1.1 (RFC 9765) request per client-initiated bidirectional QUIC stream.
 * The client sends the request then a FIN.  The server sends the response on the same stream, then a FIN.
 * When the server discards a request, it resets the stream with REQUEST_DISCARDED.
 *
 * This transport looks like an unconnected UDP socket to the master IO handler.  There is one UDP socket,
 * and OpenSSL demultiplexes the QUIC connections and streams on it.  So:
 *
 * - mod_read() returns one complete request from whichever stream has one, with the address of the
 *   connection which carried it.
 * - mod_track_create() links the master's tracking entry to the stream, so that mod_write() can send the
 *   response on the stream which carried the request.  A tracking entry and a stream point to each other,
 *   and each one's destructor clears the other's pointer.  So neither can dangle.
 * - When the master frees a tracking entry for a request which got no response, the destructor resets the
 *   stream with REQUEST_DISCARDED.
 *
 * Clients are authenticated in two ways.  The TLS handshake requires a client certificate which chains to
 * the configured CA.  After the handshake, the source IP address of the connection must match a configured
 * RADIUS client.  Otherwise the connection is closed with UNKNOWN_CLIENT before any request is read.
 *
 * Every SSL object belongs to one talloc'd structure, whose destructor frees it.  Streams are freed before
 * their connection, and connections before the listener.
 *
 * @copyright 2026 The FreeRADIUS server project.
 */
#include <netdb.h>
#include <freeradius-devel/util/trie.h>
#include <freeradius-devel/util/dlist.h>
#include <freeradius-devel/util/nbo.h>
#include <freeradius-devel/radius/radius.h>
#include <freeradius-devel/radius/quic.h>
#include <freeradius-devel/io/application.h>
#include <freeradius-devel/io/listen.h>
#include <freeradius-devel/io/network.h>
#include <freeradius-devel/io/schedule.h>
#include <freeradius-devel/tls/base.h>
#include <freeradius-devel/tls/log.h>

#include "proto_radius.h"

extern fr_app_io_t proto_radius_quic;

#ifdef WITH_TLS_QUIC
typedef struct proto_radius_quic_thread_s proto_radius_quic_thread_t;
typedef struct proto_radius_quic_conn_s proto_radius_quic_conn_t;
typedef struct proto_radius_quic_stream_s proto_radius_quic_stream_t;
typedef struct proto_radius_quic_track_s proto_radius_quic_track_t;
#else
typedef struct {
	int				unused;
} proto_radius_quic_thread_t;
#endif

typedef struct {
	CONF_SECTION			*cs;			//!< our configuration

	fr_ipaddr_t			ipaddr;			//!< IP address to listen on.

	char const			*interface;		//!< Interface to bind to.
	char const			*port_name;		//!< Name of the port for getservent().

	uint32_t			recv_buff;		//!< How big the kernel's receive buffer should be.
	uint32_t			send_buff;		//!< How big the kernel's send buffer should be.

	uint32_t			max_packet_size;	//!< Largest request we accept.
	uint32_t			max_attributes;		//!< Limit maximum decodable attributes.

	uint32_t			max_connections;	//!< Most QUIC connections on this listener.
	uint32_t			max_streams;		//!< Most requests in progress on one connection.

	fr_time_delta_t			handshake_timeout;	//!< Close connections which take longer to
								///< complete the handshake.
	fr_time_delta_t			request_timeout;	//!< Reset streams which take longer to deliver
								///< a complete request.

	uint16_t			port;			//!< Port to listen on.

	bool				recv_buff_is_set;	//!< Whether we were provided with a recv_buff
	bool				send_buff_is_set;	//!< Whether we were provided with a send_buff

	fr_tls_conf_t			*tls_conf;		//!< TLS configuration.

	fr_client_list_t		*clients;		//!< local clients

	bool				read_hexdump;		//!< Do we debug hexdump read packets.
	bool				write_hexdump;		//!< Do we debug hexdump write packets.
} proto_radius_quic_t;

static const conf_parser_t quic_listen_config[] = {
	{ FR_CONF_OFFSET_TYPE_FLAGS("ipaddr", FR_TYPE_COMBO_IP_ADDR, 0, proto_radius_quic_t, ipaddr) },
	{ FR_CONF_OFFSET_TYPE_FLAGS("ipv4addr", FR_TYPE_IPV4_ADDR, 0, proto_radius_quic_t, ipaddr) },
	{ FR_CONF_OFFSET_TYPE_FLAGS("ipv6addr", FR_TYPE_IPV6_ADDR, 0, proto_radius_quic_t, ipaddr) },

	{ FR_CONF_OFFSET("interface", proto_radius_quic_t, interface) },
	{ FR_CONF_OFFSET("port_name", proto_radius_quic_t, port_name) },

	{ FR_CONF_OFFSET("port", proto_radius_quic_t, port) },

	{ FR_CONF_OFFSET_IS_SET("recv_buff", FR_TYPE_UINT32, 0, proto_radius_quic_t, recv_buff) },
	{ FR_CONF_OFFSET_IS_SET("send_buff", FR_TYPE_UINT32, 0, proto_radius_quic_t, send_buff) },

	{ FR_CONF_OFFSET("max_packet_size", proto_radius_quic_t, max_packet_size), .dflt = "4096" } ,
	{ FR_CONF_OFFSET("max_attributes", proto_radius_quic_t, max_attributes), .dflt = STRINGIFY(RADIUS_MAX_ATTRIBUTES) } ,

	{ FR_CONF_OFFSET("max_connections", proto_radius_quic_t, max_connections), .dflt = "256" } ,
	{ FR_CONF_OFFSET("max_streams", proto_radius_quic_t, max_streams), .dflt = "64" } ,

	{ FR_CONF_OFFSET("handshake_timeout", proto_radius_quic_t, handshake_timeout), .dflt = "10.0" } ,
	{ FR_CONF_OFFSET("request_timeout", proto_radius_quic_t, request_timeout), .dflt = "5.0" } ,

	{ FR_CONF_SUBSECTION_ALLOC("tls", CONF_FLAG_REQUIRED, proto_radius_quic_t, tls_conf, fr_tls_server_config),
	  .subcs_type = "fr_tls_conf_t" },

	{ FR_CONF_OFFSET("read_hexdump", proto_radius_quic_t, read_hexdump) },
	{ FR_CONF_OFFSET("write_hexdump", proto_radius_quic_t, write_hexdump) },

	CONF_PARSER_TERMINATOR
};

#ifdef WITH_TLS_QUIC
/** States of a stream
 *
 */
typedef enum {
	QUIC_STREAM_READ_HEADER = 0,				//!< Reading the RADIUS header.
	QUIC_STREAM_READ_BODY,					//!< Reading the rest of the packet.
	QUIC_STREAM_READ_FIN,					//!< Packet complete, waiting for the FIN.
	QUIC_STREAM_READY,					//!< Waiting for mod_read() to return it.
	QUIC_STREAM_PROCESSING					//!< The master has the request.
} proto_radius_quic_stream_state_t;

/** States of a connection
 *
 */
typedef enum {
	QUIC_CONN_HANDSHAKE = 0,				//!< TLS handshake in progress.
	QUIC_CONN_OPEN,						//!< Authenticated, and accepting streams.
	QUIC_CONN_CLOSING					//!< We sent CONNECTION_CLOSE.
} proto_radius_quic_conn_state_t;

/** One request / response exchange
 *
 */
struct proto_radius_quic_stream_s {
	SSL				*ssl;			//!< The QUIC stream.
	proto_radius_quic_conn_t	*conn;			//!< The connection which carries this stream.
	proto_radius_quic_track_t	*track;			//!< The master's tracking entry, while it has the
								///< request.

	uint64_t			id;			//!< QUIC stream ID.
	proto_radius_quic_stream_state_t state;

	uint8_t				header[RADIUS_HEADER_LENGTH];	//!< Until we know the length.
	uint8_t				*packet;		//!< The whole request, once we know the length.
	size_t				packet_len;		//!< From the Length field.
	size_t				received;		//!< How much of the request we have.

	fr_time_t			created;		//!< When the client opened the stream.
	fr_time_t			recv_time;		//!< When the request was complete.

	fr_dlist_t			conn_entry;		//!< In conn->streams.
	fr_dlist_t			state_entry;		//!< In conn->reading or thread->ready.
	fr_dlist_head_t			*state_list;		//!< Which list state_entry is in, if any.
};

/** One QUIC connection from a client
 *
 */
struct proto_radius_quic_conn_s {
	SSL				*ssl;			//!< The QUIC connection.
	proto_radius_quic_thread_t	*thread;		//!< Which owns us.

	uint64_t			number;			//!< Unique on this listener, for tracking.
	proto_radius_quic_conn_state_t	state;

	fr_socket_t			socket;			//!< src (peer) and dst (us) address and port.
	char const			*name;			//!< For logging.

	fr_time_t			created;		//!< For the handshake timeout.
	fr_time_t			closing;		//!< When we sent CONNECTION_CLOSE.

	fr_dlist_head_t			streams;		//!< All of our streams.
	uint32_t			num_streams;

	fr_dlist_head_t			reading;		//!< Streams which are reading a request.

	fr_dlist_t			entry;			//!< In thread->conns.
};

/** What mod_track_create() gives the master
 *
 * The master compares these with mod_track_compare(), and frees them with the tracking entry.
 */
struct proto_radius_quic_track_s {
	uint64_t			conn_number;		//!< proto_radius_quic_conn_t number.
	uint64_t			stream_id;		//!< QUIC stream ID.
	proto_radius_quic_stream_t	*stream;		//!< NULL once the stream is gone.
};

/** The QUIC state of one listener
 *
 */
struct proto_radius_quic_thread_s {
	char const			*name;			//!< socket name
	int				sockfd;

	fr_stats_t			stats;			//!< statistics for this socket

	proto_radius_quic_t const	*inst;			//!< Our configuration.
	fr_listen_instance_t		*li;			//!< Our listener.
	fr_listen_instance_t		*parent;		//!< The master listener which the network side knows.

	fr_event_list_t			*el;			//!< For timers.
	fr_network_t			*nr;			//!< To ask the network side to read.
	fr_timer_t			*ev;			//!< When OpenSSL next needs to run.

	struct proto_radius_quic_state_s *state;		//!< Owns all of the SSL objects.

	fr_dlist_head_t			conns;			//!< All connections.
	uint32_t			num_conns;
	uint64_t			next_conn_number;

	fr_dlist_head_t			ready;			//!< Streams which have a complete request.

	proto_radius_quic_stream_t	*current;		//!< Returned by the last mod_read(), and not yet
								///< linked by mod_track_create().
};

/** Owns the SSL_CTX and the listener, so that their destructor runs before the thread is freed
 *
 */
typedef struct proto_radius_quic_state_s {
	proto_radius_quic_thread_t	*thread;
	SSL_CTX				*ctx;
	SSL				*listener;
} proto_radius_quic_state_t;

/** The largest amount of time between runs of quic_process()
 *
 * OpenSSL may not need to run for a long time, but we have to time out handshakes and closing connections.
 */
#define QUIC_MAX_TIMER_DELTA	fr_time_delta_from_sec(1)

/** How long a closing connection may take, before we free it
 */
#define QUIC_CLOSING_TIMEOUT	fr_time_delta_from_sec(5)

static void quic_timer_reset(proto_radius_quic_thread_t *thread);

/** Take a stream off its state list
 *
 */
static inline CC_HINT(always_inline) void quic_stream_state_list_remove(proto_radius_quic_stream_t *stream)
{
	if (!stream->state_list) return;

	fr_dlist_remove(stream->state_list, stream);
	stream->state_list = NULL;
}

/** Put a stream on a state list
 *
 */
static inline CC_HINT(always_inline) void quic_stream_state_list_insert(fr_dlist_head_t *list,
									  proto_radius_quic_stream_t *stream)
{
	quic_stream_state_list_remove(stream);

	fr_dlist_insert_tail(list, stream);
	stream->state_list = list;
}

/** Free a stream, and unlink it from everything which points to it
 *
 * If the send part of the stream is not finished, SSL_free() resets it.  Callers which want a specific error
 * code reset the stream first.
 */
static int _quic_stream_free(proto_radius_quic_stream_t *stream)
{
	proto_radius_quic_conn_t	*conn = stream->conn;
	proto_radius_quic_thread_t	*thread = conn->thread;

	if (stream->track) {
		stream->track->stream = NULL;
		stream->track = NULL;
	}

	if (thread->current == stream) thread->current = NULL;

	quic_stream_state_list_remove(stream);

	fr_dlist_remove(&conn->streams, stream);
	fr_assert(conn->num_streams > 0);
	conn->num_streams--;

	SSL_free(stream->ssl);
	stream->ssl = NULL;

	return 0;
}

/** Reset the send part of a stream with an error code, and free it
 *
 */
static void quic_stream_reset(proto_radius_quic_stream_t *stream, fr_radius_quic_error_t code)
{
	SSL_STREAM_RESET_ARGS args = { .quic_error_code = code };

	switch (SSL_get_stream_write_state(stream->ssl)) {
	case SSL_STREAM_STATE_OK:
		if (SSL_stream_reset(stream->ssl, &args, sizeof(args)) != 1) {
			fr_tls_log_clear();
		}
		break;

	default:
		break;
	}

	talloc_free(stream);
}

/** Free a connection, its streams, and the QUIC connection
 *
 */
static int _quic_conn_free(proto_radius_quic_conn_t *conn)
{
	proto_radius_quic_thread_t	*thread = conn->thread;
	proto_radius_quic_stream_t	*stream;

	/*
	 *	The streams hold references to the QUIC connection, so they have to go first.
	 */
	while ((stream = fr_dlist_head(&conn->streams)) != NULL) talloc_free(stream);

	fr_dlist_remove(&thread->conns, conn);
	fr_assert(thread->num_conns > 0);
	thread->num_conns--;

	SSL_free(conn->ssl);
	conn->ssl = NULL;

	return 0;
}

/** Start closing a connection
 *
 * The connection is kept until OpenSSL has sent the CONNECTION_CLOSE, or until QUIC_CLOSING_TIMEOUT.  All of
 * its streams are freed now, which means that responses to its requests are discarded.  The connection itself
 * is not freed here.
 */
static void quic_conn_close(proto_radius_quic_conn_t *conn, fr_radius_quic_error_t code, char const *reason)
{
	proto_radius_quic_stream_t	*stream;
	SSL_SHUTDOWN_EX_ARGS		args = {
						.quic_error_code = code,
						.quic_reason = reason,
					};

	if (conn->state == QUIC_CONN_CLOSING) return;

	if (code != FR_RADIUS_QUIC_NO_ERROR) {
		DEBUG("proto_radius_quic - Closing connection %s - %s", conn->name, reason);
	}

	while ((stream = fr_dlist_head(&conn->streams)) != NULL) talloc_free(stream);

	conn->state = QUIC_CONN_CLOSING;
	conn->closing = fr_time();

	/*
	 *	This never frees the connection, so that callers can still look at it.  quic_process() frees
	 *	it once the shutdown has finished.  Any error means that there's nothing more which we can do.
	 */
	(void) SSL_shutdown_ex(conn->ssl, SSL_SHUTDOWN_FLAG_NO_BLOCK | SSL_SHUTDOWN_FLAG_RAPID, &args, sizeof(args));
	fr_tls_log_clear();
}

/** Close a connection because of a protocol error
 *
 */
static inline CC_HINT(always_inline) void quic_conn_protocol_error(proto_radius_quic_conn_t *conn,
								     char const *reason)
{
	conn->thread->stats.total_malformed_requests++;
	quic_conn_close(conn, FR_RADIUS_QUIC_PROTOCOL_ERROR, reason);
}

/** Convert an OpenSSL address to ours
 *
 * IPv4-mapped IPv6 addresses are converted to IPv4, so that they match IPv4 clients.
 */
static int quic_ipaddr_from_bio_addr(fr_ipaddr_t *ipaddr, uint16_t *port, BIO_ADDR const *addr)
{
	size_t	len;

	switch (BIO_ADDR_family(addr)) {
	case AF_INET:
		if ((BIO_ADDR_rawaddress(addr, NULL, &len) != 1) || (len != sizeof(ipaddr->addr.v4))) return -1;

		*ipaddr = (fr_ipaddr_t) { .af = AF_INET, .prefix = 32 };
		if (BIO_ADDR_rawaddress(addr, &ipaddr->addr.v4, &len) != 1) return -1;
		break;

	case AF_INET6:
		if ((BIO_ADDR_rawaddress(addr, NULL, &len) != 1) || (len != sizeof(ipaddr->addr.v6))) return -1;

		*ipaddr = (fr_ipaddr_t) { .af = AF_INET6, .prefix = 128 };
		if (BIO_ADDR_rawaddress(addr, &ipaddr->addr.v6, &len) != 1) return -1;

		if (IN6_IS_ADDR_V4MAPPED(&ipaddr->addr.v6)) {
			struct in_addr v4;

			memcpy(&v4, &ipaddr->addr.v6.s6_addr[12], sizeof(v4));
			*ipaddr = (fr_ipaddr_t) { .af = AF_INET, .prefix = 32, .addr.v4 = v4 };
		}
		break;

	default:
		return -1;
	}

	*port = ntohs(BIO_ADDR_rawport(addr));
	return 0;
}

/** Select our ALPN, or fail the handshake
 *
 * RADIUS/QUIC requires ALPN.  A client which does not offer "radius/1.1-quic" is refused.
 */
static int _quic_alpn_select(UNUSED SSL *ssl, unsigned char const **out, unsigned char *outlen,
			     unsigned char const *in, unsigned int inlen, UNUSED void *arg)
{
	static unsigned char const alpn[] = FR_RADIUS_QUIC_ALPN;
	unsigned char *selected;

	if (SSL_select_next_proto(&selected, outlen, alpn, sizeof(alpn) - 1, in, inlen) != OPENSSL_NPN_NEGOTIATED) {
		return SSL_TLSEXT_ERR_ALERT_FATAL;
	}

	*out = selected;
	return SSL_TLSEXT_ERR_OK;
}

/** Refuse a new connection before its handshake, when we have too many
 *
 * OpenSSL calls this when a client sends its first packet, with the listener locked.  So we must not call
 * any function on the SSL object here, as that would deadlock.  We also may not keep a reference to it.
 *
 * OpenSSL does not let us set the idle timeout of a server connection, as the only place where we could set
 * it is here.  So connections use OpenSSL's default of 30 seconds, and clients send Status-Server or QUIC
 * PING frames to keep them open.
 */
static int _quic_new_pending_conn(UNUSED SSL_CTX *ctx, UNUSED SSL *ssl, void *arg)
{
	proto_radius_quic_thread_t	*thread = talloc_get_type_abort(arg, proto_radius_quic_thread_t);
	proto_radius_quic_t const	*inst = thread->inst;

	if (thread->num_conns >= inst->max_connections) {
		RATE_LIMIT_GLOBAL(WARN, "proto_radius_quic - Refusing new connection: max_connections (%u) reached",
				  inst->max_connections);
		return 0;
	}

	return 1;
}

/** Check a connection whose handshake has finished, and decide whether we accept requests from it
 *
 * @return
 *	- 0 the connection is open.
 *	- -1 the connection has been closed.
 */
static int quic_conn_authorize(proto_radius_quic_conn_t *conn)
{
	proto_radius_quic_thread_t	*thread = conn->thread;
	proto_radius_quic_t const	*inst = thread->inst;
	BIO_ADDR			*peer;
	unsigned char const		*alpn = NULL;
	unsigned int			alpn_len = 0;
	fr_client_t			*client;
	int				ret;

	/*
	 *	SSL_VERIFY_FAIL_IF_NO_PEER_CERT should have failed the handshake.  But we check anyway.
	 */
	if (!SSL_get0_peer_certificate(conn->ssl) || (SSL_get_verify_result(conn->ssl) != X509_V_OK)) {
		quic_conn_close(conn, FR_RADIUS_QUIC_UNKNOWN_CLIENT, "Client certificate was not verified");
		return -1;
	}

	SSL_get0_alpn_selected(conn->ssl, &alpn, &alpn_len);
	if ((alpn_len != (FR_RADIUS_QUIC_ALPN_LEN - 1)) ||
	    (memcmp(alpn, &FR_RADIUS_QUIC_ALPN[1], alpn_len) != 0)) {
		quic_conn_close(conn, FR_RADIUS_QUIC_PROTOCOL_ERROR, "ALPN was not negotiated");
		return -1;
	}

	peer = BIO_ADDR_new();
	if (!peer) {
		quic_conn_close(conn, FR_RADIUS_QUIC_INTERNAL_ERROR, "Out of memory");
		return -1;
	}

	ret = (SSL_get_peer_addr(conn->ssl, peer) == 1) ?
		quic_ipaddr_from_bio_addr(&conn->socket.inet.src_ipaddr, &conn->socket.inet.src_port, peer) : -1;
	BIO_ADDR_free(peer);
	if (ret < 0) {
		fr_tls_log_clear();
		quic_conn_close(conn, FR_RADIUS_QUIC_INTERNAL_ERROR, "Failed getting the peer address");
		return -1;
	}

	conn->socket.af = conn->socket.inet.src_ipaddr.af;

	talloc_const_free(conn->name);
	conn->name = fr_asprintf(conn, "from client %pV port %u to server %pV port %u",
					   fr_box_ipaddr(conn->socket.inet.src_ipaddr), conn->socket.inet.src_port,
					   fr_box_ipaddr(inst->ipaddr), inst->port);

	/*
	 *	The source address must be a configured client.  The certificate alone is not enough.
	 */
	client = proto_radius_quic.client_find(thread->li, &conn->socket.inet.src_ipaddr, IPPROTO_UDP);
	if (!client) {
		RATE_LIMIT_GLOBAL(INFO, "proto_radius_quic - Closing connection %s - not a known client", conn->name);
		quic_conn_close(conn, FR_RADIUS_QUIC_UNKNOWN_CLIENT, "Unknown client");
		return -1;
	}

	DEBUG("proto_radius_quic - Accepted connection %s", conn->name);
	conn->state = QUIC_CONN_OPEN;
	return 0;
}

/** Accept new connections from the listener
 *
 */
static void quic_conns_accept(proto_radius_quic_thread_t *thread)
{
	proto_radius_quic_t const	*inst = thread->inst;
	SSL				*ssl;
	proto_radius_quic_conn_t	*conn;

	while ((ssl = SSL_accept_connection(thread->state->listener, SSL_ACCEPT_CONNECTION_NO_BLOCK)) != NULL) {
		/*
		 *	The new connection callback refuses connections over the limit.  But we check again.
		 */
		if (thread->num_conns >= inst->max_connections) {
			SSL_SHUTDOWN_EX_ARGS args = { .quic_error_code = FR_RADIUS_QUIC_EXCESSIVE_LOAD };

			(void) SSL_shutdown_ex(ssl, SSL_SHUTDOWN_FLAG_NO_BLOCK | SSL_SHUTDOWN_FLAG_RAPID,
					       &args, sizeof(args));
			SSL_free(ssl);
			continue;
		}

		/*
		 *	All streams are accepted with SSL_accept_stream().  There is no default stream.
		 */
		if ((SSL_set_blocking_mode(ssl, 0) != 1) ||
		    (SSL_set_default_stream_mode(ssl, SSL_DEFAULT_STREAM_MODE_NONE) != 1) ||
		    (SSL_set_incoming_stream_policy(ssl, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0) != 1)) {
			SSL_free(ssl);
			continue;
		}

		MEM(conn = talloc_zero(thread->state, proto_radius_quic_conn_t));
		*conn = (proto_radius_quic_conn_t) {
			.ssl = ssl,
			.thread = thread,
			.number = thread->next_conn_number++,
			.state = QUIC_CONN_HANDSHAKE,
			.created = fr_time(),
			.socket = {
				.type = SOCK_DGRAM,
				.fd = thread->sockfd,
				.inet = {
					.dst_ipaddr = inst->ipaddr,
					.dst_port = inst->port,
				},
			},
		};
		conn->name = talloc_typed_asprintf(conn, "%" PRIu64 " (handshake)", conn->number);
		fr_dlist_init(&conn->streams, proto_radius_quic_stream_t, conn_entry);
		fr_dlist_init(&conn->reading, proto_radius_quic_stream_t, state_entry);
		fr_dlist_insert_tail(&thread->conns, conn);
		thread->num_conns++;
		talloc_set_destructor(conn, _quic_conn_free);
	}

	fr_tls_log_clear();
}

/** Run the handshake of a connection
 *
 * @return
 *	- 0 the connection is open, or still in the handshake.
 *	- -1 the connection has been closed or freed.
 */
static int quic_conn_handshake(proto_radius_quic_conn_t *conn, fr_time_t now)
{
	int ret;

	ret = SSL_do_handshake(conn->ssl);
	if (ret == 1) return quic_conn_authorize(conn);

	switch (SSL_get_error(conn->ssl, ret)) {
	case SSL_ERROR_WANT_READ:
	case SSL_ERROR_WANT_WRITE:
		if (fr_time_gt(now, fr_time_add(conn->created, conn->thread->inst->handshake_timeout))) {
			quic_conn_close(conn, FR_RADIUS_QUIC_NO_ERROR, "Handshake timed out");
			return -1;
		}
		fr_tls_log_clear();
		return 0;

	default:
		break;
	}

	if (DEBUG_ENABLED) fr_tls_log_perror(NULL, "proto_radius_quic - Handshake failed for connection %s",
					     conn->name);
	fr_tls_log_clear();
	talloc_free(conn);
	return -1;
}

/** Accept new streams on an open connection
 *
 * @return
 *	- 0 on success.
 *	- -1 the connection has been closed.
 */
static int quic_streams_accept(proto_radius_quic_conn_t *conn)
{
	proto_radius_quic_thread_t	*thread = conn->thread;
	SSL				*ssl;
	proto_radius_quic_stream_t	*stream;

	while ((ssl = SSL_accept_stream(conn->ssl, SSL_ACCEPT_STREAM_NO_BLOCK)) != NULL) {
		/*
		 *	RADIUS/QUIC uses only bidirectional streams.
		 */
		if (SSL_get_stream_type(ssl) != SSL_STREAM_TYPE_BIDI) {
			SSL_free(ssl);
			quic_conn_protocol_error(conn, "Peer opened a unidirectional stream");
			return -1;
		}

		MEM(stream = talloc_zero(conn, proto_radius_quic_stream_t));
		*stream = (proto_radius_quic_stream_t) {
			.ssl = ssl,
			.conn = conn,
			.id = SSL_get_stream_id(ssl),
			.state = QUIC_STREAM_READ_HEADER,
			.created = fr_time(),
		};
		fr_dlist_insert_tail(&conn->streams, stream);
		conn->num_streams++;
		talloc_set_destructor(stream, _quic_stream_free);

		/*
		 *	Too many requests in progress.  Tell the client that we're busy.
		 */
		if (conn->num_streams > thread->inst->max_streams) {
			RATE_LIMIT_GLOBAL(WARN, "proto_radius_quic - Connection %s has too many requests in "
					  "progress (max_streams = %u)", conn->name, thread->inst->max_streams);
			thread->stats.total_packets_dropped++;
			quic_stream_reset(stream, FR_RADIUS_QUIC_EXCESSIVE_LOAD);
			continue;
		}

		quic_stream_state_list_insert(&conn->reading, stream);
	}

	fr_tls_log_clear();
	return 0;
}

/** What to do after an SSL_read_ex() on a stream fails
 *
 * @return
 *	- 0 wait for more data.
 *	- -1 the stream or the connection has been freed or closed.
 */
static int quic_stream_read_failed(proto_radius_quic_stream_t *stream)
{
	proto_radius_quic_conn_t *conn = stream->conn;

	switch (SSL_get_error(stream->ssl, 0)) {
	case SSL_ERROR_WANT_READ:
		return 0;

	/*
	 *	The client sent a FIN before the end of the packet.
	 */
	case SSL_ERROR_ZERO_RETURN:
		quic_conn_protocol_error(conn, "Stream ended before the end of the packet");
		return -1;

	default:
		break;
	}

	fr_tls_log_clear();

	/*
	 *	The client reset the stream, or the connection is closing.  Either way, there's no request.
	 */
	if (SSL_get_stream_read_state(stream->ssl) == SSL_STREAM_STATE_RESET_REMOTE) {
		DEBUG2("proto_radius_quic - Client reset stream %" PRIu64 " on connection %s",
		       stream->id, conn->name);
	}

	talloc_free(stream);
	return -1;
}

/** Read as much of a request as we can from a stream
 *
 * The request is the RADIUS header, the rest of the packet as given by the Length field, and then the FIN.
 * Anything else is a protocol error, which closes the connection.
 *
 * @return
 *	- 0 the stream is still reading, or the request is now complete.
 *	- -1 the stream or the connection has been freed or closed.
 */
static int quic_stream_read(proto_radius_quic_stream_t *stream)
{
	proto_radius_quic_thread_t	*thread = stream->conn->thread;
	proto_radius_quic_t const	*inst = thread->inst;
	size_t				got;
	uint8_t				extra;

	while (true) switch (stream->state) {
	case QUIC_STREAM_READ_HEADER:
		if (SSL_read_ex(stream->ssl, stream->header + stream->received,
				sizeof(stream->header) - stream->received, &got) != 1) {
			return quic_stream_read_failed(stream);
		}

		stream->received += got;
		if (stream->received < sizeof(stream->header)) continue;

		stream->packet_len = fr_nbo_to_uint16(stream->header + 2);
		if (stream->packet_len < RADIUS_HEADER_LENGTH) {
			quic_conn_protocol_error(stream->conn, "Packet Length field is less than 20");
			return -1;
		}

		/*
		 *	It's a valid packet length, but we were told not to accept packets this large.
		 */
		if (stream->packet_len > inst->max_packet_size) {
			RATE_LIMIT_GLOBAL(INFO, "proto_radius_quic - Discarding packet of length %zu "
					  "on connection %s, which is larger than max_packet_size (%u)",
					  stream->packet_len, stream->conn->name, inst->max_packet_size);
			thread->stats.total_packets_dropped++;
			quic_stream_reset(stream, FR_RADIUS_QUIC_REQUEST_DISCARDED);
			return -1;
		}

		MEM(stream->packet = talloc_array(stream, uint8_t, stream->packet_len));
		memcpy(stream->packet, stream->header, sizeof(stream->header));

		stream->state = (stream->packet_len > RADIUS_HEADER_LENGTH) ? QUIC_STREAM_READ_BODY :
									      QUIC_STREAM_READ_FIN;
		continue;

	case QUIC_STREAM_READ_BODY:
		fr_assert(stream->received < stream->packet_len);

		if (SSL_read_ex(stream->ssl, stream->packet + stream->received,
				stream->packet_len - stream->received, &got) != 1) {
			return quic_stream_read_failed(stream);
		}

		stream->received += got;
		if (stream->received == stream->packet_len) stream->state = QUIC_STREAM_READ_FIN;
		continue;

	/*
	 *	The packet must be followed by the FIN, and nothing else.
	 */
	case QUIC_STREAM_READ_FIN:
		if (SSL_read_ex(stream->ssl, &extra, sizeof(extra), &got) == 1) {
			quic_conn_protocol_error(stream->conn, "Data after the end of the packet");
			return -1;
		}

		if (SSL_get_error(stream->ssl, 0) != SSL_ERROR_ZERO_RETURN) return quic_stream_read_failed(stream);

		stream->state = QUIC_STREAM_READY;
		stream->recv_time = fr_time();
		quic_stream_state_list_insert(&thread->ready, stream);
		return 0;

	case QUIC_STREAM_READY:
	case QUIC_STREAM_PROCESSING:
		fr_assert(0);
		return 0;
	}
}

/** Run OpenSSL, and process connections and streams
 *
 * - Let OpenSSL read and write packets, and run its timers.
 * - Accept new connections, and run their handshakes.
 * - Free connections which have closed.
 * - Accept new streams, and read requests from them.
 */
static void quic_process(proto_radius_quic_thread_t *thread)
{
	proto_radius_quic_conn_t	*conn, *next_conn;
	proto_radius_quic_stream_t	*stream, *next_stream;
	SSL_CONN_CLOSE_INFO		info;
	fr_time_t			now;
	proto_radius_quic_t const	*inst = thread->inst;

	if (!thread->state) return;

	(void) SSL_handle_events(thread->state->listener);
	fr_tls_log_clear();

	quic_conns_accept(thread);

	now = fr_time();

	for (conn = fr_dlist_head(&thread->conns); conn != NULL; conn = next_conn) {
		next_conn = fr_dlist_next(&thread->conns, conn);

		switch (conn->state) {
		case QUIC_CONN_CLOSING:
			if ((SSL_shutdown_ex(conn->ssl, SSL_SHUTDOWN_FLAG_NO_BLOCK, NULL, 0) == 1) ||
			    fr_time_gt(now, fr_time_add(conn->closing, QUIC_CLOSING_TIMEOUT))) {
				talloc_free(conn);
			}
			fr_tls_log_clear();
			continue;

		case QUIC_CONN_HANDSHAKE:
			if (quic_conn_handshake(conn, now) < 0) continue;
			if (conn->state != QUIC_CONN_OPEN) continue;
			break;

		case QUIC_CONN_OPEN:
			break;
		}

		/*
		 *	The client closed the connection, or it timed out.
		 */
		if (SSL_get_conn_close_info(conn->ssl, &info, sizeof(info)) == 1) {
			DEBUG("proto_radius_quic - Connection %s closed (error 0x%" PRIx64 ")", conn->name,
			      info.error_code);
			talloc_free(conn);
			continue;
		}

		if (quic_streams_accept(conn) < 0) continue;

		/*
		 *	Read requests from the streams which are still reading.  A stream may only free itself,
		 *	or close the connection.  Closing the connection frees all of its streams, so we stop.
		 */
		for (stream = fr_dlist_head(&conn->reading); stream != NULL; stream = next_stream) {
			next_stream = fr_dlist_next(&conn->reading, stream);

			/*
			 *	A client which opens a stream and then sends the request slowly, or never
			 *	finishes it, holds one of the max_streams slots.  So we time out the request.
			 */
			if (fr_time_gt(now, fr_time_add(stream->created, inst->request_timeout))) {
				RATE_LIMIT_GLOBAL(INFO, "proto_radius_quic - Request on stream %" PRIu64
						  " of connection %s was not complete after request_timeout",
						  stream->id, conn->name);
				thread->stats.total_packets_dropped++;
				quic_stream_reset(stream, FR_RADIUS_QUIC_REQUEST_DISCARDED);
				continue;
			}

			(void) quic_stream_read(stream);
			if (conn->state == QUIC_CONN_CLOSING) break;
		}
	}

	fr_tls_log_clear();
}

/** Run OpenSSL when it asks, and tell the network side if there are requests to read
 *
 */
static void _quic_timer_fire(UNUSED fr_timer_list_t *tl, UNUSED fr_time_t now, void *uctx)
{
	proto_radius_quic_thread_t *thread = talloc_get_type_abort(uctx, proto_radius_quic_thread_t);

	quic_process(thread);

	if (fr_dlist_num_elements(&thread->ready) > 0) fr_network_listen_read(thread->nr, thread->parent);

	quic_timer_reset(thread);
}

/** Schedule the next run of quic_process()
 *
 */
static void quic_timer_reset(proto_radius_quic_thread_t *thread)
{
	struct timeval		tv;
	int			is_infinite = 1;
	fr_time_delta_t		delta = QUIC_MAX_TIMER_DELTA;

	if (!thread->el || !thread->state) return;

	if (SSL_get_event_timeout(thread->state->listener, &tv, &is_infinite) != 1) {
		fr_tls_log_clear();
		is_infinite = 1;
	}

	if (!is_infinite) {
		delta = fr_time_delta_from_timeval(&tv);
		if (fr_time_delta_gt(delta, QUIC_MAX_TIMER_DELTA)) delta = QUIC_MAX_TIMER_DELTA;
	}

	if (fr_timer_in(thread, thread->el->tl, &thread->ev, delta, false, _quic_timer_fire, thread) < 0) {
		ERROR("proto_radius_quic - Failed adding timer");
	}
}

/** Free a stream which mod_read() returned, but which the master did not take
 *
 * The master drops packets for many reasons, e.g. the packet type is not allowed.  It then does not call
 * mod_track_create(), and nobody would ever answer the stream.  So we discard it.
 */
static inline CC_HINT(always_inline) void quic_current_sweep(proto_radius_quic_thread_t *thread)
{
	proto_radius_quic_stream_t *stream = thread->current;

	if (!stream) return;

	thread->current = NULL;
	if (stream->track) return;

	quic_stream_reset(stream, FR_RADIUS_QUIC_REQUEST_DISCARDED);
}

static ssize_t mod_read(fr_listen_instance_t *li, void **packet_ctx, fr_time_t *recv_time_p, uint8_t *buffer,
			size_t buffer_len, size_t *leftover, UNUSED bool *msg_used)
{
	proto_radius_quic_t const	*inst = talloc_get_type_abort_const(li->listen->app_io_instance,
									    proto_radius_quic_t);
	proto_radius_quic_thread_t	*thread = talloc_get_type_abort(li->thread_instance, proto_radius_quic_thread_t);
	fr_io_address_t			*address, **address_p;
	proto_radius_quic_stream_t	*stream;
	proto_radius_quic_conn_t	*conn;
	size_t				packet_len;
	uint8_t				code;
	fr_radius_decode_fail_t		reason;

	*leftover = 0;		/* we always return whole packets */

	address_p = (fr_io_address_t **)packet_ctx;
	address = *address_p;

	quic_current_sweep(thread);

	if (fr_dlist_num_elements(&thread->ready) == 0) {
		quic_process(thread);
		quic_timer_reset(thread);
	}

	while ((stream = fr_dlist_head(&thread->ready)) != NULL) {
		conn = stream->conn;
		packet_len = stream->packet_len;

		quic_stream_state_list_remove(stream);

		/*
		 *	The network side gives us a buffer of max_packet_size.  But check anyway.
		 */
		if (packet_len > buffer_len) {
			thread->stats.total_packets_dropped++;
			quic_stream_reset(stream, FR_RADIUS_QUIC_REQUEST_DISCARDED);
			continue;
		}

		/*
		 *	An unknown code is discarded.  The connection stays up.
		 */
		code = stream->packet[0];
		if ((code == 0) || (code >= FR_RADIUS_CODE_MAX)) {
			proto_radius_log(li, FR_RADIUS_FAIL_UNKNOWN_PACKET_CODE, &conn->socket,
					 "Received packet code %u", code);
			thread->stats.total_unknown_types++;
			quic_stream_reset(stream, FR_RADIUS_QUIC_REQUEST_DISCARDED);
			continue;
		}

		/*
		 *	A malformed packet closes the connection, as with RADIUS/TLS.
		 */
		if (!fr_radius_ok(stream->packet, &packet_len, inst->max_attributes, false, true, &reason)) {
			proto_radius_log(li, reason, &conn->socket, "Received invalid packet");
			quic_conn_protocol_error(conn, "Malformed RADIUS packet");
			continue;
		}

		memcpy(buffer, stream->packet, packet_len);
		TALLOC_FREE(stream->packet);

		address->socket = conn->socket;
		*recv_time_p = stream->recv_time;

		stream->state = QUIC_STREAM_PROCESSING;
		thread->current = stream;
		thread->stats.total_requests++;

		DEBUG2("proto_radius_quic - Received %s Token %u length %zu stream %" PRIu64 " %s",
		       fr_radius_packet_name[code], fr_nbo_to_uint32(buffer + 4), packet_len,
		       stream->id, conn->name);

		return packet_len;
	}

	return 0;
}

static ssize_t mod_write(fr_listen_instance_t *li, void *packet_ctx, UNUSED fr_time_t request_time, uint8_t *buffer,
			 size_t buffer_len, size_t written)
{
	proto_radius_quic_thread_t	*thread = talloc_get_type_abort(li->thread_instance, proto_radius_quic_thread_t);
	fr_io_track_t			*track = talloc_get_type_abort(packet_ctx, fr_io_track_t);
	proto_radius_quic_track_t	*qt;
	proto_radius_quic_stream_t	*stream;
	size_t				sent = 0;

	if (!track->packet) return buffer_len;

	qt = talloc_get_type_abort(UNCONST(uint8_t *, track->packet), proto_radius_quic_track_t);

	/*
	 *	The stream or the connection has gone away, so the response has nowhere to go.  We say that
	 *	we wrote it, as an error here would close the listener.
	 */
	stream = qt->stream;
	if (!stream) {
		DEBUG2("proto_radius_quic - Discarding response, as the stream has closed");
		return buffer_len;
	}

	fr_assert(written < buffer_len);
	fr_assert(buffer_len >= RADIUS_HEADER_LENGTH);

	if (SSL_write_ex2(stream->ssl, buffer + written, buffer_len - written, SSL_WRITE_FLAG_CONCLUDE, &sent) != 1) {
		fr_tls_log_clear();
		DEBUG2("proto_radius_quic - Failed writing response on stream %" PRIu64 " of connection %s",
		       stream->id, stream->conn->name);
		quic_stream_reset(stream, FR_RADIUS_QUIC_INTERNAL_ERROR);
		return buffer_len;
	}

	thread->stats.total_responses++;

	/*
	 *	A partial write.  The network side will call us again.
	 */
	if ((written + sent) < buffer_len) return written + sent;

	/*
	 *	The stream is concluded.  Freeing it leaves OpenSSL to send the data and the FIN.
	 */
	talloc_free(stream);

	(void) SSL_handle_events(thread->state->listener);
	fr_tls_log_clear();
	quic_timer_reset(thread);

	return buffer_len;
}

/** Discard the request if the master frees the tracking entry without a response
 *
 */
static int _quic_track_free(proto_radius_quic_track_t *qt)
{
	proto_radius_quic_stream_t *stream = qt->stream;

	if (!stream) return 0;

	stream->track = NULL;
	qt->stream = NULL;

	quic_stream_reset(stream, FR_RADIUS_QUIC_REQUEST_DISCARDED);
	return 0;
}

static void *mod_track_create(UNUSED void const *instance, void *thread_instance, UNUSED fr_client_t *client,
			      fr_io_track_t *track, UNUSED uint8_t const *packet, UNUSED size_t packet_len)
{
	proto_radius_quic_thread_t	*thread = talloc_get_type_abort(thread_instance, proto_radius_quic_thread_t);
	proto_radius_quic_stream_t	*stream = thread->current;
	proto_radius_quic_track_t	*qt;

	/*
	 *	There should always be a stream, as the master calls us right after mod_read().  If not,
	 *	refuse the packet.
	 */
	if (!fr_cond_assert(stream != NULL)) return NULL;
	if (!fr_cond_assert(stream->track == NULL)) return NULL;

	MEM(qt = talloc_zero(track, proto_radius_quic_track_t));
	qt->conn_number = stream->conn->number;
	qt->stream_id = stream->id;
	qt->stream = stream;
	talloc_set_destructor(qt, _quic_track_free);

	stream->track = qt;
	thread->current = NULL;

	return qt;
}

/** Every stream carries a different request
 *
 */
static int mod_track_compare(UNUSED void const *instance, UNUSED void *thread_instance, UNUSED fr_client_t *client,
			     void const *one, void const *two)
{
	proto_radius_quic_track_t const *a = one;
	proto_radius_quic_track_t const *b = two;
	int ret;

	ret = CMP(a->conn_number, b->conn_number);
	if (ret != 0) return ret;

	return CMP(a->stream_id, b->stream_id);
}

static int mod_connection_set(UNUSED fr_listen_instance_t *li, UNUSED fr_io_address_t *connection)
{
	return 0;
}

static void mod_network_get(int *ipproto, bool *dynamic_clients, fr_trie_t const **trie, UNUSED void *instance)
{
	*ipproto = IPPROTO_UDP;
	*dynamic_clients = false;
	*trie = NULL;
}

static void mod_event_list_set(fr_listen_instance_t *li, fr_event_list_t *el, void *nr)
{
	proto_radius_quic_thread_t	*thread = talloc_get_type_abort(li->thread_instance, proto_radius_quic_thread_t);

	thread->el = el;
	thread->nr = nr;

	quic_timer_reset(thread);
}

/** Free the SSL objects in order
 *
 */
static int _quic_state_free(proto_radius_quic_state_t *state)
{
	proto_radius_quic_thread_t	*thread = state->thread;
	proto_radius_quic_conn_t	*conn;

	FR_TIMER_DELETE(&thread->ev);

	while ((conn = fr_dlist_head(&thread->conns)) != NULL) talloc_free(conn);

	if (state->listener) SSL_free(state->listener);
	if (state->ctx) SSL_CTX_free(state->ctx);

	thread->state = NULL;

	return 0;
}

/** Open a QUIC listener for RADIUS
 *
 */
static int mod_open(fr_listen_instance_t *li)
{
	proto_radius_quic_t const	*inst = talloc_get_type_abort_const(li->listen->app_io_instance,
									    proto_radius_quic_t);
	proto_radius_quic_thread_t	*thread = talloc_get_type_abort(li->thread_instance, proto_radius_quic_thread_t);
	proto_radius_quic_state_t	*state;
	int				sockfd;
	fr_ipaddr_t			ipaddr = inst->ipaddr;
	uint16_t			port = inst->port;
	BIO				*bio;

	li->fd = sockfd = fr_socket_server_udp(&inst->ipaddr, &port, inst->port_name, true);
	if (sockfd < 0) {
		cf_log_err(li->listen->cs, "Failed opening UDP socket - %s", fr_strerror());
		return -1;
	}

	li->app_io_addr = fr_socket_addr_alloc_inet_src(li, IPPROTO_UDP, 0, &inst->ipaddr, port);

#ifdef SO_RCVBUF
	if (inst->recv_buff_is_set) {
		int opt = inst->recv_buff;

		if (setsockopt(sockfd, SOL_SOCKET, SO_RCVBUF, &opt, sizeof(int)) < 0) {
			cf_log_warn(li->listen->cs, "Failed setting 'recv_buf': %s", fr_syserror(errno));
		}
	}
#endif

#ifdef SO_SNDBUF
	if (inst->send_buff_is_set) {
		int opt = inst->send_buff;

		if (setsockopt(sockfd, SOL_SOCKET, SO_SNDBUF, &opt, sizeof(int)) < 0) {
			cf_log_warn(li->listen->cs, "Failed setting 'send_buf': %s", fr_syserror(errno));
		}
	}
#endif

	if (fr_socket_bind(sockfd, inst->interface, &ipaddr, &port) < 0) {
		close(sockfd);
		cf_log_err(li->listen->cs, "Failed binding to socket - %s", fr_strerror());
		cf_log_err(li->listen->cs, DOC_ROOT_REF(troubleshooting/network/bind));
		return -1;
	}

	(void) fr_nonblock(sockfd);

	thread->sockfd = sockfd;
	thread->inst = inst;
	thread->li = li;
	thread->parent = talloc_parent(li);
	fr_dlist_init(&thread->conns, proto_radius_quic_conn_t, entry);
	fr_dlist_init(&thread->ready, proto_radius_quic_stream_t, state_entry);

	MEM(state = talloc_zero(thread, proto_radius_quic_state_t));
	state->thread = thread;
	thread->state = state;
	talloc_set_destructor(state, _quic_state_free);

	state->ctx = fr_tls_ctx_alloc_quic(inst->tls_conf, false);
	if (!state->ctx) {
		cf_log_err(li->listen->cs, "Failed creating QUIC TLS context");
	error:
		TALLOC_FREE(thread->state);
		close(sockfd);
		li->fd = -1;
		return -1;
	}

	SSL_CTX_set_alpn_select_cb(state->ctx, _quic_alpn_select, NULL);
	SSL_CTX_set_new_pending_conn_cb(state->ctx, _quic_new_pending_conn, thread);

	/*
	 *	The listener validates client addresses with a Retry, which limits amplification and spoofing.
	 */
	state->listener = SSL_new_listener(state->ctx, 0);
	if (!state->listener) {
		fr_tls_log_perror(NULL, "Failed creating QUIC listener");
		goto error;
	}

	bio = BIO_new_dgram(sockfd, BIO_NOCLOSE);
	if (!bio) {
		fr_tls_log_perror(NULL, "Failed creating QUIC BIO");
		goto error;
	}
	SSL_set_bio(state->listener, bio, bio);

	/*
	 *	Limit the connections which are in their handshake, as well as the ones we have accepted.
	 */
	if (SSL_set_generic_value_uint(state->listener, SSL_VALUE_QUIC_MAX_PENDING_CONNS,
				       (inst->max_connections < 256) ? inst->max_connections : 256) != 1) {
		fr_tls_log_perror(NULL, "Failed setting the maximum number of pending QUIC connections");
		goto error;
	}

	if ((SSL_set_blocking_mode(state->listener, 0) != 1) || (SSL_listen(state->listener) != 1)) {
		fr_tls_log_perror(NULL, "Failed starting QUIC listener");
		goto error;
	}

	fr_assert((cf_parent(inst->cs) != NULL) && (cf_parent(cf_parent(inst->cs)) != NULL));	/* listen { ... } */

	thread->name = fr_app_io_socket_name(thread, &proto_radius_quic,
					     NULL, 0,
					     &inst->ipaddr, inst->port,
					     inst->interface);

	return 0;
}

static int mod_close(fr_listen_instance_t *li)
{
	proto_radius_quic_thread_t	*thread = talloc_get_type_abort(li->thread_instance, proto_radius_quic_thread_t);

	TALLOC_FREE(thread->state);

	if (thread->sockfd >= 0) close(thread->sockfd);
	thread->sockfd = -1;
	li->fd = -1;

	return 0;
}

static int mod_fd_set(UNUSED fr_listen_instance_t *li, UNUSED int fd)
{
	/*
	 *	There are no connected sockets.
	 */
	fr_assert(0);
	return -1;
}

static char const *mod_name(fr_listen_instance_t *li)
{
	proto_radius_quic_thread_t	*thread = talloc_get_type_abort(li->thread_instance, proto_radius_quic_thread_t);

	return thread->name;
}
#endif	/* WITH_TLS_QUIC */

static void mod_hexdump_set(fr_listen_instance_t *li, void *data)
{
	proto_radius_quic_t	*inst = talloc_get_type_abort(data, proto_radius_quic_t);

	li->listen->read_hexdump = inst->read_hexdump;
	li->listen->write_hexdump = inst->write_hexdump;
}

static fr_client_t *mod_client_find(fr_listen_instance_t *li, fr_ipaddr_t const *ipaddr, int ipproto)
{
	proto_radius_quic_t const	*inst = talloc_get_type_abort_const(li->listen->app_io_instance,
									    proto_radius_quic_t);
	fr_client_t			*client;

	/*
	 *	Prefer local clients.
	 */
	if (inst->clients) {
		client = client_find(inst->clients, ipaddr, ipproto);
		if (client) return client;
	}

	return client_find(NULL, ipaddr, ipproto);
}

static int mod_instantiate(module_inst_ctx_t const *mctx)
{
	proto_radius_quic_t	*inst = talloc_get_type_abort(mctx->mi->data, proto_radius_quic_t);
	CONF_SECTION		*conf = mctx->mi->conf;
	CONF_ITEM		*ci;
	CONF_SECTION		*server_cs;

	inst->cs = conf;

#ifndef WITH_TLS_QUIC
	cf_log_err(conf, "RADIUS over QUIC requires OpenSSL 4.0 or later, built with QUIC support");
	return -1;
#else
	if (inst->ipaddr.af == AF_UNSPEC) {
		cf_log_err(conf, "No 'ipaddr' was specified in the 'quic' section");
		return -1;
	}

	if (inst->recv_buff_is_set) {
		FR_INTEGER_BOUND_CHECK("recv_buff", inst->recv_buff, >=, 32);
		FR_INTEGER_BOUND_CHECK("recv_buff", inst->recv_buff, <=, INT_MAX);
	}

	if (inst->send_buff_is_set) {
		FR_INTEGER_BOUND_CHECK("send_buff", inst->send_buff, >=, 1500);
		FR_INTEGER_BOUND_CHECK("send_buff", inst->send_buff, <=, (1 << 30));
	}

	FR_INTEGER_BOUND_CHECK("max_packet_size", inst->max_packet_size, >=, 20);
	FR_INTEGER_BOUND_CHECK("max_packet_size", inst->max_packet_size, <=, FR_RADIUS_QUIC_MAX_PACKET_SIZE);

	FR_INTEGER_BOUND_CHECK("max_connections", inst->max_connections, >=, 1);
	FR_INTEGER_BOUND_CHECK("max_connections", inst->max_connections, <=, 65536);

	FR_INTEGER_BOUND_CHECK("max_streams", inst->max_streams, >=, 1);
	FR_INTEGER_BOUND_CHECK("max_streams", inst->max_streams, <=, 65536);

	FR_TIME_DELTA_BOUND_CHECK("handshake_timeout", inst->handshake_timeout, >=, fr_time_delta_from_sec(1));
	FR_TIME_DELTA_BOUND_CHECK("handshake_timeout", inst->handshake_timeout, <=, fr_time_delta_from_sec(60));

	FR_TIME_DELTA_BOUND_CHECK("request_timeout", inst->request_timeout, >=, fr_time_delta_from_sec(1));
	FR_TIME_DELTA_BOUND_CHECK("request_timeout", inst->request_timeout, <=, fr_time_delta_from_sec(60));

	if (!inst->port) {
		struct servent *s;

		if (!inst->port_name) {
			inst->port = FR_RADIUS_QUIC_PORT;
		} else {
			s = getservbyname(inst->port_name, "udp");
			if (!s) {
				cf_log_err(conf, "Unknown value for 'port_name = %s'", inst->port_name);
				return -1;
			}

			inst->port = ntohs(s->s_port);
		}
	}

	ci = cf_section_to_item(mctx->mi->parent->conf); /* listen { ... } */
	fr_assert(ci != NULL);
	ci = cf_parent(ci);
	fr_assert(ci != NULL);

	server_cs = cf_item_to_section(ci);

	/*
	 *	Look up local clients, if they exist.
	 */
	if (cf_section_find_next(server_cs, NULL, "client", CF_IDENT_ANY)) {
		inst->clients = client_list_parse_section(server_cs, IPPROTO_UDP, false);
		if (!inst->clients) {
			cf_log_err(conf, "Failed creating local clients");
			return -1;
		}
	}

	return 0;
#endif
}

/** RADIUS/QUIC always uses RADIUS/1.1 over a secure transport
 */
static proto_radius_transport_t const quic_transport = {
	.radius_1_1		= true,
};

fr_app_io_t proto_radius_quic = {
	.common = {
		.magic			= MODULE_MAGIC_INIT,
		.name			= "radius_quic",
		.config			= quic_listen_config,
		.inst_size		= sizeof(proto_radius_quic_t),
		.thread_inst_size	= sizeof(proto_radius_quic_thread_t),
		.instantiate		= mod_instantiate
	},
	.default_message_size	= 4096,

#ifdef WITH_TLS_QUIC
	/*
	 *	We track "duplicates" so that the master calls mod_track_create(), which links its tracking
	 *	entry to the stream.  There are never any duplicates, as every stream is different.
	 */
	.track_duplicates	= true,

	.open			= mod_open,
	.close			= mod_close,
	.read			= mod_read,
	.write			= mod_write,
	.fd_set			= mod_fd_set,
	.event_list_set		= mod_event_list_set,
	.track_create  		= mod_track_create,
	.track_compare		= mod_track_compare,
	.connection_set		= mod_connection_set,
	.network_get		= mod_network_get,
	.get_name      		= mod_name,
#endif
	.client_find		= mod_client_find,
	.hexdump_set		= mod_hexdump_set,

	.private		= UNCONST(proto_radius_transport_t *, &quic_transport),
};
