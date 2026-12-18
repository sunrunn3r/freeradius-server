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
 * RADIUS/QUIC carries RADIUS/1.1 (RFC 9765) requests on client-initiated bidirectional QUIC streams.  Usually
 * a stream carries one request: the client sends the request then a FIN, and the server sends the response on
 * the same stream, then a FIN.  A client may also send many requests on one stream ("multi-request stream"),
 * and match the responses by Token.  The server sends each response on the stream of its request, as one
 * whole packet, and sends the FIN once the client has sent its FIN, and every request has been answered or
 * discarded.
 *
 * When the server discards the only request on a stream, it resets the stream with REQUEST_DISCARDED.  On a
 * multi-request stream, or before we know how many requests the stream carries, it discards silently.
 *
 * This transport looks like an unconnected UDP socket to the master IO handler.  There is one UDP socket,
 * and OpenSSL demultiplexes the QUIC connections and streams on it.  So:
 *
 * - mod_read() returns one complete request from whichever stream has one, with the address of the
 *   connection which carried it.
 * - mod_track_create() links the master's tracking entry to the request, so that mod_write() can send the
 *   response on the stream which carried the request.  A tracking entry and a request point to each other,
 *   and each one's destructor clears the other's pointer.  So neither can dangle.  A request is a talloc
 *   child of its stream, and the stream frees its requests first.
 * - When the master frees a tracking entry for a request which got no response, the request is discarded.
 *
 * Duplicate detection works across streams and connections.  A client which gives up on a request resets
 * its stream, or loses its connection, and may then send the same request again, with the same Token, on a
 * new stream or connection.  The master finds the earlier copy by its key: the client's IP address and a
 * SHA-256 hash of the packet, so the Code, the Token and the contents.  The address and port of the
 * connection are not part of the key, see track_any_address.  So:
 *
 * - The earlier copy keeps on being processed when its stream goes away, and its response is cached.
 * - mod_track_create() moves the earlier copy's tracking entry to the newest copy.  The master then
 *   either sends the cached response, which mod_write() sends on the newest copy's stream, or waits for
 *   the response, which goes there too.  An earlier copy which is still waiting is discarded, as the
 *   client only resends when it no longer expects a response to it.
 *
 * Clients are authenticated in three steps.  The TLS handshake requires a client certificate which chains
 * to the configured CA.  After the handshake, the source IP address of the connection must match a
 * configured RADIUS client.  Then the certificate must have one of the client's `certificate_identity`
 * values.  A client with no `certificate_identity` is only accepted when the listener has
 * `accept_any_certificate = yes`.  Otherwise the connection is closed with UNKNOWN_CLIENT before any
 * request is read.
 *
 * Every SSL object belongs to one talloc'd structure, whose destructor frees it.  Streams are freed before
 * their connection, and connections before the listener.
 *
 * Memory use is bounded.  Each connection has at most max_streams streams and max_requests requests in
 * progress.  Each stream buffers at most one partial request of max_packet_size.
 *
 * A client which does not read its responses stops acknowledging them, and they stay in OpenSSL's buffers,
 * and then in ours.  So a stream is kept after its FIN, until the client has acknowledged everything on it,
 * and it still counts towards max_streams.  A connection is closed with EXCESSIVE_LOAD when the responses
 * which the client has not acknowledged come to more than max_send_buffer, or when a stream has had
 * responses waiting for send_timeout, without the client acknowledging any of them.
 *
 * @copyright 2026 Alister Winfield (alister@ticklers.org)
 */
#include <netdb.h>
#include <freeradius-devel/util/trie.h>
#include <freeradius-devel/util/dlist.h>
#include <freeradius-devel/util/nbo.h>
#include <freeradius-devel/radius/radius.h>
#include <freeradius-devel/io/application.h>
#include <freeradius-devel/io/listen.h>
#include <freeradius-devel/io/network.h>
#include <freeradius-devel/io/schedule.h>
#include <freeradius-devel/tls/base.h>
#include <freeradius-devel/tls/cert.h>
#include <freeradius-devel/tls/log.h>
#include <freeradius-devel/tls/version.h>
#include <freeradius-devel/radius/quic.h>

#include "proto_radius.h"

extern fr_app_io_t proto_radius_quic;

#ifdef WITH_TLS_QUIC
typedef struct proto_radius_quic_thread_s proto_radius_quic_thread_t;
typedef struct proto_radius_quic_conn_s proto_radius_quic_conn_t;
typedef struct proto_radius_quic_stream_s proto_radius_quic_stream_t;
typedef struct proto_radius_quic_track_s proto_radius_quic_track_t;
typedef struct proto_radius_quic_request_s proto_radius_quic_request_t;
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
	uint32_t			max_streams;		//!< Most streams open at once on one connection.
	uint32_t			max_requests;		//!< Most requests in progress on one connection.

	fr_time_delta_t			handshake_timeout;	//!< Close connections which take longer to
								///< complete the handshake.
	fr_time_delta_t			request_timeout;	//!< Reset streams which take longer to deliver
								///< a complete packet.
	fr_time_delta_t			send_timeout;		//!< Close connections which acknowledge none of
								///< the responses on a stream for this long.

	uint32_t			max_send_buffer;	//!< Close connections which have more than this
								///< of responses which they have not acknowledged.

	uint16_t			port;			//!< Port to listen on.

	bool				recv_buff_is_set;	//!< Whether we were provided with a recv_buff
	bool				send_buff_is_set;	//!< Whether we were provided with a send_buff

	fr_tls_conf_t			*tls_conf;		//!< TLS configuration.

	bool				accept_any_certificate;	//!< Accept a client which has no
									///< certificate_identity, with any certificate
									///< which the CA issued.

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
	{ FR_CONF_OFFSET("max_streams", proto_radius_quic_t, max_streams), .dflt = "256" } ,
	{ FR_CONF_OFFSET("max_requests", proto_radius_quic_t, max_requests), .dflt = "256" } ,

	{ FR_CONF_OFFSET("handshake_timeout", proto_radius_quic_t, handshake_timeout), .dflt = "10.0" } ,
	{ FR_CONF_OFFSET("request_timeout", proto_radius_quic_t, request_timeout), .dflt = "5.0" } ,
	{ FR_CONF_OFFSET("send_timeout", proto_radius_quic_t, send_timeout), .dflt = "10.0" } ,
	{ FR_CONF_OFFSET("max_send_buffer", proto_radius_quic_t, max_send_buffer), .dflt = "1048576" } ,

	{ FR_CONF_OFFSET("accept_any_certificate", proto_radius_quic_t, accept_any_certificate), .dflt = "no" },

	{ FR_CONF_SUBSECTION_ALLOC("tls", CONF_FLAG_REQUIRED, proto_radius_quic_t, tls_conf, fr_tls_server_config),
	  .subcs_type = "fr_tls_conf_t" },

	{ FR_CONF_OFFSET("read_hexdump", proto_radius_quic_t, read_hexdump) },
	{ FR_CONF_OFFSET("write_hexdump", proto_radius_quic_t, write_hexdump) },

	CONF_PARSER_TERMINATOR
};

#ifdef WITH_TLS_QUIC
/** States of the receive side of a stream
 *
 */
typedef enum {
	QUIC_STREAM_READ_HEADER = 0,				//!< Reading the RADIUS header of the next packet.
	QUIC_STREAM_READ_BODY,					//!< Reading the rest of the packet.
	QUIC_STREAM_READ_SKIP,					//!< Skipping a packet which is too large.
	QUIC_STREAM_READ_DONE					//!< The client sent the FIN.
} proto_radius_quic_stream_state_t;

/** States of a request
 *
 */
typedef enum {
	QUIC_REQUEST_READY = 0,					//!< Waiting for mod_read() to return it.
	QUIC_REQUEST_PROCESSING					//!< The master has the request.
} proto_radius_quic_request_state_t;

/** States of a connection
 *
 */
typedef enum {
	QUIC_CONN_HANDSHAKE = 0,				//!< TLS handshake in progress.
	QUIC_CONN_OPEN,						//!< Authenticated, and accepting streams.
	QUIC_CONN_CLOSING					//!< We sent CONNECTION_CLOSE.
} proto_radius_quic_conn_state_t;

/** One complete request, from when we have read it until it is answered or discarded
 *
 */
struct proto_radius_quic_request_s {
	proto_radius_quic_stream_t	*stream;		//!< Which carried the request, and is our parent.
	proto_radius_quic_track_t	*track;			//!< The master's tracking entry, while it has the
								///< request.
	proto_radius_quic_request_state_t state;

	uint8_t				*packet;		//!< The request, until mod_read() returns it.
	size_t				packet_len;		//!< From the Length field.
	fr_time_t			recv_time;		//!< When the request was complete.

	fr_dlist_t			stream_entry;		//!< In stream->requests.
	fr_dlist_t			ready_entry;		//!< In thread->ready, while QUIC_REQUEST_READY.
};

/** One client-initiated bidirectional stream, carrying one or more requests
 *
 */
struct proto_radius_quic_stream_s {
	SSL				*ssl;			//!< The QUIC stream.
	proto_radius_quic_conn_t	*conn;			//!< The connection which carries this stream.

	uint64_t			id;			//!< QUIC stream ID.
	proto_radius_quic_stream_state_t state;

	uint8_t				header[RADIUS_HEADER_LENGTH];	//!< Until we know the length.
	uint8_t				*packet;		//!< The packet being read, once we know the length.
	size_t				packet_len;		//!< From the Length field.
	size_t				received;		//!< How much of the packet we have.

	fr_time_t			created;		//!< When the client opened the stream.
	fr_time_t			packet_start;		//!< When we received the first octet of the packet
								///< being read.

	uint32_t			num_read;		//!< Packets read from this stream.
	uint32_t			num_answered;		//!< Responses sent on this stream.
	fr_radius_quic_error_t		discard_code;		//!< Why the last request was discarded.

	fr_dlist_head_t			requests;		//!< Requests in progress, which we must answer
								///< or discard before we send the FIN.

	uint8_t				*out;			//!< Responses which OpenSSL has not yet taken.
	size_t				out_len;

	uint64_t			written;		//!< Response octets which OpenSSL has taken.
	uint64_t			acked;			//!< How many of those the client has acknowledged.
	fr_time_t			progress;		//!< When the client last acknowledged a response
								///< on this stream, or had nothing to acknowledge.

	bool				reading;		//!< In conn->reading.
	bool				writing;		//!< In conn->writing.
	bool				draining;		//!< We sent the FIN.  The stream is kept until the
								///< client has acknowledged everything on it.

	fr_dlist_t			conn_entry;		//!< In conn->streams.
	fr_dlist_t			read_entry;		//!< In conn->reading.
	fr_dlist_t			write_entry;		//!< In conn->writing.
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

	uint32_t			num_requests;		//!< Requests in progress, on all streams.
	size_t				out_len;		//!< Responses which OpenSSL has not yet taken, on all
								///< streams.

	fr_dlist_head_t			reading;		//!< Streams which the client has not finished.
	fr_dlist_head_t			writing;		//!< Streams which have responses to flush.

	fr_dlist_t			entry;			//!< In thread->conns.
};

/** The key of a tracking entry: the client's address, then a hash of the packet
 *
 * The master compares keys with mod_track_compare(), and with memcmp() to tell a duplicate from a
 * conflicting packet.  So a key is an array of bytes, with no padding and no pointers.
 */
#define QUIC_TRACK_KEY_ADDR_LEN		(1 + 16 + 4)		//!< family, address, IPv6 scope.
#define QUIC_TRACK_KEY_LEN		(QUIC_TRACK_KEY_ADDR_LEN + SHA256_DIGEST_LENGTH)

/** Our state for one of the master's tracking entries
 *
 * It is a talloc child of the master's fr_io_track_t, so the master frees it with the tracking entry.  The
 * master only sees the key, which is our only talloc child.  So talloc_parent(key) finds us.
 */
struct proto_radius_quic_track_s {
	proto_radius_quic_thread_t	*thread;		//!< NULL once the listener has gone.
	uint8_t				*key;			//!< QUIC_TRACK_KEY_LEN bytes, which the master sees.
	proto_radius_quic_request_t	*request;		//!< The newest copy of the request, which gets the
								///< response.  NULL once it is answered or gone.
	fr_rb_node_t			node;			//!< In thread->tracks, while the master has it.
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

	fr_dlist_head_t			ready;			//!< Requests for mod_read() to return.

	proto_radius_quic_request_t	*current;		//!< Returned by the last mod_read(), and not yet
								///< linked by mod_track_create().

	fr_rb_tree_t			*tracks;		//!< Our state for the master's tracking entries, by
								///< key, so that a copy of a request finds the
								///< earlier one.

	bool				pending_send;		//!< We reset, ended or wrote to a stream, or closed
								///< a connection, since OpenSSL last ran.
	bool				timer_now;		//!< The timer is set to run at once.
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

/** How we close connections
 *
 * Without NO_STREAM_FLUSH, OpenSSL holds CONNECTION_CLOSE back until the client has acknowledged all of
 * the data on every stream, and RAPID does not change that.  A client which is not reading its responses
 * never does, so it would only see the connection die at its idle timeout.
 */
#define QUIC_SHUTDOWN_FLAGS	(SSL_SHUTDOWN_FLAG_NO_BLOCK | SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_STREAM_FLUSH)

/** How long a closing connection may take, before we free it
 */
#define QUIC_CLOSING_TIMEOUT	fr_time_delta_from_sec(5)


static void quic_timer_reset(proto_radius_quic_thread_t *thread);
static void quic_timer_now(proto_radius_quic_thread_t *thread);

/** Free a request, and unlink it from everything which points to it
 *
 */
static int _quic_request_free(proto_radius_quic_request_t *request)
{
	proto_radius_quic_stream_t	*stream = request->stream;
	proto_radius_quic_conn_t	*conn = stream->conn;
	proto_radius_quic_thread_t	*thread = conn->thread;

	if (request->track) {
		request->track->request = NULL;
		request->track = NULL;
	}

	if (thread->current == request) thread->current = NULL;

	if (request->state == QUIC_REQUEST_READY) fr_dlist_remove(&thread->ready, request);

	fr_dlist_remove(&stream->requests, request);
	fr_assert(conn->num_requests > 0);
	conn->num_requests--;

	return 0;
}

/** Stop reading a stream
 *
 */
static inline CC_HINT(always_inline) void quic_stream_reading_remove(proto_radius_quic_stream_t *stream)
{
	if (!stream->reading) return;

	fr_dlist_remove(&stream->conn->reading, stream);
	stream->reading = false;
}

/** Stop flushing a stream
 *
 */
static inline CC_HINT(always_inline) void quic_stream_writing_remove(proto_radius_quic_stream_t *stream)
{
	if (!stream->writing) return;

	fr_dlist_remove(&stream->conn->writing, stream);
	stream->writing = false;
}

/** Free a stream, its requests, and unlink it from everything which points to it
 *
 * If the send part of the stream is not finished, SSL_free() resets it.  Callers which want a specific error
 * code reset the stream first.
 */
static int _quic_stream_free(proto_radius_quic_stream_t *stream)
{
	proto_radius_quic_conn_t	*conn = stream->conn;
	proto_radius_quic_request_t	*request;

	/*
	 *	The requests point to the stream and the connection, so they have to go first.
	 */
	while ((request = fr_dlist_head(&stream->requests)) != NULL) talloc_free(request);

	quic_stream_reading_remove(stream);
	quic_stream_writing_remove(stream);

	fr_assert(conn->out_len >= stream->out_len);
	conn->out_len -= stream->out_len;
	stream->out_len = 0;

	fr_dlist_remove(&conn->streams, stream);
	fr_assert(conn->num_streams > 0);
	conn->num_streams--;

	SSL_free(stream->ssl);
	stream->ssl = NULL;
	conn->thread->pending_send = true;	/* a FIN, or a reset */

	return 0;
}

/** Reset the send part of a stream with an error code, and free it
 *
 * This also discards every request in progress on the stream.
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

/** Note that OpenSSL has taken response data for a stream
 *
 * The send timeout runs from when the client last made progress: it acknowledged something, gave us the
 * flow control credit to send more, or had nothing to acknowledge.  So if OpenSSL takes data which it
 * refused before, or everything which we wrote before has been acknowledged, the timeout starts now.
 */
static inline CC_HINT(always_inline) void quic_stream_written(proto_radius_quic_stream_t *stream, size_t sent)
{
	if (!sent) return;

	if ((stream->out_len > 0) || (stream->written == stream->acked)) stream->progress = fr_time();
	stream->written += sent;
	stream->conn->thread->pending_send = true;
}

/** Keep a stream whose FIN we have sent, until the client has acknowledged its responses
 *
 * quic_conn_send_check() frees it then.  Until then, it counts towards max_streams, and towards the
 * responses which the client has not acknowledged.
 */
static void quic_stream_drain(proto_radius_quic_stream_t *stream)
{
	fr_assert(fr_dlist_num_elements(&stream->requests) == 0);
	fr_assert(stream->out_len == 0);

	quic_stream_reading_remove(stream);
	quic_stream_writing_remove(stream);

	stream->draining = true;
	stream->conn->thread->pending_send = true;	/* the FIN */
}

/** Finish a stream once the client has sent its FIN, and every request on it is answered or discarded
 *
 * When the stream carried one request, and we discarded it, we reset the stream so that the client knows at
 * once.  Otherwise we send the FIN.  We cannot reset a stream with a discarded request before we see the
 * client's FIN, as the stream may carry more requests.
 *
 * @return
 *	- 0 the stream is not finished.
 *	- -1 the stream has been freed, or is draining.  Either way, the caller must not use it.
 */
static int quic_stream_finish(proto_radius_quic_stream_t *stream)
{
	if (stream->draining) return -1;
	if (stream->state != QUIC_STREAM_READ_DONE) return 0;
	if ((fr_dlist_num_elements(&stream->requests) > 0) || (stream->out_len > 0)) return 0;

	if ((stream->num_read == 1) && (stream->num_answered == 0)) {
		quic_stream_reset(stream, stream->discard_code);
		return -1;
	}

	/*
	 *	Any error means that the client has gone away, so there is nothing more to do.
	 */
	if (SSL_stream_conclude(stream->ssl, 0) != 1) fr_tls_log_clear();

	quic_stream_drain(stream);
	return -1;
}

/** Discard a request, without a response
 *
 * The caller must not use the stream after this, as it may have been freed.
 */
static void quic_request_discard(proto_radius_quic_request_t *request, fr_radius_quic_error_t code)
{
	proto_radius_quic_stream_t *stream = request->stream;

	stream->discard_code = code;
	talloc_free(request);

	(void) quic_stream_finish(stream);
}

/** Give OpenSSL the responses which it would not take before
 *
 * @return
 *	- 0 the stream is still open.
 *	- -1 the stream has been freed.
 */
static int quic_stream_flush(proto_radius_quic_stream_t *stream)
{
	size_t sent = 0;

	fr_assert(stream->out_len > 0);

	if (SSL_write_ex(stream->ssl, stream->out, stream->out_len, &sent) != 1) {
		if (SSL_get_error(stream->ssl, 0) == SSL_ERROR_WANT_WRITE) {
			fr_tls_log_clear();
			return 0;
		}

		/*
		 *	The client sent STOP_SENDING, or the connection is closing.
		 */
		fr_tls_log_clear();
		DEBUG2("proto_radius_quic - Failed writing responses on stream %" PRIu64 " of connection %s",
		       stream->id, stream->conn->name);
		talloc_free(stream);
		return -1;
	}

	fr_assert(sent <= stream->out_len);
	quic_stream_written(stream, sent);

	fr_assert(stream->conn->out_len >= sent);
	stream->conn->out_len -= sent;

	if (sent < stream->out_len) {
		memmove(stream->out, stream->out + sent, stream->out_len - sent);
		stream->out_len -= sent;
		return 0;
	}

	TALLOC_FREE(stream->out);
	stream->out_len = 0;
	quic_stream_writing_remove(stream);

	return quic_stream_finish(stream);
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
 * The connection and its streams are kept until OpenSSL has sent the CONNECTION_CLOSE, or until
 * QUIC_CLOSING_TIMEOUT.  All of its requests are discarded now, so their responses go nowhere.  The
 * connection itself is not freed here.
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

	conn->state = QUIC_CONN_CLOSING;
	conn->closing = fr_time();
	conn->thread->pending_send = true;

	/*
	 *	This never frees the connection, so that callers can still look at it.  quic_process() frees
	 *	it once the shutdown has finished.  Any error means that there's nothing more which we can do.
	 */
	(void) SSL_shutdown_ex(conn->ssl, QUIC_SHUTDOWN_FLAGS, &args, sizeof(args));
	fr_tls_log_clear();

	/*
	 *	Discard every request, and stop using the streams.  The streams themselves are freed with the
	 *	connection, once OpenSSL has finished the shutdown.  OpenSSL resets a stream which is freed
	 *	before its FIN, and the client would see those resets, with no error code, before the
	 *	CONNECTION_CLOSE.
	 */
	for (stream = fr_dlist_head(&conn->streams); stream != NULL; stream = fr_dlist_next(&conn->streams, stream)) {
		proto_radius_quic_request_t *request;

		while ((request = fr_dlist_head(&stream->requests)) != NULL) talloc_free(request);

		quic_stream_reading_remove(stream);
		quic_stream_writing_remove(stream);
	}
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

/** Check that the client certificate belongs to the client which the address matched
 *
 * The CA alone is not enough when it issues certificates to many clients, as any one of them could then
 * connect from the address of another.  So the certificate must have one of the client's
 * `certificate_identity` values.  A client with none is accepted only when the listener says so with
 * `accept_any_certificate`.
 *
 * @return
 *	- 0 the certificate is accepted.
 *	- -1 the connection has been closed.
 */
static int quic_conn_identity_check(proto_radius_quic_conn_t *conn, fr_client_t const *client)
{
	proto_radius_quic_t const	*inst = conn->thread->inst;
	char const			*matched = NULL;

	if (!client->certificate_identity) {
		if (inst->accept_any_certificate) {
			DEBUG2("proto_radius_quic - Client %s has no 'certificate_identity', and "
			       "'accept_any_certificate = yes', so any certificate from the CA is accepted",
			       client->shortname);
			return 0;
		}

		RATE_LIMIT_GLOBAL(INFO, "proto_radius_quic - Closing connection %s - client %s has no "
				  "'certificate_identity', and 'accept_any_certificate = no'",
				  conn->name, client->shortname);
		quic_conn_close(conn, FR_RADIUS_QUIC_UNKNOWN_CLIENT, "Client certificate is not allowed");
		return -1;
	}

	switch (fr_tls_cert_identity_match_any(&matched, SSL_get0_peer_certificate(conn->ssl),
					       client->certificate_identity)) {
	case 1:
		DEBUG2("proto_radius_quic - Client certificate has identity \"%s\" of client %s",
		       matched, client->shortname);
		return 0;

	case 0:
		RATE_LIMIT_GLOBAL(INFO, "proto_radius_quic - Closing connection %s - the certificate has no "
				  "'certificate_identity' of client %s", conn->name, client->shortname);
		break;

	default:
		RATE_LIMIT_GLOBAL(PERROR, "proto_radius_quic - Closing connection %s - failed checking the "
				  "certificate of client %s", conn->name, client->shortname);
		break;
	}

	quic_conn_close(conn, FR_RADIUS_QUIC_UNKNOWN_CLIENT, "Client certificate is not allowed");
	return -1;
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

	if (quic_conn_identity_check(conn, client) < 0) return -1;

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

	/*
	 *	SSL_accept_connection() runs all of OpenSSL, as the listener can't use the explicit event
	 *	handling mode.  Asking for the length of the queue doesn't.  So we only accept when there's
	 *	something to accept.  quic_process() has just run OpenSSL, which queued any new connections.
	 */
	if (SSL_get_accept_connection_queue_len(thread->state->listener) == 0) return;

	while ((ssl = SSL_accept_connection(thread->state->listener, SSL_ACCEPT_CONNECTION_NO_BLOCK)) != NULL) {
		/*
		 *	The new connection callback refuses connections over the limit.  But we check again.
		 */
		if (thread->num_conns >= inst->max_connections) {
			SSL_SHUTDOWN_EX_ARGS args = { .quic_error_code = FR_RADIUS_QUIC_EXCESSIVE_LOAD };

			(void) SSL_shutdown_ex(ssl, QUIC_SHUTDOWN_FLAGS, &args, sizeof(args));
			SSL_free(ssl);
			continue;
		}

		/*
		 *	All streams are accepted with SSL_accept_stream().  There is no default stream.
		 *
		 *	OpenSSL runs only when we call SSL_handle_events().  Otherwise every SSL_read_ex(),
		 *	SSL_write_ex() and SSL_accept_stream() would run it, too, which costs far more than
		 *	the call itself.  The streams inherit this.
		 */
		if ((SSL_set_blocking_mode(ssl, 0) != 1) ||
		    (SSL_set_event_handling_mode(ssl, SSL_VALUE_EVENT_HANDLING_MODE_EXPLICIT) != 1) ||
		    !(SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER) &
		      SSL_MODE_ENABLE_PARTIAL_WRITE) ||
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
		fr_dlist_init(&conn->reading, proto_radius_quic_stream_t, read_entry);
		fr_dlist_init(&conn->writing, proto_radius_quic_stream_t, write_entry);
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
			.discard_code = FR_RADIUS_QUIC_REQUEST_DISCARDED,
		};
		stream->progress = stream->created;
		fr_dlist_init(&stream->requests, proto_radius_quic_request_t, stream_entry);
		fr_dlist_insert_tail(&conn->streams, stream);
		conn->num_streams++;
		talloc_set_destructor(stream, _quic_stream_free);

		/*
		 *	Too many streams open.  Tell the client that we're busy.
		 */
		if (conn->num_streams > thread->inst->max_streams) {
			RATE_LIMIT_GLOBAL(WARN, "proto_radius_quic - Connection %s has too many streams open "
					  "(max_streams = %u)", conn->name, thread->inst->max_streams);
			thread->stats.total_packets_dropped++;
			quic_stream_reset(stream, FR_RADIUS_QUIC_EXCESSIVE_LOAD);
			continue;
		}

		fr_dlist_insert_tail(&conn->reading, stream);
		stream->reading = true;
	}

	fr_tls_log_clear();
	return 0;
}

/** What to do after an SSL_read_ex() on a stream fails
 *
 * @return
 *	- 0 wait for more data, or the client has finished the stream.
 *	- -1 the stream or the connection has been freed or closed.
 */
static int quic_stream_read_failed(proto_radius_quic_stream_t *stream)
{
	proto_radius_quic_conn_t *conn = stream->conn;

	switch (SSL_get_error(stream->ssl, 0)) {
	case SSL_ERROR_WANT_READ:
		return 0;

	/*
	 *	The client sent the FIN.  It must be between packets.
	 */
	case SSL_ERROR_ZERO_RETURN:
		if ((stream->state != QUIC_STREAM_READ_HEADER) || (stream->received != 0)) {
			quic_conn_protocol_error(conn, "Stream ended before the end of the packet");
			return -1;
		}

		stream->state = QUIC_STREAM_READ_DONE;
		quic_stream_reading_remove(stream);
		return quic_stream_finish(stream);

	default:
		break;
	}

	fr_tls_log_clear();

	/*
	 *	The client reset the stream, or the connection is closing.  Either way, nobody will read any
	 *	responses on this stream.
	 */
	if (SSL_get_stream_read_state(stream->ssl) == SSL_STREAM_STATE_RESET_REMOTE) {
		DEBUG2("proto_radius_quic - Client reset stream %" PRIu64 " on connection %s",
		       stream->id, conn->name);
	}

	talloc_free(stream);
	return -1;
}

/** Queue the packet which a stream has just read, for mod_read() to return
 *
 */
static void quic_request_alloc(proto_radius_quic_stream_t *stream, fr_time_t now)
{
	proto_radius_quic_conn_t	*conn = stream->conn;
	proto_radius_quic_thread_t	*thread = conn->thread;
	proto_radius_quic_request_t	*request;

	if (stream->num_read < UINT32_MAX) stream->num_read++;

	/*
	 *	A client can send many requests on one stream, so we limit the requests per connection
	 *	separately from the streams.
	 */
	if (conn->num_requests >= thread->inst->max_requests) {
		RATE_LIMIT_GLOBAL(WARN, "proto_radius_quic - Connection %s has too many requests in progress "
				  "(max_requests = %u)", conn->name, thread->inst->max_requests);
		thread->stats.total_packets_dropped++;
		stream->discard_code = FR_RADIUS_QUIC_EXCESSIVE_LOAD;
		TALLOC_FREE(stream->packet);
		return;
	}

	MEM(request = talloc_zero(stream, proto_radius_quic_request_t));
	*request = (proto_radius_quic_request_t) {
		.stream = stream,
		.state = QUIC_REQUEST_READY,
		.packet = talloc_steal(request, stream->packet),
		.packet_len = stream->packet_len,
		.recv_time = now,
	};
	stream->packet = NULL;

	fr_dlist_insert_tail(&stream->requests, request);
	fr_dlist_insert_tail(&thread->ready, request);
	conn->num_requests++;
	talloc_set_destructor(request, _quic_request_free);
}

/** Read as many packets as we can from a stream
 *
 * Each packet is the RADIUS header, and the rest of the packet as given by the Length field.  The next packet
 * starts at the next octet.  The client may send the FIN between packets.  A FIN in the middle of a packet,
 * or a Length field of less than 20, is a protocol error, which closes the connection.
 *
 * @return
 *	- 0 the stream is still open.
 *	- -1 the stream or the connection has been freed or closed.
 */
static int quic_stream_read(proto_radius_quic_stream_t *stream, fr_time_t now)
{
	proto_radius_quic_thread_t	*thread = stream->conn->thread;
	proto_radius_quic_t const	*inst = thread->inst;
	size_t				got, want;
	uint8_t				skip[256];

	while (true) switch (stream->state) {
	case QUIC_STREAM_READ_HEADER:
		if (SSL_read_ex(stream->ssl, stream->header + stream->received,
				sizeof(stream->header) - stream->received, &got) != 1) {
			return quic_stream_read_failed(stream);
		}

		if (stream->received == 0) stream->packet_start = now;

		stream->received += got;
		if (stream->received < sizeof(stream->header)) continue;

		stream->packet_len = fr_nbo_to_uint16(stream->header + 2);
		if (stream->packet_len < RADIUS_HEADER_LENGTH) {
			quic_conn_protocol_error(stream->conn, "Packet Length field is less than 20");
			return -1;
		}

		/*
		 *	It's a valid packet length, but we were told not to accept packets this large.  We read
		 *	and discard it, as the stream may carry more packets.
		 */
		if (stream->packet_len > inst->max_packet_size) {
			RATE_LIMIT_GLOBAL(INFO, "proto_radius_quic - Discarding packet of length %zu "
					  "on connection %s, which is larger than max_packet_size (%u)",
					  stream->packet_len, stream->conn->name, inst->max_packet_size);
			thread->stats.total_packets_dropped++;
			stream->state = QUIC_STREAM_READ_SKIP;
			continue;
		}

		MEM(stream->packet = talloc_array(stream, uint8_t, stream->packet_len));
		memcpy(stream->packet, stream->header, sizeof(stream->header));

		stream->state = QUIC_STREAM_READ_BODY;
		continue;

	case QUIC_STREAM_READ_BODY:
		if (stream->received < stream->packet_len) {
			if (SSL_read_ex(stream->ssl, stream->packet + stream->received,
					stream->packet_len - stream->received, &got) != 1) {
				return quic_stream_read_failed(stream);
			}

			stream->received += got;
			if (stream->received < stream->packet_len) continue;
		}

		quic_request_alloc(stream, now);

		stream->received = 0;
		stream->state = QUIC_STREAM_READ_HEADER;
		continue;

	case QUIC_STREAM_READ_SKIP:
		if (stream->received < stream->packet_len) {
			want = stream->packet_len - stream->received;
			if (want > sizeof(skip)) want = sizeof(skip);

			if (SSL_read_ex(stream->ssl, skip, want, &got) != 1) return quic_stream_read_failed(stream);

			stream->received += got;
			if (stream->received < stream->packet_len) continue;
		}

		if (stream->num_read < UINT32_MAX) stream->num_read++;
		stream->discard_code = FR_RADIUS_QUIC_REQUEST_DISCARDED;

		stream->received = 0;
		stream->state = QUIC_STREAM_READ_HEADER;
		continue;

	case QUIC_STREAM_READ_DONE:
		fr_assert(0);
		return 0;
	}
}

/** Check how many responses the client has not acknowledged, and for how long
 *
 * A client which does not read its responses does not give us flow control credit.  OpenSSL then cannot
 * send them, and keeps them, and so do we once OpenSSL will take no more.  QUIC acknowledges data when it
 * arrives, so data which the client has not acknowledged is data which we could not send, or which is
 * still on its way.  This counts it on every stream, including the ones whose FIN we have sent, and:
 *
 * - frees a finished stream once the client has acknowledged everything on it, or reset it.
 * - closes the connection when a stream has had responses waiting for send_timeout, and the client has
 *   acknowledged none of them in that time.
 * - closes the connection when the responses waiting come to more than max_send_buffer.
 *
 * @return
 *	- 0 on success.
 *	- -1 the connection has been closed.
 */
static int quic_conn_send_check(proto_radius_quic_conn_t *conn, fr_time_t now)
{
	proto_radius_quic_t const	*inst = conn->thread->inst;
	proto_radius_quic_stream_t	*stream, *next;
	uint64_t			waiting = conn->out_len;

	for (stream = fr_dlist_head(&conn->streams); stream != NULL; stream = next) {
		uint64_t used = 0;

		next = fr_dlist_next(&conn->streams, stream);

		/*
		 *	The client reset or stopped the stream, so nothing more on it will be sent.
		 */
		switch (SSL_get_stream_write_state(stream->ssl)) {
		case SSL_STREAM_STATE_OK:
		case SSL_STREAM_STATE_FINISHED:
			if (SSL_get_stream_write_buf_used(stream->ssl, &used) != 1) {
				fr_tls_log_clear();
				used = 0;
			}
			break;

		default:
			fr_tls_log_clear();
			used = 0;
			break;
		}

		/*
		 *	OpenSSL keeps what it has taken until the client acknowledges it.
		 */
		if ((used <= stream->written) && ((stream->written - used) > stream->acked)) {
			stream->acked = stream->written - used;
			stream->progress = now;
		}

		/*
		 *	Nothing is waiting to be sent, or acknowledged.  The client may have acknowledged
		 *	everything which OpenSSL took, and still not let us send the rest, so what we hold
		 *	counts, too.
		 */
		if ((used == 0) && (stream->out_len == 0)) {
			if (stream->draining) {
				talloc_free(stream);
				continue;
			}

			stream->progress = now;
			continue;
		}

		waiting += used;	/* conn->out_len has the rest */

		if (fr_time_gt(now, fr_time_add(stream->progress, inst->send_timeout))) {
			RATE_LIMIT_GLOBAL(WARN, "proto_radius_quic - Closing connection %s - client is not reading "
					  "responses (send_timeout = %pVs)", conn->name,
					  fr_box_time_delta(inst->send_timeout));
			conn->thread->stats.total_packets_dropped++;
			quic_conn_close(conn, FR_RADIUS_QUIC_EXCESSIVE_LOAD, "Client is not reading responses");
			return -1;
		}
	}

	if (waiting > inst->max_send_buffer) {
		RATE_LIMIT_GLOBAL(WARN, "proto_radius_quic - Closing connection %s - client is not reading "
				  "responses (max_send_buffer = %u)", conn->name, inst->max_send_buffer);
		conn->thread->stats.total_packets_dropped++;
		quic_conn_close(conn, FR_RADIUS_QUIC_EXCESSIVE_LOAD, "Client is not reading responses");
		return -1;
	}

	return 0;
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
	thread->pending_send = false;

	quic_conns_accept(thread);

	now = fr_time();

	for (conn = fr_dlist_head(&thread->conns); conn != NULL; conn = next_conn) {
		next_conn = fr_dlist_next(&thread->conns, conn);

		switch (conn->state) {
		case QUIC_CONN_CLOSING:
			if ((SSL_shutdown_ex(conn->ssl, QUIC_SHUTDOWN_FLAGS, NULL, 0) == 1) ||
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

		/*
		 *	Give OpenSSL any responses which it would not take before.  A stream may only free
		 *	itself.
		 */
		for (stream = fr_dlist_head(&conn->writing); stream != NULL; stream = next_stream) {
			next_stream = fr_dlist_next(&conn->writing, stream);

			(void) quic_stream_flush(stream);
		}

		/*
		 *	Free the streams which the client has finished with, and close the connection if the
		 *	client is not reading its responses.
		 */
		if (quic_conn_send_check(conn, now) < 0) continue;

		if (quic_streams_accept(conn) < 0) continue;

		/*
		 *	The client is not reading responses as fast as we send them.  So we don't read more
		 *	requests from it until it does.  Flow control then stops the client from sending.  The
		 *	partial request timeouts wait, too, as it's our choice not to read.
		 */
		if (conn->out_len > 0) continue;

		/*
		 *	Read requests from the streams which are still reading.  A stream may only free itself,
		 *	or close the connection.  Closing the connection empties conn->reading, so we stop.
		 */
		for (stream = fr_dlist_head(&conn->reading); stream != NULL; stream = next_stream) {
			next_stream = fr_dlist_next(&conn->reading, stream);

			/*
			 *	A client which sends a packet slowly, or never finishes it, holds one of the
			 *	max_streams slots, and memory.  So we time out partial packets.  A stream which
			 *	has carried requests may then sit idle, as the client may reuse it.  But a
			 *	stream which has never carried anything is timed out.
			 */
			if (((stream->received > 0) &&
			     fr_time_gt(now, fr_time_add(stream->packet_start, inst->request_timeout))) ||
			    ((stream->received == 0) && (stream->num_read == 0) &&
			     fr_time_gt(now, fr_time_add(stream->created, inst->request_timeout)))) {
				RATE_LIMIT_GLOBAL(INFO, "proto_radius_quic - Request on stream %" PRIu64
						  " of connection %s was not complete after request_timeout",
						  stream->id, conn->name);
				thread->stats.total_packets_dropped++;
				quic_stream_reset(stream, FR_RADIUS_QUIC_REQUEST_DISCARDED);
				continue;
			}

			(void) quic_stream_read(stream, now);
			if (conn->state == QUIC_CONN_CLOSING) break;
		}
	}

	/*
	 *	Send any resets, FINs, data and closes from above now, instead of at the next timer.  When
	 *	there are none, there's no need to run OpenSSL again.
	 */
	if (thread->pending_send) {
		(void) SSL_handle_events(thread->state->listener);
		thread->pending_send = false;
	}
	fr_tls_log_clear();
}

/** Run OpenSSL when it asks, and tell the network side if there are requests to read
 *
 */
static void _quic_timer_fire(UNUSED fr_timer_list_t *tl, UNUSED fr_time_t now, void *uctx)
{
	proto_radius_quic_thread_t *thread = talloc_get_type_abort(uctx, proto_radius_quic_thread_t);

	thread->timer_now = false;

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

	/*
	 *	The timer will run at once, to send what we have written.  Don't put it off.
	 */
	if (thread->timer_now) return;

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

/** Run quic_process() on the next pass through the event loop
 *
 */
static void quic_timer_now(proto_radius_quic_thread_t *thread)
{
	if (!thread->el || !thread->state) return;

	/*
	 *	Many responses are written in one pass of the event loop.  Setting the timer once is enough.
	 */
	if (thread->timer_now) return;

	if (fr_timer_in(thread, thread->el->tl, &thread->ev, fr_time_delta_wrap(0), false, _quic_timer_fire, thread) < 0) {
		ERROR("proto_radius_quic - Failed adding timer");
		return;
	}
	thread->timer_now = true;
}

/** Free a stream which mod_read() returned, but which the master did not take
 *
 * The master drops packets for many reasons, e.g. the packet type is not allowed.  It then does not call
 * mod_track_create(), and nobody would ever answer the stream.  So we discard it.
 */
static inline CC_HINT(always_inline) void quic_current_sweep(proto_radius_quic_thread_t *thread)
{
	proto_radius_quic_request_t *request = thread->current;

	if (!request) return;

	thread->current = NULL;
	if (request->track) return;

	quic_request_discard(request, FR_RADIUS_QUIC_REQUEST_DISCARDED);
}

static ssize_t mod_read(fr_listen_instance_t *li, void **packet_ctx, fr_time_t *recv_time_p, uint8_t *buffer,
			size_t buffer_len, size_t *leftover, UNUSED bool *msg_used)
{
	proto_radius_quic_t const	*inst = talloc_get_type_abort_const(li->listen->app_io_instance,
									    proto_radius_quic_t);
	proto_radius_quic_thread_t	*thread = talloc_get_type_abort(li->thread_instance, proto_radius_quic_thread_t);
	fr_io_address_t			*address, **address_p;
	proto_radius_quic_request_t	*request;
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

	while ((request = fr_dlist_head(&thread->ready)) != NULL) {
		stream = request->stream;
		conn = stream->conn;
		packet_len = request->packet_len;

		fr_dlist_remove(&thread->ready, request);
		request->state = QUIC_REQUEST_PROCESSING;

		/*
		 *	The network side gives us a buffer of max_packet_size.  But check anyway.
		 */
		if (packet_len > buffer_len) {
			thread->stats.total_packets_dropped++;
			quic_request_discard(request, FR_RADIUS_QUIC_REQUEST_DISCARDED);
			continue;
		}

		/*
		 *	An unknown code is discarded.  The connection stays up.
		 */
		code = request->packet[0];
		if ((code == 0) || (code >= FR_RADIUS_CODE_MAX)) {
			proto_radius_log(li, FR_RADIUS_FAIL_UNKNOWN_PACKET_CODE, &conn->socket,
					 "Received packet code %u", code);
			thread->stats.total_unknown_types++;
			quic_request_discard(request, FR_RADIUS_QUIC_REQUEST_DISCARDED);
			continue;
		}

		/*
		 *	A malformed packet closes the connection, as with RADIUS/TLS.
		 */
		if (!fr_radius_ok(request->packet, &packet_len, inst->max_attributes, false, true, &reason)) {
			proto_radius_log(li, reason, &conn->socket, "Received invalid packet");
			quic_conn_protocol_error(conn, "Malformed RADIUS packet");
			continue;
		}

		memcpy(buffer, request->packet, packet_len);
		TALLOC_FREE(request->packet);

		address->socket = conn->socket;
		*recv_time_p = request->recv_time;

		thread->current = request;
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
	proto_radius_quic_request_t	*request;
	proto_radius_quic_stream_t	*stream;
	uint8_t const			*data = buffer + written;
	size_t				data_len = buffer_len - written;
	size_t				sent = 0;

	if (!track->packet) return buffer_len;

	qt = talloc_get_type_abort(talloc_parent(track->packet), proto_radius_quic_track_t);

	/*
	 *	The request, the stream or the connection has gone away, so the response has nowhere to go.  We
	 *	say that we wrote it, as an error here would close the listener.
	 */
	request = qt->request;
	if (!request) {
		DEBUG2("proto_radius_quic - Discarding response, as the stream has closed");
		return buffer_len;
	}

	fr_assert(written < buffer_len);
	fr_assert(buffer_len >= RADIUS_HEADER_LENGTH);

	/*
	 *	The request is answered.  The stream stays open until all of its requests are answered or
	 *	discarded.
	 */
	stream = request->stream;
	talloc_free(request);
	if (stream->num_answered < UINT32_MAX) stream->num_answered++;
	thread->stats.total_responses++;

	/*
	 *	Responses on a stream must not be interleaved.  So if OpenSSL would not take all of an earlier
	 *	response, this one goes after it.  The master always gets a complete write, so that it never
	 *	gives us part of a packet, and then a different packet.
	 */
	if (stream->out_len == 0) {
		/*
		 *	When this is the last response, the FIN goes with it, in the same packet.  OpenSSL only
		 *	sends the FIN if it takes all of the data.
		 */
		bool last = (stream->state == QUIC_STREAM_READ_DONE) && (fr_dlist_num_elements(&stream->requests) == 0);

		if (SSL_write_ex2(stream->ssl, data, data_len, last ? SSL_WRITE_FLAG_CONCLUDE : 0, &sent) != 1) {
			if (SSL_get_error(stream->ssl, 0) != SSL_ERROR_WANT_WRITE) {
				fr_tls_log_clear();
				DEBUG2("proto_radius_quic - Failed writing response on stream %" PRIu64
				       " of connection %s", stream->id, stream->conn->name);
				quic_stream_reset(stream, FR_RADIUS_QUIC_INTERNAL_ERROR);
				return buffer_len;
			}
			fr_tls_log_clear();
			sent = 0;
		}
		fr_assert(sent <= data_len);
		quic_stream_written(stream, sent);

		/*
		 *	The stream is finished.  OpenSSL sends the data and the FIN, and we keep the stream
		 *	until the client has acknowledged them.
		 */
		if (last && (sent == data_len)) {
			quic_stream_drain(stream);
			quic_timer_now(thread);
			return buffer_len;
		}
	}

	if (sent < data_len) {
		size_t left = data_len - sent;

		if ((stream->conn->out_len + left) > thread->inst->max_send_buffer) {
			RATE_LIMIT_GLOBAL(WARN, "proto_radius_quic - Closing connection %s - client is not reading "
					  "responses (max_send_buffer = %u)", stream->conn->name,
					  thread->inst->max_send_buffer);
			quic_conn_close(stream->conn, FR_RADIUS_QUIC_EXCESSIVE_LOAD, "Client is not reading responses");
			return buffer_len;
		}

		MEM(stream->out = talloc_realloc(stream, stream->out, uint8_t, stream->out_len + left));
		memcpy(stream->out + stream->out_len, data + sent, left);
		stream->out_len += left;
		stream->conn->out_len += left;

		if (!stream->writing) {
			fr_dlist_insert_tail(&stream->conn->writing, stream);
			stream->writing = true;
		}
	}

	/*
	 *	Send the FIN if this was the last response.
	 */
	(void) quic_stream_finish(stream);

	/*
	 *	Send from the timer, on the next pass through the event loop.  The responses which the master
	 *	writes before then go out together, in fewer datagrams, and with one run of OpenSSL.
	 */
	quic_timer_now(thread);

	return buffer_len;
}

/** Discard the request if the master frees the tracking entry without a response
 *
 */
static int _quic_track_free(proto_radius_quic_track_t *qt)
{
	proto_radius_quic_request_t *request = qt->request;

	if (qt->thread && fr_rb_node_inline_in_tree(&qt->node)) (void) fr_rb_remove(NULL, qt->thread->tracks, qt);

	if (!request) return 0;

	request->track = NULL;
	qt->request = NULL;

	quic_request_discard(request, FR_RADIUS_QUIC_REQUEST_DISCARDED);
	return 0;
}

static fr_cmp_ret_t quic_track_cmp(void const *one, void const *two)
{
	proto_radius_quic_track_t const *a = one;
	proto_radius_quic_track_t const *b = two;
	int ret;

	ret = memcmp(a->key, b->key, QUIC_TRACK_KEY_LEN);
	return CMP(ret, 0);
}

/** Make the key of a request: the client's address, then a SHA-256 hash of the packet
 *
 * The packet has the Code, the Token, and the contents.  A client may send different requests with the
 * same Token, e.g. on different connections, so the Token alone does not identify a request.
 */
static int quic_track_key(uint8_t key[static QUIC_TRACK_KEY_LEN], fr_ipaddr_t const *ipaddr,
			  uint8_t const *packet, size_t packet_len)
{
	unsigned int	digest_len = SHA256_DIGEST_LENGTH;

	memset(key, 0, QUIC_TRACK_KEY_ADDR_LEN);
	key[0] = (uint8_t) ipaddr->af;

	switch (ipaddr->af) {
	case AF_INET:
		memcpy(key + 1, &ipaddr->addr.v4, sizeof(ipaddr->addr.v4));
		break;

	case AF_INET6:
		memcpy(key + 1, &ipaddr->addr.v6, sizeof(ipaddr->addr.v6));
		fr_nbo_from_uint32(key + 1 + 16, ipaddr->scope_id);
		break;

	default:
		return -1;
	}

	if ((EVP_Digest(packet, packet_len, key + QUIC_TRACK_KEY_ADDR_LEN, &digest_len, EVP_sha256(), NULL) != 1) ||
	    (digest_len != SHA256_DIGEST_LENGTH)) {
		fr_tls_log_clear();
		return -1;
	}

	return 0;
}

static void *mod_track_create(UNUSED void const *instance, void *thread_instance, UNUSED fr_client_t *client,
			      fr_io_track_t *track, uint8_t const *packet, size_t packet_len)
{
	proto_radius_quic_thread_t	*thread = talloc_get_type_abort(thread_instance, proto_radius_quic_thread_t);
	proto_radius_quic_request_t	*request = thread->current;
	proto_radius_quic_track_t	*qt, *old;

	/*
	 *	There should always be a request, as the master calls us right after mod_read().  If not,
	 *	refuse the packet.
	 */
	if (!fr_cond_assert(request != NULL)) return NULL;
	if (!fr_cond_assert(request->track == NULL)) return NULL;
	if (!fr_cond_assert(packet_len >= RADIUS_HEADER_LENGTH)) return NULL;

	MEM(qt = talloc_zero(track, proto_radius_quic_track_t));
	MEM(qt->key = talloc_array(qt, uint8_t, QUIC_TRACK_KEY_LEN));
	qt->thread = thread;
	talloc_set_destructor(qt, _quic_track_free);

	if (quic_track_key(qt->key, &request->stream->conn->socket.inet.src_ipaddr, packet, packet_len) < 0) {
		ERROR("proto_radius_quic - Failed hashing request");
		talloc_free(qt);
		return NULL;
	}

	thread->current = NULL;

	switch (fr_rb_find_or_insert((void **) &old, thread->tracks, qt)) {
	case 0:
		qt->request = request;
		request->track = qt;
		return qt->key;

	case 1:
		break;

	default:
		ERROR("proto_radius_quic - Failed tracking request");
		talloc_free(qt);
		return NULL;
	}

	/*
	 *	The client sent this request before.  The master will find the earlier tracking entry, and free
	 *	ours.  The response to the earlier copy, cached or not yet sent, goes to this copy.
	 */
	{
		proto_radius_quic_request_t *earlier = old->request;

		DEBUG2("proto_radius_quic - Request on stream %" PRIu64 " of connection %s is a copy of an "
		       "earlier one", request->stream->id, request->stream->conn->name);

		if (earlier) {
			earlier->track = NULL;
			old->request = NULL;
			quic_request_discard(earlier, FR_RADIUS_QUIC_REQUEST_DISCARDED);
		}

		old->request = request;
		request->track = old;
	}

	return qt->key;
}

/** Two requests are copies if their keys are the same
 *
 */
static int mod_track_compare(UNUSED void const *instance, UNUSED void *thread_instance, UNUSED fr_client_t *client,
			     void const *one, void const *two)
{
	return memcmp(one, two, QUIC_TRACK_KEY_LEN);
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
	thread->timer_now = false;

	while ((conn = fr_dlist_head(&thread->conns)) != NULL) talloc_free(conn);

	/*
	 *	The master may free its tracking entries after we have gone.
	 */
	if (thread->tracks) {
		proto_radius_quic_track_t *qt;

		while ((qt = fr_rb_first(thread->tracks)) != NULL) {
			(void) fr_rb_remove(NULL, thread->tracks, qt);
			qt->thread = NULL;
		}
		TALLOC_FREE(thread->tracks);
	}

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
	fr_dlist_init(&thread->ready, proto_radius_quic_request_t, ready_entry);

	MEM(state = talloc_zero(thread, proto_radius_quic_state_t));
	state->thread = thread;
	thread->state = state;
	talloc_set_destructor(state, _quic_state_free);

	MEM(thread->tracks = fr_rb_inline_talloc_alloc(state, proto_radius_quic_track_t, node, quic_track_cmp, NULL));

	state->ctx = fr_tls_ctx_alloc_quic(inst->tls_conf, false, false);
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
	{
		char const *version = fr_openssl_quic_stream_leak(OpenSSL_version_num());

		if (version) {
			cf_log_warn(conf, "%s keeps every finished QUIC stream until its connection closes, so "
				    "memory use grows with each request.  Use OpenSSL 4.0.4, 4.1.1 or later", version);
		}
	}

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

	FR_INTEGER_BOUND_CHECK("max_requests", inst->max_requests, >=, 1);
	FR_INTEGER_BOUND_CHECK("max_requests", inst->max_requests, <=, 65536);

	FR_TIME_DELTA_BOUND_CHECK("handshake_timeout", inst->handshake_timeout, >=, fr_time_delta_from_sec(1));
	FR_TIME_DELTA_BOUND_CHECK("handshake_timeout", inst->handshake_timeout, <=, fr_time_delta_from_sec(60));

	FR_TIME_DELTA_BOUND_CHECK("request_timeout", inst->request_timeout, >=, fr_time_delta_from_sec(1));
	FR_TIME_DELTA_BOUND_CHECK("request_timeout", inst->request_timeout, <=, fr_time_delta_from_sec(60));

	FR_TIME_DELTA_BOUND_CHECK("send_timeout", inst->send_timeout, >=, fr_time_delta_from_sec(1));
	FR_TIME_DELTA_BOUND_CHECK("send_timeout", inst->send_timeout, <=, fr_time_delta_from_sec(120));

	FR_INTEGER_BOUND_CHECK("max_send_buffer", inst->max_send_buffer, >=, 1024);
	FR_INTEGER_BOUND_CHECK("max_send_buffer", inst->max_send_buffer, <=, (64 << 20));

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
	 *	entry to the request.  There are never any exact duplicates, as every request is different.
	 */
	.track_duplicates	= true,
	.track_any_address	= true,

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
