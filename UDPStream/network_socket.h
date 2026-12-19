#pragma once

// net::io_loop: the sockets of one network thread, on IOCP (Windows) or epoll (Linux), behind one interface. It owns UDP
// sockets, TCP listeners and TCP connections, and reports what happens on them to an io_handler, on the thread calling
// RunOnce. It never interprets packets beyond the TCP framing: what to do with them is the server's or client's business.
//
// UDP: every datagram received comes in a message_pool buffer, which the handler may keep (std::move) without a copy.
// SendTo is a plain sendto, callable from any thread; a datagram that does not fit the socket buffer is dropped, as the
// network would.
//
// TCP: the stream carries the same packets as UDP, one after the other: a packet is its header followed by PayloadSize
// bytes, and is never larger than MaxDatagramSize. A connection sending anything else (wrong magic, packet too large) is
// closed. Send is callable from any thread: the packet is copied into the connection's send queue and written as soon as
// the socket takes it. When more than SendQueueSoftLimit bytes wait (not counting a write already handed to the system),
// the oldest packets holding only AUDIO and VIDEO, as their packet_contents tells, are dropped if not started yet, with
// the other packets of their first message (the receiver's packet numbers only have to grow, so a gap is fine); other
// packets are never dropped, and a queue passing SendQueueHardLimit closes the connection.
//
// Lifetimes: sockets and listeners live as long as the loop. A connection is shared: the handler and the loop hold it,
// and after OnDisconnected the loop releases its reference; Send and Close on a closed connection do nothing.

#include <cstdint>
#include <memory>
#include <span>
#include <string>

#include "network_endpoint.h"
#include "network_message.h"

namespace net {

struct io_config {
	// Windows: UDP receives kept posted per socket, so datagrams arriving together do not wait for a repost.
	uint32_t UdpReceivesPosted = 32;
	// Kernel buffer sizes of UDP sockets, 0 to keep the system's.
	uint32_t UdpSocketBufferSize = 4 << 20;
	uint32_t SendQueueSoftLimit = 256 << 10;
	uint32_t SendQueueHardLimit = 8 << 20;
	// A connection closed with flush gets this long to send its queue and see the peer close, then is reset.
	uint32_t LingerMs = 1000;

	constexpr bool IsValid() const noexcept {
		return UdpReceivesPosted > 0 && SendQueueSoftLimit > 0 && SendQueueHardLimit > SendQueueSoftLimit && LingerMs > 0;
	}
};

enum class disconnect_reason : uint8_t {
	CLOSED_BY_PEER,   // the peer closed its side
	CLOSED_LOCALLY,   // Close was called
	RESET,            // a socket error, or a reset by the peer
	MALFORMED,        // the peer sent bytes that are not packets of this protocol
	QUEUE_FULL,       // the send queue passed SendQueueHardLimit: the peer does not read fast enough
	CONNECT_FAILED,   // io_loop::Connect could not reach the peer
	LOOP_DESTROYED,   // not reported: the loop was destroyed while the connection was open
};

class udp_socket {
public:
	// False when the datagram could not be sent now (socket buffer full, unreachable address, socket closed).
	bool SendTo(const endpoint& to, std::span<const uint8_t> datagram) noexcept;
	// The address bound, with the port chosen by the system when 0 was asked.
	const endpoint& Local() const noexcept;

protected:
	udp_socket() = default;
	~udp_socket() = default;
};

class tcp_listener {
public:
	const endpoint& Local() const noexcept;

protected:
	tcp_listener() = default;
	~tcp_listener() = default;
};

struct connection_stats {
	uint64_t PacketsSent = 0;
	uint64_t PacketsReceived = 0;
	// AUDIO and VIDEO packets dropped from the send queue.
	uint64_t PacketsDropped = 0;
	// Bytes not written yet, the write in progress included.
	uint64_t QueuedBytes = 0;
};

class tcp_connection {
public:
	// Queues one packet (header + payload) and starts writing it; isFlushed false leaves it for the next Send or Flush, so
	// packets sent together leave in one write. contents: what the sealed packet holds, which only its sender knows, so a
	// queue falling behind can drop it as stale. False when the connection is closed or the packet is not a valid one; true
	// also when the packet was dropped as stale.
	bool Send(std::span<const uint8_t> packet, packet_contents contents = {}, bool isFlushed = true) noexcept;
	// Starts writing what Send left queued.
	void Flush() noexcept;
	// flush: what is queued is sent first, then the connection closes once the peer closes too, or after LingerMs.
	// Otherwise it is reset now. OnDisconnected(CLOSED_LOCALLY) follows on the loop thread, unless it was already closed.
	void Close(bool flush) noexcept;
	bool IsOpen() const noexcept;

	const endpoint& Remote() const noexcept;
	connection_stats Stats() const noexcept;

	// Free for the owner, read and written on the loop thread: the server keeps the session's ClientId there.
	uint64_t Tag = 0;

protected:
	tcp_connection() = default;
	~tcp_connection() = default;
};

// What an io_loop reports, on the thread calling RunOnce. The handler may call any function of the loop, its sockets and
// its connections from these callbacks, but must not destroy the loop.
class io_handler {
public:
	// datagram.Data() is the whole datagram: read it in place, or std::move it to keep it.
	virtual void OnDatagram(udp_socket& socket, const endpoint& from, message& datagram) = 0;
	// A connection accepted by a listener (listener set) or made by Connect (listener null).
	virtual void OnConnected(const std::shared_ptr<tcp_connection>& connection, tcp_listener* listener) = 0;
	// One packet of the stream: header + PayloadSize bytes, at most MaxDatagramSize; ReadHeader still has to check it.
	virtual void OnPacket(tcp_connection& connection, message& packet) = 0;
	// Last call for this connection.
	virtual void OnDisconnected(tcp_connection& connection, disconnect_reason reason) = 0;

protected:
	~io_handler() = default;
};

namespace detail {
	struct io_loop_state;
}

class io_loop {
public:
	io_loop(io_handler& handler, message_pool& pool, const io_config& config = {});
	// Closes everything without calling the handler.
	~io_loop();

	io_loop(const io_loop&) = delete;
	io_loop& operator=(const io_loop&) = delete;

	// False when the system refused the loop itself (IOCP or epoll): nothing else works then.
	bool IsValid() const noexcept;

	// An IPv6 address of all zeros ("::") also receives IPv4. Null on failure: see LastError.
	udp_socket* OpenUdp(const endpoint& local);
	tcp_listener* Listen(const endpoint& local);
	// OnConnected or OnDisconnected(CONNECT_FAILED) follows. Packets may be sent right away: they wait in the queue.
	// Null when the socket could not even be created.
	std::shared_ptr<tcp_connection> Connect(const endpoint& remote);

	// Waits up to maxWaitMs for events and reports them. Returns the number of events.
	uint32_t RunOnce(uint32_t maxWaitMs);
	// From any thread: the RunOnce waiting, or the next one, returns at once.
	void Wake() noexcept;

	// The system's error code of the last call that failed.
	int LastError() const noexcept;

private:
	std::unique_ptr<detail::io_loop_state> m_State;
};

// The first address of host, a name or a numeric address, within family (NONE: any), with port. Blocks while the system
// asks DNS. Invalid on failure, with the system's error code in error (0 when the name has no address of that family);
// an empty host fails.
endpoint Resolve(const std::string& host, uint16_t port, ip_family family, int& error);

} // namespace net
