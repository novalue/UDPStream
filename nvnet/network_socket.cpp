#include "network_socket.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <vector>

#include "network_protocol.h"
#include "Tools/type_mutex.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <mstcpip.h>
#include <windows.h>
#pragma comment(lib, "ws2_32.lib")
#ifndef UDP_SEND_MSG_SIZE
#define UDP_SEND_MSG_SIZE 2
#endif
#else
#include <cerrno>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#endif

namespace net {
namespace detail {

#ifdef _WIN32
using native_socket = SOCKET;
using socket_length = int;
static constexpr native_socket InvalidSocket = INVALID_SOCKET;
static void CloseSocket(native_socket socket) noexcept { closesocket(socket); }
#else
using native_socket = int;
using socket_length = socklen_t;
static constexpr native_socket InvalidSocket = -1;
static void CloseSocket(native_socket socket) noexcept { close(socket); }
#endif

// Packets written per system call.
static constexpr uint32_t MaxGather = 64;
// Room for several packets: one read takes what arrived together.
static constexpr uint32_t ReadBufferSize = 16 << 10;
static_assert(ReadBufferSize >= 2 * MaxDatagramSize);

static uint64_t SteadyUs() noexcept {
	return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
		std::chrono::steady_clock::now().time_since_epoch()).count());
}

static int SocketFamily(const endpoint& address) noexcept {
	return address.Family == ip_family::IPV6 ? AF_INET6 : AF_INET;
}

// An IPv4 address on an IPv6 socket is written as ::ffff:a.b.c.d. 0 when the address does not fit the family.
static socket_length ToSockaddr(const endpoint& address, int socketFamily, sockaddr_storage& storage) noexcept {
	std::memset(&storage, 0, sizeof(storage));
	if (socketFamily == AF_INET) {
		if (address.Family != ip_family::IPV4) return 0;
		auto& ipv4 = reinterpret_cast<sockaddr_in&>(storage);
		ipv4.sin_family = AF_INET;
		ipv4.sin_port = htons(address.Port);
		std::memcpy(&ipv4.sin_addr, address.Address.data(), 4);
		return sizeof(sockaddr_in);
	}

	auto& ipv6 = reinterpret_cast<sockaddr_in6&>(storage);
	ipv6.sin6_family = AF_INET6;
	ipv6.sin6_port = htons(address.Port);
	auto* bytes = reinterpret_cast<uint8_t*>(&ipv6.sin6_addr);
	if (address.Family == ip_family::IPV4) {
		bytes[10] = 0xFF;
		bytes[11] = 0xFF;
		std::memcpy(bytes + 12, address.Address.data(), 4);
	}
	else if (address.Family == ip_family::IPV6) {
		std::memcpy(bytes, address.Address.data(), 16);
	}
	else {
		return 0;
	}
	return sizeof(sockaddr_in6);
}

// ::ffff:a.b.c.d comes back as the IPv4 address, so a client has one endpoint whichever socket it reached.
static endpoint FromSockaddr(const sockaddr* address) noexcept {
	endpoint result;
	if (address->sa_family == AF_INET) {
		const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(address);
		std::memcpy(result.Address.data(), &ipv4->sin_addr, 4);
		result.Port = ntohs(ipv4->sin_port);
		result.Family = ip_family::IPV4;
	}
	else if (address->sa_family == AF_INET6) {
		const auto* ipv6 = reinterpret_cast<const sockaddr_in6*>(address);
		const auto* bytes = reinterpret_cast<const uint8_t*>(&ipv6->sin6_addr);
		static constexpr uint8_t MappedPrefix[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
		if (std::memcmp(bytes, MappedPrefix, sizeof(MappedPrefix)) == 0) {
			std::memcpy(result.Address.data(), bytes + 12, 4);
			result.Family = ip_family::IPV4;
		}
		else {
			std::memcpy(result.Address.data(), bytes, 16);
			result.Family = ip_family::IPV6;
		}
		result.Port = ntohs(ipv6->sin6_port);
	}
	return result;
}

static endpoint LocalAddressOf(native_socket socket) noexcept {
	sockaddr_storage storage{};
	socket_length length = sizeof(storage);
	if (getsockname(socket, reinterpret_cast<sockaddr*>(&storage), &length) != 0) return {};
	return FromSockaddr(reinterpret_cast<const sockaddr*>(&storage));
}

static void SetOption(native_socket socket, int level, int name, int value) noexcept {
	setsockopt(socket, level, name, reinterpret_cast<const char*>(&value), sizeof(value));
}

// The resets of an abortive close: no TIME_WAIT, the peer gets RST.
static void SetResetOnClose(native_socket socket) noexcept {
	linger value{};
	value.l_onoff = 1;
	value.l_linger = 0;
	setsockopt(socket, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&value), sizeof(value));
}

static void ReadField(const uint8_t* packet, size_t offset, void* value, size_t size) noexcept {
	std::memcpy(value, packet + offset, size);
}

// ------------------------------------------------------------------------------------------------------------------
// The packets a connection has to write, in a ring of fixed slots that never move: a write in flight keeps pointing at
// them while the ring grows. Used under the connection's lock.

struct send_slot {
	uint16_t Size = 0;
	data_type Type = data_type::UNKNOWN;
	bool IsDropped = false;
	uint32_t Sequence = 0;
	uint8_t Bytes[MaxDatagramSize];
};

struct send_chunk {
	const uint8_t* Data;
	uint32_t Size;
};

class send_queue {
public:
	// Bytes still to write.
	uint64_t QueuedBytes() const noexcept { return m_QueuedBytes; }
	bool IsEmpty() const noexcept { return m_QueuedBytes == 0; }

	// False when the hard limit would be passed. dropped counts the packets dropped as stale, this one included.
	bool Push(std::span<const uint8_t> packet, packet_contents contents, uint32_t softLimit, uint32_t hardLimit, uint64_t& dropped) {
		const data_type type = contents.Type;
		const uint32_t sequence = contents.Sequence;

		// The rest of a message already partly dropped is useless to the receiver.
		if (IsDroppable(type) && m_DroppedSequence[static_cast<uint8_t>(type)] == sequence) {
			++dropped;
			return true;
		}
		if (m_QueuedBytes + packet.size() > hardLimit) return false;

		if (m_Count == m_Slots.size()) Grow();
		std::unique_ptr<send_slot>& slot = m_Slots[(m_Head + m_Count) & (m_Slots.size() - 1)];
		if (!slot) slot = std::make_unique<send_slot>();
		slot->Size = static_cast<uint16_t>(packet.size());
		slot->Type = type;
		slot->IsDropped = false;
		slot->Sequence = sequence;
		std::memcpy(slot->Bytes, packet.data(), packet.size());
		++m_Count;
		m_QueuedBytes += packet.size();

		if (m_QueuedBytes - m_InFlightBytes > softLimit) DropStale(softLimit, dropped);
		return true;
	}

	// The bytes to write next, from the head. covered: the slots they span, which must not be dropped until Consume.
	uint32_t Gather(send_chunk* chunks, uint32_t maxChunks, uint32_t& covered, uint64_t& bytes) const noexcept {
		uint32_t count = 0;
		covered = 0;
		bytes = 0;
		for (uint32_t index = 0; index < m_Count && count < maxChunks; ++index) {
			const send_slot& slot = At(index);
			covered = index + 1;
			if (slot.IsDropped) continue;
			const uint32_t offset = index == 0 ? m_HeadOffset : 0;
			chunks[count++] = { slot.Bytes + offset, slot.Size - offset };
			bytes += slot.Size - offset;
		}
		return count;
	}

	// The write in flight (Windows): its slots are not dropped, and its bytes, already given to the system, do not count
	// against the soft limit.
	void SetInFlight(uint32_t slots, uint64_t bytes) noexcept {
		m_InFlightSlots = slots;
		m_InFlightBytes = bytes;
	}

	// The first `bytes` were written. Returns the packets completed.
	uint64_t Consume(uint64_t bytes) noexcept {
		uint64_t completed = 0;
		while (m_Count > 0) {
			send_slot& slot = At(0);
			if (slot.IsDropped) {
				Pop();
				continue;
			}
			if (bytes == 0) break;
			const uint32_t remaining = slot.Size - m_HeadOffset;
			if (bytes >= remaining) {
				bytes -= remaining;
				m_QueuedBytes -= remaining;
				Pop();
				++completed;
			}
			else {
				m_HeadOffset += static_cast<uint32_t>(bytes);
				m_QueuedBytes -= bytes;
				bytes = 0;
			}
		}
		return completed;
	}

private:
	static bool IsDroppable(data_type type) noexcept { return type == data_type::AUDIO || type == data_type::VIDEO; }

	send_slot& At(uint32_t index) const noexcept { return *m_Slots[(m_Head + index) & (m_Slots.size() - 1)]; }

	void Pop() noexcept {
		m_Head = (m_Head + 1) & static_cast<uint32_t>(m_Slots.size() - 1);
		--m_Count;
		m_HeadOffset = 0;
		if (m_InFlightSlots > 0) --m_InFlightSlots;
	}

	void Grow() {
		std::vector<std::unique_ptr<send_slot>> slots(m_Slots.empty() ? 16 : m_Slots.size() * 2);
		for (size_t index = 0; index < m_Slots.size(); ++index) slots[index] = std::move(m_Slots[(m_Head + index) & (m_Slots.size() - 1)]);
		m_Slots = std::move(slots);
		m_Head = 0;
	}

	// Drops the oldest packets of AUDIO and VIDEO not started yet, each with the queued packets starting with the same
	// message, until the queue is back under the limit.
	void DropStale(uint32_t softLimit, uint64_t& dropped) noexcept {
		const uint32_t started = (std::max)(m_InFlightSlots, m_HeadOffset > 0 ? 1u : 0u);
		for (uint32_t index = started; index < m_Count && m_QueuedBytes - m_InFlightBytes > softLimit; ++index) {
			const send_slot& oldest = At(index);
			if (oldest.IsDropped || !IsDroppable(oldest.Type)) continue;

			const data_type type = oldest.Type;
			const uint32_t sequence = oldest.Sequence;
			m_DroppedSequence[static_cast<uint8_t>(type)] = sequence;
			for (uint32_t other = index; other < m_Count; ++other) {
				send_slot& slot = At(other);
				if (slot.IsDropped || slot.Type != type || slot.Sequence != sequence) continue;
				slot.IsDropped = true;
				m_QueuedBytes -= slot.Size;
				++dropped;
			}
		}
	}

	// Power-of-two size; slots are allocated on first use and kept.
	std::vector<std::unique_ptr<send_slot>> m_Slots;
	uint32_t m_Head = 0;
	uint32_t m_Count = 0;
	// Bytes of the head slot already written.
	uint32_t m_HeadOffset = 0;
	uint32_t m_InFlightSlots = 0;
	uint64_t m_InFlightBytes = 0;
	uint64_t m_QueuedBytes = 0;
	// Per channel, the last message dropped (sequences start at 1).
	uint32_t m_DroppedSequence[static_cast<uint8_t>(data_type::COUNT)] = {};
};

// ------------------------------------------------------------------------------------------------------------------

struct io_loop_state;

#ifdef _WIN32
enum class operation_kind : uint8_t { UDP_NOTIFY, TCP_RECEIVE, TCP_SEND, TCP_CONNECT, ACCEPT };

struct io_operation {
	OVERLAPPED Overlapped{};
	operation_kind Kind;

	explicit io_operation(operation_kind kind) noexcept : Kind(kind) {}
	void Reset() noexcept { std::memset(&Overlapped, 0, sizeof(Overlapped)); }
};

struct udp_impl;
struct listener_impl;
struct connection_impl;

// A UDP socket's receive completions are waiting: RIONotify posts it on the port.
struct udp_notify : io_operation {
	udp_impl* Socket;

	explicit udp_notify(udp_impl* socket) noexcept : io_operation(operation_kind::UDP_NOTIFY), Socket(socket) {}
};

// Memory registered with RIO for the socket's life: the system reads and writes it without locking it per call.
struct registered_area {
	const RIO_EXTENSION_FUNCTION_TABLE* Rio = nullptr;
	uint8_t* Bytes = nullptr;
	size_t Size = 0;
	RIO_BUFFERID Id = RIO_INVALID_BUFFERID;

	registered_area() = default;
	registered_area(const registered_area&) = delete;
	registered_area& operator=(const registered_area&) = delete;
	~registered_area() {
		if (Id != RIO_INVALID_BUFFERID) Rio->RIODeregisterBuffer(Id);
		if (Bytes) VirtualFree(Bytes, 0, MEM_RELEASE);
	}

	bool Allocate(const RIO_EXTENSION_FUNCTION_TABLE& rio, size_t size) noexcept {
		Rio = &rio;
		Bytes = static_cast<uint8_t*>(VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
		if (!Bytes) return false;
		Size = size;
		Id = rio.RIORegisterBuffer(reinterpret_cast<PCHAR>(Bytes), static_cast<DWORD>(size));
		return Id != RIO_INVALID_BUFFERID;
	}
	RIO_BUF Slice(uint64_t offset, uint32_t size) const noexcept { return { Id, static_cast<ULONG>(offset), size }; }
};

// The bytes of one UDP send call in the send ring, released once its last request completed.
struct send_record {
	uint64_t End;
	uint32_t Remaining;
};

// A run handed over to the thread holding the send lock; its bytes follow the previous run's.
struct pending_run {
	endpoint To;
	uint32_t SegmentSize;
	uint32_t Size;
};

struct accept_operation : io_operation {
	static constexpr DWORD AddressLength = sizeof(sockaddr_storage) + 16;

	listener_impl* Listener;
	SOCKET Accepted = INVALID_SOCKET;
	uint8_t Addresses[2 * AddressLength] = {};
	bool IsPosted = false;

	explicit accept_operation(listener_impl* listener) noexcept : io_operation(operation_kind::ACCEPT), Listener(listener) {}
};

struct connection_operation : io_operation {
	connection_impl* Connection;
	DWORD Flags = 0;

	connection_operation(operation_kind kind, connection_impl* connection) noexcept : io_operation(kind), Connection(connection) {}
};
#else
enum class source_kind : uint8_t { WAKE, UDP, LISTENER, CONNECTION };

// What an epoll event points at.
struct io_source {
	source_kind Kind;
	void* Owner;
};

// One datagram of a recvmmsg, or a run of them coalesced by the system.
struct receive_slot {
	sockaddr_storage From;
	iovec Vector;
	alignas(cmsghdr) char Control[CMSG_SPACE(sizeof(int))];
};
#endif

// Several datagrams of one size to one address, the last maybe shorter.
struct datagram_run {
	const endpoint* To;
	std::span<const uint8_t> Bytes;
	uint32_t SegmentSize;
};

// The bytes of a run the system segments in one send.
static constexpr uint32_t SegmentedChunk(uint32_t segmentSize) noexcept {
	return (std::min)(udp_socket::MaxSegments, udp_socket::MaxSegmentedSize / segmentSize) * segmentSize;
}

#ifdef _WIN32
// Sends in flight per UDP socket: datagrams, or runs the system segments.
static constexpr uint32_t MaxSendsPosted = 4096;
// The smallest send ring: a whole segmented run fits.
static constexpr uint32_t MinSendRingSize = 256 << 10;
// Sends handed over to the thread posting: beyond, senders wait for it instead.
static constexpr uint32_t MaxPendingBytes = 1 << 20;
// Batches the thread posting takes from the others before it leaves the rest to the loop.
static constexpr uint32_t MaxDrainRounds = 4;
// Each receive slot and each send starts with its address.
static constexpr uint32_t AddressStride = 32;
static_assert(sizeof(SOCKADDR_INET) <= AddressStride);
#else
// recvmmsg slots: datagrams, or with UDP_GRO runs of up to 64 KiB.
static constexpr uint32_t DatagramSlots = 64;
static constexpr uint32_t CoalescedSlots = 8;
static constexpr uint32_t CoalescedSlotSize = 64 << 10;
#endif

struct udp_impl final : udp_socket {
	io_loop_state* Loop;
	native_socket Socket;
	int Family;
	endpoint LocalAddress;
	// The buffer the next datagram is copied to, kept when the handler did not take the last one.
	message Spare;
#ifdef _WIN32
	// Registered I/O. Receives: ReceiveSlots slots of MaxDatagramSize after their addresses, kept posted by the loop; a
	// datagram arriving when none is posted is lost. Sends, from any thread under SendLock (the request queue takes one
	// thread at a time): copied into a ring of bytes after their address, released in order once completed. A thread
	// finding SendLock taken hands its datagrams over instead of waiting, and the holder posts them in the same commit.
	const RIO_EXTENSION_FUNCTION_TABLE* Rio = nullptr;
	RIO_RQ Queue = RIO_INVALID_RQ;
	RIO_CQ ReceiveCompletions = RIO_INVALID_CQ;
	RIO_CQ SendCompletions = RIO_INVALID_CQ;
	registered_area ReceiveArea;
	uint32_t ReceiveSlots = 0;
	// Slots to post again: completed, or refused by the system.
	std::vector<uint32_t> Unposted;
	udp_notify Notify{ this };
	bool IsNotifying = false;

	nv::mutex SendLock;
	registered_area SendArea;
	std::unique_ptr<send_record[]> SendRecords;
	uint64_t SendWritten = 0;
	uint64_t SendReleased = 0;
	uint64_t RecordsStarted = 0;
	uint64_t RecordsReleased = 0;
	uint32_t SendsOutstanding = 0;
	// The size the system cuts every send into (USO, set on the socket), 0 when it cannot.
	uint32_t SegmentSize = 0;
	bool IsUncommitted = false;
	// Sends handed over by threads finding SendLock taken: its holder posts them before it leaves.
	nv::mutex PendingLock;
	std::atomic<bool> HasPending{ false };
	std::vector<pending_run> PendingRuns, DrainingRuns;
	std::vector<uint8_t> PendingBytes, DrainingBytes;
#else
	io_source Source{ source_kind::UDP, this };
	// Cleared once the system refused to segment: runs leave one datagram at a time from then on.
	std::atomic<bool> IsSegmenting{ true };
	// UDP_GRO: a run sent with GSO arrives whole in one slot.
	bool IsCoalescing = false;
	uint32_t ReceiveSlotSize = 0;
	std::vector<uint8_t> ReceiveArea;
	std::vector<receive_slot> Slots;
	std::vector<mmsghdr> Headers;
#endif

	udp_impl(io_loop_state* loop, native_socket socket, int family) noexcept : Loop(loop), Socket(socket), Family(family) {}
	~udp_impl() {
		if (Socket != InvalidSocket) CloseSocket(Socket);
#ifdef _WIN32
		// The request queue went with the socket.
		if (ReceiveCompletions != RIO_INVALID_CQ) Rio->RIOCloseCompletionQueue(ReceiveCompletions);
		if (SendCompletions != RIO_INVALID_CQ) Rio->RIOCloseCompletionQueue(SendCompletions);
#endif
	}

	// False when any datagram was not sent: too large, an address of another family, no room, or the socket closed.
	bool SendRuns(std::span<const datagram_run> runs) noexcept;
#ifdef _WIN32
	uint64_t AddressOffset(uint32_t slot) const noexcept { return uint64_t{ slot } * AddressStride; }
	uint64_t SlotOffset(uint32_t slot) const noexcept { return uint64_t{ ReceiveSlots } * AddressStride + uint64_t{ slot } * MaxDatagramSize; }
	void ReapSendsLocked() noexcept;
	bool AllocateLocked(uint32_t size, uint64_t& offset) noexcept;
	bool PostRunLocked(const endpoint& to, std::span<const uint8_t> bytes, uint32_t segmentSize) noexcept;
	void CommitLocked() noexcept;
	// Posts what other threads handed over, before anything sent after it.
	void PostPendingLocked() noexcept;
	// Posts what was handed over meanwhile, then releases SendLock.
	void UnlockSending() noexcept;
#endif
};

struct listener_impl final : tcp_listener {
	io_loop_state* Loop;
	native_socket Socket;
	int Family;
	endpoint LocalAddress;
#ifdef _WIN32
	LPFN_ACCEPTEX AcceptEx = nullptr;
	LPFN_GETACCEPTEXSOCKADDRS GetAcceptExSockaddrs = nullptr;
	std::vector<std::unique_ptr<accept_operation>> Accepts;
#else
	io_source Source{ source_kind::LISTENER, this };
#endif

	listener_impl(io_loop_state* loop, native_socket socket, int family) noexcept : Loop(loop), Socket(socket), Family(family) {}
	~listener_impl() { if (Socket != InvalidSocket) CloseSocket(Socket); }
};

struct connection_impl final : tcp_connection, std::enable_shared_from_this<connection_impl> {
	// Guards everything below up to the read state, used by the threads sending.
	mutable nv::mutex Lock;
	// Null once the loop is destroyed.
	io_loop_state* Loop;
	native_socket Socket;
	const endpoint RemoteAddress;
	endpoint LocalAddress;
	const uint32_t SoftLimit;
	const uint32_t HardLimit;
	send_queue Queue;
	bool IsConnected = false;
	// No more sends: Fail ran, or the loop is gone. The socket is closed.
	bool IsFailed = false;
	bool IsCloseRequested = false;
	bool IsShutdownSent = false;
	// Set by threads that want the loop to end the connection; IsFailureRequested tells it is set.
	bool IsFailureRequested = false;
	disconnect_reason RequestedReason = disconnect_reason::CLOSED_LOCALLY;
	uint64_t CloseDeadlineUs = 0;
	uint64_t PacketsSent = 0;
	uint64_t PacketsDropped = 0;
	// WatchDrain's mark, NoDrainMark when none; IsDrainPending: reached, OnDrained not made yet.
	uint64_t DrainMark = NoDrainMark;
	bool IsDrainPending = false;
#ifdef _WIN32
	bool IsSending = false;
	connection_operation ReceiveOperation{ operation_kind::TCP_RECEIVE, this };
	connection_operation SendOperation{ operation_kind::TCP_SEND, this };
	connection_operation ConnectOperation{ operation_kind::TCP_CONNECT, this };
	// Operations posted and not completed: the loop keeps the connection alive until 0.
	std::atomic<uint32_t> Pending{ 0 };
#else
	bool IsWriteBlocked = false;
	io_source Source{ source_kind::CONNECTION, this };
#endif

	// Loop thread only.
	bool IsReported = false;
	bool IsReceivePaused = false;
#ifdef _WIN32
	bool IsReceivePosted = false;
	// The peer closed while paused.
	bool IsEndPending = false;
#endif
	size_t Index = 0;
	std::atomic<uint64_t> PacketsReceived{ 0 };
	std::unique_ptr<uint8_t[]> ReadBuffer = std::make_unique<uint8_t[]>(ReadBufferSize);
	uint32_t ReadUsed = 0;

	connection_impl(io_loop_state* loop, native_socket socket, const endpoint& remote, const io_config& config) noexcept
		: Loop(loop), Socket(socket), RemoteAddress(remote), SoftLimit(config.SendQueueSoftLimit), HardLimit(config.SendQueueHardLimit) {}
	~connection_impl() { if (Socket != InvalidSocket) CloseSocket(Socket); }

	bool SendPacket(std::span<const uint8_t> packet, packet_contents contents, bool isFlushed) noexcept;
	void Flush() noexcept;
	void RequestClose(bool flush) noexcept;
	// Any thread, under Lock: asks the loop thread to end the connection.
	void RequestFailureLocked(disconnect_reason reason) noexcept;
	// Under Lock: starts writing what is queued, or ends the stream once a flushing close emptied it.
	void WriteLocked() noexcept;
	// Under Lock, after the queue shrank: asks the loop for OnDrained once the mark is reached.
	void NoteDrainLocked() noexcept;

	static constexpr uint64_t NoDrainMark = UINT64_MAX;
};

struct io_loop_state {
	io_handler& Handler;
	message_pool& Pool;
	const io_config Config;
	int Error = 0;
	bool IsValid = false;

	std::vector<std::unique_ptr<udp_impl>> UdpSockets;
	// Closed by CloseUdp: freed at the end of a RunOnce, once nothing the system reports can point at them (Windows: the
	// notification asked for has come).
	std::vector<std::unique_ptr<udp_impl>> ClosedUdp;
	std::vector<std::unique_ptr<listener_impl>> Listeners;
	// The loop's references; a connection leaves at the end of the RunOnce that failed it (Windows: once its operations
	// completed).
	std::vector<std::shared_ptr<connection_impl>> Connections;
	std::vector<std::shared_ptr<connection_impl>> Released;
	// Resumed by PauseReceive: served at the next RunOnce, so the handler is not called from within itself.
	std::vector<std::shared_ptr<connection_impl>> Resumed;

	// Connections the loop must look at: closing with a deadline, or failed by another thread. Locked after a
	// connection's lock, never before.
	nv::mutex AttentionLock;
	std::vector<std::shared_ptr<connection_impl>> Attention;
	std::atomic<bool> IsWakePending{ false };

#ifdef _WIN32
	HANDLE Port = nullptr;
	LPFN_CONNECTEX ConnectEx = nullptr;
	// Loaded with the first UDP socket.
	RIO_EXTENSION_FUNCTION_TABLE Rio{};
	std::atomic<int64_t> PendingOperations{ 0 };
	// A receive, notification or accept could not be posted (no socket, system refusal): retried at the next RunOnce.
	bool IsStarving = false;
	bool IsWinsockStarted = false;
#else
	int Epoll = -1;
	int WakeEvent = -1;
	io_source WakeSource{ source_kind::WAKE, nullptr };
#endif

	io_loop_state(io_handler& handler, message_pool& pool, const io_config& config) noexcept : Handler(handler), Pool(pool), Config(config) {}

	void Wake() noexcept;
	void NeedAttention(std::shared_ptr<connection_impl> connection) {
		std::scoped_lock lock(AttentionLock);
		Attention.push_back(std::move(connection));
	}

	connection_impl& AddConnection(std::shared_ptr<connection_impl> connection) {
		connection->Index = Connections.size();
		Connections.push_back(std::move(connection));
		return *Connections.back();
	}

	// Loop thread: the connection is over. Reports it once and closes its socket.
	void Fail(connection_impl& connection, disconnect_reason reason, bool reset) {
		if (connection.IsReported) return;
		connection.IsReported = true;
		{
			std::scoped_lock lock(connection.Lock);
			connection.IsFailed = true;
			if (connection.Socket != InvalidSocket) {
#ifndef _WIN32
				epoll_ctl(Epoll, EPOLL_CTL_DEL, connection.Socket, nullptr);
#endif
				if (reset) SetResetOnClose(connection.Socket);
				// Windows: cancels the operations still posted, which complete later as aborted.
				CloseSocket(connection.Socket);
				connection.Socket = InvalidSocket;
			}
		}
		Handler.OnDisconnected(connection, reason);
		Released.push_back(Connections[connection.Index]);
	}

	// Splits the bytes read into packets. False when the connection failed meanwhile.
	bool DeliverPackets(connection_impl& connection) {
		uint8_t* const buffer = connection.ReadBuffer.get();
		uint32_t offset = 0;
		while (!connection.IsReceivePaused && connection.ReadUsed - offset >= HeaderSize) {
			const uint8_t* const packet = buffer + offset;
			uint16_t magic;
			uint16_t payloadSize;
			ReadField(packet, offsetof(packet_header, Magic), &magic, sizeof(magic));
			ReadField(packet, offsetof(packet_header, PayloadSize), &payloadSize, sizeof(payloadSize));
			const uint32_t size = HeaderSize + payloadSize;
			if (magic != ProtocolMagic || size > MaxDatagramSize) {
				Fail(connection, disconnect_reason::MALFORMED, true);
				return false;
			}
			if (connection.ReadUsed - offset < size) break;

			// Without a buffer the packet is lost, as over UDP: the session copes with a gap or closes.
			message received = Pool.Acquire(size);
			if (received) {
				std::memcpy(received.Data().data(), packet, size);
				connection.PacketsReceived.fetch_add(1, std::memory_order_relaxed);
				Handler.OnPacket(connection, received);
				if (connection.IsReported) return false;
			}
			offset += size;
		}
		if (offset > 0) {
			std::memmove(buffer, buffer + offset, connection.ReadUsed - offset);
			connection.ReadUsed -= offset;
		}
		return true;
	}

	// Copies a datagram out of the receive area into a pool buffer, kept for the next one when the handler leaves it.
	void DeliverDatagram(udp_impl& socket, const endpoint& from, const uint8_t* data, uint32_t size) {
		if (size > MaxDatagramSize) return;
		if (!socket.Spare) socket.Spare = Pool.Acquire(MaxDatagramSize);
		// Without a buffer the datagram is lost, as a full network would lose it.
		if (!socket.Spare) return;
		std::memcpy(socket.Spare.Buffer().data(), data, size);
		socket.Spare.SetData(0, size);
		Handler.OnDatagram(socket, from, socket.Spare);
	}

	// Closing deadlines, failures asked by other threads, and drains reached.
	void ServeAttention() {
		std::vector<std::shared_ptr<connection_impl>> waiting;
		{
			std::scoped_lock lock(AttentionLock);
			waiting.swap(Attention);
		}
		const uint64_t nowUs = SteadyUs();
		for (std::shared_ptr<connection_impl>& connection : waiting) {
			if (connection->IsReported) continue;
			bool isFailureRequested;
			bool isCloseRequested;
			bool isDrained;
			disconnect_reason reason;
			uint64_t deadlineUs;
			{
				std::scoped_lock lock(connection->Lock);
				isFailureRequested = connection->IsFailureRequested;
				isCloseRequested = connection->IsCloseRequested;
				isDrained = std::exchange(connection->IsDrainPending, false);
				reason = connection->RequestedReason;
				deadlineUs = connection->CloseDeadlineUs;
			}
			if (isFailureRequested) {
				Fail(*connection, reason, true);
				continue;
			}
			if (isDrained) Handler.OnDrained(*connection);
			if (!isCloseRequested || connection->IsReported) continue;
			if (nowUs >= deadlineUs) Fail(*connection, disconnect_reason::CLOSED_LOCALLY, true);
			else NeedAttention(std::move(connection));
		}
	}

	void CloseUdp(udp_impl* socket) {
		const auto found = std::find_if(UdpSockets.begin(), UdpSockets.end(), [&](const std::unique_ptr<udp_impl>& open) { return open.get() == socket; });
		if (found == UdpSockets.end()) return;
		{
#ifdef _WIN32
			// Against a thread sending; the receives posted end with the socket.
			std::scoped_lock lock(socket->SendLock);
#else
			epoll_ctl(Epoll, EPOLL_CTL_DEL, socket->Socket, nullptr);
#endif
			CloseSocket(std::exchange(socket->Socket, InvalidSocket));
		}
		ClosedUdp.push_back(std::move(*found));
		*found = std::move(UdpSockets.back());
		UdpSockets.pop_back();
	}

	void ReleaseUdp() {
#ifdef _WIN32
		std::erase_if(ClosedUdp, [](const std::unique_ptr<udp_impl>& closed) { return !closed->IsNotifying; });
#else
		ClosedUdp.clear();
#endif
	}

	void ReleaseConnections() {
		for (size_t index = 0; index < Released.size();) {
			connection_impl& connection = *Released[index];
#ifdef _WIN32
			if (connection.Pending.load(std::memory_order_acquire) != 0) {
				++index;
				continue;
			}
#endif
			const size_t last = Connections.size() - 1;
			if (connection.Index != last) {
				Connections[connection.Index] = std::move(Connections[last]);
				Connections[connection.Index]->Index = connection.Index;
			}
			Connections.pop_back();
			Released[index] = std::move(Released.back());
			Released.pop_back();
		}
	}

	// The peer ended its stream.
	void PeerEnded(connection_impl& connection) {
		bool isCloseRequested;
		{
			std::scoped_lock lock(connection.Lock);
			isCloseRequested = connection.IsCloseRequested;
		}
		Fail(connection, isCloseRequested ? disconnect_reason::CLOSED_LOCALLY : disconnect_reason::CLOSED_BY_PEER, false);
	}

	void ServeResumed() {
		std::vector<std::shared_ptr<connection_impl>> resumed;
		resumed.swap(Resumed);
		for (std::shared_ptr<connection_impl>& connection : resumed) ResumeReceive(*connection);
	}

	uint32_t WaitTimeMs(uint32_t maxWaitMs) {
		if (!Resumed.empty()) return 0;
		std::scoped_lock lock(AttentionLock);
		// Closing deadlines are checked at least every 10 ms.
		return Attention.empty() ? maxWaitMs : (std::min)(maxWaitMs, 10u);
	}

#ifdef _WIN32
	bool Associate(SOCKET socket) noexcept { return CreateIoCompletionPort(reinterpret_cast<HANDLE>(socket), Port, 0, 0) == Port; }
	// Posts the slots waiting once there are minimum of them, and asks for a notification of the next completions.
	void ArmReceives(udp_impl& socket, size_t minimum = 1);
	void ReceiveDatagrams(udp_impl& socket);
	void PostAccept(accept_operation& accept);
	void PostReceive(connection_impl& connection);
	void Complete(io_operation& operation, bool isSuccess, DWORD bytes);
#else
	void ReceiveDatagrams(udp_impl& socket);
	void AcceptConnections(listener_impl& listener);
	void ServeConnection(connection_impl& connection, uint32_t events);
	void ReadConnection(connection_impl& connection);
	bool Watch(native_socket socket, io_source& source, uint32_t events) noexcept {
		epoll_event event{};
		event.events = events;
		event.data.ptr = &source;
		return epoll_ctl(Epoll, EPOLL_CTL_ADD, socket, &event) == 0;
	}
#endif
	// Delivers what waits in the read buffer, then reads again.
	void ResumeReceive(connection_impl& connection);
};

void io_loop_state::Wake() noexcept {
	if (IsWakePending.exchange(true, std::memory_order_acq_rel)) return;
#ifdef _WIN32
	PostQueuedCompletionStatus(Port, 0, 0, nullptr);
#else
	const uint64_t one = 1;
	[[maybe_unused]] const ssize_t written = write(WakeEvent, &one, sizeof(one));
#endif
}

bool connection_impl::SendPacket(std::span<const uint8_t> packet, packet_contents contents, bool isFlushed) noexcept {
	if (packet.size() < HeaderSize || packet.size() > MaxDatagramSize) return false;
	uint16_t payloadSize;
	ReadField(packet.data(), offsetof(packet_header, PayloadSize), &payloadSize, sizeof(payloadSize));
	if (HeaderSize + payloadSize != packet.size()) return false;

	std::scoped_lock lock(Lock);
	if (IsFailed || IsCloseRequested || IsFailureRequested || Loop == nullptr) return false;
	bool isQueued;
	try {
		isQueued = Queue.Push(packet, contents, SoftLimit, HardLimit, PacketsDropped);
	}
	catch (...) {
		isQueued = false;
	}
	if (!isQueued) {
		RequestFailureLocked(disconnect_reason::QUEUE_FULL);
		return false;
	}
	if (isFlushed) WriteLocked();
	return true;
}

void connection_impl::Flush() noexcept {
	std::scoped_lock lock(Lock);
	WriteLocked();
}

void connection_impl::RequestClose(bool flush) noexcept {
	std::scoped_lock lock(Lock);
	if (IsFailed || IsFailureRequested || Loop == nullptr) return;
	if (!flush) {
		RequestFailureLocked(disconnect_reason::CLOSED_LOCALLY);
		return;
	}
	if (IsCloseRequested) return;
	IsCloseRequested = true;
	CloseDeadlineUs = SteadyUs() + uint64_t{ Loop->Config.LingerMs } * 1000;
	try {
		Loop->NeedAttention(shared_from_this());
	}
	catch (...) {
		RequestFailureLocked(disconnect_reason::CLOSED_LOCALLY);
		return;
	}
	// The loop waits at most until the deadline once it knows about it.
	Loop->Wake();
	WriteLocked();
}

void connection_impl::RequestFailureLocked(disconnect_reason reason) noexcept {
	if (IsFailureRequested || IsFailed || Loop == nullptr) return;
	IsFailureRequested = true;
	RequestedReason = reason;
	try {
		Loop->NeedAttention(shared_from_this());
	}
	catch (...) {
		// Without memory the request waits for the loop's next look at the connection: its read failing or ending.
	}
	Loop->Wake();
}

void connection_impl::NoteDrainLocked() noexcept {
	if (DrainMark == NoDrainMark || Queue.QueuedBytes() > DrainMark || Loop == nullptr) return;
	DrainMark = NoDrainMark;
	IsDrainPending = true;
	try {
		Loop->NeedAttention(shared_from_this());
	}
	catch (...) {
		// Without memory the owner learns it from its next look at the queue.
		return;
	}
	Loop->Wake();
}

#ifdef _WIN32
// ------------------------------------------------------------------------------------------------------------------
// Windows: IOCP. Every operation is overlapped and completes on the port; UDP keeps several receives posted.

void connection_impl::WriteLocked() noexcept {
	if (IsSending || !IsConnected || IsFailed || Loop == nullptr) return;

	send_chunk chunks[MaxGather];
	uint32_t covered;
	uint64_t bytes;
	const uint32_t count = Queue.Gather(chunks, MaxGather, covered, bytes);
	if (count == 0) {
		Queue.Consume(0);
		if (IsCloseRequested && !IsShutdownSent) {
			shutdown(Socket, SD_SEND);
			IsShutdownSent = true;
		}
		return;
	}

	// Winsock copies the buffer array before returning; only the bytes must stay until completion.
	WSABUF buffers[MaxGather];
	for (uint32_t index = 0; index < count; ++index) {
		buffers[index].buf = reinterpret_cast<CHAR*>(const_cast<uint8_t*>(chunks[index].Data));
		buffers[index].len = chunks[index].Size;
	}
	Queue.SetInFlight(covered, bytes);
	IsSending = true;
	Pending.fetch_add(1, std::memory_order_relaxed);
	Loop->PendingOperations.fetch_add(1, std::memory_order_relaxed);
	SendOperation.Reset();
	if (WSASend(Socket, buffers, count, nullptr, 0, &SendOperation.Overlapped, nullptr) == SOCKET_ERROR
		&& WSAGetLastError() != WSA_IO_PENDING) {
		IsSending = false;
		Queue.SetInFlight(0, 0);
		Pending.fetch_sub(1, std::memory_order_relaxed);
		Loop->PendingOperations.fetch_sub(1, std::memory_order_relaxed);
		RequestFailureLocked(disconnect_reason::RESET);
	}
}

void io_loop_state::ArmReceives(udp_impl& socket, size_t minimum) {
	if (socket.Socket == INVALID_SOCKET) return;
	const RIO_EXTENSION_FUNCTION_TABLE& rio = *socket.Rio;
	if (socket.Unposted.size() >= (std::max)(minimum, size_t{ 1 })) {
		size_t posted = 0;
		for (; posted < socket.Unposted.size(); ++posted) {
			const uint32_t slot = socket.Unposted[posted];
			RIO_BUF data = socket.ReceiveArea.Slice(socket.SlotOffset(slot), MaxDatagramSize);
			RIO_BUF from = socket.ReceiveArea.Slice(socket.AddressOffset(slot), sizeof(SOCKADDR_INET));
			if (!rio.RIOReceiveEx(socket.Queue, &data, 1, nullptr, &from, nullptr, nullptr, RIO_MSG_DEFER,
				reinterpret_cast<PVOID>(uintptr_t{ slot }))) break;
		}
		if (posted > 0) {
			rio.RIOReceiveEx(socket.Queue, nullptr, 0, nullptr, nullptr, nullptr, nullptr, RIO_MSG_COMMIT_ONLY, nullptr);
			socket.Unposted.erase(socket.Unposted.begin(), socket.Unposted.begin() + static_cast<ptrdiff_t>(posted));
		}
		if (!socket.Unposted.empty()) IsStarving = true;
	}
	if (socket.IsNotifying) return;
	PendingOperations.fetch_add(1, std::memory_order_relaxed);
	if (rio.RIONotify(socket.ReceiveCompletions) != ERROR_SUCCESS) {
		PendingOperations.fetch_sub(1, std::memory_order_relaxed);
		IsStarving = true;
		return;
	}
	socket.IsNotifying = true;
}

void io_loop_state::ReceiveDatagrams(udp_impl& socket) {
	socket.IsNotifying = false;
	if (socket.Socket == INVALID_SOCKET) return;
	// A bounded batch keeps the other sockets served: the notification comes at once while completions wait.
	RIORESULT results[64];
	ULONG count = socket.Rio->RIODequeueCompletion(socket.ReceiveCompletions, results, 64);
	if (count == RIO_CORRUPT_CQ) count = 0;
	for (ULONG index = 0; index < count; ++index) {
		const RIORESULT& result = results[index];
		const auto slot = static_cast<uint32_t>(result.RequestContext);
		// A failure is a datagram too large or an ICMP error: nothing to deliver, the slot goes on.
		if (result.Status == 0) {
			const auto* from = reinterpret_cast<const sockaddr*>(socket.ReceiveArea.Bytes + socket.AddressOffset(slot));
			DeliverDatagram(socket, FromSockaddr(from), socket.ReceiveArea.Bytes + socket.SlotOffset(slot), result.BytesTransferred);
			// Closed by the handler.
			if (socket.Socket == INVALID_SOCKET) return;
		}
		socket.Unposted.push_back(slot);
	}
	// Reposting costs a system call: while more completions wait, done once an eighth of the slots wait; once drained,
	// every slot goes back so a quiet socket takes the next burst with all of them.
	ArmReceives(socket, count == std::size(results) ? socket.ReceiveSlots / 8 : 1);
}

void io_loop_state::PostAccept(accept_operation& accept) {
	listener_impl& listener = *accept.Listener;
	accept.Accepted = WSASocketW(listener.Family, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
	if (accept.Accepted == INVALID_SOCKET) {
		IsStarving = true;
		return;
	}
	if (Config.TcpReceiveBufferSize != 0) SetOption(accept.Accepted, SOL_SOCKET, SO_RCVBUF, static_cast<int>(Config.TcpReceiveBufferSize));
	accept.Reset();
	DWORD bytes = 0;
	PendingOperations.fetch_add(1, std::memory_order_relaxed);
	if (!listener.AcceptEx(listener.Socket, accept.Accepted, accept.Addresses, 0, accept_operation::AddressLength,
		accept_operation::AddressLength, &bytes, &accept.Overlapped) && WSAGetLastError() != WSA_IO_PENDING) {
		PendingOperations.fetch_sub(1, std::memory_order_relaxed);
		closesocket(accept.Accepted);
		accept.Accepted = INVALID_SOCKET;
		IsStarving = true;
		return;
	}
	accept.IsPosted = true;
}

void io_loop_state::ResumeReceive(connection_impl& connection) {
	// A receive still posted delivers when it completes.
	if (connection.IsReported || connection.IsReceivePaused || connection.IsReceivePosted) return;
	if (!DeliverPackets(connection) || connection.IsReceivePaused) return;
	if (connection.IsEndPending) PeerEnded(connection);
	else PostReceive(connection);
}

void io_loop_state::PostReceive(connection_impl& connection) {
	if (connection.IsReported || connection.IsReceivePaused) return;
	WSABUF buffer{ ReadBufferSize - connection.ReadUsed, reinterpret_cast<CHAR*>(connection.ReadBuffer.get() + connection.ReadUsed) };
	connection_operation& receive = connection.ReceiveOperation;
	receive.Reset();
	receive.Flags = 0;
	connection.Pending.fetch_add(1, std::memory_order_relaxed);
	PendingOperations.fetch_add(1, std::memory_order_relaxed);
	int result;
	{
		std::scoped_lock lock(connection.Lock);
		result = connection.Socket == INVALID_SOCKET ? SOCKET_ERROR
			: WSARecv(connection.Socket, &buffer, 1, nullptr, &receive.Flags, &receive.Overlapped, nullptr);
	}
	if (result == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
		connection.Pending.fetch_sub(1, std::memory_order_relaxed);
		PendingOperations.fetch_sub(1, std::memory_order_relaxed);
		Fail(connection, disconnect_reason::RESET, true);
		return;
	}
	connection.IsReceivePosted = true;
}

void io_loop_state::Complete(io_operation& operation, bool isSuccess, DWORD bytes) {
	PendingOperations.fetch_sub(1, std::memory_order_relaxed);
	switch (operation.Kind) {
	case operation_kind::UDP_NOTIFY:
		ReceiveDatagrams(*static_cast<udp_notify&>(operation).Socket);
		return;
	case operation_kind::ACCEPT: {
		auto& accept = static_cast<accept_operation&>(operation);
		listener_impl& listener = *accept.Listener;
		accept.IsPosted = false;
		const SOCKET accepted = std::exchange(accept.Accepted, INVALID_SOCKET);
		if (listener.Socket == INVALID_SOCKET) {
			closesocket(accepted);
			return;
		}
		if (isSuccess && setsockopt(accepted, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, reinterpret_cast<const char*>(&listener.Socket),
			sizeof(listener.Socket)) == 0 && Associate(accepted)) {
			sockaddr* local = nullptr;
			sockaddr* remote = nullptr;
			INT localLength = 0;
			INT remoteLength = 0;
			listener.GetAcceptExSockaddrs(accept.Addresses, 0, accept_operation::AddressLength, accept_operation::AddressLength,
				&local, &localLength, &remote, &remoteLength);
			SetOption(accepted, IPPROTO_TCP, TCP_NODELAY, 1);
			auto created = std::make_shared<connection_impl>(this, accepted, FromSockaddr(remote), Config);
			created->LocalAddress = FromSockaddr(local);
			created->IsConnected = true;
			connection_impl& connection = AddConnection(created);
			Handler.OnConnected(created, &listener);
			PostReceive(connection);
		}
		else {
			closesocket(accepted);
		}
		PostAccept(accept);
		return;
	}
	case operation_kind::TCP_CONNECT: {
		connection_impl& connection = *static_cast<connection_operation&>(operation).Connection;
		connection.Pending.fetch_sub(1, std::memory_order_release);
		if (connection.IsReported) return;
		if (!isSuccess) {
			Fail(connection, disconnect_reason::CONNECT_FAILED, false);
			return;
		}
		{
			std::scoped_lock lock(connection.Lock);
			setsockopt(connection.Socket, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, nullptr, 0);
			SetOption(connection.Socket, IPPROTO_TCP, TCP_NODELAY, 1);
			connection.LocalAddress = LocalAddressOf(connection.Socket);
			connection.IsConnected = true;
			connection.WriteLocked();
		}
		Handler.OnConnected(Connections[connection.Index], nullptr);
		PostReceive(connection);
		return;
	}
	case operation_kind::TCP_RECEIVE: {
		connection_impl& connection = *static_cast<connection_operation&>(operation).Connection;
		connection.Pending.fetch_sub(1, std::memory_order_release);
		connection.IsReceivePosted = false;
		if (connection.IsReported) return;
		if (!isSuccess) {
			Fail(connection, disconnect_reason::RESET, true);
			return;
		}
		if (bytes == 0) {
			if (connection.IsReceivePaused) connection.IsEndPending = true;
			else PeerEnded(connection);
			return;
		}
		connection.ReadUsed += bytes;
		if (DeliverPackets(connection)) PostReceive(connection);
		return;
	}
	case operation_kind::TCP_SEND: {
		connection_impl& connection = *static_cast<connection_operation&>(operation).Connection;
		{
			std::scoped_lock lock(connection.Lock);
			connection.IsSending = false;
			connection.Queue.SetInFlight(0, 0);
			if (isSuccess) {
				connection.PacketsSent += connection.Queue.Consume(bytes);
				connection.NoteDrainLocked();
				connection.WriteLocked();
			}
		}
		connection.Pending.fetch_sub(1, std::memory_order_release);
		if (!isSuccess && !connection.IsReported) Fail(connection, disconnect_reason::RESET, true);
		return;
	}
	}
}

static bool LoadExtension(SOCKET socket, GUID id, void* function, size_t size) noexcept {
	DWORD bytes = 0;
	return WSAIoctl(socket, SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof(id), function, static_cast<DWORD>(size), &bytes,
		nullptr, nullptr) == 0;
}

static SOCKET CreateSocket(int family, int type, int protocol) noexcept {
	return WSASocketW(family, type, protocol, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
}

} // namespace detail

io_loop::io_loop(io_handler& handler, message_pool& pool, const io_config& config)
	: m_State(std::make_unique<detail::io_loop_state>(handler, pool, config)) {
	detail::io_loop_state& state = *m_State;
	WSADATA data;
	state.Error = WSAStartup(MAKEWORD(2, 2), &data);
	if (state.Error != 0) return;
	state.IsWinsockStarted = true;
	state.Port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
	if (!state.Port) {
		state.Error = static_cast<int>(GetLastError());
		return;
	}
	state.IsValid = config.IsValid();
}

io_loop::~io_loop() {
	detail::io_loop_state& state = *m_State;
	for (auto& connection : state.Connections) {
		std::scoped_lock lock(connection->Lock);
		connection->Loop = nullptr;
		connection->IsFailed = true;
		if (connection->Socket != INVALID_SOCKET) {
			detail::SetResetOnClose(connection->Socket);
			closesocket(std::exchange(connection->Socket, INVALID_SOCKET));
		}
	}
	for (auto& socket : state.UdpSockets) {
		std::scoped_lock lock(socket->SendLock);
		closesocket(std::exchange(socket->Socket, INVALID_SOCKET));
	}
	for (auto& listener : state.Listeners) closesocket(std::exchange(listener->Socket, INVALID_SOCKET));

	// The system writes into the operations until they complete: wait for every one before freeing them.
	if (state.Port) {
		OVERLAPPED_ENTRY entries[64];
		for (int attempt = 0; attempt < 100 && state.PendingOperations.load() > 0; ++attempt) {
			ULONG count = 0;
			if (!GetQueuedCompletionStatusEx(state.Port, entries, 64, &count, 50, FALSE)) continue;
			for (ULONG index = 0; index < count; ++index) {
				if (!entries[index].lpOverlapped) continue;
				state.PendingOperations.fetch_sub(1);
				auto* operation = reinterpret_cast<detail::io_operation*>(entries[index].lpOverlapped);
				if (operation->Kind == detail::operation_kind::ACCEPT) {
					auto* accept = static_cast<detail::accept_operation*>(operation);
					if (accept->Accepted != INVALID_SOCKET) closesocket(std::exchange(accept->Accepted, INVALID_SOCKET));
				}
				else if (operation->Kind != detail::operation_kind::UDP_NOTIFY) {
					static_cast<detail::connection_operation*>(operation)->Connection->Pending.fetch_sub(1);
				}
			}
		}
		CloseHandle(state.Port);
	}
	state.Connections.clear();
	state.Released.clear();
	state.Attention.clear();
	state.UdpSockets.clear();
	state.ClosedUdp.clear();
	state.Listeners.clear();
	if (state.IsWinsockStarted) WSACleanup();
}

udp_socket* io_loop::OpenUdp(const endpoint& local) {
	detail::io_loop_state& state = *m_State;
	if (!state.IsValid) return nullptr;
	const int family = detail::SocketFamily(local);
	SOCKET handle = WSASocketW(family, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
		WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_REGISTERED_IO);
	if (handle == INVALID_SOCKET) {
		state.Error = WSAGetLastError();
		return nullptr;
	}
	auto socket = std::make_unique<detail::udp_impl>(&state, handle, family);
	if (!state.Rio.cbSize) {
		GUID id = WSAID_MULTIPLE_RIO;
		RIO_EXTENSION_FUNCTION_TABLE table{};
		DWORD bytes = 0;
		if (WSAIoctl(handle, SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER, &id, sizeof(id), &table, sizeof(table), &bytes,
			nullptr, nullptr) != 0) {
			state.Error = WSAGetLastError();
			return nullptr;
		}
		state.Rio = table;
	}
	const RIO_EXTENSION_FUNCTION_TABLE& rio = state.Rio;
	socket->Rio = &rio;

	if (family == AF_INET6) detail::SetOption(handle, IPPROTO_IPV6, IPV6_V6ONLY, 0);
	// Otherwise an ICMP "port unreachable" for a datagram sent fails the next receive.
	BOOL isReported = FALSE;
	DWORD bytes = 0;
	WSAIoctl(handle, SIO_UDP_CONNRESET, &isReported, sizeof(isReported), nullptr, 0, &bytes, nullptr, nullptr);
	sockaddr_storage address;
	const int length = detail::ToSockaddr(local, family, address);
	if (bind(handle, reinterpret_cast<const sockaddr*>(&address), length) != 0) {
		state.Error = WSAGetLastError();
		return nullptr;
	}
	socket->LocalAddress = detail::LocalAddressOf(handle);
	// Runs of full datagrams leave in one request: RIO takes no per-send option, so it is the socket's.
	const DWORD segmentSize = MaxDatagramSize;
	if (setsockopt(handle, IPPROTO_UDP, UDP_SEND_MSG_SIZE, reinterpret_cast<const char*>(&segmentSize), sizeof(segmentSize)) == 0) {
		socket->SegmentSize = MaxDatagramSize;
	}

	const uint32_t slots = state.Config.UdpReceivesPosted;
	const size_t sendRingSize = (std::max)(size_t{ state.Config.UdpSocketBufferSize }, size_t{ detail::MinSendRingSize });
	socket->ReceiveSlots = slots;
	socket->Unposted.reserve(slots);
	for (uint32_t slot = 0; slot < slots; ++slot) socket->Unposted.push_back(slot);
	socket->SendRecords = std::make_unique<detail::send_record[]>(detail::MaxSendsPosted);
	RIO_NOTIFICATION_COMPLETION notification{};
	notification.Type = RIO_IOCP_COMPLETION;
	notification.Iocp.IocpHandle = state.Port;
	notification.Iocp.Overlapped = &socket->Notify.Overlapped;
	if (!socket->ReceiveArea.Allocate(rio, size_t{ slots } * (detail::AddressStride + MaxDatagramSize))
		|| !socket->SendArea.Allocate(rio, sendRingSize)
		|| (socket->ReceiveCompletions = rio.RIOCreateCompletionQueue(slots, &notification)) == RIO_INVALID_CQ
		|| (socket->SendCompletions = rio.RIOCreateCompletionQueue(detail::MaxSendsPosted, nullptr)) == RIO_INVALID_CQ
		|| (socket->Queue = rio.RIOCreateRequestQueue(handle, slots, 1, detail::MaxSendsPosted, 1, socket->ReceiveCompletions,
			socket->SendCompletions, socket.get())) == RIO_INVALID_RQ) {
		state.Error = WSAGetLastError();
		return nullptr;
	}
	state.ArmReceives(*socket);
	state.UdpSockets.push_back(std::move(socket));
	return state.UdpSockets.back().get();
}

tcp_listener* io_loop::Listen(const endpoint& local) {
	detail::io_loop_state& state = *m_State;
	if (!state.IsValid) return nullptr;
	const int family = detail::SocketFamily(local);
	SOCKET handle = detail::CreateSocket(family, SOCK_STREAM, IPPROTO_TCP);
	if (handle == INVALID_SOCKET) {
		state.Error = WSAGetLastError();
		return nullptr;
	}
	auto listener = std::make_unique<detail::listener_impl>(&state, handle, family);

	if (family == AF_INET6) detail::SetOption(handle, IPPROTO_IPV6, IPV6_V6ONLY, 0);
	// No other process can bind the same port meanwhile.
	detail::SetOption(handle, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1);
	// The window the handshake offers.
	if (state.Config.TcpReceiveBufferSize != 0) {
		detail::SetOption(handle, SOL_SOCKET, SO_RCVBUF, static_cast<int>(state.Config.TcpReceiveBufferSize));
	}
	sockaddr_storage address;
	const int length = detail::ToSockaddr(local, family, address);
	if (bind(handle, reinterpret_cast<const sockaddr*>(&address), length) != 0 || listen(handle, SOMAXCONN) != 0
		|| !state.Associate(handle)
		|| !detail::LoadExtension(handle, WSAID_ACCEPTEX, &listener->AcceptEx, sizeof(listener->AcceptEx))
		|| !detail::LoadExtension(handle, WSAID_GETACCEPTEXSOCKADDRS, &listener->GetAcceptExSockaddrs, sizeof(listener->GetAcceptExSockaddrs))) {
		state.Error = WSAGetLastError();
		return nullptr;
	}
	listener->LocalAddress = detail::LocalAddressOf(handle);

	for (int index = 0; index < 4; ++index) listener->Accepts.push_back(std::make_unique<detail::accept_operation>(listener.get()));
	for (auto& accept : listener->Accepts) state.PostAccept(*accept);
	state.Listeners.push_back(std::move(listener));
	return state.Listeners.back().get();
}

std::shared_ptr<tcp_connection> io_loop::Connect(const endpoint& remote) {
	detail::io_loop_state& state = *m_State;
	if (!state.IsValid || !remote.IsValid()) return nullptr;
	const int family = detail::SocketFamily(remote);
	SOCKET handle = detail::CreateSocket(family, SOCK_STREAM, IPPROTO_TCP);
	if (handle == INVALID_SOCKET) {
		state.Error = WSAGetLastError();
		return nullptr;
	}
	if (state.Config.TcpReceiveBufferSize != 0) {
		detail::SetOption(handle, SOL_SOCKET, SO_RCVBUF, static_cast<int>(state.Config.TcpReceiveBufferSize));
	}

	// ConnectEx wants a bound socket.
	endpoint any;
	any.Family = remote.Family;
	sockaddr_storage address;
	int length = detail::ToSockaddr(any, family, address);
	if (bind(handle, reinterpret_cast<const sockaddr*>(&address), length) != 0 || !state.Associate(handle)
		|| (!state.ConnectEx && !detail::LoadExtension(handle, WSAID_CONNECTEX, &state.ConnectEx, sizeof(state.ConnectEx)))) {
		state.Error = WSAGetLastError();
		closesocket(handle);
		return nullptr;
	}

	auto created = std::make_shared<detail::connection_impl>(&state, handle, remote, state.Config);
	created->LocalAddress = detail::LocalAddressOf(handle);
	detail::connection_impl& connection = state.AddConnection(created);
	length = detail::ToSockaddr(remote, family, address);
	connection.Pending.fetch_add(1);
	state.PendingOperations.fetch_add(1);
	connection.ConnectOperation.Reset();
	if (!state.ConnectEx(handle, reinterpret_cast<const sockaddr*>(&address), length, nullptr, 0, nullptr,
		&connection.ConnectOperation.Overlapped) && WSAGetLastError() != WSA_IO_PENDING) {
		state.Error = WSAGetLastError();
		connection.Pending.fetch_sub(1);
		state.PendingOperations.fetch_sub(1);
		std::scoped_lock lock(connection.Lock);
		connection.RequestFailureLocked(disconnect_reason::CONNECT_FAILED);
	}
	return created;
}

uint32_t io_loop::RunOnce(uint32_t maxWaitMs) {
	detail::io_loop_state& state = *m_State;
	if (!state.IsValid) return 0;

	if (state.IsStarving) {
		state.IsStarving = false;
		for (auto& socket : state.UdpSockets) state.ArmReceives(*socket);
		for (auto& listener : state.Listeners) {
			for (auto& accept : listener->Accepts) {
				if (!accept->IsPosted) state.PostAccept(*accept);
			}
		}
		if (state.IsStarving) maxWaitMs = (std::min)(maxWaitMs, 1u);
	}
	state.ServeResumed();

	OVERLAPPED_ENTRY entries[64];
	ULONG count = 0;
	if (!GetQueuedCompletionStatusEx(state.Port, entries, 64, &count, state.WaitTimeMs(maxWaitMs), FALSE)) count = 0;
	for (ULONG index = 0; index < count; ++index) {
		OVERLAPPED* overlapped = entries[index].lpOverlapped;
		if (!overlapped) {
			state.IsWakePending.store(false, std::memory_order_release);
			continue;
		}
		// The status the operation ended with: 0 is success.
		const bool isSuccess = overlapped->Internal == 0;
		state.Complete(*reinterpret_cast<detail::io_operation*>(overlapped), isSuccess, entries[index].dwNumberOfBytesTransferred);
	}
	// Sends a busy poster left over; if the lock is taken, its holder posts them.
	for (auto& socket : state.UdpSockets) {
		if (socket->HasPending.load(std::memory_order_acquire) && socket->SendLock.try_lock()) socket->UnlockSending();
	}

	state.ServeAttention();
	state.ReleaseConnections();
	state.ReleaseUdp();
	return count;
}

#else
// ------------------------------------------------------------------------------------------------------------------
// Linux: epoll. UDP sockets and listeners are level-triggered; connections are edge-triggered for reading and writing,
// and any thread writes directly until the socket is full, the loop resuming on EPOLLOUT.

static void SetUnsentLimit(int socket, const io_config& config) noexcept {
#ifdef TCP_NOTSENT_LOWAT
	if (config.TcpUnsentLimit != 0) SetOption(socket, IPPROTO_TCP, TCP_NOTSENT_LOWAT, static_cast<int>(config.TcpUnsentLimit));
#else
	(void)socket;
	(void)config;
#endif
}

void connection_impl::WriteLocked() noexcept {
	if (!IsConnected || IsFailed || IsWriteBlocked || Loop == nullptr) return;
	for (;;) {
		send_chunk chunks[MaxGather];
		uint32_t covered;
		uint64_t bytes;
		const uint32_t count = Queue.Gather(chunks, MaxGather, covered, bytes);
		if (count == 0) {
			Queue.Consume(0);
			if (IsCloseRequested && !IsShutdownSent) {
				shutdown(Socket, SHUT_WR);
				IsShutdownSent = true;
			}
			return;
		}

		iovec vectors[MaxGather];
		for (uint32_t index = 0; index < count; ++index) {
			vectors[index].iov_base = const_cast<uint8_t*>(chunks[index].Data);
			vectors[index].iov_len = chunks[index].Size;
		}
		msghdr header{};
		header.msg_iov = vectors;
		header.msg_iovlen = count;
		const ssize_t written = sendmsg(Socket, &header, MSG_NOSIGNAL);
		if (written < 0) {
			if (errno == EINTR) continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				IsWriteBlocked = true;
				return;
			}
			RequestFailureLocked(disconnect_reason::RESET);
			return;
		}
		PacketsSent += Queue.Consume(static_cast<uint64_t>(written));
		NoteDrainLocked();
	}
}

void io_loop_state::ReceiveDatagrams(udp_impl& socket) {
	// One call per event keeps the other sockets served; level-triggered epoll comes back for the rest.
	const auto slots = static_cast<unsigned int>(socket.Headers.size());
	for (mmsghdr& header : socket.Headers) {
		header.msg_hdr.msg_namelen = sizeof(sockaddr_storage);
		header.msg_hdr.msg_controllen = socket.IsCoalescing ? sizeof(receive_slot::Control) : 0;
		header.msg_hdr.msg_flags = 0;
	}
	int count;
	do count = recvmmsg(socket.Socket, socket.Headers.data(), slots, MSG_DONTWAIT, nullptr);
	while (count < 0 && errno == EINTR);
	// Nothing more, or an ICMP error taken off the socket.
	if (count <= 0) return;

	for (int index = 0; index < count; ++index) {
		msghdr& header = socket.Headers[index].msg_hdr;
		// Larger than a slot: not a datagram of this protocol.
		if (header.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) continue;
		const uint32_t size = socket.Headers[index].msg_len;
		uint32_t segmentSize = size;
		for (cmsghdr* option = CMSG_FIRSTHDR(&header); option; option = CMSG_NXTHDR(&header, option)) {
			if (option->cmsg_level != SOL_UDP || option->cmsg_type != UDP_GRO) continue;
			int coalesced;
			std::memcpy(&coalesced, CMSG_DATA(option), sizeof(coalesced));
			if (coalesced > 0 && static_cast<uint32_t>(coalesced) < size) segmentSize = static_cast<uint32_t>(coalesced);
		}
		const endpoint from = FromSockaddr(static_cast<const sockaddr*>(header.msg_name));
		const uint8_t* data = socket.ReceiveArea.data() + size_t{ static_cast<uint32_t>(index) } * socket.ReceiveSlotSize;
		uint32_t offset = 0;
		do {
			const uint32_t length = (std::min)(segmentSize, size - offset);
			DeliverDatagram(socket, from, data + offset, length);
			offset += length;
			// Closed by the handler.
			if (socket.Socket == InvalidSocket) return;
		} while (offset < size);
	}
}

void io_loop_state::AcceptConnections(listener_impl& listener) {
	for (int count = 0; count < 64; ++count) {
		sockaddr_storage from{};
		socklen_t fromLength = sizeof(from);
		const int accepted = accept4(listener.Socket, reinterpret_cast<sockaddr*>(&from), &fromLength, SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (accepted < 0) {
			if (errno == EINTR || errno == ECONNABORTED) continue;
			return;
		}
		SetOption(accepted, IPPROTO_TCP, TCP_NODELAY, 1);
		SetUnsentLimit(accepted, Config);
		auto created = std::make_shared<connection_impl>(this, accepted, FromSockaddr(reinterpret_cast<const sockaddr*>(&from)), Config);
		created->LocalAddress = LocalAddressOf(accepted);
		created->IsConnected = true;
		if (!Watch(accepted, created->Source, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET)) continue;
		AddConnection(created);
		Handler.OnConnected(created, &listener);
	}
}

void io_loop_state::ServeConnection(connection_impl& connection, uint32_t events) {
	if (connection.IsReported) return;
	if (!connection.IsConnected) {
		if (!(events & (EPOLLOUT | EPOLLERR | EPOLLHUP))) return;
		int error = 0;
		socklen_t length = sizeof(error);
		getsockopt(connection.Socket, SOL_SOCKET, SO_ERROR, &error, &length);
		if (error != 0 || (events & EPOLLERR)) {
			Fail(connection, disconnect_reason::CONNECT_FAILED, false);
			return;
		}
		{
			std::scoped_lock lock(connection.Lock);
			connection.IsConnected = true;
			connection.WriteLocked();
		}
		Handler.OnConnected(Connections[connection.Index], nullptr);
		if (connection.IsReported) return;
	}
	else if (events & EPOLLOUT) {
		std::scoped_lock lock(connection.Lock);
		connection.IsWriteBlocked = false;
		connection.WriteLocked();
	}

	if (!(events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR))) return;
	ReadConnection(connection);
}

void io_loop_state::ReadConnection(connection_impl& connection) {
	// Edge-triggered: read until the socket is empty, or paused.
	while (!connection.IsReceivePaused) {
		const ssize_t size = recv(connection.Socket, connection.ReadBuffer.get() + connection.ReadUsed, ReadBufferSize - connection.ReadUsed, 0);
		if (size > 0) {
			connection.ReadUsed += static_cast<uint32_t>(size);
			if (!DeliverPackets(connection)) return;
			continue;
		}
		if (size == 0) {
			PeerEnded(connection);
			return;
		}
		if (errno == EINTR) continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK) return;
		Fail(connection, disconnect_reason::RESET, true);
		return;
	}
}

void io_loop_state::ResumeReceive(connection_impl& connection) {
	if (connection.IsReported || connection.IsReceivePaused || !connection.IsConnected) return;
	if (DeliverPackets(connection)) ReadConnection(connection);
}

} // namespace detail

io_loop::io_loop(io_handler& handler, message_pool& pool, const io_config& config)
	: m_State(std::make_unique<detail::io_loop_state>(handler, pool, config)) {
	detail::io_loop_state& state = *m_State;
	state.Epoll = epoll_create1(EPOLL_CLOEXEC);
	state.WakeEvent = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (state.Epoll < 0 || state.WakeEvent < 0 || !state.Watch(state.WakeEvent, state.WakeSource, EPOLLIN)) {
		state.Error = errno;
		return;
	}
	state.IsValid = config.IsValid();
}

io_loop::~io_loop() {
	detail::io_loop_state& state = *m_State;
	for (auto& connection : state.Connections) {
		std::scoped_lock lock(connection->Lock);
		connection->Loop = nullptr;
		connection->IsFailed = true;
		if (connection->Socket >= 0) {
			detail::SetResetOnClose(connection->Socket);
			close(std::exchange(connection->Socket, -1));
		}
	}
	state.Connections.clear();
	state.Released.clear();
	state.Attention.clear();
	state.UdpSockets.clear();
	state.ClosedUdp.clear();
	state.Listeners.clear();
	if (state.WakeEvent >= 0) close(state.WakeEvent);
	if (state.Epoll >= 0) close(state.Epoll);
}

udp_socket* io_loop::OpenUdp(const endpoint& local) {
	detail::io_loop_state& state = *m_State;
	if (!state.IsValid) return nullptr;
	const int family = detail::SocketFamily(local);
	const int handle = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
	if (handle < 0) {
		state.Error = errno;
		return nullptr;
	}
	auto created = std::make_unique<detail::udp_impl>(&state, handle, family);

	if (family == AF_INET6) detail::SetOption(handle, IPPROTO_IPV6, IPV6_V6ONLY, 0);
	if (state.Config.UdpSocketBufferSize > 0) {
		detail::SetOption(handle, SOL_SOCKET, SO_RCVBUF, static_cast<int>(state.Config.UdpSocketBufferSize));
		detail::SetOption(handle, SOL_SOCKET, SO_SNDBUF, static_cast<int>(state.Config.UdpSocketBufferSize));
	}
	sockaddr_storage address;
	const socklen_t length = detail::ToSockaddr(local, family, address);
	if (bind(handle, reinterpret_cast<const sockaddr*>(&address), length) != 0 || !state.Watch(handle, created->Source, EPOLLIN)) {
		state.Error = errno;
		return nullptr;
	}
	created->LocalAddress = detail::LocalAddressOf(handle);

	detail::udp_impl& socket = *created;
	const int isCoalescing = 1;
	socket.IsCoalescing = setsockopt(handle, SOL_UDP, UDP_GRO, &isCoalescing, sizeof(isCoalescing)) == 0;
	const uint32_t slots = socket.IsCoalescing ? detail::CoalescedSlots : detail::DatagramSlots;
	socket.ReceiveSlotSize = socket.IsCoalescing ? detail::CoalescedSlotSize : MaxDatagramSize;
	socket.ReceiveArea.resize(size_t{ slots } * socket.ReceiveSlotSize);
	socket.Slots.resize(slots);
	socket.Headers.resize(slots);
	for (uint32_t index = 0; index < slots; ++index) {
		detail::receive_slot& slot = socket.Slots[index];
		slot.Vector = { socket.ReceiveArea.data() + size_t{ index } * socket.ReceiveSlotSize, socket.ReceiveSlotSize };
		msghdr& header = socket.Headers[index].msg_hdr;
		header = {};
		header.msg_name = &slot.From;
		header.msg_iov = &slot.Vector;
		header.msg_iovlen = 1;
		header.msg_control = slot.Control;
	}
	state.UdpSockets.push_back(std::move(created));
	return state.UdpSockets.back().get();
}

tcp_listener* io_loop::Listen(const endpoint& local) {
	detail::io_loop_state& state = *m_State;
	if (!state.IsValid) return nullptr;
	const int family = detail::SocketFamily(local);
	const int handle = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
	if (handle < 0) {
		state.Error = errno;
		return nullptr;
	}
	auto created = std::make_unique<detail::listener_impl>(&state, handle, family);

	if (family == AF_INET6) detail::SetOption(handle, IPPROTO_IPV6, IPV6_V6ONLY, 0);
	// A restarted server binds again at once, despite connections of the previous run in TIME_WAIT.
	detail::SetOption(handle, SOL_SOCKET, SO_REUSEADDR, 1);
	// Accepted connections take it.
	if (state.Config.TcpReceiveBufferSize != 0) {
		detail::SetOption(handle, SOL_SOCKET, SO_RCVBUF, static_cast<int>(state.Config.TcpReceiveBufferSize));
	}
	sockaddr_storage address;
	const socklen_t length = detail::ToSockaddr(local, family, address);
	if (bind(handle, reinterpret_cast<const sockaddr*>(&address), length) != 0 || listen(handle, SOMAXCONN) != 0
		|| !state.Watch(handle, created->Source, EPOLLIN)) {
		state.Error = errno;
		return nullptr;
	}
	created->LocalAddress = detail::LocalAddressOf(handle);
	state.Listeners.push_back(std::move(created));
	return state.Listeners.back().get();
}

std::shared_ptr<tcp_connection> io_loop::Connect(const endpoint& remote) {
	detail::io_loop_state& state = *m_State;
	if (!state.IsValid || !remote.IsValid()) return nullptr;
	const int family = detail::SocketFamily(remote);
	const int handle = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
	if (handle < 0) {
		state.Error = errno;
		return nullptr;
	}
	detail::SetOption(handle, IPPROTO_TCP, TCP_NODELAY, 1);
	detail::SetUnsentLimit(handle, state.Config);
	if (state.Config.TcpReceiveBufferSize != 0) {
		detail::SetOption(handle, SOL_SOCKET, SO_RCVBUF, static_cast<int>(state.Config.TcpReceiveBufferSize));
	}

	auto created = std::make_shared<detail::connection_impl>(&state, handle, remote, state.Config);
	if (!state.Watch(handle, created->Source, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET)) {
		state.Error = errno;
		return nullptr;
	}
	detail::connection_impl& connection = state.AddConnection(created);
	sockaddr_storage address;
	const socklen_t length = detail::ToSockaddr(remote, family, address);
	if (connect(handle, reinterpret_cast<const sockaddr*>(&address), length) != 0 && errno != EINPROGRESS) {
		state.Error = errno;
		std::scoped_lock lock(connection.Lock);
		connection.RequestFailureLocked(disconnect_reason::CONNECT_FAILED);
	}
	else {
		std::scoped_lock lock(connection.Lock);
		connection.LocalAddress = detail::LocalAddressOf(handle);
	}
	return created;
}

uint32_t io_loop::RunOnce(uint32_t maxWaitMs) {
	detail::io_loop_state& state = *m_State;
	if (!state.IsValid) return 0;
	state.ServeResumed();

	epoll_event events[64];
	int count = epoll_wait(state.Epoll, events, 64, static_cast<int>(state.WaitTimeMs(maxWaitMs)));
	if (count < 0) count = 0;
	for (int index = 0; index < count; ++index) {
		auto& source = *static_cast<detail::io_source*>(events[index].data.ptr);
		switch (source.Kind) {
		case detail::source_kind::WAKE: {
			state.IsWakePending.store(false, std::memory_order_release);
			uint64_t value;
			[[maybe_unused]] const ssize_t size = read(state.WakeEvent, &value, sizeof(value));
			break;
		}
		case detail::source_kind::UDP:
			state.ReceiveDatagrams(*static_cast<detail::udp_impl*>(source.Owner));
			break;
		case detail::source_kind::LISTENER:
			state.AcceptConnections(*static_cast<detail::listener_impl*>(source.Owner));
			break;
		case detail::source_kind::CONNECTION:
			state.ServeConnection(*static_cast<detail::connection_impl*>(source.Owner), events[index].events);
			break;
		}
	}

	state.ServeAttention();
	state.ReleaseConnections();
	state.ReleaseUdp();
	return static_cast<uint32_t>(count);
}
#endif

// ------------------------------------------------------------------------------------------------------------------

bool io_loop::IsValid() const noexcept { return m_State->IsValid; }

void io_loop::CloseUdp(udp_socket* socket) {
	if (socket != nullptr) m_State->CloseUdp(static_cast<detail::udp_impl*>(socket));
}

void io_loop::Wake() noexcept { m_State->Wake(); }

int io_loop::LastError() const noexcept { return m_State->Error; }

namespace detail {

#ifdef _WIN32
void udp_impl::ReapSendsLocked() noexcept {
	RIORESULT results[64];
	ULONG count;
	do {
		count = Rio->RIODequeueCompletion(SendCompletions, results, 64);
		if (count == RIO_CORRUPT_CQ) return;
		for (ULONG index = 0; index < count; ++index) {
			--SendRecords[results[index].RequestContext % MaxSendsPosted].Remaining;
			--SendsOutstanding;
		}
	} while (count == 64);
	// Completions come in any order; the ring is freed in the order it was written.
	while (RecordsReleased < RecordsStarted) {
		const send_record& record = SendRecords[RecordsReleased % MaxSendsPosted];
		if (record.Remaining != 0) break;
		SendReleased = record.End;
		++RecordsReleased;
	}
}

bool udp_impl::AllocateLocked(uint32_t size, uint64_t& offset) noexcept {
	uint64_t start = SendWritten;
	const uint64_t position = start % SendArea.Size;
	// A send is contiguous: the end of the ring too short for it is skipped.
	if (position + size > SendArea.Size) start += SendArea.Size - position;
	if (start + size - SendReleased > SendArea.Size) return false;
	offset = start % SendArea.Size;
	SendWritten = start + size;
	return true;
}

bool udp_impl::PostRunLocked(const endpoint& to, std::span<const uint8_t> bytes, uint32_t segmentSize) noexcept {
	sockaddr_storage address;
	const socket_length length = ToSockaddr(to, Family, address);
	if (length == 0) return false;
	bool isSent = true;
	// The socket cuts a request into SegmentSize datagrams: a run of that size leaves in one request per chunk.
	const bool isSegmented = SegmentSize != 0 && segmentSize == SegmentSize;
	const uint32_t chunk = SegmentedChunk(segmentSize);
	size_t done = 0;
	do {
		const auto size = static_cast<uint32_t>((std::min)(bytes.size() - done, size_t{ chunk }));
		const uint32_t requests = isSegmented || size == 0 ? 1 : (size + segmentSize - 1) / segmentSize;
		uint64_t offset;
		if (SendsOutstanding + requests > MaxSendsPosted || RecordsStarted - RecordsReleased >= MaxSendsPosted
			|| !AllocateLocked(AddressStride + ((size + 15) & ~15u), offset)) {
			isSent = false;
			done += size;
			continue;
		}
		std::memset(SendArea.Bytes + offset, 0, AddressStride);
		std::memcpy(SendArea.Bytes + offset, &address, static_cast<size_t>(length));
		std::memcpy(SendArea.Bytes + offset + AddressStride, bytes.data() + done, size);
		send_record& record = SendRecords[RecordsStarted % MaxSendsPosted];
		record = { SendWritten, 0 };
		RIO_BUF remote = SendArea.Slice(offset, sizeof(SOCKADDR_INET));
		const uint32_t piece = isSegmented ? size : segmentSize;
		uint32_t sent = 0;
		do {
			RIO_BUF data = SendArea.Slice(offset + AddressStride + sent, (std::min)(piece, size - sent));
			if (!Rio->RIOSendEx(Queue, &data, 1, nullptr, &remote, nullptr, nullptr, RIO_MSG_DEFER,
				reinterpret_cast<PVOID>(static_cast<uintptr_t>(RecordsStarted)))) {
				isSent = false;
				break;
			}
			++record.Remaining;
			++SendsOutstanding;
			IsUncommitted = true;
			sent += data.Length;
		} while (sent < size);
		++RecordsStarted;
		done += size;
	} while (done < bytes.size());
	return isSent;
}

void udp_impl::CommitLocked() noexcept {
	if (!IsUncommitted) return;
	IsUncommitted = false;
	Rio->RIOSendEx(Queue, nullptr, 0, nullptr, nullptr, nullptr, nullptr, RIO_MSG_COMMIT_ONLY, nullptr);
}

void udp_impl::PostPendingLocked() noexcept {
	{
		std::scoped_lock lock(PendingLock);
		PendingRuns.swap(DrainingRuns);
		PendingBytes.swap(DrainingBytes);
		HasPending.store(false, std::memory_order_relaxed);
	}
	if (Socket != INVALID_SOCKET) {
		size_t offset = 0;
		for (const pending_run& run : DrainingRuns) {
			PostRunLocked(run.To, { DrainingBytes.data() + offset, run.Size }, run.SegmentSize);
			offset += run.Size;
		}
	}
	DrainingRuns.clear();
	DrainingBytes.clear();
}

void udp_impl::UnlockSending() noexcept {
	for (uint32_t round = 0;; ++round) {
		if (HasPending.load(std::memory_order_acquire)) {
			if (round == MaxDrainRounds) {
				// The senders keep this thread busy: the loop posts the rest, between its other events.
				SendLock.unlock();
				Loop->Wake();
				return;
			}
			if (Socket != INVALID_SOCKET) ReapSendsLocked();
			PostPendingLocked();
			if (Socket != INVALID_SOCKET) CommitLocked();
			continue;
		}
		SendLock.unlock();
		// Against a thread handing sends over while this one leaves: either it takes the lock, or this one sees them.
		std::atomic_thread_fence(std::memory_order_seq_cst);
		if (!HasPending.load(std::memory_order_relaxed) || !SendLock.try_lock()) return;
	}
}

bool udp_impl::SendRuns(std::span<const datagram_run> runs) noexcept {
	for (const datagram_run& run : runs) {
		if (run.SegmentSize == 0 || run.SegmentSize > MaxDatagramSize) return false;
	}
	if (!SendLock.try_lock()) {
		// Another thread is posting: it posts these too before it leaves, so this one does not wait for its system call.
		bool isHandedOver = false;
		{
			std::scoped_lock lock(PendingLock);
			if (PendingBytes.size() < MaxPendingBytes) {
				for (const datagram_run& run : runs) {
					PendingRuns.push_back({ *run.To, run.SegmentSize, static_cast<uint32_t>(run.Bytes.size()) });
					PendingBytes.insert(PendingBytes.end(), run.Bytes.begin(), run.Bytes.end());
				}
				HasPending.store(true, std::memory_order_relaxed);
				isHandedOver = true;
			}
		}
		if (isHandedOver) {
			std::atomic_thread_fence(std::memory_order_seq_cst);
			if (SendLock.try_lock()) UnlockSending();
			return true;
		}
		SendLock.lock();
	}
	bool isSent = Socket != INVALID_SOCKET;
	if (isSent) {
		ReapSendsLocked();
		if (HasPending.load(std::memory_order_acquire)) PostPendingLocked();
		for (const datagram_run& run : runs) isSent = PostRunLocked(*run.To, run.Bytes, run.SegmentSize) && isSent;
		CommitLocked();
	}
	UnlockSending();
	return isSent;
}
#else
static bool SendDatagram(native_socket socket, const sockaddr_storage& address, socket_length length,
	std::span<const uint8_t> datagram) noexcept {
	return sendto(socket, datagram.data(), datagram.size(), MSG_NOSIGNAL, reinterpret_cast<const sockaddr*>(&address), length)
		== static_cast<ssize_t>(datagram.size());
}

enum class segmented_result : uint8_t { SENT, DROPPED, UNSUPPORTED };

static segmented_result SendSegmented(native_socket socket, const sockaddr_storage& address, socket_length length,
	std::span<const uint8_t> datagrams, uint32_t segmentSize) noexcept {
	iovec buffer{ const_cast<uint8_t*>(datagrams.data()), datagrams.size() };
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(uint16_t))]{};
	msghdr header{};
	header.msg_name = const_cast<sockaddr_storage*>(&address);
	header.msg_namelen = length;
	header.msg_iov = &buffer;
	header.msg_iovlen = 1;
	header.msg_control = control;
	header.msg_controllen = sizeof(control);
	cmsghdr* option = CMSG_FIRSTHDR(&header);
	option->cmsg_level = SOL_UDP;
	option->cmsg_type = UDP_SEGMENT;
	option->cmsg_len = CMSG_LEN(sizeof(uint16_t));
	const uint16_t size = static_cast<uint16_t>(segmentSize);
	std::memcpy(CMSG_DATA(option), &size, sizeof(size));
	if (sendmsg(socket, &header, MSG_NOSIGNAL) == static_cast<ssize_t>(datagrams.size())) return segmented_result::SENT;
	const int error = errno;
	// EIO: the route's device cannot checksum the segments.
	const bool isUnsupported = error == EINVAL || error == EIO || error == ENOPROTOOPT || error == EOPNOTSUPP;
	return isUnsupported ? segmented_result::UNSUPPORTED : segmented_result::DROPPED;
}

bool udp_impl::SendRuns(std::span<const datagram_run> runs) noexcept {
	if (Socket == InvalidSocket) return false;
	bool isSent = true;
	for (const datagram_run& run : runs) {
		sockaddr_storage address;
		const socket_length length = ToSockaddr(*run.To, Family, address);
		if (length == 0 || run.SegmentSize == 0 || run.SegmentSize > MaxDatagramSize) {
			isSent = false;
			continue;
		}
		const uint32_t chunk = SegmentedChunk(run.SegmentSize);
		size_t done = 0;
		do {
			const std::span<const uint8_t> bytes = run.Bytes.subspan(done, (std::min)(run.Bytes.size() - done, size_t{ chunk }));
			done += bytes.size();
			segmented_result result = segmented_result::UNSUPPORTED;
			if (bytes.size() > run.SegmentSize && IsSegmenting.load(std::memory_order_relaxed)) {
				result = SendSegmented(Socket, address, length, bytes, run.SegmentSize);
				if (result == segmented_result::UNSUPPORTED) IsSegmenting.store(false, std::memory_order_relaxed);
			}
			if (result == segmented_result::SENT) continue;
			if (result == segmented_result::DROPPED) {
				isSent = false;
				continue;
			}
			size_t sent = 0;
			do {
				const std::span<const uint8_t> datagram = bytes.subspan(sent, (std::min)(bytes.size() - sent, size_t{ run.SegmentSize }));
				isSent = SendDatagram(Socket, address, length, datagram) && isSent;
				sent += datagram.size();
			} while (sent < bytes.size());
		} while (done < run.Bytes.size());
	}
	return isSent;
}
#endif

} // namespace detail

bool udp_socket::SendTo(const endpoint& to, std::span<const uint8_t> datagram) noexcept {
	if (datagram.size() > MaxDatagramSize) return false;
	const detail::datagram_run run{ &to, datagram, MaxDatagramSize };
	return static_cast<detail::udp_impl&>(*this).SendRuns({ &run, 1 });
}

bool udp_socket::SendSegments(const endpoint& to, std::span<const uint8_t> datagrams, uint32_t segmentSize) noexcept {
	if (segmentSize == 0 || segmentSize > MaxDatagramSize) return false;
	const detail::datagram_run run{ &to, datagrams, segmentSize };
	return static_cast<detail::udp_impl&>(*this).SendRuns({ &run, 1 });
}

bool udp_batch::Send(udp_socket& socket, const endpoint& to, std::span<const uint8_t> datagram) {
	if (datagram.size() > MaxDatagramSize) return false;
	if (m_Depth == 0 || datagram.empty()) return socket.SendTo(to, datagram);
	const uint32_t size = static_cast<uint32_t>(datagram.size());
	run* last = m_Runs.empty() ? nullptr : &m_Runs.back();
	const bool isJoining = last && &socket == last->Socket && to == last->To && size <= last->SegmentSize
		&& last->Size % last->SegmentSize == 0 && last->Size / last->SegmentSize < udp_socket::MaxSegments
		&& last->Size + size <= udp_socket::MaxSegmentedSize;
	if (isJoining) last->Size += size;
	else m_Runs.push_back({ &socket, to, size, size });
	m_Bytes.insert(m_Bytes.end(), datagram.begin(), datagram.end());
	return true;
}

void udp_batch::SendRuns(std::span<const uint8_t> bytes, std::span<const run> runs) noexcept {
	// Consecutive runs of one socket go in one call: on Windows one lock and one commit.
	detail::datagram_run group[16];
	size_t offset = 0;
	for (size_t index = 0; index < runs.size();) {
		udp_socket* socket = runs[index].Socket;
		size_t count = 0;
		for (; index < runs.size() && runs[index].Socket == socket && count < std::size(group); ++index, ++count) {
			group[count] = { &runs[index].To, bytes.subspan(offset, runs[index].Size), runs[index].SegmentSize };
			offset += runs[index].Size;
		}
		static_cast<detail::udp_impl*>(socket)->SendRuns({ group, count });
	}
}

void udp_batch::Flush() noexcept {
	SendRuns(m_Bytes, m_Runs);
	m_Bytes.clear();
	m_Runs.clear();
}

udp_batch::gathered& udp_batch::Spare() noexcept {
	thread_local gathered spare;
	return spare;
}

udp_batch::gathered udp_batch::Take() noexcept {
	gathered& spare = Spare();
	gathered taken;
	taken.Bytes.swap(m_Bytes);
	taken.Runs.swap(m_Runs);
	m_Bytes.swap(spare.Bytes);
	m_Runs.swap(spare.Runs);
	return taken;
}

void udp_batch::SendTaken(gathered& taken) noexcept {
	SendRuns(taken.Bytes, taken.Runs);
	// A burst (Tick resending a window) is not kept.
	if (taken.Bytes.capacity() > MaxSpareSize) return;
	taken.Bytes.clear();
	taken.Runs.clear();
	gathered& spare = Spare();
	spare.Bytes.swap(taken.Bytes);
	spare.Runs.swap(taken.Runs);
}

const endpoint& udp_socket::Local() const noexcept { return static_cast<const detail::udp_impl&>(*this).LocalAddress; }

const endpoint& tcp_listener::Local() const noexcept { return static_cast<const detail::listener_impl&>(*this).LocalAddress; }

bool tcp_connection::Send(std::span<const uint8_t> packet, packet_contents contents, bool isFlushed) noexcept {
	return static_cast<detail::connection_impl&>(*this).SendPacket(packet, contents, isFlushed);
}

void tcp_connection::Flush() noexcept { static_cast<detail::connection_impl&>(*this).Flush(); }

void tcp_connection::Close(bool flush) noexcept { static_cast<detail::connection_impl&>(*this).RequestClose(flush); }

bool tcp_connection::IsOpen() const noexcept {
	const auto& self = static_cast<const detail::connection_impl&>(*this);
	std::scoped_lock lock(self.Lock);
	return !self.IsFailed && !self.IsCloseRequested && !self.IsFailureRequested && self.Loop != nullptr;
}

void tcp_connection::PauseReceive(bool isPaused) {
	auto& self = static_cast<detail::connection_impl&>(*this);
	if (self.IsReceivePaused == isPaused) return;
	self.IsReceivePaused = isPaused;
	if (isPaused || self.IsReported) return;
	detail::io_loop_state* loop;
	{
		std::scoped_lock lock(self.Lock);
		loop = self.Loop;
	}
	if (loop != nullptr) loop->Resumed.push_back(self.shared_from_this());
}

bool tcp_connection::WatchDrain(uint64_t bytes) noexcept {
	auto& self = static_cast<detail::connection_impl&>(*this);
	std::scoped_lock lock(self.Lock);
	if (self.IsFailed || self.IsFailureRequested || self.Loop == nullptr || self.Queue.QueuedBytes() <= bytes) return false;
	self.DrainMark = bytes;
	return true;
}

const endpoint& tcp_connection::Remote() const noexcept { return static_cast<const detail::connection_impl&>(*this).RemoteAddress; }

endpoint tcp_connection::Local() const noexcept {
	const auto& self = static_cast<const detail::connection_impl&>(*this);
	std::scoped_lock lock(self.Lock);
	return self.LocalAddress;
}

connection_stats tcp_connection::Stats() const noexcept {
	const auto& self = static_cast<const detail::connection_impl&>(*this);
	std::scoped_lock lock(self.Lock);
	connection_stats stats;
	stats.PacketsSent = self.PacketsSent;
	stats.PacketsReceived = self.PacketsReceived.load(std::memory_order_relaxed);
	stats.PacketsDropped = self.PacketsDropped;
	stats.QueuedBytes = self.Queue.QueuedBytes();
	return stats;
}

endpoint Resolve(const std::string& host, uint16_t port, ip_family family, int& error) {
	// getaddrinfo would give the local machine.
	if (host.empty()) {
		error = EAI_NONAME;
		return {};
	}
#ifdef _WIN32
	WSADATA data;
	error = WSAStartup(MAKEWORD(2, 2), &data);
	if (error != 0) return {};
#endif
	addrinfo hints{};
	hints.ai_family = family == ip_family::IPV4 ? AF_INET : family == ip_family::IPV6 ? AF_INET6 : AF_UNSPEC;
	// One entry per address, instead of one per socket type.
	hints.ai_socktype = SOCK_DGRAM;
	addrinfo* found = nullptr;
	endpoint result;
	error = getaddrinfo(host.c_str(), nullptr, &hints, &found);
	if (error == 0) {
		for (const addrinfo* entry = found; entry && !result.IsValid(); entry = entry->ai_next) {
			result = detail::FromSockaddr(entry->ai_addr);
			// A mapped address asked as IPv6 comes back as IPv4.
			if (family != ip_family::NONE && result.Family != family) result = {};
		}
		freeaddrinfo(found);
		if (result.IsValid()) result.Port = port;
	}
#ifdef _WIN32
	WSACleanup();
#endif
	return result;
}

} // namespace net
