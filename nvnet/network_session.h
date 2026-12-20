#pragma once

// net::session_link: the per-packet engine of one session, the same on the server and the client once the handshake is
// done. It packs the messages sent together into shared packets, cuts larger ones into fragments and reassembles them,
// resends COMMANDs until acknowledged and delivers them in order (per lane: bulk or not), drops duplicates and replays,
// rolls the Signature, measures the round-trip time and sends the heartbeats. It seals every packet it sends and opens
// every packet it receives, dropping those altered, forged or already received. It never touches a socket: datagrams go
// out through link_host::SendDatagram and complete messages come out through link_host::DeliverMessage. It is used by one
// thread at a time (the network thread owning the session), and time is passed in, as microseconds of NowUs(), so tests
// can drive it with a simulated clock.
//
// Packing: a frame sent is added to the packet being filled, which leaves when the next frame does not fit, or when a
// call flushes it: Send and SendReliable unless asked not to, Flush, FlushAck, Tick, and the calls sending handshake
// answers, DISCONNECT, PROBE and ECHO_REQUEST. Frames received are handled in the order of their packet.
//
// A session runs over UDP or TCP, as its client chose. Both send the same packets (header, frames, sealing,
// heartbeats, echo, Signature roll); over TCP, whose connection is ordered and reliable, COMMANDs are sent once and
// never acknowledged or resent, packet numbers only have to grow (the sender may drop stale AUDIO and VIDEO before
// writing them), each COMMAND must be the next one, and the session never moves to another address.
//
// Congestion control (UDP): each side reports which packets arrived and when (FEEDBACK), and the other estimates from
// the reports the rate the path takes (network_congestion.h): TargetRate, told to link_host::OnRateChanged when it
// moves by an eighth. Paced (session_config::IsPaced), the link sends no faster: what Send and SendReliable cannot send
// at once waits in queues, by priority AUDIO, COMMANDs resent, COMMANDs, VIDEO, RAW, released by the next calls (Send,
// SendReliable, FlushAck, Tick). AUDIO and VIDEO waiting too long, or pushed out by newer ones, are dropped before they
// start; RAW is refused when the queue is full. Frames of the link itself (heartbeats, acknowledgements, reports,
// handshake answers, DISCONNECT, PROBE, echo) never wait.
//
// Peer clock: the Timestamps of the packets received, the arrival times the peer reports (FEEDBACK) and the heartbeat
// echo tell how the peer's clock relates to ours and the delay of each direction (network_clock.h): Stats().PeerClock.
//
// net::server_session: a session on the server, a session_link plus its lifecycle (authentication, connection,
// address migration, close) on a core::fsm_instance. All the sessions of a server share one definition, made by
// server_session::MakeDefinition.

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include "network_clock.h"
#include "network_congestion.h"
#include "network_crypto.h"
#include "network_endpoint.h"
#include "network_message.h"
#include "network_protocol.h"
#include "Tools/Core/fsm.h"

namespace net {

// Steady clock in microseconds: the time every function of this file takes, and the Timestamp sent in packets.
uint64_t NowUs() noexcept;

// COMMANDs sent and not yet acknowledged, per session: SendReliable refuses more.
inline constexpr uint32_t ReliableWindow = 1024;
// A COMMAND further than this from the previous of its lane is delivered after the one this far, already delivered then.
static_assert(ReliableWindow <= MaxOrderGap);
// Bulk COMMANDs are refused past this many in flight: the rest of the window stays for the others.
inline constexpr uint32_t BulkReliableWindow = ReliableWindow * 3 / 4;
// Over TCP, client::SendBulk and server::SendBulk refuse while the connection holds this many bytes the system has not
// taken: what waits behind them stays with the application, not ahead of the other messages. The handler's OnBulkReady
// follows a refusal once the connection is down to BulkStreamReadyMark.
inline constexpr uint64_t BulkStreamQueueLimit = 64 << 10;
inline constexpr uint64_t BulkStreamReadyMark = BulkStreamQueueLimit / 2;
// A COMMAND is at most 64 fragments: received fragments fit a 64-bit mask.
inline constexpr uint32_t MaxReliableFragments = 64;
inline constexpr uint32_t MaxReliableMessageLimit = MaxReliableFragments * MaxFragmentPayload;
// FragmentCount is 16 bits.
inline constexpr uint32_t MaxMessageLimit = 0xFFFF * MaxFragmentPayload;
// Recent unreliable messages remembered per channel, to drop the late fragments of messages completed or dropped. Older
// whole messages are taken: the packet window already drops copies.
inline constexpr uint32_t ReplayWindow = 64;
// Packet numbers remembered per session: a packet arriving after this many newer ones is dropped as too old. Wide enough
// for the reordering of a fast stream (10'000 packets/s reordered over 100 ms).
inline constexpr uint32_t PacketReplayWindow = 1024;
// Unreliable messages being reassembled at once per channel: a new one replaces the oldest.
inline constexpr uint32_t MaxPartialMessages = 8;
// A COMMAND is resent after 1.5 x RTT within these bounds, the delay doubling at each resend. The floor is above the
// queueing a busy receiver adds: losses are found sooner by the acknowledgements (LossDelayUs).
inline constexpr uint64_t MinResendDelayUs = 50'000;
inline constexpr uint64_t MaxResendDelayUs = 1'000'000;
// An unreliable message missing fragments is dropped after 2 x RTT within these bounds.
inline constexpr uint64_t MinReassemblyUs = 50'000;
inline constexpr uint64_t MaxReassemblyUs = 500'000;
// A new address must answer a PROBE within this time; PROBEs are resent every 1.5 x RTT, at least MinProbeIntervalUs apart.
inline constexpr uint32_t MigrationTimeoutMs = 1000;
inline constexpr uint64_t MinProbeIntervalUs = 50'000;
// After a failed migration, the next one waits this long.
inline constexpr uint64_t MigrationRetryDelayUs = 1'000'000;
// Bytes sent to an address not validated yet, per byte received from it: the server cannot be used to flood someone.
inline constexpr uint32_t UnvalidatedAmplification = 3;

struct session_config {
	// Both sides send a HEARTBEAT every period: it carries the round-trip echo and, from the server, the next Signature.
	uint32_t HeartbeatMs = 1000;
	// A session that receives nothing for this long is closed.
	uint32_t IdleTimeoutMs = 5000;
	// Client: how long a handshake attempt waits for an answer (HELLO until CHALLENGE, AUTH until ACCEPT, REJECT or PENDING).
	uint32_t HandshakeTimeoutMs = 5000;
	// Server: how long the application may take to accept or reject an authentication. Client: how long it waits for that
	// decision (plus HandshakeTimeoutMs) after PENDING over UDP, after sending AUTH over TCP.
	uint32_t AuthTimeoutMs = 10000;
	// Largest unreliable message, and largest message received at all. A session uses the smaller of the client's and the
	// server's, both ways.
	uint32_t MaxMessageSize = 1 << 20;
	// Largest COMMAND, also the smaller of both sides': larger data is sent in chunks by the application.
	uint32_t MaxReliableMessageSize = 64 << 10;
	// A COMMAND unacknowledged for this long closes the session.
	uint32_t ReliableTimeoutMs = 10000;
	// Messages waiting for the application, per session.
	uint32_t QueueSize = 512;
	// Round-trip time assumed until the first measurement.
	uint32_t InitialRttMs = 100;
	// UDP congestion control, in bytes per second of datagrams: the rate a session starts at, and the bounds it stays in.
	uint32_t InitialSendRate = 1 << 20;
	uint32_t MinSendRate = 32 << 10;
	uint32_t MaxSendRate = UINT32_MAX;
	// UDP: send no faster than the rate, messages waiting in queues. False sends at once, the rate being only estimated.
	bool IsPaced = true;
	// Paced: AUDIO and VIDEO waiting longer are dropped before they start.
	uint32_t MaxQueueDelayMs = 200;
	// Paced: bytes of AUDIO, VIDEO and RAW waiting. Beyond, the oldest VIDEO then AUDIO not started make room for new
	// AUDIO and VIDEO, and Send refuses what still does not fit.
	uint32_t MaxQueuedBytes = 4 << 20;

	constexpr bool IsValid() const noexcept {
		return HeartbeatMs > 0 && IdleTimeoutMs > HeartbeatMs && HandshakeTimeoutMs > 0 && AuthTimeoutMs > 0
			&& MaxMessageSize > 0 && MaxMessageSize <= MaxMessageLimit
			&& MaxReliableMessageSize > 0 && MaxReliableMessageSize <= MaxReliableMessageLimit && MaxReliableMessageSize <= MaxMessageSize
			&& ReliableTimeoutMs > 0 && QueueSize > 0 && InitialRttMs > 0
			&& MinSendRate > 0 && MinSendRate <= InitialSendRate && InitialSendRate <= MaxSendRate
			&& MaxQueueDelayMs > 0 && MaxQueuedBytes > 0;
	}
};

static_assert(session_config{}.IsValid());

enum class session_role : uint8_t {
	SERVER,  // proposes the next Signature in its heartbeats
	CLIENT,  // follows it
};

// How the packets of a session travel, chosen by the client; a server takes both.
enum class transport_type : uint8_t {
	UDP,  // lossy and reordered: COMMANDs are acknowledged and resent, and the session may move to another address
	TCP,  // one ordered, reliable connection: COMMANDs are sent once, and the session stays on its connection
};

// What a packet did, for the most telling of its frames: PROBE_ACKED, then TOO_LARGE or NO_MEMORY, then IGNORED, then
// ACCEPTED. MALFORMED and DISCONNECTED stop at their frame, after the frames before it were handled.
enum class receive_status : uint8_t {
	ACCEPTED,         // processed; messages may have been delivered
	IGNORED,          // duplicate message, a late copy, or an echo reply: normal on a lossy path
	REPLAYED,         // dropped: a packet number already received or too old, or an unexpected echo reply
	BAD_SIGNATURE,    // dropped silently: the sender does not hold the session
	BAD_MAC,          // dropped silently: not sealed by the peer, or altered on the way
	MALFORMED,        // inconsistent fragments or payload
	TOO_LARGE,        // a message above the size allowed
	NO_MEMORY,        // the pool is full: an unreliable message is lost, a COMMAND will be resent
	DISCONNECTED,     // the peer sent DISCONNECT: see PeerCloseReason()
	PROBE_ACKED,      // server: the client answered a PROBE, see ProbeNonce()
	UNKNOWN_SESSION,  // client: the server no longer knows this session
};

// The packet came from the holder of the session (right Signature, and opened with its key): it may move the session.
constexpr bool IsFromPeer(receive_status status) noexcept {
	return status != receive_status::REPLAYED && status != receive_status::BAD_SIGNATURE && status != receive_status::BAD_MAC
		&& status != receive_status::MALFORMED;
}

// What session_link::Unseal did with a datagram, for its Receive.
enum class unseal_result : uint8_t {
	SEALED,   // left for Receive to open
	OPENED,   // opened in place
	BAD_MAC,  // not sealed by the peer: Receive drops it after its other checks
};

struct link_stats {
	uint64_t DatagramsSent = 0;
	uint64_t DatagramsReceived = 0;
	uint64_t BytesSent = 0;
	uint64_t BytesReceived = 0;
	uint64_t MessagesSent = 0;
	uint64_t MessagesDelivered = 0;
	// COMMAND transmissions after the first.
	uint64_t Resends = 0;
	// Of those, sent before the resend delay: a COMMAND sent later was acknowledged first.
	uint64_t FastResends = 0;
	// Unreliable messages dropped with fragments missing.
	uint64_t IncompleteDropped = 0;
	uint64_t DuplicatesDropped = 0;
	// Round-trip time measured through an ECHO_REQUEST.
	uint64_t LastEchoRttUs = 0;
	// UDP: packets the peer reported received, and missing.
	uint64_t PacketsAcked = 0;
	uint64_t PacketsLost = 0;
	// Paced: AUDIO and VIDEO dropped from the queue (too old, or pushed out by newer), and messages Send or SendReliable
	// refused (queue full, ReliableWindow reached, pool full).
	uint64_t MessagesExpired = 0;
	uint64_t SendsRefused = 0;
	// Now, in bytes per second over UDP: the rate allowed, and what the peer reported receiving.
	uint64_t TargetRate = 0;
	uint64_t AckedRate = 0;
	// Now: bytes of AUDIO, VIDEO and RAW waiting to be sent.
	uint64_t QueuedBytes = 0;
	// Now: the peer's clock against ours, and the one-way delays. Started again when the peer moves to a new address.
	clock_estimate PeerClock;
};

class session_link;

// Where a datagram goes: the peer's address, or the new address it is being validated at (PROBEs only).
enum class datagram_route : uint8_t { PEER, CANDIDATE };

// What a session_link needs from its owner (the server session or the client).
class link_host {
public:
	// contents: for a TCP send queue falling behind (see tcp_connection::Send).
	virtual void SendDatagram(session_link& link, std::span<const uint8_t> datagram, datagram_route route, packet_contents contents) = 0;
	// A complete message: read it in place, or std::move it to keep it.
	virtual void DeliverMessage(session_link& link, message& received) = 0;
	// An unpredictable, non-zero value, for the Signatures the server hands out.
	virtual uint32_t NextSignature() = 0;
	// UDP: TargetRate moved by an eighth or more since last told (or since Open).
	virtual void OnRateChanged(session_link& link, uint64_t bytesPerSecond) { (void)link; (void)bytesPerSecond; }

protected:
	~link_host() = default;
};

namespace detail {
	// Copies the fragments of one message into a pool buffer, in any order, each once.
	struct fragment_assembly {
		enum class result : uint8_t { ADDED, DUPLICATE, COMPLETE, MALFORMED, TOO_LARGE, NO_MEMORY };

		message Data;
		// Fragments received: Bits for the first 64, ExtraBits for the others.
		uint64_t Bits = 0;
		std::vector<uint64_t> ExtraBits;
		uint64_t ExpiryUs = 0;
		uint32_t Sequence = 0;
		uint32_t Size = 0;
		uint16_t FragmentCount = 0;  // 0 while unused
		uint16_t Received = 0;

		bool IsActive() const noexcept { return FragmentCount != 0; }
		result Begin(message_pool& pool, uint32_t sequence, uint16_t fragmentCount, uint32_t maxSize, uint64_t expiryUs);
		result Add(uint16_t fragmentIndex, std::span<const uint8_t> payload);
		void Clear() noexcept;
	};

	// Slots for consecutive sequence numbers, indexed by sequence modulo a power of two. It starts empty and grows up to
	// ReliableWindow when needed, so a session with few COMMANDs in flight keeps a small ring.
	template <typename SLOT_T>
	class sequence_ring {
	public:
		uint32_t Capacity() const noexcept { return static_cast<uint32_t>(m_Slots.size()); }
		SLOT_T& At(uint32_t sequence) noexcept { return m_Slots[sequence & (m_Slots.size() - 1)]; }
		const SLOT_T& At(uint32_t sequence) const noexcept { return m_Slots[sequence & (m_Slots.size() - 1)]; }

		// Room for the sequences [first, first + count), keeping the slots of [first, first + Capacity()).
		void Reserve(uint32_t first, uint32_t count) {
			if (count <= Capacity()) return;
			const uint32_t capacity = (std::min)(ReliableWindow, (std::max)({ std::bit_ceil(count), Capacity() * 2, 8u }));
			std::vector<SLOT_T> slots(capacity);
			for (uint32_t offset = 0; offset < Capacity(); ++offset) {
				slots[(first + offset) & (capacity - 1)] = std::move(At(first + offset));
			}
			m_Slots = std::move(slots);
		}

	private:
		std::vector<SLOT_T> m_Slots;
	};

	// A queue on a ring that doubles when full.
	template <typename VALUE_T>
	class fifo {
	public:
		bool IsEmpty() const noexcept { return m_Count == 0; }
		uint32_t Size() const noexcept { return m_Count; }
		VALUE_T& operator[](uint32_t index) noexcept { return m_Items[(m_Head + index) & (m_Items.size() - 1)]; }
		VALUE_T& Front() noexcept { return m_Items[m_Head]; }

		void Push(VALUE_T&& value) {
			if (m_Count == m_Items.size()) {
				std::vector<VALUE_T> items((std::max)(m_Items.size() * 2, size_t{ 8 }));
				for (uint32_t index = 0; index < m_Count; ++index) items[index] = std::move((*this)[index]);
				m_Items = std::move(items);
				m_Head = 0;
			}
			m_Items[(m_Head + m_Count) & (m_Items.size() - 1)] = std::move(value);
			++m_Count;
		}
		// Removes the item at index, the ones before it moving up.
		void Remove(uint32_t index) {
			for (; index > 0; --index) (*this)[index] = std::move((*this)[index - 1]);
			m_Items[m_Head] = VALUE_T{};
			m_Head = (m_Head + 1) & (static_cast<uint32_t>(m_Items.size()) - 1);
			--m_Count;
		}
		void Clear() {
			while (m_Count != 0) Remove(0);
		}

	private:
		std::vector<VALUE_T> m_Items;
		uint32_t m_Head = 0;
		uint32_t m_Count = 0;
	};

	static_assert(std::has_single_bit(ReliableWindow));
	static_assert(std::has_single_bit(PacketReplayWindow) && PacketReplayWindow >= 64);
}

class session_link {
public:
	// config, pool and host must outlive the link.
	session_link(session_role role, transport_type transport, const session_config& config, message_pool& pool, link_host& host) noexcept;

	session_link(const session_link&) = delete;
	session_link& operator=(const session_link&) = delete;

	// Starts the session with the ClientId and first Signature of the ACCEPT, and the keys of the handshake: the server when
	// sending it, the client when receiving it.
	void Open(uint32_t clientId, uint32_t signature, const crypto::session_keys& keys, uint64_t nowUs) noexcept;
	// Idle time and heartbeats count from now: the server calls it when it sends ACCEPT, the session having waited for the
	// application since Open.
	void Restart(uint64_t nowUs) noexcept;

	// AUDIO, VIDEO or RAW, cut into fragments when larger than MaxFragmentPayload. False for another type, a message above
	// MaxMessageSize, or (paced) one that does not fit the queue. isFlushed false leaves the last packet to fill for the
	// next messages: see Flush.
	bool Send(data_type type, std::span<const uint8_t> data, uint64_t nowUs, bool isFlushed = true);
	// A COMMAND, delivered in order with the other COMMANDs of its lane (bulk or not). Over UDP it is kept and resent until
	// acknowledged: false when ReliableWindow COMMANDs are in flight or the pool has no room to keep it. Over TCP it is sent
	// once and not kept. False above MaxReliableMessageSize. isFlushed as for Send.
	// Bulk (paced only): it waits behind every other message, using what the path has left, and is refused past
	// BulkReliableWindow in flight; its ReliableTimeoutMs counts from its first transmission. A COMMAND sent after it may
	// be delivered before it: one lost does not hold the other lane back. Over TCP the connection keeps a single order.
	bool SendReliable(std::span<const uint8_t> data, uint64_t nowUs, bool isFlushed = true, bool isBulk = false);
	// Sends the packet being filled, if any: what Send and SendReliable left with isFlushed false, and the frames the link
	// added itself (heartbeats, PROBE_ACK).
	void Flush(uint64_t nowUs);
	// An AUTH-channel answer (PENDING, ACCEPT, REJECT) carrying this session's ClientId and Signature, sealed, alone in its
	// packet.
	void SendAuth(std::span<const uint8_t> payload, uint64_t nowUs);
	// After the frames waiting, in their packet.
	void SendDisconnect(close_reason reason, uint64_t nowUs);
	// Server: asks the new address to answer PROBE_ACK with this nonce. Sent alone through datagram_route::CANDIDATE, after
	// the frames waiting are flushed to the peer.
	void SendProbe(uint64_t nonce, uint64_t nowUs);
	// Sends an empty packet the peer reflects, after flushing; its round trip lands in Stats().LastEchoRttUs. Only the last
	// one sent is measured.
	void SendEchoRequest(uint64_t nowUs);

	// The peer moved to a new address: the round-trip time starts again from this sample, and COMMANDs waiting for their
	// acknowledgement are resent at the next Tick.
	void ResetPath(uint64_t rttSampleUs, uint64_t nowUs) noexcept;

	// A datagram of this session: `datagram` holds it whole and `header` was read from it by ReadHeader. Its last frame may
	// be delivered in place (a message not fragmented), the datagram then being moved from. `unsealed`: what Unseal did
	// with it. Frames the link answers (heartbeat, PROBE_ACK) wait in the packet being filled: the owner calls FlushAck
	// after its batch of datagrams.
	receive_status Receive(const packet_header& header, message& datagram, uint64_t nowUs,
		unseal_result unsealed = unseal_result::SEALED);
	// Opens the datagram's payload in place for Receive, reading nothing of the link but the keys Open set: the owner may
	// call it outside the lock of its other calls, while one of them runs, so they do not wait for the decryption. Echo
	// packets are left sealed: a reply is the request as it came, and opens with the other key.
	unseal_result Unseal(const packet_header& header, message& datagram) const noexcept { return Unseal(m_ReceiveKey, header, datagram); }
	// The same with this link's ReceiveKey, kept by the owner: it opens datagrams without touching the link at all.
	static unseal_result Unseal(const crypto::secret_key& receiveKey, const packet_header& header, message& datagram) noexcept;
	const crypto::secret_key& ReceiveKey() const noexcept { return m_ReceiveKey; }

	// Resends, heartbeats, delayed acknowledgements and reassembly timeouts, then FlushAck: call it often (every few
	// milliseconds).
	void Tick(uint64_t nowUs);
	// Releases what the pacer now allows, then Flush, or else an empty packet when acknowledgements are owed for COMMANDs
	// received; a FEEDBACK report goes along when due. The owner calls it after each batch of datagrams: waiting for the
	// next Tick would delay them by its period, or more where timers are coarse, and the peer would resend.
	void FlushAck(uint64_t nowUs);
	bool IsAckPending() const noexcept { return m_IsAckPending; }
	// Frames wait in the packet being filled.
	bool IsFlushPending() const noexcept { return m_PendingSize != 0; }

	uint32_t ClientId() const noexcept { return m_ClientId; }
	uint32_t Signature() const noexcept { return m_Signature; }
	session_role Role() const noexcept { return m_Role; }
	transport_type Transport() const noexcept { return m_Transport; }
	const session_config& Config() const noexcept { return m_Config; }
	uint64_t LastReceiveUs() const noexcept { return m_LastReceiveUs; }
	uint64_t RttUs() const noexcept { return m_SmoothedRttUs; }
	// RttUs is measured: before, it is the configured InitialRttMs.
	bool HasRttSample() const noexcept { return m_HasRttSample; }
	uint64_t RttVariationUs() const noexcept { return m_RttVariationUs; }
	uint32_t ReliableInFlight() const noexcept { return m_NextReliableSequence - m_OldestUnacked; }
	close_reason PeerCloseReason() const noexcept { return m_PeerCloseReason; }
	uint64_t ProbeNonce() const noexcept { return m_ProbeNonce; }
	const link_stats& Stats() const noexcept { return m_Stats; }
	// UDP: the rate the path takes, in bytes per second of datagrams. 0 over TCP, whose connection paces itself.
	uint64_t TargetRate() const noexcept { return m_Transport == transport_type::UDP ? m_Congestion.TargetRate() : 0; }
	const congestion_controller& Congestion() const noexcept { return m_Congestion; }
	bool IsPaced() const noexcept { return m_Transport == transport_type::UDP && m_Config.IsPaced; }
	// Messages waiting for the pacer.
	bool HasQueued() const noexcept { return m_QueuedCount != 0; }

	bool IsIdle(uint64_t nowUs) const noexcept;
	// A COMMAND has waited for its acknowledgement longer than ReliableTimeoutMs.
	bool IsReliableTimedOut(uint64_t nowUs) const noexcept;

private:
	using fragment_assembly = detail::fragment_assembly;

	static constexpr uint32_t UnreliableChannels = 3;  // AUDIO, VIDEO, RAW

	struct unreliable_channel {
		uint32_t SendSequence = 0;
		// Newest sequence completed, and in Seen bit i whether Highest - i was.
		uint32_t Highest = 0;
		uint64_t Seen = 0;
		std::array<fragment_assembly, MaxPartialMessages> Partials;
	};

	struct reliable_outgoing {
		message Data;
		// When SendReliable took it, or for a bulk COMMAND its first transmission (UINT64_MAX until then):
		// ReliableTimeoutMs counts from there.
		uint64_t FirstSentUs = 0;
		uint64_t LastSentUs = 0;
		// Of the last transmission's last fragment: orders the transmissions of all COMMANDs. UINT64_MAX while the first
		// waits in a queue.
		uint64_t LastPacketNumber = 0;
		uint64_t NextResendUs = 0;
		uint64_t ResendDelayUs = 0;
		uint16_t Transmissions = 0;  // 0 while the slot is free; counted when sent
		uint16_t OrderGap = 1;
		// Waits in a queue, for its first transmission or a resend: no timer runs.
		bool IsQueued = false;
	};

	// Queues of the pacer, in priority order.
	enum queue_index : uint32_t { AUDIO_QUEUE, RESEND_QUEUE, COMMAND_QUEUE, VIDEO_QUEUE, RAW_QUEUE, BULK_QUEUE, QUEUE_COUNT };

	// A message waiting for the pacer, from fragment NextFragment on.
	struct queued_message {
		// AUDIO, VIDEO and RAW: a copy of the fragments from FirstFragment on. COMMANDs: empty, the data is in m_Outgoing.
		message Data;
		uint64_t QueuedUs = 0;
		uint32_t Sequence = 0;
		uint16_t FragmentCount = 0;
		uint16_t FirstFragment = 0;
		uint16_t NextFragment = 0;
		// Fragments were sent: the message is no longer dropped.
		bool IsStarted = false;
	};

	struct reliable_incoming {
		fragment_assembly Assembly;
		// The COMMAND it is delivered after.
		uint32_t After = 0;
		bool IsComplete = false;
		// Its data went to the host; the slot stays until m_Ack passes it.
		bool IsDelivered = false;
	};

	static int ChannelOf(data_type type) noexcept;
	static int32_t Distance(uint32_t from, uint32_t to) noexcept { return static_cast<int32_t>(to - from); }

	// Adds a frame to the packet being filled, sending that packet first when the frame does not fit. Returns the number
	// of the packet the frame will travel in.
	uint64_t AppendFrame(const frame& value, uint64_t nowUs);
	uint64_t AppendControl(std::span<const uint8_t> payload, uint64_t nowUs);
	// Seals the packet being filled, even empty, with the next packet number, returned, and sends it.
	uint64_t SendPending(uint64_t nowUs, packet_flags flags = packet_flags::NONE, datagram_route route = datagram_route::PEER);
	// Returns the number of the packet the last fragment travels in. orderGap: see frame::OrderGap, for a COMMAND.
	uint64_t SendFragments(data_type type, uint32_t sequence, uint16_t orderGap, std::span<const uint8_t> data, uint64_t nowUs);
	// Appends the fragments from `next` on of a message of fragmentCount fragments, `data` starting at fragment `first`.
	// Paced, it stops before starting a packet the pacer does not allow. Returns the next fragment not appended;
	// packetNumber: the packet of the last one appended.
	uint32_t AppendFragments(data_type type, uint32_t sequence, uint16_t orderGap, uint32_t fragmentCount, std::span<const uint8_t> data,
		uint32_t first, uint32_t next, bool isPaced, uint64_t nowUs, uint64_t& packetNumber);
	void SendHeartbeat(uint64_t nowUs);
	void AppendFeedback(uint64_t nowUs);
	void OnPacketReport(uint64_t packetNumber, bool isReceived, uint64_t arrivalUs);
	void OnRateUpdated();

	// Pacing.
	static queue_index QueueOf(data_type type) noexcept;
	static data_type TypeOf(queue_index queue) noexcept;
	// No queue of this priority or higher holds anything: a message may go before the ones waiting.
	bool IsAhead(queue_index queue) const noexcept;
	void RefillPacer(uint64_t nowUs) noexcept;
	int64_t PacerDepth() const noexcept;
	bool HasBudget() const noexcept { return m_PacerCredit > 0; }
	bool Enqueue(data_type type, uint32_t sequence, uint32_t fragmentCount, std::span<const uint8_t> data, uint32_t next, uint64_t nowUs);
	void EnqueueCommand(queue_index queue, uint32_t sequence, uint32_t next, uint64_t nowUs);
	// Sends what the queues hold, by priority, while the pacer allows.
	void Release(uint64_t nowUs);
	// False when the pacer stopped it.
	bool ReleaseFront(queue_index queue, uint64_t nowUs);
	void RemoveQueued(queue_index queue, uint32_t index) noexcept;
	void DropStale(queue_index queue, uint64_t nowUs) noexcept;
	// Makes room by dropping the oldest VIDEO, else AUDIO, not started.
	bool DropOldestMedia() noexcept;
	void ScheduleResend(uint32_t sequence, reliable_outgoing& slot, uint64_t nowUs);
	void OnCommandSent(reliable_outgoing& slot, uint64_t packetNumber, bool isResend, uint64_t nowUs) noexcept;
	receive_status ReceiveEchoReply(const packet_header& header, std::span<uint8_t> text, const crypto::mac& tag, uint64_t datagramSize,
		uint64_t nowUs);

	// UDP: not too old, and not received yet. TCP: above every number received.
	bool IsNewPacket(uint64_t packetNumber) const noexcept;
	void MarkPacket(uint64_t packetNumber) noexcept;

	// The current, proposed or (for its grace period) previous Signature. Using the proposed one rolls it in, once the
	// packet is known to be authentic.
	bool IsKnownSignature(uint32_t signature, uint64_t nowUs) const noexcept;
	uint32_t NewSignature();
	void RollSignature(uint32_t signature, uint64_t nowUs) noexcept;
	void AddRttSample(uint64_t sampleUs) noexcept;
	uint64_t ResendDelayUs() const noexcept;
	uint64_t LossDelayUs() const noexcept;
	uint64_t ReassemblyTimeoutUs() const noexcept;

	void ProcessAcks(uint32_t ack, uint32_t ackBits, uint64_t nowUs);
	// A RECEIVED: bit i of bitmap, FirstSequence + i was received.
	void ProcessReceived(uint32_t firstSequence, std::span<const uint8_t> bitmap, uint64_t nowUs);
	// After acknowledging: moves m_OldestUnacked, and resends the lost when m_AckedPacketNumber moved from ackedPacketNumber.
	void FinishAcks(uint64_t ackedPacketNumber, uint64_t nowUs);
	void Acknowledge(uint32_t sequence, uint64_t nowUs);
	void ResendLost(uint64_t nowUs);
	void Resend(uint32_t sequence, reliable_outgoing& slot, uint64_t nowUs);
	// The frames of an opened datagram, in order.
	receive_status ReceiveFrames(const packet_header& header, message& datagram, uint64_t nowUs);
	receive_status ReceiveControl(const packet_header& header, std::span<const uint8_t> payload, uint64_t nowUs);
	// isLast: the packet's last frame, whose data may be taken in place.
	receive_status ReceiveUnreliable(const packet_header& header, const frame& value, message& datagram, bool isLast, uint64_t nowUs);
	receive_status ReceiveReliable(const packet_header& header, const frame& value, message& datagram, bool isLast);
	// The frame's data as a message of its own: the datagram, moved, for the last frame; a copy otherwise (empty when the
	// pool is full).
	message TakeFrame(const frame& value, message& datagram, bool isLast);
	void Stamp(message& received, const packet_header& header, const frame& value) const noexcept;
	void Deliver(message& received);
	// The new COMMAND at sequence, and those held waiting for it.
	void DeliverReliable(uint32_t sequence);
	// Delivers a COMMAND whose predecessor was, and moves m_Ack past the ones delivered.
	void DeliverSlot(uint32_t sequence);
	bool IsDeliveredReliable(uint32_t sequence) noexcept;
	uint16_t NextOrderGap(uint32_t sequence, bool isBulk) noexcept;
	void UpdateAckBits() noexcept;
	// The COMMANDs received past the reach of AckBits, in a RECEIVED.
	void AppendReceived(uint64_t nowUs);
	static void MarkSeen(unreliable_channel& channel, uint32_t sequence) noexcept;
	static bool WasSeen(const unreliable_channel& channel, uint32_t sequence, bool isWhole) noexcept;
	static receive_status StatusOf(fragment_assembly::result result) noexcept;

	const session_role m_Role;
	const transport_type m_Transport;
	const session_config& m_Config;
	message_pool& m_Pool;
	link_host& m_Host;

	uint32_t m_ClientId = 0;
	// Keys of the packets this side seals and of those it opens.
	crypto::secret_key m_SendKey;
	crypto::secret_key m_ReceiveKey;
	uint64_t m_NextPacketNumber = 1;
	// The packet being filled: its header is written when sent, its frames follow. It travels as m_NextPacketNumber.
	std::array<uint8_t, MaxDatagramSize> m_Pending;
	uint32_t m_PendingSize = 0;
	packet_contents m_PendingContents;
	// Newest packet number received, and in m_PacketWindow bit (n % PacketReplayWindow) whether n was, for the
	// PacketReplayWindow numbers up to it (UDP only).
	uint64_t m_HighestPacketNumber = 0;
	std::array<uint64_t, PacketReplayWindow / 64> m_PacketWindow{};
	// The ECHO_REQUEST waiting for its reply: a reply counts once, and only for the last request.
	uint64_t m_EchoPacketNumber = 0;
	// Put in every packet sent, and accepted.
	uint32_t m_Signature = 0;
	// The one before the last roll, accepted for two heartbeat periods: packets sent before the roll are still on the way.
	uint32_t m_PreviousSignature = 0;
	uint64_t m_PreviousSignatureExpiryUs = 0;
	// Server: proposed in the heartbeats and accepted; it becomes m_Signature when the client first uses it.
	uint32_t m_ProposedSignature = 0;

	uint64_t m_LastReceiveUs = 0;
	uint64_t m_NextHeartbeatUs = 0;
	// The peer's last heartbeat Timestamp and when it arrived, echoed in the next heartbeat sent.
	uint64_t m_EchoTimestamp = 0;
	uint64_t m_EchoReceivedUs = 0;
	// Reported in the next heartbeat sent: see heartbeat_payload::BestTimestamp. Over TCP a packet waits behind the ones
	// before it, so the best of all of them is far closer to the path's delay than any single one.
	uint64_t m_BestTimestamp = 0;
	uint64_t m_BestArrivalUs = 0;

	// RFC 6298 smoothing.
	uint64_t m_SmoothedRttUs;
	uint64_t m_RttVariationUs;
	uint64_t m_LatestRttUs;
	bool m_HasRttSample = false;

	std::array<unreliable_channel, UnreliableChannels> m_Unreliable;

	detail::sequence_ring<reliable_outgoing> m_Outgoing;
	uint32_t m_NextReliableSequence = 1;
	// Oldest COMMAND not acknowledged; equal to m_NextReliableSequence when none is in flight.
	uint32_t m_OldestUnacked = 1;
	// LastPacketNumber of the latest transmission acknowledged (first transmissions only: a resent COMMAND does not tell
	// which one was). Those sent before it and still unacknowledged after LossDelayUs are lost (RFC 8985).
	uint64_t m_AckedPacketNumber = 0;
	// The last COMMAND sent of each lane: not bulk, bulk.
	std::array<uint32_t, 2> m_LastOfLane{};

	detail::sequence_ring<reliable_incoming> m_Incoming;
	// Cumulative: every COMMAND up to m_Ack was received, and so delivered. Bit i of m_AckBits: m_Ack + 2 + i was received.
	uint32_t m_Ack = 0;
	uint32_t m_AckBits = 0;
	// Received COMMANDs waiting for the one they are delivered after.
	uint32_t m_HeldCount = 0;
	// A COMMAND arrived and no packet carried the acknowledgement yet: FlushAck or Tick sends a packet.
	bool m_IsAckPending = false;
	// One arrived past the reach of AckBits: FlushAck appends a RECEIVED.
	bool m_IsReceivedPending = false;

	close_reason m_PeerCloseReason = close_reason::NONE;
	uint64_t m_ProbeNonce = 0;
	link_stats m_Stats;

	// UDP congestion control: the reports this side writes, the packets it sent waiting for theirs, and the estimate.
	arrival_recorder m_Feedback;
	packet_history m_History;
	congestion_controller m_Congestion;
	uint64_t m_NotifiedRate = 0;
	// Token bucket, in bytes x 1'000'000: TargetRate per microsecond elapsed, at most PacerBurstUs of it.
	int64_t m_PacerCredit = 0;
	uint64_t m_PacerUpdatedUs = 0;
	std::array<detail::fifo<queued_message>, QUEUE_COUNT> m_Queues;
	uint32_t m_QueuedCount = 0;

	clock_estimator m_Clock;
};

// ====================================================================================================================

class server_session;

enum class session_state : uint8_t { AUTHENTICATING, CONNECTED, MIGRATING, CLOSED };
enum class session_event : uint8_t {
	ACCEPT,
	REJECT,
	CLOSE,
	PEER_DISCONNECTED,
	// The client sent its AUTH again: its PENDING or ACCEPT answer was lost.
	AUTH_REPEATED,
	// A packet of the session, newer than any from its address, came from another address.
	MIGRATION_CANDIDATE,
	PROBE_ACKED,
};
enum class session_timer : uint8_t { AUTH_TIMEOUT };
enum class session_transition : uint8_t {
	TO_CONNECTED_ACCEPTED,
	TO_MIGRATING,
	TO_CONNECTED_MIGRATED,
	TO_CONNECTED_MIGRATION_FAILED,
	TO_CLOSED_REJECTED,
	TO_CLOSED_AUTH_TIMEOUT,
	TO_CLOSED_REQUESTED,
	TO_CLOSED_BY_PEER,
	TO_CLOSED_IDLE,
	TO_CLOSED_RELIABLE_TIMEOUT,
};
enum class session_guard : uint8_t { IS_IDLE, IS_RELIABLE_TIMED_OUT, IS_MIGRATION_ALLOWED, IS_MIGRATION_EXPIRED, IS_PROBE_ANSWERED };
enum class session_action : uint8_t {
	MIRROR_STATE,
	TICK_LINK,
	SEND_ACCEPT,
	RESEND_ACCEPT,
	SEND_PENDING,
	SEND_REJECT,
	REJECT_AUTH_TIMEOUT,
	SEND_DISCONNECT,
	DISCONNECT_IDLE,
	DISCONNECT_RELIABLE_TIMEOUT,
	PEER_LEFT,
	START_MIGRATION,
	SEND_PROBE,
	SWITCH_ADDRESS,
	DROP_CANDIDATE,
	NOTIFY_CONNECTED,
	NOTIFY_CLOSED,
};

struct session_event_info {
	close_reason Reason = close_reason::NONE;
	uint64_t NowUs = 0;
	// The packet behind the event: its sender, size and header Timestamp.
	endpoint From;
	uint32_t DatagramSize = 0;
	uint64_t Timestamp = 0;
};

using session_definition = core::fsm_definition<server_session, session_event_info, session_state, session_event, session_timer,
	session_transition, session_guard, session_action>;
// Only the network thread drives a session.
using session_instance = core::fsm_instance<server_session, session_event_info, session_state, session_event, session_timer,
	session_transition, session_guard, session_action>;

// What a server_session needs from its server.
class server_session_host {
public:
	virtual void SendDatagram(server_session& session, const endpoint& to, std::span<const uint8_t> datagram, packet_contents contents) = 0;
	// A complete message: read it in place, or std::move it to keep it.
	virtual void DeliverMessage(server_session& session, message& received) = 0;
	// An unpredictable, non-zero value, for the Signatures handed out.
	virtual uint32_t NextSignature() = 0;
	virtual void OnSessionConnected(server_session& session) = 0;
	// The session now sends to session.Address(); it was at previous.
	virtual void OnSessionMigrated(server_session& session, const endpoint& previous) = 0;
	// The session is CLOSED. Do not destroy it during the call: it is still running; remove it afterwards.
	virtual void OnSessionClosed(server_session& session, close_reason reason) = 0;
	// See link_host::OnRateChanged.
	virtual void OnSessionRateChanged(server_session& session, uint64_t bytesPerSecond) { (void)session; (void)bytesPerSecond; }

protected:
	~server_session_host() = default;
};

// AUTHENTICATING  the client's AUTH was valid; the application has AuthTimeoutMs to Accept or Reject. A repeated AUTH
//                 gets PENDING. Closed by a DISCONNECT: the client left after PENDING.
// CONNECTED       ACCEPT sent: messages flow. A repeated AUTH gets the ACCEPT again. Closed by Close, a DISCONNECT,
//                 IdleTimeoutMs without a packet, or a COMMAND unacknowledged for ReliableTimeoutMs.
// MIGRATING       a packet of the session came from a new address: messages still flow to the old one while PROBEs go to
//                 the new one. A PROBE_ACK from it moves the session there; none within MigrationTimeoutMs keeps it where
//                 it was, and the next migration waits MigrationRetryDelayUs. A newer packet from a third address replaces
//                 the candidate, within the same deadline. Closes like CONNECTED. Over UDP only: a TCP session stays
//                 on its connection.
// CLOSED          the client was told why (REJECT or DISCONNECT, except when it left), and the host notified.
class server_session final : private link_host {
public:
	// The definition of every session of a server with this configuration. Its issues and warnings, and those of the
	// sessions, go to logSink too when there is one.
	static std::unique_ptr<session_definition> MakeDefinition(const session_config& config, nv::log_sink* logSink = nullptr);

	// address: where the client's AUTH came from, over transport. config: the server's, with the message sizes agreed with
	// this client; the session keeps a copy.
	server_session(const session_definition& definition, const session_config& config, message_pool& pool,
		server_session_host& host, transport_type transport, uint32_t clientId, uint32_t signature, const crypto::session_keys& keys,
		const endpoint& address, uint64_t nowUs);

	server_session(const server_session&) = delete;
	server_session& operator=(const server_session&) = delete;

	// Enters AUTHENTICATING. False when the definition is broken.
	bool Start();

	void Accept(uint64_t nowUs);
	void Reject(close_reason reason, uint64_t nowUs);
	void Close(close_reason reason, uint64_t nowUs);
	// The client sent its AUTH again.
	void RepeatAuth(uint64_t nowUs);

	// A datagram of this session from any address, taken while CONNECTED or MIGRATING. While AUTHENTICATING the client has
	// no session to send messages with: they are dropped, only a DISCONNECT counts. `unsealed`: what Link().Unseal did
	// with it.
	receive_status Receive(const packet_header& header, message& datagram, const endpoint& from, uint64_t nowUs,
		unseal_result unsealed = unseal_result::SEALED);
	void Tick(uint64_t nowUs);

	// The state entered last, also right during its entry actions (the instance updates its own after them).
	session_state State() const noexcept { return m_State; }
	close_reason CloseReason() const noexcept { return m_CloseReason; }
	uint32_t ClientId() const noexcept { return m_Link.ClientId(); }
	transport_type Transport() const noexcept { return m_Link.Transport(); }
	const endpoint& Address() const noexcept { return m_Address; }
	// The address being validated while MIGRATING.
	const endpoint& Candidate() const noexcept { return m_Candidate; }
	session_link& Link() noexcept { return m_Link; }
	const session_link& Link() const noexcept { return m_Link; }
	session_instance& Fsm() noexcept { return m_Fsm; }

private:
	void SendDatagram(session_link& link, std::span<const uint8_t> datagram, datagram_route route, packet_contents contents) override;
	void DeliverMessage(session_link& link, message& received) override;
	uint32_t NextSignature() override;
	void OnRateChanged(session_link& link, uint64_t bytesPerSecond) override;

	void SendAccept(uint64_t nowUs);
	void SendReject(close_reason reason, uint64_t nowUs);
	// Within the amplification limit and the probe interval.
	void TrySendProbe(uint64_t nowUs);
	void ClearCandidate() noexcept;

	server_session_host& m_Host;
	// Before m_Link, which refers to it.
	const session_config m_Config;
	session_link m_Link;
	close_reason m_CloseReason = close_reason::NONE;
	session_state m_State = session_state::AUTHENTICATING;

	endpoint m_Address;
	// Newest Timestamp received from m_Address: an older packet from elsewhere is a late copy, not a move.
	uint64_t m_HighestTimestamp = 0;

	endpoint m_Candidate;
	uint64_t m_CandidateHighestTimestamp = 0;
	uint64_t m_CandidateBytesReceived = 0;
	uint64_t m_CandidateBytesSent = 0;
	uint64_t m_ProbeNonce = 0;
	uint64_t m_NextProbeUs = 0;
	uint64_t m_LastProbeSentUs = 0;
	uint64_t m_MigrationDeadlineUs = 0;
	uint64_t m_NextMigrationAllowedUs = 0;

	session_instance m_Fsm;
};

} // namespace net
