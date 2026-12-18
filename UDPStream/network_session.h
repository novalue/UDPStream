#pragma once

// net::session_link: the per-packet engine of one session, the same on the server and the client once the handshake is
// done. It cuts messages into fragments and reassembles them, resends COMMANDs until acknowledged and delivers them in
// order, drops duplicates and replays, rolls the Signature, measures the round-trip time and sends the heartbeats. It
// seals every packet it sends and opens every packet it receives, dropping those altered, forged or already received.
// It never touches a socket: datagrams go out through link_host::SendDatagram and complete messages come out through
// link_host::DeliverMessage. It is used by one thread at a time (the network thread owning the session), and time is
// passed in, as microseconds of NowUs(), so tests can drive it with a simulated clock.
//
// A session runs over UDP or TCP, as its client chose. Both send the same packets (header, fragments, sealing,
// heartbeats, echo, Signature roll); over TCP, whose connection is ordered and reliable, COMMANDs are sent once and
// never acknowledged or resent, packet numbers only have to grow (the sender may drop stale AUDIO and VIDEO before
// writing them), each COMMAND must be the next one, and the session never moves to another address.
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

#include "network_crypto.h"
#include "network_endpoint.h"
#include "network_message.h"
#include "network_protocol.h"
#include "Tools/Core/fsm.h"

namespace net {

// Steady clock in microseconds: the time every function of this file takes, and the Timestamp sent in packets.
uint64_t NowUs() noexcept;

// COMMANDs sent and not yet acknowledged, per session: SendReliable refuses more.
inline constexpr uint32_t ReliableWindow = 256;
// A COMMAND is at most 64 fragments: received fragments fit a 64-bit mask.
inline constexpr uint32_t MaxReliableFragments = 64;
inline constexpr uint32_t MaxReliableMessageLimit = MaxReliableFragments * MaxFragmentPayload;
// FragmentCount is 16 bits.
inline constexpr uint32_t MaxMessageLimit = 0xFFFF * MaxFragmentPayload;
// Recent unreliable messages remembered per channel, to drop duplicates and replays.
inline constexpr uint32_t ReplayWindow = 64;
// Packet numbers remembered per session: a packet arriving after this many newer ones is dropped as too old. Wide enough
// for the reordering of a fast stream (10'000 packets/s reordered over 100 ms).
inline constexpr uint32_t PacketReplayWindow = 1024;
// Unreliable messages being reassembled at once per channel: a new one replaces the oldest.
inline constexpr uint32_t MaxPartialMessages = 8;
// A COMMAND is resent after 1.5 x RTT within these bounds, the delay doubling at each resend.
inline constexpr uint64_t MinResendDelayUs = 20'000;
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

	constexpr bool IsValid() const noexcept {
		return HeartbeatMs > 0 && IdleTimeoutMs > HeartbeatMs && HandshakeTimeoutMs > 0 && AuthTimeoutMs > 0
			&& MaxMessageSize > 0 && MaxMessageSize <= MaxMessageLimit
			&& MaxReliableMessageSize > 0 && MaxReliableMessageSize <= MaxReliableMessageLimit && MaxReliableMessageSize <= MaxMessageSize
			&& ReliableTimeoutMs > 0 && QueueSize > 0 && InitialRttMs > 0;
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

enum class receive_status : uint8_t {
	ACCEPTED,         // processed; a message may have been delivered
	IGNORED,          // duplicate message, a late copy, or an echo reply: normal on a lossy path
	REPLAYED,         // dropped before opening: a packet number already received or too old, or an unexpected echo reply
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

struct link_stats {
	uint64_t DatagramsSent = 0;
	uint64_t DatagramsReceived = 0;
	uint64_t BytesSent = 0;
	uint64_t BytesReceived = 0;
	uint64_t MessagesSent = 0;
	uint64_t MessagesDelivered = 0;
	// COMMAND transmissions after the first.
	uint64_t Resends = 0;
	// Unreliable messages dropped with fragments missing.
	uint64_t IncompleteDropped = 0;
	uint64_t DuplicatesDropped = 0;
	// Round-trip time measured through an ECHO_REQUEST.
	uint64_t LastEchoRttUs = 0;
};

class session_link;

// Where a datagram goes: the peer's address, or the new address it is being validated at (PROBEs only).
enum class datagram_route : uint8_t { PEER, CANDIDATE };

// What a session_link needs from its owner (the server session or the client).
class link_host {
public:
	virtual void SendDatagram(session_link& link, std::span<const uint8_t> datagram, datagram_route route) = 0;
	// A complete message: read it in place, or std::move it to keep it.
	virtual void DeliverMessage(session_link& link, message& received) = 0;
	// An unpredictable, non-zero value, for the Signatures the server hands out.
	virtual uint32_t NextSignature() = 0;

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

	// AUDIO, VIDEO or RAW, cut into fragments and sent now. False for another type, or a message above MaxMessageSize.
	bool Send(data_type type, std::span<const uint8_t> data, uint64_t nowUs);
	// A COMMAND, delivered in order. Over UDP it is kept and resent until acknowledged: false when ReliableWindow COMMANDs
	// are in flight or the pool has no room to keep it. Over TCP it is sent once and not kept. False above
	// MaxReliableMessageSize.
	bool SendReliable(std::span<const uint8_t> data, uint64_t nowUs);
	// An AUTH-channel answer (PENDING, ACCEPT, REJECT) carrying this session's ClientId and Signature, sealed.
	void SendAuth(std::span<const uint8_t> payload, uint64_t nowUs);
	void SendDisconnect(close_reason reason, uint64_t nowUs);
	// Server: asks the new address to answer PROBE_ACK with this nonce. Sent through datagram_route::CANDIDATE.
	void SendProbe(uint64_t nonce, uint64_t nowUs);
	// Sends a packet the peer reflects; its round trip lands in Stats().LastEchoRttUs. Only the last one sent is measured.
	void SendEchoRequest(uint64_t nowUs);

	// The peer moved to a new address: the round-trip time starts again from this sample, and COMMANDs waiting for their
	// acknowledgement are resent at the next Tick.
	void ResetPath(uint64_t rttSampleUs, uint64_t nowUs) noexcept;

	// A datagram of this session: `datagram` holds it whole and `header` was read from it by ReadHeader. The datagram
	// may be delivered in place (a message in one fragment) and is then moved from.
	receive_status Receive(const packet_header& header, message& datagram, uint64_t nowUs);

	// Resends, heartbeats, delayed acknowledgements and reassembly timeouts: call it often (every few milliseconds).
	void Tick(uint64_t nowUs);

	uint32_t ClientId() const noexcept { return m_ClientId; }
	uint32_t Signature() const noexcept { return m_Signature; }
	session_role Role() const noexcept { return m_Role; }
	transport_type Transport() const noexcept { return m_Transport; }
	const session_config& Config() const noexcept { return m_Config; }
	uint64_t LastReceiveUs() const noexcept { return m_LastReceiveUs; }
	uint64_t RttUs() const noexcept { return m_SmoothedRttUs; }
	uint64_t RttVariationUs() const noexcept { return m_RttVariationUs; }
	uint32_t ReliableInFlight() const noexcept { return m_NextReliableSequence - m_OldestUnacked; }
	close_reason PeerCloseReason() const noexcept { return m_PeerCloseReason; }
	uint64_t ProbeNonce() const noexcept { return m_ProbeNonce; }
	const link_stats& Stats() const noexcept { return m_Stats; }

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
		uint64_t FirstSentUs = 0;
		uint64_t NextResendUs = 0;
		uint64_t ResendDelayUs = 0;
		uint16_t Transmissions = 0;  // 0 while the slot is free
	};

	struct reliable_incoming {
		fragment_assembly Assembly;
		bool IsComplete = false;
	};

	static int ChannelOf(data_type type) noexcept;
	static int32_t Distance(uint32_t from, uint32_t to) noexcept { return static_cast<int32_t>(to - from); }

	packet_header MakeHeader(data_type type, uint32_t sequence, uint64_t nowUs) const noexcept;
	// Sealed with the next packet number, returned (0 when the payload does not fit).
	uint64_t SendPacket(const packet_header& header, std::span<const uint8_t> payload, datagram_route route = datagram_route::PEER);
	void SendFragments(data_type type, uint32_t sequence, std::span<const uint8_t> data, uint64_t nowUs);
	uint64_t SendControl(std::span<const uint8_t> payload, uint64_t nowUs, packet_flags flags = packet_flags::NONE,
		datagram_route route = datagram_route::PEER);
	void SendHeartbeat(uint64_t nowUs);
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
	uint64_t ReassemblyTimeoutUs() const noexcept;

	void ProcessAcks(uint32_t ack, uint32_t ackBits, uint64_t nowUs);
	void Acknowledge(uint32_t sequence, uint64_t nowUs);
	receive_status ReceiveControl(const packet_header& header, std::span<const uint8_t> payload, uint64_t nowUs);
	receive_status ReceiveUnreliable(const packet_header& header, message& datagram, uint64_t nowUs);
	receive_status ReceiveReliable(const packet_header& header, message& datagram, uint64_t nowUs);
	void Stamp(message& received, const packet_header& header) const noexcept;
	void Deliver(message& received);
	void DeliverReliableInOrder();
	void UpdateAckBits() noexcept;
	static void MarkSeen(unreliable_channel& channel, uint32_t sequence) noexcept;
	static bool WasSeen(const unreliable_channel& channel, uint32_t sequence) noexcept;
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

	// RFC 6298 smoothing.
	uint64_t m_SmoothedRttUs;
	uint64_t m_RttVariationUs;
	bool m_HasRttSample = false;

	std::array<unreliable_channel, UnreliableChannels> m_Unreliable;

	detail::sequence_ring<reliable_outgoing> m_Outgoing;
	uint32_t m_NextReliableSequence = 1;
	// Oldest COMMAND not acknowledged; equal to m_NextReliableSequence when none is in flight.
	uint32_t m_OldestUnacked = 1;

	detail::sequence_ring<reliable_incoming> m_Incoming;
	// Cumulative: every COMMAND up to m_Ack was delivered. Bit i of m_AckBits: m_Ack + 2 + i is held, waiting for the gap.
	uint32_t m_Ack = 0;
	uint32_t m_AckBits = 0;
	// A COMMAND arrived and no packet carried the acknowledgement yet: Tick sends an ACK.
	bool m_IsAckPending = false;

	close_reason m_PeerCloseReason = close_reason::NONE;
	uint64_t m_ProbeNonce = 0;
	link_stats m_Stats;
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
	virtual void SendDatagram(server_session& session, const endpoint& to, std::span<const uint8_t> datagram) = 0;
	// A complete message: read it in place, or std::move it to keep it.
	virtual void DeliverMessage(server_session& session, message& received) = 0;
	// An unpredictable, non-zero value, for the Signatures handed out.
	virtual uint32_t NextSignature() = 0;
	virtual void OnSessionConnected(server_session& session) = 0;
	// The session now sends to session.Address(); it was at previous.
	virtual void OnSessionMigrated(server_session& session, const endpoint& previous) = 0;
	// The session is CLOSED. Do not destroy it during the call: it is still running; remove it afterwards.
	virtual void OnSessionClosed(server_session& session, close_reason reason) = 0;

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
	// The definition of every session of a server with this configuration.
	static std::unique_ptr<session_definition> MakeDefinition(const session_config& config);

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

	// A datagram of this session from any address, taken while CONNECTED or MIGRATING; while AUTHENTICATING, only a
	// DISCONNECT is.
	receive_status Receive(const packet_header& header, message& datagram, const endpoint& from, uint64_t nowUs);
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
	void SendDatagram(session_link& link, std::span<const uint8_t> datagram, datagram_route route) override;
	void DeliverMessage(session_link& link, message& received) override;
	uint32_t NextSignature() override;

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
