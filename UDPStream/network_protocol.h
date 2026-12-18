#pragma once

// UDPStream wire protocol. One UDP datagram = packet_header (48 bytes) + payload, at most MaxDatagramSize bytes, so
// datagrams are never split by IP. Larger messages are cut into fragments, one per datagram, and reassembled. Over TCP
// the same packets follow each other on the connection, each one's length given by its header's PayloadSize.
//
// Channels (DataType):
//   AUTH     handshake, first payload byte is an auth_type:
//              client HELLO (padded to MaxDatagramSize)
//                -> server CHALLENGE(cookie, the server's X25519 key for the period, its signature by the server identity)
//              client AUTH(cookie, its own X25519 key, credentials encrypted with the shared key)
//                -> server PENDING while the application decides, then ACCEPT(ClientId, Signature) or REJECT(reason)
//            The server keeps no state before a valid cookie comes back, so spoofed HELLOs cost it nothing, and the
//            padded HELLO is larger than the CHALLENGE, so the server cannot be used to amplify traffic. A client that
//            knows the server's identity key checks the signature, so no one can pose as the server.
//   CONTROL  session upkeep, first payload byte is a control_type: HEARTBEAT, DISCONNECT, PROBE, PROBE_ACK, ...
//   AUDIO, VIDEO, RAW  unreliable: a message missing a fragment is dropped.
//   COMMAND  reliable and ordered: over UDP, resent until acknowledged by Ack/AckBits, which every packet carries; over
//            TCP, sent once.
//
// Encryption: once the handshake made the session keys, every packet is sealed with ChaCha20-Poly1305 by the key of its
// direction: the payload is encrypted and followed by a PacketTagSize-byte tag, the header stays readable (the server
// finds the session by it) and is authenticated with it. The nonce is the header's PacketNumber, counted per direction
// from 1, and the receiver drops numbers it already saw (over TCP, any not above the last), so no packet can be
// altered, forged or replayed. Only the
// handshake before the keys (HELLO, CHALLENGE, AUTH: PacketNumber 0) and UNKNOWN_SESSION, sent when the server has no
// session and so no key, are not sealed.
//
// The layout is written as-is, so the protocol is little-endian like every platform it targets.

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <type_traits>

namespace net {

static_assert(std::endian::native == std::endian::little, "The wire format is little-endian and copied as-is");

// The bytes 'N' 'V' at the start of every datagram.
inline constexpr uint16_t ProtocolMagic = 'N' | ('V' << 8);
inline constexpr uint8_t ProtocolVersion = 1;

// Small enough to cross any IPv4 or IPv6 path without IP fragmentation (IPv6 guarantees 1280 bytes, minus headers).
inline constexpr uint32_t MaxDatagramSize = 1200;
inline constexpr uint32_t HeaderSize = 48;
// Ends every sealed payload.
inline constexpr uint32_t PacketTagSize = 16;
// Payload of a datagram, and of a sealed one before its tag: the data carried by each fragment.
inline constexpr uint32_t MaxPayloadSize = MaxDatagramSize - HeaderSize;
inline constexpr uint32_t MaxFragmentPayload = MaxPayloadSize - PacketTagSize;

// The size of the keys and signature in the handshake.
inline constexpr uint32_t PublicKeySize = 32;
inline constexpr uint32_t KeySignatureSize = 64;

enum class data_type : uint8_t {
	UNKNOWN = 0,
	AUTH = 1,
	AUDIO = 2,
	VIDEO = 3,
	COMMAND = 4,
	CONTROL = 5,
	RAW = 6,
	COUNT
};

constexpr bool IsReliable(data_type type) noexcept { return type == data_type::COMMAND; }

enum class packet_flags : uint8_t {
	NONE = 0,
	// The receiver sends the packet back unchanged, with ECHO_REPLY instead: to measure latency and loss on demand.
	ECHO_REQUEST = 1 << 0,
	ECHO_REPLY = 1 << 1,
};

constexpr packet_flags operator|(packet_flags left, packet_flags right) noexcept {
	return static_cast<packet_flags>(static_cast<uint8_t>(left) | static_cast<uint8_t>(right));
}
constexpr bool HasFlag(packet_flags flags, packet_flags flag) noexcept {
	return (static_cast<uint8_t>(flags) & static_cast<uint8_t>(flag)) != 0;
}

struct packet_header {
	uint16_t Magic = ProtocolMagic;
	uint8_t Version = ProtocolVersion;
	data_type DataType = data_type::UNKNOWN;
	packet_flags Flags = packet_flags::NONE;
	uint8_t Reserved = 0;
	// Payload bytes after the header in this datagram.
	uint16_t PayloadSize = 0;
	// Given by the server in ACCEPT: slot index and generation of the session. 0 before.
	uint32_t ClientId = 0;
	// Rolling token: the server sends a new one in each HEARTBEAT and accepts the previous one for a grace period.
	uint32_t Signature = 0;
	// Sender's steady clock in microseconds when sent: gives jitter, and round-trip time through HEARTBEAT echoes.
	uint64_t Timestamp = 0;
	// Message number, counted per channel and per session from 1.
	uint32_t Sequence = 0;
	// Position of this fragment in the message: FragmentIndex < FragmentCount, and FragmentCount is 1 when not split.
	uint16_t FragmentIndex = 0;
	uint16_t FragmentCount = 1;
	// Cumulative: every reliable (COMMAND) sequence up to Ack was received, 0 for none. Ack + 1 is then missing, and AckBits
	// bit i is set when Ack + 2 + i was received, so the sender resends only the gaps.
	uint32_t Ack = 0;
	uint32_t AckBits = 0;
	// The nonce of the sealed payload: counted from 1 per session and direction, never twice. 0 when not sealed.
	uint64_t PacketNumber = 0;
};

// Every field sits at its natural alignment, so the layout has no padding and needs no packing.
static_assert(sizeof(packet_header) == HeaderSize);
static_assert(offsetof(packet_header, PayloadSize) == 6 && offsetof(packet_header, ClientId) == 8);
static_assert(offsetof(packet_header, Timestamp) == 16 && offsetof(packet_header, Sequence) == 24);
static_assert(offsetof(packet_header, FragmentIndex) == 28 && offsetof(packet_header, Ack) == 32);
static_assert(offsetof(packet_header, PacketNumber) == 40);
static_assert(std::is_trivially_copyable_v<packet_header>);

// Why a session ended or a handshake was refused, sent in REJECT and DISCONNECT.
enum class close_reason : uint8_t {
	NONE = 0,
	LEAVING = 1,             // the peer closed on purpose
	SERVER_STOPPING = 2,
	KICKED = 3,
	BANNED = 4,
	IDLE_TIMEOUT = 5,
	AUTH_REJECTED = 6,
	AUTH_TIMEOUT = 7,
	SERVER_FULL = 8,
	RELIABLE_TIMEOUT = 9,    // a COMMAND stayed unacknowledged too long
	PROTOCOL_ERROR = 10,
	VERSION_MISMATCH = 11,
	// Local only, never sent: what the client saw happen.
	UNREACHABLE = 12,        // the server did not answer the handshake, or the TCP connection could not be made
	CONNECTION_LOST = 13,    // the TCP connection dropped without a DISCONNECT
	SESSION_LOST = 14,       // the server no longer knows the session (UNKNOWN_SESSION)
};

// First payload byte on the AUTH channel.
enum class auth_type : uint8_t {
	HELLO = 1,
	CHALLENGE = 2,
	AUTH = 3,
	ACCEPT = 4,
	REJECT = 5,
	// The AUTH arrived and the application has not decided yet: the client keeps waiting.
	PENDING = 6,
};

// First payload byte on the CONTROL channel.
enum class control_type : uint8_t {
	HEARTBEAT = 1,
	DISCONNECT = 2,
	// Sent to a session's new address before switching to it; the client answers PROBE_ACK with the same nonce. Both are
	// sealed, so only the client can answer, even to someone who sees the PROBE.
	PROBE = 3,
	PROBE_ACK = 4,
	// The server has no session for this ClientId (expired or restarted): the client starts a new handshake. Its header
	// repeats the ClientId and Signature of the packet it answers, and the client only believes it for its own ones.
	UNKNOWN_SESSION = 5,
	// Carries only the header's Ack and AckBits, when no other packet left in time to carry them.
	ACK = 6,
};

// Payloads start right after the header, at any alignment, so they are packed and read with ReadPayload.
#pragma pack(push, 1)

struct challenge_payload {
	auth_type Type = auth_type::CHALLENGE;
	// Proves in AUTH that the client receives at its address: a keyed hash of the address and the time.
	uint64_t CookieTime = 0;
	uint64_t CookieHash = 0;
	// The server's X25519 key for the period of CookieTime, and its signature by the server identity (see PeriodKeyMessage).
	uint8_t ServerKey[PublicKeySize] = {};
	uint8_t ServerKeySignature[KeySignatureSize] = {};
};

// Padded to a full datagram: never smaller than the CHALLENGE answer, and it checks the path carries MaxDatagramSize.
struct hello_payload {
	auth_type Type = auth_type::HELLO;
	uint8_t Padding[MaxPayloadSize - 1] = {};
};

// Followed by the application credentials encrypted with the Auth key of the handshake, then their PacketTagSize tag.
// The fields before the credentials are authenticated with them.
struct auth_payload {
	auth_type Type = auth_type::AUTH;
	uint64_t CookieTime = 0;
	uint64_t CookieHash = 0;
	// A new X25519 key for each handshake.
	uint8_t ClientKey[PublicKeySize] = {};
	// The largest messages the client takes: the session uses the smaller of both sides' limits.
	uint32_t MaxMessageSize = 0;
	uint32_t MaxReliableMessageSize = 0;
};

// The header carries the new ClientId and first Signature; the payload the session settings the client must follow.
struct accept_payload {
	auth_type Type = auth_type::ACCEPT;
	uint32_t HeartbeatMs = 0;
	uint32_t IdleTimeoutMs = 0;
	uint32_t MaxMessageSize = 0;
	uint32_t MaxReliableMessageSize = 0;
};

struct reject_payload {
	auth_type Type = auth_type::REJECT;
	close_reason Reason = close_reason::NONE;
};

// Sent by both sides every heartbeat period, whatever else was sent: it carries the round-trip echo and the Signature roll.
struct heartbeat_payload {
	control_type Type = control_type::HEARTBEAT;
	// From the server: the Signature to use from now on. From the client: 0.
	uint32_t NextSignature = 0;
	// The peer's last Timestamp received and how long it was held before this reply: round-trip time is
	// now - EchoTimestamp - EchoHoldUs, with no clock synchronisation.
	uint64_t EchoTimestamp = 0;
	uint32_t EchoHoldUs = 0;
};

struct disconnect_payload {
	control_type Type = control_type::DISCONNECT;
	close_reason Reason = close_reason::NONE;
};

struct probe_payload {
	control_type Type = control_type::PROBE;
	uint64_t Nonce = 0;
};

#pragma pack(pop)

static_assert(sizeof(hello_payload) == MaxPayloadSize);
static_assert(sizeof(hello_payload) >= sizeof(challenge_payload), "HELLO must not be smaller than its answer");
static_assert(sizeof(heartbeat_payload) == 17 && sizeof(accept_payload) == 17);
static_assert(sizeof(challenge_payload) == 113 && sizeof(auth_payload) == 57);

// Largest credentials an AUTH carries.
inline constexpr uint32_t MaxCredentialsSize = MaxPayloadSize - sizeof(auth_payload) - PacketTagSize;

// What the server identity signs in a CHALLENGE: a fixed prefix, so the signature means nothing elsewhere, and the key.
using period_key_message = std::array<uint8_t, 24 + PublicKeySize>;
inline period_key_message PeriodKeyMessage(const uint8_t (&serverKey)[PublicKeySize]) noexcept {
	static constexpr char Prefix[25] = "UDPStream v1 period key\0";
	period_key_message message{};
	std::memcpy(message.data(), Prefix, 24);
	std::memcpy(message.data() + 24, serverKey, PublicKeySize);
	return message;
}

enum class header_status : uint8_t {
	VALID,
	FOREIGN,           // not this protocol: drop silently
	VERSION_MISMATCH,  // this protocol, another version: a HELLO gets REJECT(VERSION_MISMATCH)
	MALFORMED,         // sizes or fields are inconsistent: drop
};

// Checks a received datagram and copies its header.
inline header_status ReadHeader(std::span<const uint8_t> datagram, packet_header& header) noexcept {
	if (datagram.size() < HeaderSize || datagram.size() > MaxDatagramSize) return header_status::FOREIGN;
	std::memcpy(&header, datagram.data(), HeaderSize);
	if (header.Magic != ProtocolMagic) return header_status::FOREIGN;
	if (header.Version != ProtocolVersion) return header_status::VERSION_MISMATCH;

	const bool isValid = header.PayloadSize == datagram.size() - HeaderSize
		&& header.DataType > data_type::UNKNOWN && header.DataType < data_type::COUNT
		&& header.FragmentCount >= 1 && header.FragmentIndex < header.FragmentCount
		&& header.Reserved == 0;
	return isValid ? header_status::VALID : header_status::MALFORMED;
}

// The payload of a datagram whose header was read by ReadHeader.
inline std::span<const uint8_t> PayloadOf(std::span<const uint8_t> datagram) noexcept {
	return datagram.subspan(HeaderSize);
}

// Copies a fixed payload struct from the start of a payload; false when the payload is too short.
template <typename PAYLOAD_T>
bool ReadPayload(std::span<const uint8_t> payload, PAYLOAD_T& value) noexcept {
	static_assert(std::is_trivially_copyable_v<PAYLOAD_T>);
	if (payload.size() < sizeof(PAYLOAD_T)) return false;
	std::memcpy(&value, payload.data(), sizeof(PAYLOAD_T));
	return true;
}

// Writes header + payload into a datagram buffer and sets PayloadSize. Returns the datagram size, 0 when it does not fit.
inline uint32_t WriteDatagram(std::span<uint8_t> datagram, packet_header header, std::span<const uint8_t> payload) noexcept {
	const size_t size = HeaderSize + payload.size();
	if (size > MaxDatagramSize || size > datagram.size()) return 0;
	header.PayloadSize = static_cast<uint16_t>(payload.size());
	std::memcpy(datagram.data(), &header, HeaderSize);
	if (!payload.empty()) std::memcpy(datagram.data() + HeaderSize, payload.data(), payload.size());
	return static_cast<uint32_t>(size);
}

template <typename PAYLOAD_T>
std::span<const uint8_t> BytesOf(const PAYLOAD_T& value) noexcept {
	static_assert(std::is_trivially_copyable_v<PAYLOAD_T>);
	return { reinterpret_cast<const uint8_t*>(&value), sizeof(PAYLOAD_T) };
}

} // namespace net
