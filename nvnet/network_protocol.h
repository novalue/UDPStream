#pragma once

// nvnet wire protocol. One UDP datagram = packet_header (40 bytes) + payload, at most MaxDatagramSize bytes, so
// datagrams are never split by IP. The payload is a series of frames, each a message or a fragment of one: messages sent
// together share a datagram while they fit. A larger message is cut into fragments of MaxFragmentPayload bytes, each
// filling a datagram but the last, and reassembled. Over TCP the same packets follow each other on the connection, each
// one's length given by its header's PayloadSize.
//
// Frames: a Type byte (the data_type, and FragmentedFrameBit for a fragment) and the Size of the data, then:
//   CONTROL, AUTH                      nothing                         3 bytes before the data
//   AUDIO, VIDEO, RAW                  Sequence                        7 bytes
//   ... a fragment                     Sequence, FragmentIndex, Count  11 bytes
//   COMMAND                            the same, then OrderGap         9 or 13 bytes
// A packet without frames carries only the acknowledgements of its header.
//
// Channels (frame Type):
//   AUTH     handshake, first data byte is an auth_type:
//              client HELLO (padded to MaxDatagramSize)
//                -> server CHALLENGE(cookie, the server's X25519 key for the period, its signature by the server identity,
//                   the identity's public key)
//              client AUTH(cookie, its own X25519 key, credentials encrypted with the shared key)
//                -> server PENDING while the application decides, then ACCEPT(ClientId, Signature) or REJECT(reason)
//            The server keeps no state before a valid cookie comes back, so spoofed HELLOs cost it nothing, and the
//            padded HELLO is larger than the CHALLENGE, so the server cannot be used to amplify traffic. A client that
//            knows the server's identity key checks the signature, so no one can pose as the server; one that does not
//            yet may take the key the CHALLENGE gives, and pin it from then on (trust on first use).
//   CONTROL  session upkeep, first data byte is a control_type: HEARTBEAT, DISCONNECT, PROBE, PROBE_ACK, ...
//   AUDIO, VIDEO, RAW  unreliable: a message missing a fragment is dropped.
//   COMMAND  reliable and ordered: over UDP, resent until acknowledged by Ack/AckBits, which every packet carries, or for
//            those further by RECEIVED; over TCP, sent once. Ordered per lane: OrderGap counts back to the previous
//            COMMAND of the same lane, the one it is delivered after, so a COMMAND does not wait for a lost one of another
//            lane (bulk data).
//
// Encryption: once the handshake made the session keys, every packet is sealed with ChaCha20-Poly1305 by the key of its
// direction: the payload (the frames) is encrypted and followed by a PacketTagSize-byte tag, the header stays readable (the
// server finds the session by it) and is authenticated with it. The nonce is the header's PacketNumber, counted per
// direction from 1, and the receiver drops numbers it already saw (over TCP, any not above the last), so no packet can be
// altered, forged or replayed. Only the handshake before the keys (HELLO, CHALLENGE, AUTH: PacketNumber 0) and
// UNKNOWN_SESSION, sent when the server has no session and so no key, are not sealed; each of them is one frame.
//
// The layout is written as-is, so the protocol is little-endian like every platform it targets.

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <type_traits>

namespace net {

static_assert(std::endian::native == std::endian::little, "The wire format is little-endian and copied as-is");

// The bytes 'N' 'V' at the start of every datagram.
inline constexpr uint16_t ProtocolMagic = 'N' | ('V' << 8);
inline constexpr uint8_t ProtocolVersion = 6;

// Small enough to cross any IPv4 or IPv6 path without IP fragmentation (IPv6 guarantees 1280 bytes, minus headers).
inline constexpr uint32_t MaxDatagramSize = 1200;
inline constexpr uint32_t HeaderSize = 40;
// Ends every sealed payload.
inline constexpr uint32_t PacketTagSize = 16;
inline constexpr uint32_t MaxPayloadSize = MaxDatagramSize - HeaderSize;
// The frames of a sealed packet.
inline constexpr uint32_t MaxFramesSize = MaxPayloadSize - PacketTagSize;

// Frame headers: Type and Size; then Sequence; then FragmentIndex and FragmentCount.
inline constexpr uint32_t FrameHeaderSize = 3;
inline constexpr uint32_t SequencedFrameHeaderSize = 7;
inline constexpr uint32_t FragmentFrameHeaderSize = 11;
// Ends the header of a COMMAND frame.
inline constexpr uint32_t OrderGapSize = 2;
inline constexpr uint32_t MaxOrderGap = UINT16_MAX;
// In a frame's Type byte.
inline constexpr uint8_t FragmentedFrameBit = 0x80;
// The data of each fragment but the last: a COMMAND fragment fills a sealed packet.
inline constexpr uint32_t MaxFragmentPayload = MaxFramesSize - FragmentFrameHeaderSize - OrderGapSize;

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
// Messages numbered per channel: their frames carry a Sequence.
constexpr bool IsSequenced(data_type type) noexcept {
	return type == data_type::AUDIO || type == data_type::VIDEO || type == data_type::COMMAND || type == data_type::RAW;
}

// Not on the wire: what a sealed packet holds, for a TCP send queue falling behind, which drops stale AUDIO and VIDEO.
// Type is the first frame's when every frame is AUDIO or VIDEO, UNKNOWN for a packet never to drop.
struct packet_contents {
	data_type Type = data_type::UNKNOWN;
	uint32_t Sequence = 0;
};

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
	packet_flags Flags = packet_flags::NONE;
	// Payload bytes after the header in this datagram: the frames, and the tag when sealed.
	uint16_t PayloadSize = 0;
	uint16_t Reserved = 0;
	// Given by the server in ACCEPT: slot index and generation of the session. 0 before.
	uint32_t ClientId = 0;
	// Rolling token: the server sends a new one in each HEARTBEAT and accepts the previous one for a grace period.
	uint32_t Signature = 0;
	// Sender's steady clock in microseconds when sent: gives jitter, and round-trip time through HEARTBEAT echoes.
	uint64_t Timestamp = 0;
	// Cumulative: every reliable (COMMAND) sequence up to Ack was received, 0 for none. Ack + 1 is then missing, and AckBits
	// bit i is set when Ack + 2 + i was received, so the sender resends only the gaps.
	uint32_t Ack = 0;
	uint32_t AckBits = 0;
	// The nonce of the sealed payload: counted from 1 per session and direction, never twice. 0 when not sealed.
	uint64_t PacketNumber = 0;
};

// Every field sits at its natural alignment, so the layout has no padding and needs no packing.
static_assert(sizeof(packet_header) == HeaderSize);
static_assert(offsetof(packet_header, PayloadSize) == 4 && offsetof(packet_header, ClientId) == 8);
static_assert(offsetof(packet_header, Timestamp) == 16 && offsetof(packet_header, Ack) == 24);
static_assert(offsetof(packet_header, PacketNumber) == 32);
static_assert(std::is_trivially_copyable_v<packet_header>);

// One frame of a payload: a message, or a fragment of one. Data points into the payload read, or to the data to write.
struct frame {
	data_type Type = data_type::UNKNOWN;
	// Message number, counted per channel and per session from 1; 0 for CONTROL and AUTH.
	uint32_t Sequence = 0;
	// Position of this fragment in the message: FragmentIndex < FragmentCount, and FragmentCount is 1 when not split.
	uint16_t FragmentIndex = 0;
	uint16_t FragmentCount = 1;
	// COMMAND: delivered after the COMMAND Sequence - OrderGap, 1 to MaxOrderGap.
	uint16_t OrderGap = 1;
	std::span<const uint8_t> Data;
};

constexpr uint32_t FrameSize(data_type type, bool isFragmented, size_t dataSize) noexcept {
	const uint32_t headerSize = !IsSequenced(type) ? FrameHeaderSize : isFragmented ? FragmentFrameHeaderSize : SequencedFrameHeaderSize;
	return headerSize + (IsReliable(type) ? OrderGapSize : 0) + static_cast<uint32_t>(dataSize);
}

// The largest frames fill a sealed packet.
static_assert(FrameSize(data_type::COMMAND, true, MaxFragmentPayload) == MaxFramesSize);
static_assert(FrameSize(data_type::COMMAND, false, MaxFragmentPayload) < MaxFramesSize);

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

constexpr std::string_view NameOf(close_reason reason) noexcept {
	switch (reason) {
		case close_reason::NONE: return "NONE";
		case close_reason::LEAVING: return "LEAVING";
		case close_reason::SERVER_STOPPING: return "SERVER_STOPPING";
		case close_reason::KICKED: return "KICKED";
		case close_reason::BANNED: return "BANNED";
		case close_reason::IDLE_TIMEOUT: return "IDLE_TIMEOUT";
		case close_reason::AUTH_REJECTED: return "AUTH_REJECTED";
		case close_reason::AUTH_TIMEOUT: return "AUTH_TIMEOUT";
		case close_reason::SERVER_FULL: return "SERVER_FULL";
		case close_reason::RELIABLE_TIMEOUT: return "RELIABLE_TIMEOUT";
		case close_reason::PROTOCOL_ERROR: return "PROTOCOL_ERROR";
		case close_reason::VERSION_MISMATCH: return "VERSION_MISMATCH";
		case close_reason::UNREACHABLE: return "UNREACHABLE";
		case close_reason::CONNECTION_LOST: return "CONNECTION_LOST";
		case close_reason::SESSION_LOST: return "SESSION_LOST";
	}
	return "UNKNOWN";
}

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
	// Over UDP: which packets arrived and when, for the sender's congestion control (see network_congestion.h).
	FEEDBACK = 6,
	// Over UDP: COMMANDs received further than the header's AckBits reach, so the sender does not resend them.
	RECEIVED = 7,
};

// Frame data is at any alignment, so these are packed and read with ReadPayload.
#pragma pack(push, 1)

struct challenge_payload {
	auth_type Type = auth_type::CHALLENGE;
	// Proves in AUTH that the client receives at its address: a keyed hash of the address and the time.
	uint64_t CookieTime = 0;
	uint64_t CookieHash = 0;
	// How long the server takes the cookie: an AUTH unanswered by then asks for a new one.
	uint32_t CookieLifetimeMs = 0;
	// The server's X25519 key for the period of CookieTime, and its signature by the server identity (see PeriodKeyMessage).
	uint8_t ServerKey[PublicKeySize] = {};
	uint8_t ServerKeySignature[KeySignatureSize] = {};
	// The public key of the server identity, which made the signature.
	uint8_t ServerIdentity[PublicKeySize] = {};
};

// Padded to a full datagram: never smaller than the CHALLENGE answer, and it checks the path carries MaxDatagramSize.
struct hello_payload {
	auth_type Type = auth_type::HELLO;
	uint8_t Padding[MaxPayloadSize - FrameHeaderSize - 1] = {};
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
	// Of the peer's packets received since the last heartbeat, the one that took the least (arrival - Timestamp): its
	// Timestamp (the peer's clock) and its arrival (ours), the peer's outbound clock sample. 0 when none arrived.
	uint64_t BestTimestamp = 0;
	uint64_t BestArrivalUs = 0;
};

struct disconnect_payload {
	control_type Type = control_type::DISCONNECT;
	close_reason Reason = close_reason::NONE;
};

struct probe_payload {
	control_type Type = control_type::PROBE;
	uint64_t Nonce = 0;
};

// Followed by Count LEB128 values, one per packet number from FirstNumber: 0 when not received, else 1 + the zigzag of the
// arrival time minus the previous one reported (BaseArrivalUs for the first), in microseconds of the receiver's clock.
struct feedback_payload {
	control_type Type = control_type::FEEDBACK;
	uint64_t FirstNumber = 0;
	uint64_t BaseArrivalUs = 0;
	uint16_t Count = 0;
};

// Followed by a bitmap, trailing zero bytes left out: bit i (byte i / 8, bit i % 8) set when COMMAND FirstSequence + i was
// received.
struct received_payload {
	control_type Type = control_type::RECEIVED;
	uint32_t FirstSequence = 0;
};

#pragma pack(pop)

static_assert(FrameHeaderSize + sizeof(hello_payload) == MaxPayloadSize);
static_assert(sizeof(hello_payload) >= sizeof(challenge_payload), "HELLO must not be smaller than its answer");
static_assert(sizeof(heartbeat_payload) == 33 && sizeof(accept_payload) == 17);
static_assert(sizeof(challenge_payload) == 149 && sizeof(auth_payload) == 57);

// Largest credentials an AUTH carries.
inline constexpr uint32_t MaxCredentialsSize = MaxPayloadSize - FrameHeaderSize - sizeof(auth_payload) - PacketTagSize;

// What the server identity signs in a CHALLENGE: a fixed prefix (with its terminating zero), so the signature means
// nothing elsewhere, and the key.
inline constexpr char PeriodKeyPrefix[] = "nvnet v1 period key";
using period_key_message = std::array<uint8_t, sizeof(PeriodKeyPrefix) + PublicKeySize>;
inline period_key_message PeriodKeyMessage(const uint8_t (&serverKey)[PublicKeySize]) noexcept {
	period_key_message message{};
	std::memcpy(message.data(), PeriodKeyPrefix, sizeof(PeriodKeyPrefix));
	std::memcpy(message.data() + sizeof(PeriodKeyPrefix), serverKey, PublicKeySize);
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

	const bool isValid = header.PayloadSize == datagram.size() - HeaderSize && header.Reserved == 0;
	return isValid ? header_status::VALID : header_status::MALFORMED;
}

// Writes a frame at the start of out. Returns its size, 0 when it does not fit.
inline uint32_t WriteFrame(std::span<uint8_t> out, const frame& value) noexcept {
	const bool isFragmented = value.FragmentCount > 1;
	const uint32_t size = FrameSize(value.Type, isFragmented, value.Data.size());
	if (size > out.size() || value.Data.size() > UINT16_MAX) return 0;
	if (IsReliable(value.Type) && value.OrderGap == 0) return 0;
	uint8_t* cursor = out.data();
	*cursor++ = static_cast<uint8_t>(static_cast<uint8_t>(value.Type) | (isFragmented ? FragmentedFrameBit : 0));
	const uint16_t dataSize = static_cast<uint16_t>(value.Data.size());
	std::memcpy(cursor, &dataSize, sizeof(dataSize));
	cursor += sizeof(dataSize);
	if (IsSequenced(value.Type)) {
		std::memcpy(cursor, &value.Sequence, sizeof(value.Sequence));
		cursor += sizeof(value.Sequence);
		if (isFragmented) {
			std::memcpy(cursor, &value.FragmentIndex, sizeof(value.FragmentIndex));
			std::memcpy(cursor + sizeof(value.FragmentIndex), &value.FragmentCount, sizeof(value.FragmentCount));
			cursor += sizeof(value.FragmentIndex) + sizeof(value.FragmentCount);
		}
		if (IsReliable(value.Type)) {
			std::memcpy(cursor, &value.OrderGap, sizeof(value.OrderGap));
			cursor += sizeof(value.OrderGap);
		}
	}
	if (!value.Data.empty()) std::memcpy(cursor, value.Data.data(), value.Data.size());
	return size;
}

// Reads the frame at offset in frames and moves offset past it. False when malformed: an unknown type, a fragmented CONTROL
// or AUTH, a fragment count below 2 or an index not below it, an OrderGap of 0, or a frame running past the end.
inline bool ReadFrame(std::span<const uint8_t> frames, uint32_t& offset, frame& value) noexcept {
	if (offset > frames.size() || frames.size() - offset < FrameHeaderSize) return false;
	const size_t left = frames.size() - offset;
	const uint8_t* cursor = frames.data() + offset;
	const bool isFragmented = (cursor[0] & FragmentedFrameBit) != 0;
	value.Type = static_cast<data_type>(cursor[0] & ~FragmentedFrameBit);
	if (value.Type <= data_type::UNKNOWN || value.Type >= data_type::COUNT) return false;
	if (isFragmented && !IsSequenced(value.Type)) return false;
	const uint32_t headerSize = FrameSize(value.Type, isFragmented, 0);
	if (left < headerSize) return false;

	uint16_t dataSize;
	std::memcpy(&dataSize, cursor + 1, sizeof(dataSize));
	value.Sequence = 0;
	value.FragmentIndex = 0;
	value.FragmentCount = 1;
	value.OrderGap = 1;
	if (IsReliable(value.Type)) {
		std::memcpy(&value.OrderGap, cursor + headerSize - OrderGapSize, sizeof(value.OrderGap));
		if (value.OrderGap == 0) return false;
	}
	if (IsSequenced(value.Type)) std::memcpy(&value.Sequence, cursor + FrameHeaderSize, sizeof(value.Sequence));
	if (isFragmented) {
		std::memcpy(&value.FragmentIndex, cursor + SequencedFrameHeaderSize, sizeof(value.FragmentIndex));
		std::memcpy(&value.FragmentCount, cursor + SequencedFrameHeaderSize + sizeof(value.FragmentIndex), sizeof(value.FragmentCount));
		if (value.FragmentCount < 2 || value.FragmentIndex >= value.FragmentCount) return false;
	}
	if (left - headerSize < dataSize) return false;
	value.Data = frames.subspan(offset + headerSize, dataSize);
	offset += headerSize + dataSize;
	return true;
}

// A packet not sealed (PacketNumber 0) holds one AUTH or CONTROL frame. Writes header + that frame into a datagram buffer
// and sets PayloadSize. Returns the datagram size, 0 when it does not fit.
inline uint32_t WriteUnsealed(std::span<uint8_t> datagram, packet_header header, data_type type, std::span<const uint8_t> payload) noexcept {
	const uint32_t frameSize = FrameSize(type, false, payload.size());
	if (IsSequenced(type) || HeaderSize + frameSize > MaxDatagramSize || HeaderSize + frameSize > datagram.size()) return 0;
	header.PayloadSize = static_cast<uint16_t>(frameSize);
	header.PacketNumber = 0;
	std::memcpy(datagram.data(), &header, HeaderSize);
	frame value;
	value.Type = type;
	value.Data = payload;
	WriteFrame(datagram.subspan(HeaderSize), value);
	return HeaderSize + frameSize;
}

// The data of the frame of a packet not sealed, whose header was read by ReadHeader. Empty when the payload is not one
// frame of this type.
inline std::span<const uint8_t> UnsealedPayloadOf(std::span<const uint8_t> datagram, data_type type) noexcept {
	const std::span<const uint8_t> frames = datagram.subspan(HeaderSize);
	uint32_t offset = 0;
	frame value;
	if (!ReadFrame(frames, offset, value) || offset != frames.size() || value.Type != type) return {};
	return value.Data;
}

// Copies a fixed payload struct from the start of a payload; false when the payload is too short.
template <typename PAYLOAD_T>
bool ReadPayload(std::span<const uint8_t> payload, PAYLOAD_T& value) noexcept {
	static_assert(std::is_trivially_copyable_v<PAYLOAD_T>);
	if (payload.size() < sizeof(PAYLOAD_T)) return false;
	std::memcpy(&value, payload.data(), sizeof(PAYLOAD_T));
	return true;
}

template <typename PAYLOAD_T>
std::span<const uint8_t> BytesOf(const PAYLOAD_T& value) noexcept {
	static_assert(std::is_trivially_copyable_v<PAYLOAD_T>);
	return { reinterpret_cast<const uint8_t*>(&value), sizeof(PAYLOAD_T) };
}

} // namespace net
