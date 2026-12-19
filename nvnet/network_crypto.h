#pragma once

// net::crypto: the cryptography of the protocol, on Monocypher (ThirdParty/monocypher, CC0 or BSD-2, audited).
//   X25519               key exchange of the handshake
//   EdDSA (BLAKE2b)      the server identity signs its period keys
//   keyed BLAKE2b        handshake cookies, key derivation
//   ChaCha20-Poly1305    session packets, the packet number as nonce
//   XChaCha20-Poly1305   credentials encrypted in AUTH
// Random bytes come from the operating system. Secrets are wiped when destroyed.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <type_traits>

namespace net::crypto {

inline constexpr size_t KeySize = 32;
inline constexpr size_t MacSize = 16;
inline constexpr size_t SignatureSize = 64;
inline constexpr size_t NonceSize = 24;

using public_key = std::array<uint8_t, KeySize>;
using mac = std::array<uint8_t, MacSize>;
using signature = std::array<uint8_t, SignatureSize>;
using nonce = std::array<uint8_t, NonceSize>;

void Wipe(void* data, size_t size) noexcept;

// Bytes that must not outlive their use: wiped when destroyed or overwritten.
template <size_t SIZE>
struct secret {
	std::array<uint8_t, SIZE> Bytes{};

	secret() noexcept = default;
	secret(const secret&) noexcept = default;
	secret& operator=(const secret& other) noexcept {
		if (this != &other) Bytes = other.Bytes;
		return *this;
	}
	~secret() { Wipe(Bytes.data(), Bytes.size()); }

	const uint8_t* data() const noexcept { return Bytes.data(); }
	uint8_t* data() noexcept { return Bytes.data(); }
};

using secret_key = secret<KeySize>;

// From the operating system's generator. Ends the process if it fails: nothing is safe without it.
void RandomBytes(std::span<uint8_t> output) noexcept;

template <typename VALUE_T>
VALUE_T Random() noexcept {
	static_assert(std::is_trivially_copyable_v<VALUE_T>);
	VALUE_T value;
	RandomBytes({ reinterpret_cast<uint8_t*>(&value), sizeof(VALUE_T) });
	return value;
}

// An X25519 key pair, for one handshake (client) or one key period (server).
struct key_exchange_pair {
	secret_key Secret;
	public_key Public{};

	static key_exchange_pair Generate() noexcept;
};

// The secret both sides compute from their own secret key and the other's public key. False when the peer's key is a
// low-order point, which would make the secret predictable.
[[nodiscard]] bool KeyExchange(secret_key& shared, const secret_key& ownSecret, const public_key& peerPublic) noexcept;

// A long-term EdDSA signing key. Only its 32-byte seed needs saving: FromSeed rebuilds the pair.
class identity_key {
public:
	static identity_key Generate() noexcept;
	static identity_key FromSeed(const secret_key& seed) noexcept;

	const public_key& Public() const noexcept { return m_Public; }
	const secret_key& Seed() const noexcept { return m_Seed; }
	signature Sign(std::span<const uint8_t> message) const noexcept;

private:
	secret_key m_Seed;
	secret<64> m_Secret;
	public_key m_Public{};
};

[[nodiscard]] bool Verify(const signature& signatureValue, const public_key& signer, std::span<const uint8_t> message) noexcept;

// Keyed BLAKE2b over the concatenation of up to three parts.
mac ComputeMac(const secret_key& key, std::span<const uint8_t> first, std::span<const uint8_t> second = {},
	std::span<const uint8_t> third = {}) noexcept;
// Constant time.
[[nodiscard]] bool CheckMac(const mac& expected, const secret_key& key, std::span<const uint8_t> first,
	std::span<const uint8_t> second = {}, std::span<const uint8_t> third = {}) noexcept;
[[nodiscard]] bool Equal(const mac& left, const mac& right) noexcept;

// Keyed BLAKE2b cut to 64 bits: for values only the key holder can produce, such as cookies.
uint64_t KeyedHash64(const secret_key& key, std::span<const uint8_t> first, std::span<const uint8_t> second = {}) noexcept;

// A key for one purpose (label) from a secret, bound to a context.
secret_key DeriveKey(const secret_key& input, std::string_view label, std::span<const uint8_t> context = {}) noexcept;

// XChaCha20-Poly1305: encrypts plain into cipher (same size, may be the same buffer) and authenticates it with the
// additional data. A key must never seal two different messages with the same nonce.
void Seal(std::span<uint8_t> cipher, mac& tag, const secret_key& key, const nonce& nonceValue, std::span<const uint8_t> additionalData,
	std::span<const uint8_t> plain) noexcept;
// False, leaving plain untouched, when cipher, tag or additional data were altered.
[[nodiscard]] bool Open(std::span<uint8_t> plain, const mac& tag, const secret_key& key, const nonce& nonceValue,
	std::span<const uint8_t> additionalData, std::span<const uint8_t> cipher) noexcept;

// ChaCha20-Poly1305 (RFC 8439) of a session packet, in place, the packet number making the nonce: cheaper than XChaCha20
// per packet. A key must never seal two packets with the same number.
void SealPacket(std::span<uint8_t> text, mac& tag, const secret_key& key, uint64_t packetNumber, std::span<const uint8_t> additionalData) noexcept;
// False, leaving text untouched, when text, tag or additional data were altered.
[[nodiscard]] bool OpenPacket(std::span<uint8_t> text, const mac& tag, const secret_key& key, uint64_t packetNumber,
	std::span<const uint8_t> additionalData) noexcept;

// The keys of one session, derived from the handshake: both sides compute the same ones.
struct session_keys {
	// Encrypts the credentials of AUTH.
	secret_key Auth;
	// Seal the packets each side sends.
	secret_key ClientToServer;
	secret_key ServerToClient;
};

session_keys DeriveSessionKeys(const secret_key& shared, const public_key& clientPublic, const public_key& serverPublic) noexcept;

} // namespace net::crypto
