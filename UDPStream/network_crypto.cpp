#include "network_crypto.h"

#include <cstdlib>
#include <cstring>

#include "ThirdParty/monocypher/monocypher.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include <cerrno>
#include <sys/random.h>
#endif

namespace net::crypto {

void Wipe(void* data, size_t size) noexcept {
	crypto_wipe(data, size);
}

void RandomBytes(std::span<uint8_t> output) noexcept {
	uint8_t* next = output.data();
	size_t remaining = output.size();
	while (remaining > 0) {
#ifdef _WIN32
		const ULONG chunk = static_cast<ULONG>(remaining < 0x10000000 ? remaining : 0x10000000);
		if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, next, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) std::abort();
		const size_t produced = chunk;
#else
		const ssize_t result = getrandom(next, remaining, 0);
		if (result < 0) {
			if (errno == EINTR) continue;
			std::abort();
		}
		const size_t produced = static_cast<size_t>(result);
#endif
		next += produced;
		remaining -= produced;
	}
}

key_exchange_pair key_exchange_pair::Generate() noexcept {
	key_exchange_pair pair;
	RandomBytes(pair.Secret.Bytes);
	crypto_x25519_public_key(pair.Public.data(), pair.Secret.data());
	return pair;
}

bool KeyExchange(secret_key& shared, const secret_key& ownSecret, const public_key& peerPublic) noexcept {
	crypto_x25519(shared.data(), ownSecret.data(), peerPublic.data());
	static constexpr std::array<uint8_t, KeySize> Zero{};
	return crypto_verify32(shared.data(), Zero.data()) != 0;
}

identity_key identity_key::Generate() noexcept {
	secret_key seed;
	RandomBytes(seed.Bytes);
	return FromSeed(seed);
}

identity_key identity_key::FromSeed(const secret_key& seed) noexcept {
	identity_key key;
	key.m_Seed = seed;
	// Monocypher wipes the seed it is given: give it a copy.
	secret_key consumed = seed;
	crypto_eddsa_key_pair(key.m_Secret.data(), key.m_Public.data(), consumed.data());
	return key;
}

signature identity_key::Sign(std::span<const uint8_t> message) const noexcept {
	signature result;
	crypto_eddsa_sign(result.data(), m_Secret.data(), message.data(), message.size());
	return result;
}

bool Verify(const signature& signatureValue, const public_key& signer, std::span<const uint8_t> message) noexcept {
	return crypto_eddsa_check(signatureValue.data(), signer.data(), message.data(), message.size()) == 0;
}

static void KeyedBlake2b(uint8_t* output, size_t outputSize, const secret_key& key, std::span<const uint8_t> first,
	std::span<const uint8_t> second, std::span<const uint8_t> third) noexcept {
	crypto_blake2b_ctx context;
	crypto_blake2b_keyed_init(&context, outputSize, key.data(), key.Bytes.size());
	crypto_blake2b_update(&context, first.data(), first.size());
	crypto_blake2b_update(&context, second.data(), second.size());
	crypto_blake2b_update(&context, third.data(), third.size());
	crypto_blake2b_final(&context, output);
}

mac ComputeMac(const secret_key& key, std::span<const uint8_t> first, std::span<const uint8_t> second, std::span<const uint8_t> third) noexcept {
	mac result;
	KeyedBlake2b(result.data(), result.size(), key, first, second, third);
	return result;
}

bool Equal(const mac& left, const mac& right) noexcept {
	return crypto_verify16(left.data(), right.data()) == 0;
}

bool CheckMac(const mac& expected, const secret_key& key, std::span<const uint8_t> first, std::span<const uint8_t> second,
	std::span<const uint8_t> third) noexcept {
	return Equal(expected, ComputeMac(key, first, second, third));
}

uint64_t KeyedHash64(const secret_key& key, std::span<const uint8_t> first, std::span<const uint8_t> second) noexcept {
	std::array<uint8_t, 8> hash;
	KeyedBlake2b(hash.data(), hash.size(), key, first, second, {});
	uint64_t value;
	std::memcpy(&value, hash.data(), sizeof(value));
	return value;
}

secret_key DeriveKey(const secret_key& input, std::string_view label, std::span<const uint8_t> context) noexcept {
	secret_key result;
	KeyedBlake2b(result.data(), result.Bytes.size(), input, { reinterpret_cast<const uint8_t*>(label.data()), label.size() },
		std::span<const uint8_t>{ reinterpret_cast<const uint8_t*>("\0"), 1 }, context);
	return result;
}

void Seal(std::span<uint8_t> cipher, mac& tag, const secret_key& key, const nonce& nonceValue, std::span<const uint8_t> additionalData,
	std::span<const uint8_t> plain) noexcept {
	if (cipher.size() < plain.size()) std::abort();
	crypto_aead_lock(cipher.data(), tag.data(), key.data(), nonceValue.data(), additionalData.data(), additionalData.size(),
		plain.data(), plain.size());
}

bool Open(std::span<uint8_t> plain, const mac& tag, const secret_key& key, const nonce& nonceValue, std::span<const uint8_t> additionalData,
	std::span<const uint8_t> cipher) noexcept {
	if (plain.size() < cipher.size()) std::abort();
	return crypto_aead_unlock(plain.data(), tag.data(), key.data(), nonceValue.data(), additionalData.data(), additionalData.size(),
		cipher.data(), cipher.size()) == 0;
}

// The RFC 8439 nonce: 4 zero bytes, then the packet number in little-endian.
static void InitPacketContext(crypto_aead_ctx& context, const secret_key& key, uint64_t packetNumber) noexcept {
	uint8_t nonceValue[12] = {};
	for (size_t index = 0; index < 8; ++index) nonceValue[4 + index] = static_cast<uint8_t>(packetNumber >> (8 * index));
	crypto_aead_init_ietf(&context, key.data(), nonceValue);
}

void SealPacket(std::span<uint8_t> text, mac& tag, const secret_key& key, uint64_t packetNumber, std::span<const uint8_t> additionalData) noexcept {
	crypto_aead_ctx context;
	InitPacketContext(context, key, packetNumber);
	crypto_aead_write(&context, text.data(), tag.data(), additionalData.data(), additionalData.size(), text.data(), text.size());
	crypto_wipe(&context, sizeof(context));
}

bool OpenPacket(std::span<uint8_t> text, const mac& tag, const secret_key& key, uint64_t packetNumber, std::span<const uint8_t> additionalData) noexcept {
	crypto_aead_ctx context;
	InitPacketContext(context, key, packetNumber);
	const bool isAuthentic = crypto_aead_read(&context, text.data(), tag.data(), additionalData.data(), additionalData.size(),
		text.data(), text.size()) == 0;
	crypto_wipe(&context, sizeof(context));
	return isAuthentic;
}

session_keys DeriveSessionKeys(const secret_key& shared, const public_key& clientPublic, const public_key& serverPublic) noexcept {
	std::array<uint8_t, 2 * KeySize> context;
	std::memcpy(context.data(), clientPublic.data(), KeySize);
	std::memcpy(context.data() + KeySize, serverPublic.data(), KeySize);
	session_keys keys;
	keys.Auth = DeriveKey(shared, "UDPStream v1 auth", context);
	keys.ClientToServer = DeriveKey(shared, "UDPStream v1 client to server", context);
	keys.ServerToClient = DeriveKey(shared, "UDPStream v1 server to client", context);
	return keys;
}

} // namespace net::crypto
