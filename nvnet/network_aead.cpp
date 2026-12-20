#include "network_aead.h"

#include <algorithm>
#include <atomic>
#include <cstring>

#include "ThirdParty/monocypher/monocypher.h"

#if defined(_M_X64) || defined(__x86_64__)
#define NVNET_AEAD_X64 1
#include <immintrin.h>
#ifdef _MSC_VER
#include <intrin.h>
#define NVNET_AVX2_TARGET
#else
#define NVNET_AVX2_TARGET __attribute__((target("avx2")))
#endif
#endif

namespace net::crypto::detail {

static uint32_t Load32(const uint8_t* bytes) noexcept {
	return uint32_t(bytes[0]) | uint32_t(bytes[1]) << 8 | uint32_t(bytes[2]) << 16 | uint32_t(bytes[3]) << 24;
}

static uint64_t Load64(const uint8_t* bytes) noexcept {
	return uint64_t(Load32(bytes)) | uint64_t(Load32(bytes + 4)) << 32;
}

static void Store32(uint8_t* bytes, uint32_t value) noexcept {
	bytes[0] = static_cast<uint8_t>(value);
	bytes[1] = static_cast<uint8_t>(value >> 8);
	bytes[2] = static_cast<uint8_t>(value >> 16);
	bytes[3] = static_cast<uint8_t>(value >> 24);
}

static void Store64(uint8_t* bytes, uint64_t value) noexcept {
	Store32(bytes, static_cast<uint32_t>(value));
	Store32(bytes + 4, static_cast<uint32_t>(value >> 32));
}

static void WipeBytes(void* data, size_t size) noexcept {
	static void* (*const volatile ClearMemory)(void*, int, size_t) = std::memset;
	ClearMemory(data, 0, size);
}

static void XorBytes(uint8_t* text, const uint8_t* keystream, size_t size) noexcept {
	size_t index = 0;
	for (; index + 8 <= size; index += 8) {
		uint64_t textWord;
		uint64_t keyWord;
		std::memcpy(&textWord, text + index, 8);
		std::memcpy(&keyWord, keystream + index, 8);
		textWord ^= keyWord;
		std::memcpy(text + index, &textWord, 8);
	}
	for (; index < size; ++index) text[index] ^= keystream[index];
}

// ====================================================================================================================
// ChaCha20

static constexpr size_t BlockSize = 64;
static constexpr uint32_t CounterWord = 12;

static void InitState(uint32_t state[16], const uint8_t key[32], uint64_t number) noexcept {
	state[0] = 0x61707865;
	state[1] = 0x3320646e;
	state[2] = 0x79622d32;
	state[3] = 0x6b206574;
	for (uint32_t index = 0; index < 8; ++index) state[4 + index] = Load32(key + 4 * index);
	state[12] = 0;
	state[13] = 0;
	state[14] = static_cast<uint32_t>(number);
	state[15] = static_cast<uint32_t>(number >> 32);
}

static uint32_t RotateLeft(uint32_t value, int bits) noexcept {
	return (value << bits) | (value >> (32 - bits));
}

static void QuarterRound(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) noexcept {
	a += b; d = RotateLeft(d ^ a, 16);
	c += d; b = RotateLeft(b ^ c, 12);
	a += b; d = RotateLeft(d ^ a, 8);
	c += d; b = RotateLeft(b ^ c, 7);
}

// One block from counter: XORed with in, or the keystream itself when in is null.
static void Stream1(const uint32_t state[16], uint32_t counter, const uint8_t* in, uint8_t* out) noexcept {
	uint32_t x[16];
	std::memcpy(x, state, sizeof(x));
	x[CounterWord] = counter;
	for (int round = 0; round < 10; ++round) {
		QuarterRound(x[0], x[4], x[8], x[12]);
		QuarterRound(x[1], x[5], x[9], x[13]);
		QuarterRound(x[2], x[6], x[10], x[14]);
		QuarterRound(x[3], x[7], x[11], x[15]);
		QuarterRound(x[0], x[5], x[10], x[15]);
		QuarterRound(x[1], x[6], x[11], x[12]);
		QuarterRound(x[2], x[7], x[8], x[13]);
		QuarterRound(x[3], x[4], x[9], x[14]);
	}
	for (uint32_t index = 0; index < 16; ++index) {
		uint32_t word = x[index] + (index == CounterWord ? counter : state[index]);
		if (in) word ^= Load32(in + 4 * index);
		Store32(out + 4 * index, word);
	}
	WipeBytes(x, sizeof(x));
}

#ifdef NVNET_AEAD_X64

template <int Bits>
static __m128i RotateLeft128(__m128i value) noexcept {
	if constexpr (Bits == 16) return _mm_shufflehi_epi16(_mm_shufflelo_epi16(value, 0xB1), 0xB1);
	else return _mm_or_si128(_mm_slli_epi32(value, Bits), _mm_srli_epi32(value, 32 - Bits));
}

static void QuarterRound128(__m128i& a, __m128i& b, __m128i& c, __m128i& d) noexcept {
	a = _mm_add_epi32(a, b); d = RotateLeft128<16>(_mm_xor_si128(d, a));
	c = _mm_add_epi32(c, d); b = RotateLeft128<12>(_mm_xor_si128(b, c));
	a = _mm_add_epi32(a, b); d = RotateLeft128<8>(_mm_xor_si128(d, a));
	c = _mm_add_epi32(c, d); b = RotateLeft128<7>(_mm_xor_si128(b, c));
}

// Four blocks, each lane of a word one block's.
static void Stream4(const uint32_t state[16], uint32_t counter, const uint8_t* in, uint8_t* out) noexcept {
	const __m128i counters = _mm_add_epi32(_mm_set1_epi32(static_cast<int>(counter)), _mm_set_epi32(3, 2, 1, 0));
	__m128i x[16];
	for (uint32_t index = 0; index < 16; ++index) x[index] = _mm_set1_epi32(static_cast<int>(state[index]));
	x[CounterWord] = counters;
	for (int round = 0; round < 10; ++round) {
		QuarterRound128(x[0], x[4], x[8], x[12]);
		QuarterRound128(x[1], x[5], x[9], x[13]);
		QuarterRound128(x[2], x[6], x[10], x[14]);
		QuarterRound128(x[3], x[7], x[11], x[15]);
		QuarterRound128(x[0], x[5], x[10], x[15]);
		QuarterRound128(x[1], x[6], x[11], x[12]);
		QuarterRound128(x[2], x[7], x[8], x[13]);
		QuarterRound128(x[3], x[4], x[9], x[14]);
	}
	for (uint32_t index = 0; index < 16; ++index) {
		x[index] = _mm_add_epi32(x[index], index == CounterWord ? counters : _mm_set1_epi32(static_cast<int>(state[index])));
	}
	for (uint32_t group = 0; group < 4; ++group) {
		const __m128i* words = x + 4 * group;
		const __m128i low01 = _mm_unpacklo_epi32(words[0], words[1]);
		const __m128i low23 = _mm_unpacklo_epi32(words[2], words[3]);
		const __m128i high01 = _mm_unpackhi_epi32(words[0], words[1]);
		const __m128i high23 = _mm_unpackhi_epi32(words[2], words[3]);
		const __m128i blocks[4] = { _mm_unpacklo_epi64(low01, low23), _mm_unpackhi_epi64(low01, low23),
			_mm_unpacklo_epi64(high01, high23), _mm_unpackhi_epi64(high01, high23) };
		for (uint32_t block = 0; block < 4; ++block) {
			const size_t offset = BlockSize * block + 16 * group;
			__m128i value = blocks[block];
			if (in) value = _mm_xor_si128(value, _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + offset)));
			_mm_storeu_si128(reinterpret_cast<__m128i*>(out + offset), value);
		}
	}
}

NVNET_AVX2_TARGET static inline __m256i RotateLeft256(__m256i value, int bits) noexcept {
	return _mm256_or_si256(_mm256_slli_epi32(value, bits), _mm256_srli_epi32(value, 32 - bits));
}

NVNET_AVX2_TARGET static inline void QuarterRound256(__m256i& a, __m256i& b, __m256i& c, __m256i& d, __m256i rotate16,
	__m256i rotate8) noexcept {
	a = _mm256_add_epi32(a, b); d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), rotate16);
	c = _mm256_add_epi32(c, d); b = RotateLeft256(_mm256_xor_si256(b, c), 12);
	a = _mm256_add_epi32(a, b); d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), rotate8);
	c = _mm256_add_epi32(c, d); b = RotateLeft256(_mm256_xor_si256(b, c), 7);
}

// Four words of the eight blocks: blocks k and k + 4 in the halves of the k-th.
NVNET_AVX2_TARGET static inline void Transpose256(const __m256i* words, __m256i blocks[4]) noexcept {
	const __m256i low01 = _mm256_unpacklo_epi32(words[0], words[1]);
	const __m256i low23 = _mm256_unpacklo_epi32(words[2], words[3]);
	const __m256i high01 = _mm256_unpackhi_epi32(words[0], words[1]);
	const __m256i high23 = _mm256_unpackhi_epi32(words[2], words[3]);
	blocks[0] = _mm256_unpacklo_epi64(low01, low23);
	blocks[1] = _mm256_unpackhi_epi64(low01, low23);
	blocks[2] = _mm256_unpacklo_epi64(high01, high23);
	blocks[3] = _mm256_unpackhi_epi64(high01, high23);
}

NVNET_AVX2_TARGET static inline void Store256(const uint8_t* in, uint8_t* out, size_t offset, __m256i value) noexcept {
	if (in) value = _mm256_xor_si256(value, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + offset)));
	_mm256_storeu_si256(reinterpret_cast<__m256i*>(out + offset), value);
}

// Eight blocks, each lane of a word one block's.
NVNET_AVX2_TARGET static void Stream8(const uint32_t state[16], uint32_t counter, const uint8_t* in, uint8_t* out) noexcept {
	const __m256i rotate16 = _mm256_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
		2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
	const __m256i rotate8 = _mm256_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
		3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);
	const __m256i counters = _mm256_add_epi32(_mm256_set1_epi32(static_cast<int>(counter)), _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7));
	__m256i x[16];
	for (uint32_t index = 0; index < 16; ++index) x[index] = _mm256_set1_epi32(static_cast<int>(state[index]));
	x[CounterWord] = counters;
	for (int round = 0; round < 10; ++round) {
		QuarterRound256(x[0], x[4], x[8], x[12], rotate16, rotate8);
		QuarterRound256(x[1], x[5], x[9], x[13], rotate16, rotate8);
		QuarterRound256(x[2], x[6], x[10], x[14], rotate16, rotate8);
		QuarterRound256(x[3], x[7], x[11], x[15], rotate16, rotate8);
		QuarterRound256(x[0], x[5], x[10], x[15], rotate16, rotate8);
		QuarterRound256(x[1], x[6], x[11], x[12], rotate16, rotate8);
		QuarterRound256(x[2], x[7], x[8], x[13], rotate16, rotate8);
		QuarterRound256(x[3], x[4], x[9], x[14], rotate16, rotate8);
	}
	for (uint32_t index = 0; index < 16; ++index) {
		x[index] = _mm256_add_epi32(x[index], index == CounterWord ? counters : _mm256_set1_epi32(static_cast<int>(state[index])));
	}
	// Words 0 to 7 make each block's first 32 bytes, words 8 to 15 its last 32.
	for (uint32_t half = 0; half < 2; ++half) {
		__m256i first[4];
		__m256i second[4];
		Transpose256(x + 8 * half, first);
		Transpose256(x + 8 * half + 4, second);
		for (uint32_t block = 0; block < 4; ++block) {
			Store256(in, out, BlockSize * block + 32 * half, _mm256_permute2x128_si256(first[block], second[block], 0x20));
			Store256(in, out, BlockSize * (block + 4) + 32 * half, _mm256_permute2x128_si256(first[block], second[block], 0x31));
		}
	}
}

static bool HasAvx2() noexcept {
#ifdef _MSC_VER
	int info[4];
	__cpuid(info, 0);
	if (info[0] < 7) return false;
	__cpuid(info, 1);
	const bool isAvxUsable = (info[2] & (1 << 27)) != 0 && (info[2] & (1 << 28)) != 0 && (_xgetbv(0) & 6) == 6;
	if (!isAvxUsable) return false;
	__cpuidex(info, 7, 0);
	return (info[1] & (1 << 5)) != 0;
#else
	__builtin_cpu_init();
	return __builtin_cpu_supports("avx2");
#endif
}

static const bool g_HasAvx2 = HasAvx2();
static std::atomic<bool> g_UseAvx2{ g_HasAvx2 };

#endif

bool EnableAvx2(bool isEnabled) noexcept {
#ifdef NVNET_AEAD_X64
	g_UseAvx2.store(isEnabled && g_HasAvx2, std::memory_order_relaxed);
	return g_HasAvx2;
#else
	(void)isEnabled;
	return false;
#endif
}

// The keystream from counter on, XORed into text.
static void XorStream(const uint32_t state[16], uint32_t counter, uint8_t* text, size_t size) noexcept {
#ifdef NVNET_AEAD_X64
	if (g_UseAvx2.load(std::memory_order_relaxed)) {
		for (; size >= 8 * BlockSize; size -= 8 * BlockSize, text += 8 * BlockSize, counter += 8) Stream8(state, counter, text, text);
	}
	for (; size >= 4 * BlockSize; size -= 4 * BlockSize, text += 4 * BlockSize, counter += 4) Stream4(state, counter, text, text);
	if (size > BlockSize) {
		uint8_t keystream[4 * BlockSize];
		Stream4(state, counter, nullptr, keystream);
		XorBytes(text, keystream, size);
		WipeBytes(keystream, sizeof(keystream));
		return;
	}
#endif
	for (; size >= BlockSize; size -= BlockSize, text += BlockSize, ++counter) Stream1(state, counter, text, text);
	if (size > 0) {
		uint8_t keystream[BlockSize];
		Stream1(state, counter, nullptr, keystream);
		XorBytes(text, keystream, size);
		WipeBytes(keystream, sizeof(keystream));
	}
}

static constexpr size_t MaxFirstSize = 8 * BlockSize;

// The blocks from counter 0, as many as are made at once: the first keys Poly1305, the others start the text's keystream.
static size_t FirstKeystream(const uint32_t state[16], size_t textSize, uint8_t keystream[MaxFirstSize]) noexcept {
	const size_t blocks = 1 + (textSize + BlockSize - 1) / BlockSize;
#ifdef NVNET_AEAD_X64
	if (blocks >= 8 && g_UseAvx2.load(std::memory_order_relaxed)) {
		Stream8(state, 0, nullptr, keystream);
		return 8 * BlockSize;
	}
	if (blocks >= 2) {
		Stream4(state, 0, nullptr, keystream);
		return 4 * BlockSize;
	}
#else
	(void)blocks;
#endif
	Stream1(state, 0, nullptr, keystream);
	return BlockSize;
}

// ====================================================================================================================
// Poly1305, in 64-bit words: the 130-bit hash in Hash0, Hash1 and the low bits of Hash2.

struct wide_product {
	uint64_t Low;
	uint64_t High;
};

static wide_product Multiply(uint64_t left, uint64_t right) noexcept {
#if defined(__SIZEOF_INT128__)
	const unsigned __int128 product = static_cast<unsigned __int128>(left) * right;
	return { static_cast<uint64_t>(product), static_cast<uint64_t>(product >> 64) };
#elif defined(_M_X64)
	wide_product product;
	product.Low = _umul128(left, right, &product.High);
	return product;
#elif defined(_M_ARM64)
	return { left * right, __umulh(left, right) };
#else
	const uint64_t leftLow = left & 0xffffffff, leftHigh = left >> 32;
	const uint64_t rightLow = right & 0xffffffff, rightHigh = right >> 32;
	const uint64_t lowLow = leftLow * rightLow;
	const uint64_t highLow = leftHigh * rightLow;
	const uint64_t lowHigh = leftLow * rightHigh;
	const uint64_t middle = (lowLow >> 32) + (highLow & 0xffffffff) + (lowHigh & 0xffffffff);
	return { (middle << 32) | (lowLow & 0xffffffff), leftHigh * rightHigh + (highLow >> 32) + (lowHigh >> 32) + (middle >> 32) };
#endif
}

static wide_product Add(wide_product left, wide_product right) noexcept {
	const uint64_t low = left.Low + right.Low;
	return { low, left.High + right.High + (low < left.Low) };
}

struct poly1305 {
	explicit poly1305(const uint8_t key[32]) noexcept
		: R0(Load64(key) & 0x0ffffffc0fffffffull), R1(Load64(key + 8) & 0x0ffffffc0ffffffcull), S1(R1 + (R1 >> 2)),
		  Pad0(Load64(key + 16)), Pad1(Load64(key + 24)) {}

	uint64_t R0;
	uint64_t R1;
	// R1 * 5 / 4: what R1 makes past 2^130, folded back.
	uint64_t S1;
	uint64_t Pad0;
	uint64_t Pad1;
	uint64_t Hash0 = 0;
	uint64_t Hash1 = 0;
	uint64_t Hash2 = 0;

	// Whole blocks, each with its 2^128 bit.
	void Blocks(const uint8_t* in, size_t count) noexcept {
		uint64_t hash0 = Hash0, hash1 = Hash1, hash2 = Hash2;
		for (; count > 0; --count, in += 16) {
			const uint64_t message0 = Load64(in);
			const uint64_t message1 = Load64(in + 8);
			hash0 += message0;
			uint64_t carry = hash0 < message0;
			hash1 += carry;
			carry = hash1 < carry;
			hash1 += message1;
			carry += hash1 < message1;
			hash2 += carry + 1;

			const wide_product sum0 = Add(Multiply(hash0, R0), Multiply(hash1, S1));
			wide_product sum1 = Add(Add(Multiply(hash0, R1), Multiply(hash1, R0)), { hash2 * S1, 0 });
			uint64_t sum2 = hash2 * R0;
			hash0 = sum0.Low;
			sum1 = Add(sum1, { sum0.High, 0 });
			hash1 = sum1.Low;
			sum2 += sum1.High;

			// What is past 2^130 comes back times 5.
			const uint64_t folded = (sum2 >> 2) + (sum2 & ~uint64_t(3));
			hash2 = sum2 & 3;
			hash0 += folded;
			carry = hash0 < folded;
			hash1 += carry;
			carry = hash1 < carry;
			hash2 += carry;
		}
		Hash0 = hash0;
		Hash1 = hash1;
		Hash2 = hash2;
	}

	// Zeros fill the last block.
	void Padded(const uint8_t* in, size_t size) noexcept {
		Blocks(in, size / 16);
		const size_t rest = size % 16;
		if (rest == 0) return;
		uint8_t last[16] = {};
		std::memcpy(last, in + size - rest, rest);
		Blocks(last, 1);
	}

	void Final(uint8_t tag[16]) noexcept {
		// The hash minus 2^130 - 5, kept when it does not go below zero.
		const uint64_t reduced0 = Hash0 + 5;
		uint64_t carry = reduced0 < 5;
		const uint64_t reduced1 = Hash1 + carry;
		carry = reduced1 < carry;
		const uint64_t reduced2 = Hash2 + carry;
		const uint64_t useReduced = 0 - (reduced2 >> 2);
		const uint64_t hash0 = (Hash0 & ~useReduced) | (reduced0 & useReduced);
		const uint64_t hash1 = (Hash1 & ~useReduced) | (reduced1 & useReduced);
		const uint64_t tag0 = hash0 + Pad0;
		const uint64_t tag1 = hash1 + Pad1 + (tag0 < hash0);
		Store64(tag, tag0);
		Store64(tag + 8, tag1);
	}
};

static void ComputeTag(const uint8_t polyKey[32], const uint8_t* additional, size_t additionalSize, const uint8_t* cipher, size_t size,
	uint8_t tag[16]) noexcept {
	poly1305 poly(polyKey);
	poly.Padded(additional, additionalSize);
	poly.Padded(cipher, size);
	uint8_t sizes[16];
	Store64(sizes, additionalSize);
	Store64(sizes + 8, size);
	poly.Blocks(sizes, 1);
	poly.Final(tag);
	WipeBytes(&poly, sizeof(poly));
}

// ====================================================================================================================
// AEAD

void AeadSeal(uint8_t* text, size_t size, uint8_t tag[16], const uint8_t key[32], uint64_t number, const uint8_t* additional,
	size_t additionalSize) noexcept {
	uint32_t state[16];
	InitState(state, key, number);
	alignas(32) uint8_t keystream[MaxFirstSize];
	const size_t firstSize = FirstKeystream(state, size, keystream);
	const size_t prefix = (std::min)(size, firstSize - BlockSize);
	XorBytes(text, keystream + BlockSize, prefix);
	XorStream(state, static_cast<uint32_t>(firstSize / BlockSize), text + prefix, size - prefix);
	ComputeTag(keystream, additional, additionalSize, text, size, tag);
	WipeBytes(keystream, firstSize);
	WipeBytes(state, sizeof(state));
}

bool AeadOpen(uint8_t* text, size_t size, const uint8_t tag[16], const uint8_t key[32], uint64_t number, const uint8_t* additional,
	size_t additionalSize) noexcept {
	uint32_t state[16];
	InitState(state, key, number);
	alignas(32) uint8_t keystream[MaxFirstSize];
	const size_t firstSize = FirstKeystream(state, size, keystream);
	uint8_t expected[16];
	ComputeTag(keystream, additional, additionalSize, text, size, expected);
	const bool isAuthentic = crypto_verify16(expected, tag) == 0;
	if (isAuthentic) {
		const size_t prefix = (std::min)(size, firstSize - BlockSize);
		XorBytes(text, keystream + BlockSize, prefix);
		XorStream(state, static_cast<uint32_t>(firstSize / BlockSize), text + prefix, size - prefix);
	}
	WipeBytes(keystream, firstSize);
	WipeBytes(state, sizeof(state));
	WipeBytes(expected, sizeof(expected));
	return isAuthentic;
}

} // namespace net::crypto::detail
