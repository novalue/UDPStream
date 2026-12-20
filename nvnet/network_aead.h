#pragma once

#include <cstddef>
#include <cstdint>

// ChaCha20-Poly1305 of RFC 8439, in place, for the packets: the nonce is 4 zero bytes and the 64-bit number. Several ChaCha20
// blocks at once with SSE2 on x86-64, and with AVX2 where the processor has it.
namespace net::crypto::detail {

void AeadSeal(uint8_t* text, size_t size, uint8_t tag[16], const uint8_t key[32], uint64_t number, const uint8_t* additional,
	size_t additionalSize) noexcept;
// Opens only when the tag is right: otherwise the text is left as it was.
[[nodiscard]] bool AeadOpen(uint8_t* text, size_t size, const uint8_t tag[16], const uint8_t key[32], uint64_t number,
	const uint8_t* additional, size_t additionalSize) noexcept;

// For tests: false keeps to the SSE2 blocks. Returns whether the processor has AVX2.
bool EnableAvx2(bool isEnabled) noexcept;

} // namespace net::crypto::detail
