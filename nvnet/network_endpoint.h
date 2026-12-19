#pragma once

// net::endpoint: an IPv4 or IPv6 address and a port, independent of the socket API. Sessions compare it, the handshake
// cookie hashes it, and the socket layer converts it from and to sockaddr.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include "Tools/type_string.h"

namespace net {

enum class ip_family : uint8_t { NONE = 0, IPV4 = 4, IPV6 = 6 };

struct endpoint {
	// Network byte order. IPv4 uses the first 4 bytes; the others stay 0, so == compares whole arrays.
	std::array<uint8_t, 16> Address{};
	// Host byte order.
	uint16_t Port = 0;
	ip_family Family = ip_family::NONE;

	static constexpr size_t PackedSize = 19;

	bool IsValid() const noexcept { return Family != ip_family::NONE; }
	bool operator==(const endpoint&) const noexcept = default;

	static endpoint Ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t port) noexcept {
		endpoint result;
		result.Address[0] = a;
		result.Address[1] = b;
		result.Address[2] = c;
		result.Address[3] = d;
		result.Port = port;
		result.Family = ip_family::IPV4;
		return result;
	}

	// The fields in a fixed layout, for hashing.
	std::array<uint8_t, PackedSize> Pack() const noexcept {
		std::array<uint8_t, PackedSize> packed{};
		std::memcpy(packed.data(), Address.data(), Address.size());
		packed[16] = static_cast<uint8_t>(Port & 0xFF);
		packed[17] = static_cast<uint8_t>(Port >> 8);
		packed[18] = static_cast<uint8_t>(Family);
		return packed;
	}

	// "192.168.1.2:5000", "[2001:db8::1]:5000", or "none".
	std::string ToString() const {
		static constexpr char HexDigits[] = "0123456789abcdef";
		nv::string text;
		if (Family == ip_family::IPV4) {
			text.AppendFormat<"%^.%^.%^.%^">(Address[0], Address[1], Address[2], Address[3]);
		}
		else if (Family == ip_family::IPV6) {
			std::array<uint16_t, 8> groups{};
			for (size_t index = 0; index < 8; ++index) groups[index] = static_cast<uint16_t>(Address[2 * index] << 8 | Address[2 * index + 1]);

			// The longest run of at least two zero groups is written "::".
			size_t runStart = 8, runLength = 0;
			for (size_t index = 0; index < 8;) {
				size_t end = index;
				while (end < 8 && groups[end] == 0) ++end;
				if (end - index > runLength && end - index >= 2) {
					runStart = index;
					runLength = end - index;
				}
				index = end == index ? index + 1 : end;
			}

			text += '[';
			for (size_t index = 0; index < 8; ++index) {
				if (index == runStart) {
					text += "::";
					index += runLength - 1;
					continue;
				}
				if (index != 0 && index != runStart + runLength) text += ':';
				bool isLeading = true;
				for (int shift = 12; shift >= 0; shift -= 4) {
					const uint16_t digit = (groups[index] >> shift) & 0xF;
					if (digit == 0 && isLeading && shift != 0) continue;
					isLeading = false;
					text += HexDigits[digit];
				}
			}
			text += ']';
		}
		else {
			return "none";
		}
		text.AppendFormat<":%^">(Port);
		return std::string(text.View());
	}
};

} // namespace net
