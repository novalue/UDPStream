#pragma once

// What the application keeps between runs, in the user's configuration directory (Windows %APPDATA%\nvnet, Linux
// $XDG_CONFIG_HOME/nvnet or ~/.config/nvnet):
//   server.key    the seed of the server identity, made the first time a server starts
//   known_hosts   the identity of each server joined, taken at the first contact and required from then on

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "network_crypto.h"

namespace app {

// Created when missing. Empty when no directory can be found or made.
std::filesystem::path ConfigDirectory();
// Where files sent and received go by default: nvnet in the user's home, with upload and download in it. Not created;
// empty when there is no home.
std::filesystem::path FilesDirectory();

std::string ToHex(std::span<const uint8_t> bytes);
// False unless text is exactly bytes.size() * 2 hex digits.
bool FromHex(std::string_view text, std::span<uint8_t> bytes);
// The first 8 bytes of the key, "1a2b-3c4d-5e6f-7a8b": enough for a person to compare two keys.
std::string Fingerprint(const net::crypto::public_key& key);

// The identity in server.key, or a new one saved there. A new one is still returned when it cannot be saved, with a
// warning in error, so the server runs, but clients that pinned it will refuse its next one.
net::crypto::identity_key LoadIdentity(std::string& error);

// "host:port" lines with a hex key, kept in known_hosts. Thread-safe.
class known_hosts {
public:
	known_hosts();
	explicit known_hosts(std::filesystem::path file);

	// The name is the server as the user gave it, "host:port".
	bool Find(const std::string& name, net::crypto::public_key& key) const;
	// Saves the file; false when it could not be written.
	bool Remember(const std::string& name, const net::crypto::public_key& key);
	bool Forget(const std::string& name);

	const std::filesystem::path& File() const noexcept { return m_File; }

private:
	struct entry {
		std::string Name;
		net::crypto::public_key Key{};
	};

	void Load();
	bool Save() const;

	std::filesystem::path m_File;
	mutable std::mutex m_Lock;
	std::vector<entry> m_Entries;
};

// "host:port" for the known_hosts entry: host lowercased, IPv6 in brackets.
std::string HostName(std::string_view host, uint16_t port);
// "host", "host:port", "[v6]:port", or an IPv6 address alone; port is left as it is when not given.
bool ParseHostPort(std::string_view text, std::string& host, uint16_t& port);

} // namespace app
