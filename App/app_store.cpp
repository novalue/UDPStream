#include "app_store.h"

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <system_error>

#include "Tools/type_string.h"

namespace app {

static std::filesystem::path EnvironmentPath(const char* name) {
#ifdef _WIN32
	const std::wstring wideName(name, name + std::strlen(name));
	wchar_t* value = nullptr;
	size_t size = 0;
	if (_wdupenv_s(&value, &size, wideName.c_str()) != 0 || value == nullptr) return {};
	std::filesystem::path path(value);
	std::free(value);
	return path;
#else
	const char* value = std::getenv(name);
	return value != nullptr && *value != 0 ? std::filesystem::path(value) : std::filesystem::path{};
#endif
}

std::filesystem::path ConfigDirectory() {
#ifdef _WIN32
	std::filesystem::path base = EnvironmentPath("APPDATA");
#else
	std::filesystem::path base = EnvironmentPath("XDG_CONFIG_HOME");
	if (base.empty()) {
		const std::filesystem::path home = EnvironmentPath("HOME");
		if (!home.empty()) base = home / ".config";
	}
#endif
	if (base.empty()) return {};
	const std::filesystem::path directory = base / "nvnet";
	std::error_code error;
	std::filesystem::create_directories(directory, error);
	return std::filesystem::is_directory(directory, error) ? directory : std::filesystem::path{};
}

std::filesystem::path FilesDirectory() {
#ifdef _WIN32
	const std::filesystem::path home = EnvironmentPath("USERPROFILE");
#else
	const std::filesystem::path home = EnvironmentPath("HOME");
#endif
	return home.empty() ? std::filesystem::path{} : home / "nvnet";
}

std::string ToHex(std::span<const uint8_t> bytes) {
	static constexpr char Digits[] = "0123456789abcdef";
	std::string text(bytes.size() * 2, '0');
	for (size_t index = 0; index < bytes.size(); ++index) {
		text[2 * index] = Digits[bytes[index] >> 4];
		text[2 * index + 1] = Digits[bytes[index] & 0xF];
	}
	return text;
}

static int HexValue(char digit) noexcept {
	if (digit >= '0' && digit <= '9') return digit - '0';
	if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
	if (digit >= 'A' && digit <= 'F') return digit - 'A' + 10;
	return -1;
}

bool FromHex(std::string_view text, std::span<uint8_t> bytes) {
	if (text.size() != bytes.size() * 2) return false;
	for (size_t index = 0; index < bytes.size(); ++index) {
		const int high = HexValue(text[2 * index]);
		const int low = HexValue(text[2 * index + 1]);
		if (high < 0 || low < 0) return false;
		bytes[index] = static_cast<uint8_t>(high << 4 | low);
	}
	return true;
}

std::string Fingerprint(const net::crypto::public_key& key) {
	const std::string hex = ToHex({ key.data(), 8 });
	return hex.substr(0, 4) + '-' + hex.substr(4, 4) + '-' + hex.substr(8, 4) + '-' + hex.substr(12, 4);
}

static std::string_view Trim(std::string_view text) noexcept {
	while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
	while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r' || text.back() == '\n')) text.remove_suffix(1);
	return text;
}

// Written beside, then moved over the old file, so a crash leaves one or the other whole. Owner-only on Linux.
static bool WriteFile(const std::filesystem::path& file, std::string_view text) {
	std::filesystem::path temporary = file;
	temporary += ".tmp";
	{
		std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
		if (!output) return false;
		output.write(text.data(), static_cast<std::streamsize>(text.size()));
		if (!output) return false;
	}
	std::error_code error;
#ifndef _WIN32
	std::filesystem::permissions(temporary, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
		std::filesystem::perm_options::replace, error);
#endif
	std::filesystem::rename(temporary, file, error);
	return !error;
}

net::crypto::identity_key LoadIdentity(std::string& error) {
	error.clear();
	const std::filesystem::path directory = ConfigDirectory();
	if (directory.empty()) {
		error = "no configuration directory: the server identity is new at each start";
		return net::crypto::identity_key::Generate();
	}
	const std::filesystem::path file = directory / "server.key";
	std::error_code fileError;
	if (std::filesystem::exists(file, fileError)) {
		std::string text;
		{
			std::ifstream input(file, std::ios::binary);
			std::getline(input, text);
		}
		net::crypto::secret_key seed;
		const bool isValid = FromHex(Trim(text), seed.Bytes);
		net::crypto::Wipe(text.data(), text.size());
		if (isValid) return net::crypto::identity_key::FromSeed(seed);
		// Kept aside rather than overwritten: it may still be recovered.
		std::filesystem::path damaged = file;
		damaged += ".damaged";
		std::filesystem::rename(file, damaged, fileError);
		error = "server.key was damaged and moved to server.key.damaged: a new identity replaces it";
	}
	net::crypto::identity_key identity = net::crypto::identity_key::Generate();
	std::string text = ToHex(identity.Seed().Bytes) + '\n';
	if (!WriteFile(file, text)) error = "cannot write " + file.string() + ": the server identity is new at each start";
	net::crypto::Wipe(text.data(), text.size());
	return identity;
}

known_hosts::known_hosts() {
	const std::filesystem::path directory = ConfigDirectory();
	if (!directory.empty()) m_File = directory / "known_hosts";
	Load();
}

known_hosts::known_hosts(std::filesystem::path file) : m_File(std::move(file)) {
	Load();
}

void known_hosts::Load() {
	if (m_File.empty()) return;
	std::ifstream input(m_File, std::ios::binary);
	std::string line;
	while (std::getline(input, line)) {
		const std::string_view text = Trim(line);
		const size_t space = text.rfind(' ');
		if (text.empty() || text.front() == '#' || space == std::string_view::npos) continue;
		entry value;
		value.Name = std::string(Trim(text.substr(0, space)));
		if (!value.Name.empty() && FromHex(text.substr(space + 1), value.Key)) m_Entries.push_back(std::move(value));
	}
}

bool known_hosts::Save() const {
	if (m_File.empty()) return false;
	std::string text = "# nvnet: the identity of each server joined, taken at the first contact. Remove a line to trust a new one.\n";
	for (const entry& value : m_Entries) text += value.Name + ' ' + ToHex(value.Key) + '\n';
	return WriteFile(m_File, text);
}

bool known_hosts::Find(const std::string& name, net::crypto::public_key& key) const {
	std::scoped_lock lock(m_Lock);
	for (const entry& value : m_Entries) {
		if (value.Name == name) {
			key = value.Key;
			return true;
		}
	}
	return false;
}

bool known_hosts::Remember(const std::string& name, const net::crypto::public_key& key) {
	std::scoped_lock lock(m_Lock);
	const auto found = std::find_if(m_Entries.begin(), m_Entries.end(), [&](const entry& value) { return value.Name == name; });
	if (found != m_Entries.end()) found->Key = key;
	else m_Entries.push_back({ name, key });
	return Save();
}

bool known_hosts::Forget(const std::string& name) {
	std::scoped_lock lock(m_Lock);
	const auto found = std::find_if(m_Entries.begin(), m_Entries.end(), [&](const entry& value) { return value.Name == name; });
	if (found == m_Entries.end()) return true;
	m_Entries.erase(found);
	return Save();
}

std::string HostName(std::string_view host, uint16_t port) {
	std::string name(host);
	std::transform(name.begin(), name.end(), name.begin(), [](char value) { return value >= 'A' && value <= 'Z' ? char(value - 'A' + 'a') : value; });
	if (name.find(':') != std::string::npos && name.front() != '[') name = '[' + name + ']';
	return std::string(nv::string::Format<"%^:%^">(name, port).View());
}

static bool ParsePort(std::string_view text, uint16_t& port) {
	uint32_t value = 0;
	const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
	if (error != std::errc() || end != text.data() + text.size() || value < 1 || value > 65535) return false;
	port = static_cast<uint16_t>(value);
	return true;
}

bool ParseHostPort(std::string_view text, std::string& host, uint16_t& port) {
	if (text.starts_with('[')) {
		const size_t close = text.find(']');
		if (close == std::string_view::npos || close == 1) return false;
		host = text.substr(1, close - 1);
		if (close + 1 == text.size()) return true;
		return text[close + 1] == ':' && ParsePort(text.substr(close + 2), port);
	}
	const size_t colon = text.find(':');
	if (colon == std::string_view::npos || text.find(':', colon + 1) != std::string_view::npos) {
		host = text;
		return !text.empty();
	}
	host = text.substr(0, colon);
	return !host.empty() && ParsePort(text.substr(colon + 1), port);
}

} // namespace app
