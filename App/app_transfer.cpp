#include "app_transfer.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <system_error>

namespace app {

const char* NameOf(transfer_error error) noexcept {
	switch (error) {
		case transfer_error::NONE: return "none";
		case transfer_error::CANCELLED: return "cancelled";
		case transfer_error::NOT_FOUND: return "no such file";
		case transfer_error::INVALID_NAME: return "invalid file name";
		case transfer_error::BUSY: return "busy";
		case transfer_error::TOO_LARGE: return "file too large";
		case transfer_error::NO_SPACE: return "no space left";
		case transfer_error::IO_ERROR: return "file error";
		case transfer_error::CHANGED: return "the file changed while sent";
		case transfer_error::UNAVAILABLE: return "no folder for it";
		case transfer_error::PROTOCOL: return "protocol error";
		case transfer_error::INTERRUPTED: return "session lost";
	}
	return "?";
}

const char* NameOf(transfer_state state) noexcept {
	switch (state) {
		case transfer_state::QUEUED: return "queued";
		case transfer_state::STARTING: return "starting";
		case transfer_state::ACTIVE: return "active";
		case transfer_state::DONE: return "done";
		case transfer_state::FAILED: return "failed";
	}
	return "?";
}

bool IsTransferMessage(std::span<const uint8_t> data) noexcept {
	if (data.size() < sizeof(transfer_header)) return false;
	uint32_t magic = 0;
	std::memcpy(&magic, data.data(), sizeof(magic));
	return magic == transfer_header::MagicValue;
}

static bool IsUtf8(std::string_view text) noexcept {
	size_t index = 0;
	while (index < text.size()) {
		const auto lead = static_cast<uint8_t>(text[index]);
		uint32_t count = 0;
		uint32_t value = 0;
		if (lead < 0x80) {
			++index;
			continue;
		}
		if ((lead & 0xE0) == 0xC0) {
			count = 1;
			value = lead & 0x1F;
		}
		else if ((lead & 0xF0) == 0xE0) {
			count = 2;
			value = lead & 0x0F;
		}
		else if ((lead & 0xF8) == 0xF0) {
			count = 3;
			value = lead & 0x07;
		}
		else {
			return false;
		}
		if (index + count >= text.size()) return false;
		for (uint32_t next = 1; next <= count; ++next) {
			const auto byte = static_cast<uint8_t>(text[index + next]);
			if ((byte & 0xC0) != 0x80) return false;
			value = (value << 6) | (byte & 0x3F);
		}
		static constexpr uint32_t Smallest[4] = { 0, 0x80, 0x800, 0x10000 };
		if (value < Smallest[count] || value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF)) return false;
		index += count + 1;
	}
	return true;
}

bool IsValidFileName(std::string_view name) noexcept {
	if (name.empty() || name.size() > MaxFileNameSize || name == "." || name == "..") return false;
	// Windows drops them from the end.
	if (name.back() == '.' || name.back() == ' ') return false;
	for (const char character : name) {
		const auto byte = static_cast<uint8_t>(character);
		if (byte < 0x20 || byte == 0x7F || std::strchr("/\\:*?\"<>|", character) != nullptr) return false;
	}
	if (!IsUtf8(name)) return false;
	// Windows' devices, also with an extension.
	std::string_view stem = name.substr(0, name.find('.'));
	while (!stem.empty() && stem.back() == ' ') stem.remove_suffix(1);
	char upper[5] = {};
	if (stem.size() == 3 || stem.size() == 4) {
		for (size_t index = 0; index < stem.size(); ++index) {
			const char character = stem[index];
			upper[index] = character >= 'a' && character <= 'z' ? static_cast<char>(character - 'a' + 'A') : character;
		}
		const std::string_view device(upper, stem.size());
		for (const std::string_view reserved : { "CON", "PRN", "AUX", "NUL" }) {
			if (device == reserved) return false;
		}
		if (device.size() == 4 && (device.starts_with("COM") || device.starts_with("LPT")) && device[3] >= '1' && device[3] <= '9') return false;
	}
	return true;
}

static std::filesystem::path PathOf(std::string_view name) {
	return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(name.data()), name.size()));
}

std::string PathText(const std::filesystem::path& path) {
	const std::u8string text = path.u8string();
	return std::string(reinterpret_cast<const char*>(text.data()), text.size());
}

std::filesystem::path FilePath(const std::filesystem::path& folder, std::string_view name) {
	return folder / PathOf(name);
}

nv::string SizeText(uint64_t bytes) {
	const auto value = static_cast<double>(bytes);
	if (bytes >= 1'000'000'000) return nv::string::Format<"%.2^ GB">(value / 1e9);
	if (bytes >= 1'000'000) return nv::string::Format<"%.1^ MB">(value / 1e6);
	if (bytes >= 1'000) return nv::string::Format<"%.1^ kB">(value / 1e3);
	return nv::string::Format<"%^ B">(bytes);
}

static int64_t VersionOf(const std::filesystem::path& path, std::error_code& error) {
	return static_cast<int64_t>(std::filesystem::last_write_time(path, error).time_since_epoch().count());
}

std::vector<file_entry> ListFiles(const std::filesystem::path& folder) {
	std::vector<file_entry> files;
	std::error_code error;
	std::filesystem::directory_iterator iterator(folder, error);
	for (; !error && iterator != std::filesystem::directory_iterator(); iterator.increment(error)) {
		std::error_code fileError;
		if (!iterator->is_regular_file(fileError)) continue;
		std::string name;
		try {
			const std::u8string text = iterator->path().filename().u8string();
			name.assign(reinterpret_cast<const char*>(text.data()), text.size());
		}
		catch (const std::exception&) {
			continue;
		}
		if (!IsValidFileName(name)) continue;
		file_entry entry;
		entry.Name = std::move(name);
		entry.Size = iterator->file_size(fileError);
		entry.Version = VersionOf(iterator->path(), fileError);
		if (!fileError) files.push_back(std::move(entry));
	}
	std::sort(files.begin(), files.end(), [](const file_entry& left, const file_entry& right) { return left.Name < right.Name; });
	return files;
}

// The files being received in this process: one transfer at a time per file, whichever session.
static std::mutex g_ClaimLock;
static std::vector<std::string> g_Claims;

static std::string ClaimKey(const std::filesystem::path& path) {
	const std::u8string text = path.lexically_normal().u8string();
	std::string key(reinterpret_cast<const char*>(text.data()), text.size());
#ifdef _WIN32
	for (char& character : key) {
		if (character >= 'A' && character <= 'Z') character = static_cast<char>(character - 'A' + 'a');
	}
#endif
	return key;
}

static bool Claim(const std::string& key) {
	std::scoped_lock lock(g_ClaimLock);
	if (std::find(g_Claims.begin(), g_Claims.end(), key) != g_Claims.end()) return false;
	g_Claims.push_back(key);
	return true;
}

static void Release(const std::string& key) {
	std::scoped_lock lock(g_ClaimLock);
	const auto found = std::find(g_Claims.begin(), g_Claims.end(), key);
	if (found != g_Claims.end()) g_Claims.erase(found);
}

static std::filesystem::path PartialFolder(const std::filesystem::path& download) {
	return download / ".nvnet-partial";
}

// "size version": what the partial file is of.
static bool ReadPartialInfo(const std::filesystem::path& path, uint64_t size, int64_t version) {
	std::ifstream input(path);
	uint64_t savedSize = 0;
	int64_t savedVersion = 0;
	return static_cast<bool>(input >> savedSize >> savedVersion) && savedSize == size && savedVersion == version;
}

static bool WritePartialInfo(const std::filesystem::path& path, uint64_t size, int64_t version) {
	std::ofstream output(path, std::ios::trunc);
	output << size << ' ' << version << '\n';
	output.close();
	return !output.fail();
}

// ====================================================================================================================
// transfer_link

struct transfer_link::transfer {
	transfer_status Status;
	// This session's, 0 when not started on it.
	uint32_t WireId = 0;
	// Started by this side in this session: counts against MaxActiveTransfers.
	bool IsStartedHere = false;
	bool IsCancelRequested = false;
	uint64_t RetryUs = 0;
	int64_t Version = 0;

	// Sending.
	std::filesystem::path Source;
	std::ifstream Input;
	uint64_t Next = 0;
	// A DATA the session refused, sent first.
	std::vector<uint8_t> Pending;

	// Receiving.
	std::ofstream Output;
	std::filesystem::path PartPath;
	std::filesystem::path InfoPath;
	std::filesystem::path FinalPath;
	std::string ClaimKey;
	uint64_t Written = 0;
	uint64_t AckSent = 0;
	uint64_t AckUs = 0;

	// When the data started flowing, for the rate of the whole.
	uint64_t ActiveUs = 0;
	uint64_t RateUs = 0;
	uint64_t RateDone = 0;

	bool IsFinished() const noexcept { return Status.State == transfer_state::DONE || Status.State == transfer_state::FAILED; }
};

transfer_link::transfer_link(transfer_role role, transfer_folders folders, nv::logger& log, std::string logPrefix)
	: m_Role(role), m_Folders(std::move(folders)), m_Log(log), m_LogPrefix(std::move(logPrefix)) {
	m_NextWireId = role == transfer_role::CLIENT ? 1 : 0x80000001;
}

transfer_link::~transfer_link() {
	std::scoped_lock lock(m_Lock);
	for (const std::unique_ptr<transfer>& pointer : m_Transfers) {
		if (!pointer->ClaimKey.empty()) Release(pointer->ClaimKey);
	}
}

void transfer_link::Open(send_function send, bool isStream) {
	std::scoped_lock lock(m_Lock);
	m_Send = std::move(send);
	m_IsOpen = true;
	m_IsStream = isStream;
	m_PathRttUs = 0;
	m_Outbox.clear();
}

void transfer_link::Close(uint64_t nowUs) {
	std::scoped_lock lock(m_Lock);
	if (!m_IsOpen) return;
	m_IsOpen = false;
	m_Send = nullptr;
	m_Outbox.clear();
	if (m_ListWireId != 0) m_IsListWanted = true;
	m_ListWireId = 0;
	m_ListBuilding.clear();
	for (const std::unique_ptr<transfer>& pointer : m_Transfers) {
		if (!pointer->IsFinished()) End(*pointer, transfer_error::INTERRUPTED, nowUs, true);
	}
	Trim();
}

uint32_t transfer_link::NewWireId() noexcept {
	const uint32_t id = m_NextWireId;
	const uint32_t base = m_Role == transfer_role::CLIENT ? 0 : 0x80000000;
	m_NextWireId = ((m_NextWireId + 1) & 0x7FFFFFFF) | base;
	if ((m_NextWireId & 0x7FFFFFFF) == 0) m_NextWireId = base | 1;
	return id;
}

bool transfer_link::IsPeerWireId(uint32_t wireId) const noexcept {
	const bool isServerId = (wireId & 0x80000000) != 0;
	return (wireId & 0x7FFFFFFF) != 0 && isServerId == (m_Role == transfer_role::CLIENT);
}

transfer_link::transfer* transfer_link::FindWire(uint32_t wireId) noexcept {
	for (const std::unique_ptr<transfer>& pointer : m_Transfers) {
		if (pointer->WireId == wireId && !pointer->IsFinished() && pointer->Status.State != transfer_state::QUEUED) return pointer.get();
	}
	return nullptr;
}

transfer_link::transfer& transfer_link::Add(std::string_view name, transfer_direction direction, bool isPeerStarted, uint64_t nowUs) {
	auto entry = std::make_unique<transfer>();
	entry->Status.Id = m_NextId++;
	entry->Status.Name = name;
	entry->Status.Direction = direction;
	entry->Status.IsPeerStarted = isPeerStarted;
	entry->Status.StartUs = nowUs;
	m_Transfers.push_back(std::move(entry));
	return *m_Transfers.back();
}

uint32_t transfer_link::CountActive(bool isPeerStarted) const noexcept {
	uint32_t count = 0;
	for (const std::unique_ptr<transfer>& pointer : m_Transfers) {
		const transfer_state state = pointer->Status.State;
		if (state != transfer_state::STARTING && state != transfer_state::ACTIVE) continue;
		if (isPeerStarted ? !pointer->IsStartedHere : pointer->IsStartedHere) ++count;
	}
	return count;
}

std::string transfer_link::Label(const transfer& entry) const {
	const transfer_status& status = entry.Status;
	const bool isSend = status.Direction == transfer_direction::SEND;
	nv::string text;
	if (m_Role == transfer_role::CLIENT) {
		if (isSend) text.AppendFormat<"%^upload of %^">(m_LogPrefix, status.Name);
		else if (status.IsPeerStarted) text.AppendFormat<"%^%^ pushed by the server">(m_LogPrefix, status.Name);
		else text.AppendFormat<"%^download of %^">(m_LogPrefix, status.Name);
	}
	else if (!isSend) text.AppendFormat<"upload of %^ by %^">(status.Name, m_LogPrefix);
	else if (status.IsPeerStarted) text.AppendFormat<"download of %^ by %^">(status.Name, m_LogPrefix);
	else text.AppendFormat<"push of %^ to %^">(status.Name, m_LogPrefix);
	return std::string(text.View());
}

uint32_t transfer_link::Send(std::string_view name, std::string& error) {
	error.clear();
	if (m_Folders.Upload.empty()) {
		error = "no upload folder";
		return 0;
	}
	if (!IsValidFileName(name)) {
		error = "invalid file name: " + std::string(name);
		return 0;
	}
	std::error_code fileError;
	if (!std::filesystem::is_regular_file(FilePath(m_Folders.Upload, name), fileError)) {
		error = nv::string::Format<"%^ is not in %^">(name, PathText(m_Folders.Upload)).View();
		return 0;
	}
	std::scoped_lock lock(m_Lock);
	return Add(name, transfer_direction::SEND, false, 0).Status.Id;
}

uint32_t transfer_link::Receive(std::string_view name, std::string& error) {
	error.clear();
	if (m_Role != transfer_role::CLIENT) {
		error = "only a client downloads";
		return 0;
	}
	if (m_Folders.Download.empty()) {
		error = "no download folder";
		return 0;
	}
	if (!IsValidFileName(name)) {
		error = "invalid file name: " + std::string(name);
		return 0;
	}
	std::scoped_lock lock(m_Lock);
	return Add(name, transfer_direction::RECEIVE, false, 0).Status.Id;
}

bool transfer_link::Cancel(uint32_t id) {
	std::scoped_lock lock(m_Lock);
	for (const std::unique_ptr<transfer>& pointer : m_Transfers) {
		if (pointer->Status.Id != id || pointer->IsFinished()) continue;
		pointer->IsCancelRequested = true;
		return true;
	}
	return false;
}

void transfer_link::RequestList() {
	std::scoped_lock lock(m_Lock);
	m_IsListWanted = true;
}

remote_files transfer_link::RemoteFiles() const {
	std::scoped_lock lock(m_Lock);
	return m_RemoteFiles;
}

void transfer_link::Transfers(std::vector<transfer_status>& output) const {
	std::scoped_lock lock(m_Lock);
	for (const std::unique_ptr<transfer>& pointer : m_Transfers) output.push_back(pointer->Status);
}

void transfer_link::ClearFinished() {
	std::scoped_lock lock(m_Lock);
	std::erase_if(m_Transfers, [](const std::unique_ptr<transfer>& pointer) { return pointer->IsFinished(); });
}

bool transfer_link::IsBusy() const {
	std::scoped_lock lock(m_Lock);
	return std::any_of(m_Transfers.begin(), m_Transfers.end(), [](const std::unique_ptr<transfer>& pointer) { return !pointer->IsFinished(); });
}

void transfer_link::Trim() {
	size_t finished = 0;
	for (const std::unique_ptr<transfer>& pointer : m_Transfers) finished += pointer->IsFinished() ? 1 : 0;
	for (auto iterator = m_Transfers.begin(); finished > MaxFinishedTransfers && iterator != m_Transfers.end();) {
		if ((*iterator)->IsFinished()) {
			iterator = m_Transfers.erase(iterator);
			--finished;
		}
		else {
			++iterator;
		}
	}
}

// ====================================================================================================================
// transfer_link: sending messages

void transfer_link::SendControl(transfer_kind kind, uint32_t wireId, uint8_t code, uint64_t offset, uint64_t size, int64_t version,
	std::string_view name) {
	transfer_header header;
	header.Kind = kind;
	header.Code = code;
	header.NameSize = static_cast<uint16_t>(name.size());
	header.Id = wireId;
	header.Offset = offset;
	header.Size = size;
	header.Version = version;
	std::vector<uint8_t> message(sizeof(header) + name.size());
	std::memcpy(message.data(), &header, sizeof(header));
	if (!name.empty()) std::memcpy(message.data() + sizeof(header), name.data(), name.size());
	if (!m_IsOpen) return;
	if (m_Outbox.empty() && m_Send(message, send_kind::CONTROL)) return;
	m_Outbox.push_back(std::move(message));
}

bool transfer_link::FlushOutbox() {
	while (!m_Outbox.empty()) {
		if (!m_Send(m_Outbox.front(), send_kind::CONTROL)) return false;
		m_Outbox.pop_front();
	}
	return true;
}

// ====================================================================================================================
// transfer_link: starting and ending

transfer_error transfer_link::OpenSource(transfer& entry) {
	if (m_Folders.Upload.empty()) return transfer_error::UNAVAILABLE;
	if (!IsValidFileName(entry.Status.Name)) return transfer_error::INVALID_NAME;
	entry.Source = FilePath(m_Folders.Upload, entry.Status.Name);
	std::error_code error;
	if (!std::filesystem::is_regular_file(entry.Source, error)) return transfer_error::NOT_FOUND;
	const uint64_t size = std::filesystem::file_size(entry.Source, error);
	if (error) return transfer_error::IO_ERROR;
	entry.Version = VersionOf(entry.Source, error);
	if (error) return transfer_error::IO_ERROR;
	entry.Input.close();
	entry.Input.clear();
	entry.Input.open(entry.Source, std::ios::binary);
	if (!entry.Input.is_open()) return transfer_error::IO_ERROR;
	entry.Status.Size = size;
	return transfer_error::NONE;
}

void transfer_link::Start(transfer& entry, uint64_t nowUs) {
	transfer_status& status = entry.Status;
	entry.WireId = NewWireId();
	entry.IsStartedHere = true;
	entry.Pending.clear();
	++status.Attempts;
	if (status.StartUs == 0) status.StartUs = nowUs;
	status.State = transfer_state::STARTING;
	status.Error = transfer_error::NONE;
	if (status.Direction == transfer_direction::RECEIVE) {
		SendControl(transfer_kind::REQUEST, entry.WireId, 0, 0, 0, 0, status.Name);
		return;
	}
	const transfer_error error = OpenSource(entry);
	if (error != transfer_error::NONE) {
		End(entry, error, nowUs, true);
		return;
	}
	SendControl(transfer_kind::OFFER, entry.WireId, 0, 0, status.Size, entry.Version, status.Name);
}

transfer_error transfer_link::BeginReceive(transfer& entry, uint64_t size, int64_t version, uint64_t nowUs) {
	transfer_status& status = entry.Status;
	if (m_Folders.Download.empty()) return transfer_error::UNAVAILABLE;
	if (!IsValidFileName(status.Name)) return transfer_error::INVALID_NAME;
	if (m_Folders.MaxFileSize != 0 && size > m_Folders.MaxFileSize) return transfer_error::TOO_LARGE;
	entry.FinalPath = FilePath(m_Folders.Download, status.Name);
	const std::filesystem::path partial = PartialFolder(m_Folders.Download);
	entry.PartPath = FilePath(partial / "data", status.Name);
	entry.InfoPath = FilePath(partial / "info", status.Name);
	const std::string key = ClaimKey(entry.FinalPath);
	if (!Claim(key)) return transfer_error::BUSY;
	entry.ClaimKey = key;

	std::error_code error;
	std::filesystem::create_directories(entry.PartPath.parent_path(), error);
	if (!error) std::filesystem::create_directories(entry.InfoPath.parent_path(), error);
	if (error) return transfer_error::IO_ERROR;
	uint64_t offset = 0;
	if (ReadPartialInfo(entry.InfoPath, size, version)) {
		const uint64_t partSize = std::filesystem::file_size(entry.PartPath, error);
		if (!error && partSize <= size) offset = partSize;
	}
	if (offset == 0 && !WritePartialInfo(entry.InfoPath, size, version)) return transfer_error::IO_ERROR;
	const std::filesystem::space_info space = std::filesystem::space(m_Folders.Download, error);
	if (!error && space.available < size - offset) return transfer_error::NO_SPACE;
	entry.Output.close();
	entry.Output.clear();
	entry.Output.open(entry.PartPath, std::ios::binary | (offset == 0 ? std::ios::trunc : std::ios::app));
	if (!entry.Output.is_open()) return transfer_error::IO_ERROR;

	entry.Version = version;
	entry.Written = entry.AckSent = offset;
	entry.AckUs = nowUs;
	status.Size = size;
	status.Done = status.ResumedAt = offset;
	status.State = transfer_state::ACTIVE;
	status.Error = transfer_error::NONE;
	entry.ActiveUs = entry.RateUs = nowUs;
	entry.RateDone = offset;
	if (offset != 0) m_Log.Info<"%^ resumes at %^ of %^">(Label(entry), SizeText(offset), SizeText(size));
	SendControl(transfer_kind::ACCEPT, entry.WireId, 0, offset);
	if (offset == size) FinishReceive(entry, nowUs);
	return transfer_error::NONE;
}

void transfer_link::BeginSend(transfer& entry, uint64_t offset, uint64_t nowUs) {
	transfer_status& status = entry.Status;
	if (offset > status.Size) {
		SendControl(transfer_kind::STOP, entry.WireId, static_cast<uint8_t>(transfer_error::PROTOCOL));
		End(entry, transfer_error::PROTOCOL, nowUs, true);
		return;
	}
	entry.Input.clear();
	entry.Input.seekg(static_cast<std::streamoff>(offset));
	if (!entry.Input) {
		SendControl(transfer_kind::STOP, entry.WireId, static_cast<uint8_t>(transfer_error::IO_ERROR));
		End(entry, transfer_error::IO_ERROR, nowUs, true);
		return;
	}
	entry.Next = offset;
	status.Done = status.ResumedAt = offset;
	status.State = transfer_state::ACTIVE;
	entry.ActiveUs = entry.RateUs = nowUs;
	entry.RateDone = offset;
	if (offset != 0) m_Log.Info<"%^ resumes at %^ of %^">(Label(entry), SizeText(offset), SizeText(status.Size));
}

void transfer_link::FinishReceive(transfer& entry, uint64_t nowUs) {
	entry.Output.close();
	std::error_code error;
	if (!entry.Output.fail()) std::filesystem::rename(entry.PartPath, entry.FinalPath, error);
	if (entry.Output.fail() || error) {
		SendControl(transfer_kind::STOP, entry.WireId, static_cast<uint8_t>(transfer_error::IO_ERROR));
		End(entry, transfer_error::IO_ERROR, nowUs, true);
		return;
	}
	std::filesystem::remove(entry.InfoPath, error);
	SendControl(transfer_kind::DONE, entry.WireId);
	Complete(entry, nowUs);
}

void transfer_link::Complete(transfer& entry, uint64_t nowUs) {
	transfer_status& status = entry.Status;
	entry.Input.close();
	entry.Output.close();
	if (!entry.ClaimKey.empty()) Release(entry.ClaimKey);
	entry.ClaimKey.clear();
	entry.WireId = 0;
	status.State = transfer_state::DONE;
	status.Done = status.Size;
	status.EndUs = nowUs;
	status.Rate = 0;
	const double seconds = static_cast<double>(nowUs - entry.ActiveUs) / 1e6;
	const uint64_t moved = status.Size - status.ResumedAt;
	nv::string text = nv::string::Format<"%^ done: %^">(Label(entry), SizeText(status.Size));
	if (status.ResumedAt != 0) text.AppendFormat<", %^ of it this time">(SizeText(moved));
	if (seconds > 0.001 && moved != 0) text.AppendFormat<", %^/s">(SizeText(static_cast<uint64_t>(static_cast<double>(moved) / seconds)));
	m_Log.Info<"%^">(text);
	Trim();
}

void transfer_link::End(transfer& entry, transfer_error error, uint64_t nowUs, bool isPeerTold) {
	transfer_status& status = entry.Status;
	entry.Input.close();
	entry.Output.close();
	if (!entry.ClaimKey.empty()) Release(entry.ClaimKey);
	entry.ClaimKey.clear();
	entry.Pending.clear();
	if (!isPeerTold && entry.WireId != 0) SendControl(transfer_kind::STOP, entry.WireId, static_cast<uint8_t>(error));
	entry.WireId = 0;
	entry.IsStartedHere = false;
	status.Rate = 0;
	// What this side started, it starts again after BUSY; the client, after a lost session, also what the server pushed:
	// a download of it.
	const bool isRetried = !entry.IsCancelRequested
		&& ((error == transfer_error::BUSY && !status.IsPeerStarted) || (error == transfer_error::INTERRUPTED && m_Role == transfer_role::CLIENT));
	if (isRetried) {
		status.State = transfer_state::QUEUED;
		status.Error = error;
		entry.RetryUs = error == transfer_error::BUSY ? nowUs + TransferRetryUs : 0;
		if (error == transfer_error::INTERRUPTED && status.Done != 0) {
			m_Log.Info<"%^ interrupted at %^: resumes once joined again">(Label(entry), SizeText(status.Done));
		}
		return;
	}
	status.State = transfer_state::FAILED;
	status.Error = entry.IsCancelRequested ? transfer_error::CANCELLED : error;
	status.EndUs = nowUs;
	if (status.Error == transfer_error::CANCELLED) m_Log.Info<"%^ cancelled">(Label(entry));
	else m_Log.Warning<"%^ failed: %^">(Label(entry), NameOf(status.Error));
}

// ====================================================================================================================
// transfer_link: the data

uint64_t transfer_link::Window() const noexcept {
	// The connection refuses what it cannot take (net::BulkStreamQueueLimit): the acknowledgements, behind the data the
	// peer sends, would tell its queue more than the path.
	if (m_IsStream) return MaxTransferWindow;
	const double seconds = static_cast<double>(m_PathRttUs + TransferQueueUs) / 1e6;
	const double window = m_AckRate * seconds + static_cast<double>(TransferWindowHeadroom);
	if (window <= static_cast<double>(MinTransferWindow)) return MinTransferWindow;
	return window >= static_cast<double>(MaxTransferWindow) ? MaxTransferWindow : static_cast<uint64_t>(window);
}

transfer_link::chunk_result transfer_link::SendChunk(transfer& entry, uint64_t nowUs) {
	if (entry.Pending.empty()) {
		const uint64_t size = entry.Status.Size;
		if (entry.Next >= size) return chunk_result::NOTHING;
		const auto count = static_cast<uint32_t>((std::min)(uint64_t{ TransferChunkSize }, size - entry.Next));
		bool isChanged = false;
		if (entry.Next + count == size) {
			std::error_code error;
			isChanged = std::filesystem::file_size(entry.Source, error) != size || VersionOf(entry.Source, error) != entry.Version || error;
		}
		entry.Pending.resize(sizeof(transfer_header) + count);
		if (!isChanged) {
			entry.Input.read(reinterpret_cast<char*>(entry.Pending.data() + sizeof(transfer_header)), count);
			isChanged = entry.Input.gcount() != static_cast<std::streamsize>(count);
		}
		if (isChanged) {
			End(entry, transfer_error::CHANGED, nowUs, false);
			return chunk_result::FAILED;
		}
		transfer_header header;
		header.Kind = transfer_kind::DATA;
		header.Id = entry.WireId;
		header.Offset = entry.Next;
		std::memcpy(entry.Pending.data(), &header, sizeof(header));
	}
	if (!m_Send(entry.Pending, send_kind::DATA)) return chunk_result::REFUSED;
	entry.Next += entry.Pending.size() - sizeof(transfer_header);
	entry.Pending.clear();
	return chunk_result::SENT;
}

void transfer_link::SendData(uint64_t nowUs) {
	if (!m_IsOpen || !FlushOutbox()) return;
	const uint64_t window = Window();
	uint64_t inFlight = 0;
	for (const std::unique_ptr<transfer>& pointer : m_Transfers) {
		const transfer& entry = *pointer;
		if (entry.Status.State == transfer_state::ACTIVE && entry.Status.Direction == transfer_direction::SEND) {
			inFlight += entry.Next - entry.Status.Done;
		}
	}
	// A chunk from each in turn.
	bool isProgress = true;
	while (isProgress && inFlight < window) {
		isProgress = false;
		for (size_t index = 0; index < m_Transfers.size() && inFlight < window; ++index) {
			transfer& entry = *m_Transfers[index];
			if (entry.Status.State != transfer_state::ACTIVE || entry.Status.Direction != transfer_direction::SEND) continue;
			const uint64_t before = entry.Next;
			const chunk_result result = SendChunk(entry, nowUs);
			if (result == chunk_result::REFUSED) return;
			if (result == chunk_result::SENT) {
				inFlight += entry.Next - before;
				isProgress = true;
			}
		}
	}
}

void transfer_link::Write(transfer& entry, const transfer_header& header, std::span<const uint8_t> bytes, uint64_t nowUs) {
	if (header.Offset != entry.Written || bytes.empty() || bytes.size() > entry.Status.Size - entry.Written) {
		End(entry, transfer_error::PROTOCOL, nowUs, false);
		return;
	}
	entry.Output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
	if (!entry.Output) {
		End(entry, transfer_error::IO_ERROR, nowUs, false);
		return;
	}
	entry.Written += bytes.size();
	entry.Status.Done = entry.Written;
	if (entry.Written == entry.Status.Size) {
		FinishReceive(entry, nowUs);
		return;
	}
	if (entry.Written - entry.AckSent >= TransferAckBytes) SendAck(entry, nowUs);
}

void transfer_link::SendAck(transfer& entry, uint64_t nowUs) {
	// On its way to the disk before it counts as received: a partial file holds what was acknowledged.
	entry.Output.flush();
	entry.AckSent = entry.Written;
	entry.AckUs = nowUs;
	transfer_header header;
	header.Kind = transfer_kind::ACK;
	header.Id = entry.WireId;
	header.Offset = entry.Written;
	// Refused or lost, the next one says it.
	if (m_IsOpen) m_Send({ reinterpret_cast<const uint8_t*>(&header), sizeof(header) }, send_kind::ACK);
}

void transfer_link::UpdateRates(uint64_t nowUs) {
	if (m_RateUs == 0 || nowUs < m_RateUs) {
		m_RateUs = nowUs;
		m_RateAckedTotal = m_AckedTotal;
	}
	else if (nowUs - m_RateUs >= 100'000) {
		const double sample = static_cast<double>(m_AckedTotal - m_RateAckedTotal) * 1e6 / static_cast<double>(nowUs - m_RateUs);
		m_AckRate = m_AckRate == 0 ? sample : (m_AckRate + sample) / 2;
		m_RateUs = nowUs;
		m_RateAckedTotal = m_AckedTotal;
	}
	for (const std::unique_ptr<transfer>& pointer : m_Transfers) {
		transfer& entry = *pointer;
		if (entry.Status.State != transfer_state::ACTIVE) continue;
		if (nowUs - entry.RateUs >= 500'000) {
			entry.Status.Rate = static_cast<double>(entry.Status.Done - entry.RateDone) * 1e6 / static_cast<double>(nowUs - entry.RateUs);
			entry.RateUs = nowUs;
			entry.RateDone = entry.Status.Done;
		}
	}
}

// ====================================================================================================================
// transfer_link: the list

void transfer_link::SendList(uint32_t wireId) {
	if (m_Folders.Upload.empty()) {
		SendControl(transfer_kind::STOP, wireId, static_cast<uint8_t>(transfer_error::UNAVAILABLE));
		return;
	}
	const std::vector<file_entry> files = ListFiles(m_Folders.Upload);
	static constexpr size_t MaxListMessage = 32 << 10;
	std::vector<uint8_t> message(sizeof(transfer_header));
	auto send = [&](bool isLast) {
		transfer_header header;
		header.Kind = transfer_kind::LIST;
		header.Code = isLast ? 1 : 0;
		header.Id = wireId;
		std::memcpy(message.data(), &header, sizeof(header));
		if (m_IsOpen && (!m_Outbox.empty() || !m_Send(message, send_kind::CONTROL))) m_Outbox.push_back(message);
		message.resize(sizeof(transfer_header));
	};
	for (const file_entry& file : files) {
		const size_t entrySize = 8 + 8 + 2 + file.Name.size();
		if (message.size() + entrySize > MaxListMessage) send(false);
		const size_t at = message.size();
		message.resize(at + entrySize);
		const auto nameSize = static_cast<uint16_t>(file.Name.size());
		std::memcpy(message.data() + at, &file.Size, 8);
		std::memcpy(message.data() + at + 8, &file.Version, 8);
		std::memcpy(message.data() + at + 16, &nameSize, 2);
		std::memcpy(message.data() + at + 18, file.Name.data(), file.Name.size());
	}
	send(true);
}

void transfer_link::ReadList(const transfer_header& header, std::span<const uint8_t> body) {
	if (header.Id != m_ListWireId) return;
	size_t at = 0;
	while (at + 18 <= body.size()) {
		file_entry file;
		uint16_t nameSize = 0;
		std::memcpy(&file.Size, body.data() + at, 8);
		std::memcpy(&file.Version, body.data() + at + 8, 8);
		std::memcpy(&nameSize, body.data() + at + 16, 2);
		at += 18;
		if (at + nameSize > body.size()) break;
		file.Name.assign(reinterpret_cast<const char*>(body.data() + at), nameSize);
		at += nameSize;
		if (IsValidFileName(file.Name)) m_ListBuilding.push_back(std::move(file));
	}
	if (header.Code != 1) return;
	m_RemoteFiles.IsKnown = true;
	m_RemoteFiles.Error = transfer_error::NONE;
	m_RemoteFiles.Files = std::move(m_ListBuilding);
	++m_RemoteFiles.Version;
	m_ListBuilding.clear();
	m_ListWireId = 0;
}

// ====================================================================================================================
// transfer_link: receiving messages

bool transfer_link::OnMessage(std::span<const uint8_t> data, uint64_t nowUs) {
	if (!IsTransferMessage(data)) return false;
	transfer_header header;
	std::memcpy(&header, data.data(), sizeof(header));
	const std::span<const uint8_t> body = data.subspan(sizeof(header));
	const std::string_view name(reinterpret_cast<const char*>(body.data()), (std::min)(body.size(), size_t{ header.NameSize }));
	const auto stop = [&](transfer_error error) { SendControl(transfer_kind::STOP, header.Id, static_cast<uint8_t>(error)); };

	std::scoped_lock lock(m_Lock);
	if (!m_IsOpen) return true;
	transfer* entry = FindWire(header.Id);
	switch (header.Kind) {
		case transfer_kind::LIST_REQUEST:
			if (m_Role == transfer_role::SERVER) SendList(header.Id);
			break;

		case transfer_kind::LIST:
			if (m_Role == transfer_role::CLIENT) ReadList(header, body);
			break;

		case transfer_kind::REQUEST: {
			if (m_Role != transfer_role::SERVER || !IsPeerWireId(header.Id) || entry != nullptr || name.size() != body.size()) {
				stop(transfer_error::PROTOCOL);
				break;
			}
			if (CountActive(true) >= MaxPeerTransfers) {
				stop(transfer_error::BUSY);
				break;
			}
			if (!IsValidFileName(name)) {
				stop(transfer_error::INVALID_NAME);
				break;
			}
			transfer& added = Add(name, transfer_direction::SEND, true, nowUs);
			added.WireId = header.Id;
			added.Status.Attempts = 1;
			added.Status.State = transfer_state::STARTING;
			const transfer_error error = OpenSource(added);
			if (error != transfer_error::NONE) {
				End(added, error, nowUs, false);
				break;
			}
			SendControl(transfer_kind::OFFER, added.WireId, 0, 0, added.Status.Size, added.Version, added.Status.Name);
			break;
		}

		case transfer_kind::OFFER: {
			if (name.size() != body.size()) {
				stop(transfer_error::PROTOCOL);
				break;
			}
			if (entry != nullptr) {
				// The answer to a download.
				const bool isAnswer = entry->Status.Direction == transfer_direction::RECEIVE && entry->Status.State == transfer_state::STARTING
					&& entry->IsStartedHere && entry->Status.Name == name;
				const transfer_error error = isAnswer ? BeginReceive(*entry, header.Size, header.Version, nowUs) : transfer_error::PROTOCOL;
				if (error != transfer_error::NONE) End(*entry, error, nowUs, false);
				break;
			}
			if (!IsPeerWireId(header.Id)) {
				stop(transfer_error::PROTOCOL);
				break;
			}
			if (CountActive(true) >= MaxPeerTransfers) {
				stop(transfer_error::BUSY);
				break;
			}
			if (!IsValidFileName(name)) {
				stop(transfer_error::INVALID_NAME);
				break;
			}
			transfer& added = Add(name, transfer_direction::RECEIVE, true, nowUs);
			added.WireId = header.Id;
			added.Status.Attempts = 1;
			added.Status.State = transfer_state::STARTING;
			const transfer_error error = BeginReceive(added, header.Size, header.Version, nowUs);
			if (error != transfer_error::NONE) End(added, error, nowUs, false);
			break;
		}

		case transfer_kind::ACCEPT:
			if (entry != nullptr && entry->Status.Direction == transfer_direction::SEND && entry->Status.State == transfer_state::STARTING) {
				BeginSend(*entry, header.Offset, nowUs);
				SendData(nowUs);
			}
			break;

		case transfer_kind::DATA:
			// Data of a transfer ended here may still arrive: dropped.
			if (entry != nullptr && entry->Status.Direction == transfer_direction::RECEIVE && entry->Status.State == transfer_state::ACTIVE) {
				Write(*entry, header, body, nowUs);
			}
			break;

		case transfer_kind::ACK:
			if (entry != nullptr && entry->Status.Direction == transfer_direction::SEND && entry->Status.State == transfer_state::ACTIVE) {
				if (header.Offset > entry->Next) {
					End(*entry, transfer_error::PROTOCOL, nowUs, false);
					break;
				}
				// Unreliable: one passed by a later one, or said again.
				if (header.Offset <= entry->Status.Done) break;
				m_AckedTotal += header.Offset - entry->Status.Done;
				entry->Status.Done = header.Offset;
				UpdateRates(nowUs);
				SendData(nowUs);
			}
			break;

		case transfer_kind::DONE:
			if (entry != nullptr && entry->Status.Direction == transfer_direction::SEND && entry->Status.State == transfer_state::ACTIVE) {
				if (entry->Next != entry->Status.Size) {
					End(*entry, transfer_error::PROTOCOL, nowUs, false);
					break;
				}
				m_AckedTotal += entry->Status.Size - entry->Status.Done;
				Complete(*entry, nowUs);
				SendData(nowUs);
			}
			break;

		case transfer_kind::STOP:
			if (header.Id == m_ListWireId && m_ListWireId != 0) {
				m_RemoteFiles.IsKnown = true;
				m_RemoteFiles.Error = static_cast<transfer_error>(header.Code);
				m_RemoteFiles.Files.clear();
				++m_RemoteFiles.Version;
				m_ListWireId = 0;
				m_ListBuilding.clear();
			}
			else if (entry != nullptr) {
				const auto error = static_cast<transfer_error>(header.Code);
				End(*entry, error >= transfer_error::CANCELLED && error <= transfer_error::INTERRUPTED ? error : transfer_error::PROTOCOL, nowUs, true);
			}
			break;

		default:
			break;
	}
	return true;
}

void transfer_link::Refill(uint64_t nowUs) {
	std::scoped_lock lock(m_Lock);
	SendData(nowUs);
}

void transfer_link::Pump(uint64_t nowUs, uint64_t rttUs) {
	std::scoped_lock lock(m_Lock);
	if (rttUs != 0) m_PathRttUs = rttUs;
	UpdateRates(nowUs);
	for (const std::unique_ptr<transfer>& pointer : m_Transfers) {
		transfer& entry = *pointer;
		if (!entry.IsCancelRequested || entry.IsFinished()) continue;
		if (entry.WireId != 0 && m_IsOpen) SendControl(transfer_kind::STOP, entry.WireId, static_cast<uint8_t>(transfer_error::CANCELLED));
		End(entry, transfer_error::CANCELLED, nowUs, true);
	}
	if (!m_IsOpen) return;
	for (const std::unique_ptr<transfer>& pointer : m_Transfers) {
		transfer& entry = *pointer;
		const bool isReceiving = entry.Status.State == transfer_state::ACTIVE && entry.Status.Direction == transfer_direction::RECEIVE;
		if (isReceiving && nowUs >= entry.AckUs + TransferReackUs) SendAck(entry, nowUs);
	}
	if (!FlushOutbox()) return;
	if (m_IsListWanted && m_Role == transfer_role::CLIENT) {
		m_IsListWanted = false;
		m_ListWireId = NewWireId();
		m_ListBuilding.clear();
		SendControl(transfer_kind::LIST_REQUEST, m_ListWireId);
	}
	uint32_t active = CountActive(false);
	for (size_t index = 0; index < m_Transfers.size() && active < MaxActiveTransfers; ++index) {
		transfer& entry = *m_Transfers[index];
		if (entry.Status.State != transfer_state::QUEUED || entry.RetryUs > nowUs) continue;
		Start(entry, nowUs);
		if (!entry.IsFinished()) ++active;
	}
	SendData(nowUs);
	Trim();
}

} // namespace app
