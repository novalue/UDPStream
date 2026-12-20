#pragma once

// File transfers between a client and the server, over the session: the file's data as bulk COMMANDs, which use what the
// path has left after every other message, the acknowledgements as RAW messages, and the rest as plain COMMANDs.
//
// Each side has an upload folder, the files it sends, and a download folder, where the files it receives land. A client
// uploads to the server's download folder and downloads from the server's upload folder; the server pushes files of its
// upload folder to a client's download folder. Names are file names alone, without a folder.
//
// A file arrives in <download folder>/.nvnet-partial and is moved into place once whole. When the session is lost the
// partial file stays, and the client starts its transfers again once it joined again (a push it was receiving becomes a
// download): they resume where the partial file ends, as long as the file sent still has the size and modification time
// it had. The data needs no checksum of its own, the session authenticating every packet.

#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "Tools/type_log.h"
#include "Tools/type_string.h"

namespace app {

enum class transfer_kind : uint8_t {
	LIST_REQUEST = 1,  // client: the server's upload folder, please
	LIST,              // server: some of its files; Code 1 on the last message
	REQUEST,           // client: send me this file (a download)
	OFFER,             // the sender: this file, Size bytes of Version
	ACCEPT,            // the receiver: send from Offset
	DATA,              // the sender: the bytes from Offset
	ACK,               // the receiver: Offset bytes are written
	DONE,              // the receiver: the file is whole and in place
	STOP,              // either: the transfer ends, for the transfer_error in Code
};

enum class transfer_error : uint8_t {
	NONE,
	CANCELLED,
	NOT_FOUND,
	INVALID_NAME,
	BUSY,         // the file is being received already, or the peer runs too many transfers: tried again later
	TOO_LARGE,
	NO_SPACE,
	IO_ERROR,
	CHANGED,      // the file changed while being sent
	UNAVAILABLE,  // the peer has no folder for it
	PROTOCOL,
	INTERRUPTED,  // the session was lost
};

const char* NameOf(transfer_error error) noexcept;

struct transfer_header {
	static constexpr uint32_t MagicValue = 0x7466766E;  // "nvft"

	uint32_t Magic = MagicValue;
	transfer_kind Kind = transfer_kind::STOP;
	// STOP: a transfer_error. LIST: 1 on the last message.
	uint8_t Code = 0;
	// REQUEST and OFFER: the bytes of the name, after the header.
	uint16_t NameSize = 0;
	// Chosen by the side that starts the transfer: the client below 0x80000000, the server from there.
	uint32_t Id = 0;
	uint32_t Reserved = 0;
	// DATA: of its first byte. ACCEPT: where the data starts. ACK: the bytes written.
	uint64_t Offset = 0;
	// OFFER: the file's.
	uint64_t Size = 0;
	// OFFER: the file's modification time, in the sender's clock.
	int64_t Version = 0;
};
static_assert(sizeof(transfer_header) == 40);

// A DATA message, the size of a pool block.
inline constexpr uint32_t TransferMessageSize = 4096;
inline constexpr uint32_t TransferChunkSize = TransferMessageSize - sizeof(transfer_header);
// Bytes sent and not acknowledged, over all of a session's transfers. Over UDP: what the acknowledgements show arriving,
// over the path's round trip plus TransferQueueUs, and TransferWindowHeadroom more to find a faster pace; within these
// bounds. The queue waits in the session's pacer, behind the other messages. Over TCP: MaxTransferWindow, the connection
// refusing what it cannot take.
inline constexpr uint64_t MinTransferWindow = 64 << 10;
inline constexpr uint64_t MaxTransferWindow = 4 << 20;
inline constexpr uint64_t TransferQueueUs = 100'000;
inline constexpr uint64_t TransferWindowHeadroom = 32 << 10;
// The receiver acknowledges every this many bytes, and again when this long passed without: acknowledgements are not
// resent by the session, and a lost one could hold a full window. Over TCP the sender refills when the connection takes
// more (Refill), the window not reached.
inline constexpr uint64_t TransferAckBytes = 16 << 10;
inline constexpr uint64_t TransferReackUs = 200'000;
inline constexpr uint32_t MaxFileNameSize = 255;
// A side starts this many transfers at once, the others wait their turn.
inline constexpr uint32_t MaxActiveTransfers = 4;
// Transfers the peer started, at once: more are refused BUSY.
inline constexpr uint32_t MaxPeerTransfers = 16;
// After BUSY, the transfer is tried again this much later.
inline constexpr uint64_t TransferRetryUs = 1'000'000;
// Transfers finished, kept to show.
inline constexpr size_t MaxFinishedTransfers = 64;

// The message starts as a transfer message does.
bool IsTransferMessage(std::span<const uint8_t> data) noexcept;
// A file name alone, valid on Windows and Linux: UTF-8, no separator, no reserved name.
bool IsValidFileName(std::string_view name) noexcept;
// The name, in UTF-8, in the folder.
std::filesystem::path FilePath(const std::filesystem::path& folder, std::string_view name);
// The path in UTF-8.
std::string PathText(const std::filesystem::path& path);
// "1.5 MB".
nv::string SizeText(uint64_t bytes);

struct file_entry {
	std::string Name;
	uint64_t Size = 0;
	int64_t Version = 0;
};

// The files of the folder that can be sent, by name. Empty when it cannot be read.
std::vector<file_entry> ListFiles(const std::filesystem::path& folder);

struct transfer_folders {
	// Empty: nothing is sent.
	std::filesystem::path Upload;
	// Empty: nothing is received.
	std::filesystem::path Download;
	// Of a file received; 0 for no limit.
	uint64_t MaxFileSize = 0;
};

enum class transfer_direction : uint8_t { SEND, RECEIVE };

enum class transfer_state : uint8_t {
	QUEUED,    // waits for the session, its turn, or after BUSY its retry
	STARTING,  // asked, waiting for the peer's answer
	ACTIVE,
	DONE,
	FAILED,
};

const char* NameOf(transfer_state state) noexcept;

struct transfer_status {
	// This side's, kept across sessions.
	uint32_t Id = 0;
	// The server's: the client's, as the host fills them.
	uint32_t ClientId = 0;
	std::string Peer;
	std::string Name;
	transfer_direction Direction = transfer_direction::SEND;
	// The peer asked for it: for the server an upload or a download, for the client a push.
	bool IsPeerStarted = false;
	transfer_state State = transfer_state::QUEUED;
	// FAILED: why. QUEUED: why it waits again, BUSY or INTERRUPTED.
	transfer_error Error = transfer_error::NONE;
	// 0 until known.
	uint64_t Size = 0;
	// Acknowledged by the receiver.
	uint64_t Done = 0;
	// Where the last start resumed.
	uint64_t ResumedAt = 0;
	uint64_t StartUs = 0;
	uint64_t EndUs = 0;
	// Bytes per second, over the last half second or so.
	double Rate = 0;
	// Sessions it was started in.
	uint32_t Attempts = 0;
};

// What the server's upload folder holds, as it last told.
struct remote_files {
	bool IsKnown = false;
	// UNAVAILABLE: the server has no upload folder.
	transfer_error Error = transfer_error::NONE;
	std::vector<file_entry> Files;
	// Grows at each answer.
	uint64_t Version = 0;
};

enum class transfer_role : uint8_t { CLIENT, SERVER };

// A session's transfers, or for the client its transfers across sessions. Thread-safe. The owner opens it with the
// session, feeds it the session's transfer messages, calls Pump often and Refill on OnBulkReady; it sends from those
// calls only, not flushed.
class transfer_link {
public:
	// CONTROL: a reliable COMMAND. DATA: a bulk COMMAND, which a CONTROL sent later may pass: data is only sent once the
	// peer accepted, and data of a transfer ended is dropped. ACK: unreliable (RAW), repeated until the data stops.
	enum class send_kind : uint8_t { CONTROL, DATA, ACK };
	using send_function = std::function<bool(std::span<const uint8_t> data, send_kind kind)>;

	transfer_link(transfer_role role, transfer_folders folders, nv::logger& log, std::string logPrefix);
	~transfer_link();

	transfer_link(const transfer_link&) = delete;
	transfer_link& operator=(const transfer_link&) = delete;

	// The session opened: send sends on it. The client's transfers waiting start. isStream: over TCP.
	void Open(send_function send, bool isStream);
	// The session was lost: the transfers stop, their partial files kept. The client's wait for the next Open, to resume;
	// the server's fail.
	void Close(uint64_t nowUs);

	// False when the data is not a transfer message.
	bool OnMessage(std::span<const uint8_t> data, uint64_t nowUs);
	// Starts what waits, sends what the window allows, and keeps the rates. rttUs: the session's measured round trip, 0
	// when not yet.
	void Pump(uint64_t nowUs, uint64_t rttUs);
	// The session takes bulk data again (OnBulkReady): sends what the window allows.
	void Refill(uint64_t nowUs);

	// Sends a file of the upload folder: the client uploads, the server pushes. Its id, 0 with error.
	uint32_t Send(std::string_view name, std::string& error);
	// Client: downloads a file of the server's upload folder. Its id, 0 with error.
	uint32_t Receive(std::string_view name, std::string& error);
	// False when unknown or finished.
	bool Cancel(uint32_t id);
	// Client: asks for the server's upload folder, in RemoteFiles once told.
	void RequestList();
	remote_files RemoteFiles() const;

	void Transfers(std::vector<transfer_status>& output) const;
	void ClearFinished();
	// A transfer is not finished.
	bool IsBusy() const;
	const transfer_folders& Folders() const noexcept { return m_Folders; }

private:
	struct transfer;
	enum class chunk_result : uint8_t { SENT, NOTHING, REFUSED, FAILED };

	transfer* FindWire(uint32_t wireId) noexcept;
	transfer& Add(std::string_view name, transfer_direction direction, bool isPeerStarted, uint64_t nowUs);
	uint32_t NewWireId() noexcept;
	bool IsPeerWireId(uint32_t wireId) const noexcept;
	uint32_t CountActive(bool isPeerStarted) const noexcept;
	std::string Label(const transfer& entry) const;

	void SendControl(transfer_kind kind, uint32_t wireId, uint8_t code = 0, uint64_t offset = 0, uint64_t size = 0, int64_t version = 0,
		std::string_view name = {});
	bool FlushOutbox();
	void Start(transfer& entry, uint64_t nowUs);
	transfer_error OpenSource(transfer& entry);
	transfer_error BeginReceive(transfer& entry, uint64_t size, int64_t version, uint64_t nowUs);
	void BeginSend(transfer& entry, uint64_t offset, uint64_t nowUs);
	void Write(transfer& entry, const transfer_header& header, std::span<const uint8_t> bytes, uint64_t nowUs);
	void SendAck(transfer& entry, uint64_t nowUs);
	void FinishReceive(transfer& entry, uint64_t nowUs);
	void Complete(transfer& entry, uint64_t nowUs);
	// Ends the transfer for error, its files closed and the partial one kept; told: the peer knows it ended.
	void End(transfer& entry, transfer_error error, uint64_t nowUs, bool isPeerTold);
	void SendData(uint64_t nowUs);
	chunk_result SendChunk(transfer& entry, uint64_t nowUs);
	uint64_t Window() const noexcept;
	void UpdateRates(uint64_t nowUs);
	void SendList(uint32_t wireId);
	void ReadList(const transfer_header& header, std::span<const uint8_t> body);
	void Trim();

	const transfer_role m_Role;
	const transfer_folders m_Folders;
	nv::logger& m_Log;
	const std::string m_LogPrefix;

	mutable std::mutex m_Lock;
	send_function m_Send;
	bool m_IsOpen = false;
	bool m_IsStream = false;
	uint64_t m_PathRttUs = 0;
	std::vector<std::unique_ptr<transfer>> m_Transfers;
	// Control messages the session refused, sent before anything else.
	std::deque<std::vector<uint8_t>> m_Outbox;
	uint32_t m_NextId = 1;
	uint32_t m_NextWireId = 1;

	bool m_IsListWanted = false;
	uint32_t m_ListWireId = 0;
	std::vector<file_entry> m_ListBuilding;
	remote_files m_RemoteFiles;

	// The acknowledgement rate of the data sent, which sizes the window.
	double m_AckRate = 0;
	uint64_t m_AckedTotal = 0;
	uint64_t m_RateAckedTotal = 0;
	uint64_t m_RateUs = 0;
};

} // namespace app
