#include "network_server.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstring>
#include <iterator>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

#include "Tools/type_map.h"
#include "Tools/type_mutex.h"

namespace net {
namespace detail {

static constexpr uint64_t MsToUs(uint64_t milliseconds) noexcept { return milliseconds * 1000; }

// Period rotation and the TCP handshake timeouts are checked this often.
static constexpr uint64_t HousekeepingIntervalUs = 250'000;

struct server_state;

// The keys of one period: the cookie key and the X25519 pair of the CHALLENGEs, with the identity's signature.
struct key_period {
	uint64_t StartUs = 0;
	bool IsValid = false;
	crypto::secret_key CookieKey;
	crypto::key_exchange_pair Exchange;
	crypto::signature Signature{};
};

static key_period MakePeriod(uint64_t startUs, const crypto::identity_key& identity) {
	key_period period;
	period.StartUs = startUs;
	period.IsValid = true;
	crypto::RandomBytes(period.CookieKey.Bytes);
	period.Exchange = crypto::key_exchange_pair::Generate();
	uint8_t serverKey[PublicKeySize];
	std::memcpy(serverKey, period.Exchange.Public.data(), PublicKeySize);
	const period_key_message signedMessage = PeriodKeyMessage(serverKey);
	period.Signature = identity.Sign(signedMessage);
	return period;
}

// Binds a CHALLENGE to the address it was sent to and to its time.
static uint64_t CookieOf(const key_period& period, const endpoint& to, uint64_t cookieTime) noexcept {
	const std::array<uint8_t, endpoint::PackedSize> packed = to.Pack();
	return crypto::KeyedHash64(period.CookieKey, packed, BytesOf(cookieTime));
}

// What a worker needs to finish an AUTH.
struct handshake_job {
	// The whole AUTH datagram; its credentials are decrypted in place.
	message Datagram;
	crypto::public_key ClientKey{};
	crypto::public_key ServerPublic{};
	crypto::secret_key ServerSecret;
	// The client's largest messages, from its AUTH.
	uint32_t MaxMessageSize = 0;
	uint32_t MaxReliableMessageSize = 0;
};

enum class entry_event_type : uint8_t { CONNECTED, MESSAGE, CLOSED };

struct entry_event {
	entry_event_type Type = entry_event_type::MESSAGE;
	close_reason Reason = close_reason::NONE;
	message Data;
};

// A session packet as the I/O thread read it, waiting for a worker to open it.
struct received_packet {
	packet_header Header;
	endpoint From;
	message Datagram;
	unseal_result Unsealed = unseal_result::SEALED;
	// Not a packet: the TCP connection ended there, and the session closes for this reason once the packets before are in.
	close_reason Closing = close_reason::NONE;
};

// One client: its session, and the handler calls waiting for it. The I/O thread queues the session's packets and ticks the
// session; its Receiver opens the packets on a worker; other threads send, accept or close through it; all under Lock. The
// worker running the entry makes the session and calls the handler, outside Lock, so the handler may call the server back.
struct session_entry final : work_item, server_session_host, std::enable_shared_from_this<session_entry> {
	session_entry(server_state& server, uint32_t clientId, transport_type transport, const endpoint& address,
		std::shared_ptr<tcp_connection> connection, uint64_t cookieHash, const crypto::public_key& clientKey,
		std::unique_ptr<handshake_job> handshake) noexcept
		: Server(server), ClientId(clientId), Transport(transport), Address(address), Connection(std::move(connection)),
		  CookieHash(cookieHash), ClientKey(clientKey), Handshake(std::move(handshake)) {}

	server_state& Server;
	const uint32_t ClientId;
	const transport_type Transport;
	// Where the AUTH came from.
	const endpoint Address;
	// TCP only.
	const std::shared_ptr<tcp_connection> Connection;
	// Find the entry of a repeated AUTH.
	const uint64_t CookieHash;
	const crypto::public_key ClientKey;

	nv::mutex Lock;
	// Under Lock. Made by the worker once the handshake opened.
	std::optional<server_session> Session;
	std::vector<entry_event> Events;
	// The newest rate not told to the handler yet (0: none): rates replace each other rather than queue with Events, where
	// they would hold places of messages.
	uint64_t PendingRate = 0;
	// OnBulkReady is due.
	bool IsBulkReady = false;
	// Scheduled and not yet found idle by Run: counted in server_state::BusyEntries.
	bool IsWakePending = false;
	// The session is over (or never started): the I/O thread removes the entry.
	bool IsClosed = false;
	// Closed before the worker made the session: the handshake is dropped.
	bool IsAbandoned = false;
	// While the handler runs: the messages it sends are packed, and written when it returns.
	bool IsCorked = false;
	// Under Lock, UDP only: the datagrams sent under it leave together once it is released.
	udp_batch Batch;

	// Worker only (the entry runs on one thread at a time).
	std::unique_ptr<handshake_job> Handshake;
	std::vector<entry_event> Dispatching;
	// The rate last told: a rate that moved and came back is not told again.
	uint64_t NotifiedRate = 0;

	// Opens the session's packets, apart from the handler calls: a slow handler does not hold its client's acknowledgements
	// back. Scheduled through the entry, which it keeps alive.
	struct receiver final : work_item {
		explicit receiver(session_entry& entry) noexcept : Entry(entry) {}
		session_entry& Entry;

	protected:
		bool Run() override;
	};
	receiver Receiver{ *this };
	// Packets waiting for the Receiver. A lock of their own: the I/O thread queues without waiting for a packet being opened.
	nv::mutex InboxLock;
	std::vector<received_packet> Inbox;
	// Receiver only.
	std::vector<received_packet> Receiving;
	// I/O thread only: the packets of the current I/O batch, moved to Inbox at its end, so a batch costs one lock and one
	// wake-up of a worker rather than one per packet.
	std::vector<received_packet> Staged;

	// Under Lock: the entry runs soon, if it is not about to already.
	void Wake();
	// Under Lock: ends the session (or drops the handshake), whatever its state.
	void Close(close_reason reason, uint64_t nowUs);

protected:
	bool Run() override;

private:
	void RunHandshake();
	// Receiver: opens the packets queued, one at a time under Lock, so Tick and the senders wait for one packet at most.
	void ReceiveQueued();
	void Push(entry_event_type type, close_reason reason, message* data);

	// server_session_host: called by the session, so under Lock.
	void SendDatagram(server_session& session, const endpoint& to, std::span<const uint8_t> datagram, packet_contents contents) override;
	void DeliverMessage(server_session& session, message& received) override;
	uint32_t NextSignature() override;
	void OnSessionConnected(server_session& session) override;
	void OnSessionMigrated(server_session& session, const endpoint& previous) override;
	void OnSessionClosed(server_session& session, close_reason reason) override;
	void OnSessionRateChanged(server_session& session, uint64_t bytesPerSecond) override;
};

struct server_state final : io_handler {
	server_state(server& owner, server_handler& handler, const crypto::identity_key& identity, const server_config& config)
		: Owner(owner), Handler(handler), Identity(identity), Config(config),
		  SlotBits(static_cast<uint32_t>(std::bit_width(config.MaxSessions > 0 ? config.MaxSessions - 1 : 0u))),
		  SlotMask(static_cast<uint32_t>((uint64_t(1) << SlotBits) - 1)),
		  GenerationLimit(uint64_t(1) << (32 - SlotBits)),
		  Pool(config.PoolMemoryLimit, (std::max)(config.Session.MaxMessageSize, MaxDatagramSize)),
		  Definition(server_session::MakeDefinition(Config.Session, Config.LogSink)) {}

	struct slot {
		// Guards Entry against the threads other than the I/O thread, which alone changes it.
		nv::mutex Lock;
		std::shared_ptr<session_entry> Entry;
		// I/O thread only.
		uint32_t Generation = 1;
	};

	struct connection_record {
		std::shared_ptr<tcp_connection> Connection;
		uint64_t OpenedUs = 0;
	};

	server& Owner;
	server_handler& Handler;
	const crypto::identity_key Identity;
	const server_config Config;
	// ClientId = generation << SlotBits | slot index.
	const uint32_t SlotBits;
	const uint32_t SlotMask;
	const uint64_t GenerationLimit;

	message_pool Pool;
	// Declared before what holds sessions: they use it until destroyed.
	const std::unique_ptr<session_definition> Definition;

	std::unique_ptr<slot[]> Slots;
	// The rest of this block belongs to the I/O thread.
	std::vector<uint32_t> FreeSlots;
	std::vector<std::shared_ptr<session_entry>> Active;
	// Entries with packets in Staged.
	std::vector<std::shared_ptr<session_entry>> Staging;
	// CookieHash of each entry's AUTH -> its ClientId: a repeated AUTH finds its session.
	nv::map<uint64_t, uint32_t, nv::MapKind::Unordered> Handshakes;
	nv::map<tcp_connection*, connection_record, nv::MapKind::Unordered> Connections;
	key_period CurrentPeriod;
	key_period PreviousPeriod;
	uint64_t NextTickUs = 0;
	uint64_t NextHousekeepingUs = 0;

	std::optional<io_loop> Loop;
	udp_socket* Udp = nullptr;
	tcp_listener* Listener = nullptr;
	std::optional<work_scheduler> Scheduler;
	std::thread IoThread;
	int Error = 0;

	std::atomic<uint32_t> SessionCount{ 0 };
	std::atomic<uint32_t> ConnectionCount{ 0 };
	std::atomic<uint64_t> MessagesDropped{ 0 };
	std::atomic<uint64_t> HandshakesFailed{ 0 };
	std::atomic<uint64_t> DatagramsDropped{ 0 };
	// Entries scheduled or running with work left: Stop waits for none before stopping the workers.
	std::atomic<uint32_t> BusyEntries{ 0 };

	bool IsStarted = false;
	std::atomic<bool> IsRunning{ false };
	// HELLO and AUTH are refused, new TCP connections closed.
	std::atomic<bool> IsStopping{ false };
	std::atomic<bool> IsIoStopping{ false };

	// --- lifecycle ---

	bool Start();
	void Stop();
	void AbortStart();

	// --- any thread ---

	std::shared_ptr<session_entry> FindShared(uint32_t clientId) {
		if (!Slots) return nullptr;
		const uint32_t slotIndex = clientId & SlotMask;
		if (slotIndex >= Config.MaxSessions) return nullptr;
		slot& found = Slots[slotIndex];
		std::scoped_lock lock(found.Lock);
		return found.Entry && found.Entry->ClientId == clientId ? found.Entry : nullptr;
	}

	// --- I/O thread ---

	session_entry* FindOnIo(uint32_t clientId) const noexcept {
		const uint32_t slotIndex = clientId & SlotMask;
		if (slotIndex >= Config.MaxSessions) return nullptr;
		session_entry* entry = Slots[slotIndex].Entry.get();
		return entry && entry->ClientId == clientId ? entry : nullptr;
	}

	const key_period* PeriodOf(uint64_t cookieTime) const noexcept {
		if (CurrentPeriod.IsValid && cookieTime >= CurrentPeriod.StartUs) return &CurrentPeriod;
		if (PreviousPeriod.IsValid && cookieTime >= PreviousPeriod.StartUs) return &PreviousPeriod;
		return nullptr;
	}

	uint32_t RunIo(uint32_t maxWaitMs);
	// The packets staged during the I/O batch go to their Receivers.
	void HandOver();
	void Tick(uint64_t nowUs);
	void Housekeeping(uint64_t nowUs);
	void RemoveActive(size_t index);
	// The TCP peer broke the protocol: its session closes with PROTOCOL_ERROR (the connection after the DISCONNECT).
	void FailConnection(tcp_connection& connection);

	void Receive(transport_type transport, const endpoint& from, message& datagram, tcp_connection* connection);
	void ReceiveHello(transport_type transport, const endpoint& from, std::span<const uint8_t> payload, tcp_connection* connection);
	void ReceiveAuth(transport_type transport, const endpoint& from, std::span<const uint8_t> payload, message& datagram,
		tcp_connection* connection);
	void ReceiveSession(transport_type transport, const endpoint& from, const packet_header& header, message& datagram,
		tcp_connection* connection);

	// An unsealed answer of the handshake (or UNKNOWN_SESSION): one frame of this type.
	void Reply(transport_type transport, const endpoint& to, tcp_connection* connection, const packet_header& header, data_type type,
		std::span<const uint8_t> payload);
	void ReplyReject(transport_type transport, const endpoint& to, tcp_connection* connection, close_reason reason);

	void OnDatagram(udp_socket& socket, const endpoint& from, message& datagram) override;
	void OnConnected(const std::shared_ptr<tcp_connection>& connection, tcp_listener* listener) override;
	void OnPacket(tcp_connection& connection, message& packet) override;
	void OnDisconnected(tcp_connection& connection, disconnect_reason reason) override;
	void OnDrained(tcp_connection& connection) override;
};

// ====================================================================================================================
// session_entry

void session_entry::Wake() {
	if (IsWakePending) return;
	IsWakePending = true;
	Server.BusyEntries.fetch_add(1, std::memory_order_relaxed);
	Server.Scheduler->Schedule(shared_from_this());
}

void session_entry::Close(close_reason reason, uint64_t nowUs) {
	if (Session) {
		if (Session->State() != session_state::CLOSED) Session->Close(reason, nowUs);
		return;
	}
	IsAbandoned = true;
	IsClosed = true;
}

void session_entry::Push(entry_event_type type, close_reason reason, message* data) {
	entry_event& event = Events.emplace_back();
	event.Type = type;
	event.Reason = reason;
	if (data) event.Data = std::move(*data);
	// Not at the end of the Receiver's batch: the handler answers meanwhile, and its answers carry the acknowledgements.
	Wake();
}

bool session_entry::Run() {
	if (Handshake) RunHandshake();

	uint64_t rate;
	bool isBulkReady;
	{
		std::scoped_lock lock(Lock);
		Dispatching.swap(Events);
		// Taken with the events: a CLOSED among them cleared them.
		rate = std::exchange(PendingRate, 0);
		if (rate == NotifiedRate) rate = 0;
		isBulkReady = std::exchange(IsBulkReady, false);
		// The handler's answers are packed together and sent when it returns.
		IsCorked = !Dispatching.empty() || rate != 0 || isBulkReady;
	}
	for (entry_event& event : Dispatching) {
		switch (event.Type) {
			case entry_event_type::CONNECTED: Server.Handler.OnConnected(Server.Owner, ClientId); break;
			case entry_event_type::MESSAGE: Server.Handler.OnMessage(Server.Owner, ClientId, event.Data); break;
			case entry_event_type::CLOSED: Server.Handler.OnDisconnected(Server.Owner, ClientId, event.Reason); break;
		}
	}
	Dispatching.clear();
	// After the messages it came with.
	if (rate != 0) {
		NotifiedRate = rate;
		Server.Handler.OnRateChanged(Server.Owner, ClientId, rate);
	}
	if (isBulkReady) Server.Handler.OnBulkReady(Server.Owner, ClientId);

	const udp_batch::locked_scope sending(Lock, Batch);
	// With more to run, only the answers: the acknowledgements wait for the next answers.
	const bool hasMore = !Events.empty() || PendingRate != 0 || IsBulkReady;
	if (Session && !IsClosed) {
		if (!hasMore) Session->Link().FlushAck(NowUs());
		else Session->Link().Flush(NowUs());
	}
	if (IsCorked) {
		IsCorked = false;
		if (Transport == transport_type::TCP) Connection->Flush();
	}
	// More came during the calls: run again, after the entries already waiting.
	if (hasMore) return true;
	IsWakePending = false;
	Server.BusyEntries.fetch_sub(1, std::memory_order_release);
	return false;
}

bool session_entry::receiver::Run() {
	Entry.ReceiveQueued();
	return false;
}

void session_entry::ReceiveQueued() {
	{
		std::scoped_lock lock(InboxLock);
		Receiving.swap(Inbox);
	}
	// The worker has not made the session yet: the client cannot have its keys either. Once made, it is never unmade.
	server_session* session = nullptr;
	{
		std::scoped_lock lock(Lock);
		if (Session) session = &*Session;
	}
	if (!session) {
		if (!Receiving.empty() && Receiving.back().Closing != close_reason::NONE) {
			std::scoped_lock lock(Lock);
			Close(Receiving.back().Closing, NowUs());
		}
		Receiving.clear();
		return;
	}
	// Opened outside Lock, so Tick and the senders do not wait for it: Unseal reads only the keys. Then Lock once for the
	// batch: taken per packet, the handler's Send and this would keep taking it from each other.
	for (received_packet& packet : Receiving) {
		if (packet.Closing == close_reason::NONE) packet.Unsealed = session->Link().Unseal(packet.Header, packet.Datagram);
	}
	const udp_batch::locked_scope sending(Lock, Batch);
	const uint64_t nowUs = NowUs();
	for (received_packet& packet : Receiving) {
		if (packet.Closing != close_reason::NONE) {
			Close(packet.Closing, nowUs);
			continue;
		}
		const receive_status status = session->Receive(packet.Header, packet.Datagram, packet.From, nowUs, packet.Unsealed);
		// Over TCP the stream is the client's alone: a packet not from it means the connection is broken or not the client's.
		if (Transport == transport_type::TCP && !IsFromPeer(status)) Close(close_reason::PROTOCOL_ERROR, nowUs);
	}
	Receiving.clear();
	// The acknowledgements, once for the batch. While the entry is to run, the handler's answers carry them and it sends
	// the rest when it returns; Tick does if it is slow.
	if (!IsClosed && !IsWakePending) session->Link().FlushAck(nowUs);
}

void session_entry::RunHandshake() {
	const std::unique_ptr<handshake_job> job = std::move(Handshake);

	crypto::secret_key shared;
	crypto::session_keys keys;
	std::span<uint8_t> credentials;
	bool isOpened = crypto::KeyExchange(shared, job->ServerSecret, job->ClientKey);
	if (isOpened) {
		keys = crypto::DeriveSessionKeys(shared, job->ClientKey, job->ServerPublic);
		// auth_payload, the credentials, their tag; auth_payload is authenticated with them. ReceiveAuth checked the frame.
		const std::span<uint8_t> payload = job->Datagram.Data().subspan(HeaderSize + FrameHeaderSize);
		const size_t credentialsSize = payload.size() - sizeof(auth_payload) - PacketTagSize;
		credentials = payload.subspan(sizeof(auth_payload), credentialsSize);
		crypto::mac tag;
		std::memcpy(tag.data(), payload.data() + sizeof(auth_payload) + credentialsSize, PacketTagSize);
		const crypto::nonce zeroNonce{};
		isOpened = crypto::Open(credentials, tag, keys.Auth, zeroNonce, payload.first(sizeof(auth_payload)), credentials);
	}

	{
		std::scoped_lock lock(Lock);
		if (!isOpened) Server.HandshakesFailed.fetch_add(1, std::memory_order_relaxed);
		if (!isOpened || IsAbandoned) {
			IsClosed = true;
			return;
		}
		// Both sides receive what the other may send.
		session_config config = Server.Config.Session;
		config.MaxMessageSize = (std::min)(config.MaxMessageSize, job->MaxMessageSize);
		config.MaxReliableMessageSize = (std::min)(config.MaxReliableMessageSize, job->MaxReliableMessageSize);
		Session.emplace(*Server.Definition, config, Server.Pool, *this, Transport, ClientId, NextSignature(), keys, Address, NowUs());
		if (!Session->Start()) {
			Session.reset();
			IsClosed = true;
			return;
		}
	}

	// Outside Lock: the handler may Accept or Reject right away.
	const auth_request request{ Address, Transport, credentials };
	Server.Handler.OnAuthenticate(Server.Owner, ClientId, request);
}

void session_entry::SendDatagram(server_session&, const endpoint& to, std::span<const uint8_t> datagram, packet_contents contents) {
	if (Transport == transport_type::UDP) Batch.Send(*Server.Udp, to, datagram);
	else Connection->Send(datagram, contents, !IsCorked);
}

void session_entry::DeliverMessage(server_session&, message& received) {
	// The application fell behind: unreliable messages give way, COMMANDs never.
	if (Events.size() >= Server.Config.Session.QueueSize && received.Info.Type != data_type::COMMAND) {
		Server.MessagesDropped.fetch_add(1, std::memory_order_relaxed);
		return;
	}
	Push(entry_event_type::MESSAGE, close_reason::NONE, &received);
}

uint32_t session_entry::NextSignature() {
	uint32_t signature;
	do signature = crypto::Random<uint32_t>(); while (signature == 0);
	return signature;
}

void session_entry::OnSessionConnected(server_session&) {
	Push(entry_event_type::CONNECTED, close_reason::NONE, nullptr);
}

void session_entry::OnSessionMigrated(server_session&, const endpoint&) {}

void session_entry::OnSessionRateChanged(server_session&, uint64_t bytesPerSecond) {
	if (IsClosed) return;
	PendingRate = bytesPerSecond;
	Wake();
}

void session_entry::OnSessionClosed(server_session&, close_reason reason) {
	IsClosed = true;
	PendingRate = 0;
	IsBulkReady = false;
	Push(entry_event_type::CLOSED, reason, nullptr);
}

// ====================================================================================================================
// server_state: lifecycle

bool server_state::Start() {
	if (IsStarted) return false;
	IsStarted = true;
	if (!Config.IsValid()) return false;

	Scheduler.emplace(Config.Workers);
	Loop.emplace(*this, Pool, Config.Io);
	if (!Scheduler->IsValid() || !Loop->IsValid()) {
		AbortStart();
		return false;
	}
	if (Config.UdpAddress.IsValid()) {
		Udp = Loop->OpenUdp(Config.UdpAddress);
		if (!Udp) {
			Error = Loop->LastError();
			AbortStart();
			return false;
		}
	}
	if (Config.TcpAddress.IsValid()) {
		Listener = Loop->Listen(Config.TcpAddress);
		if (!Listener) {
			Error = Loop->LastError();
			AbortStart();
			return false;
		}
	}

	Slots = std::make_unique<slot[]>(Config.MaxSessions);
	FreeSlots.reserve(Config.MaxSessions);
	// Popped from the back: slot 0 first.
	for (uint32_t slotIndex = Config.MaxSessions; slotIndex-- > 0;) FreeSlots.push_back(slotIndex);
	Active.reserve(Config.MaxSessions);

	const uint64_t nowUs = NowUs();
	CurrentPeriod = MakePeriod(nowUs, Identity);
	NextTickUs = nowUs + MsToUs(Config.TickIntervalMs);
	NextHousekeepingUs = nowUs + HousekeepingIntervalUs;

	IsRunning.store(true, std::memory_order_release);
	if (Config.IoThread) {
		try {
			IoThread = std::thread([this] {
				while (!IsIoStopping.load(std::memory_order_acquire)) RunIo(Config.TickIntervalMs);
			});
		}
		catch (...) {
			IsRunning.store(false, std::memory_order_release);
			AbortStart();
			return false;
		}
	}
	return true;
}

void server_state::AbortStart() {
	Udp = nullptr;
	Listener = nullptr;
	Loop.reset();
	if (Scheduler) Scheduler->Stop();
}

void server_state::Stop() {
	if (!IsRunning.exchange(false, std::memory_order_acq_rel)) return;
	IsStopping.store(true, std::memory_order_release);
	if (IoThread.joinable()) {
		IsIoStopping.store(true, std::memory_order_release);
		Loop->Wake();
		IoThread.join();
	}

	// This thread is the I/O thread from here on. Every client is told (REJECT or DISCONNECT), then forgotten.
	const uint64_t nowUs = NowUs();
	for (const std::shared_ptr<session_entry>& entry : Active) {
		std::scoped_lock lock(entry->Lock);
		entry->Close(close_reason::SERVER_STOPPING, nowUs);
	}
	while (!Active.empty()) RemoveActive(Active.size() - 1);

	// TCP: what is queued (the DISCONNECTs) leaves before the connections close.
	std::vector<std::shared_ptr<tcp_connection>> connections;
	for (const auto& [pointer, record] : Connections) connections.push_back(record.Connection);
	for (const std::shared_ptr<tcp_connection>& connection : connections) connection->Close(true);
	const uint64_t lingerEndUs = NowUs() + MsToUs(Config.Io.LingerMs);
	while (!Connections.IsEmpty() && NowUs() < lingerEndUs) Loop->RunOnce(10);
	// What came meanwhile is for closed sessions.
	for (const std::shared_ptr<session_entry>& entry : Staging) entry->Staged.clear();
	Staging.clear();

	// The last handler calls (OnDisconnected), on the workers and this thread, then the workers stop.
	while (BusyEntries.load(std::memory_order_acquire) > 0) {
		if (Scheduler->RunWork(64, 1) == 0) std::this_thread::yield();
	}
	Scheduler->Stop();
}

// ====================================================================================================================
// server_state: I/O thread

uint32_t server_state::RunIo(uint32_t maxWaitMs) {
	uint64_t nowUs = NowUs();
	if (nowUs >= NextTickUs) Tick(nowUs);
	const uint64_t untilTickMs = (NextTickUs - nowUs + 999) / 1000;
	const uint32_t events = Loop->RunOnce(static_cast<uint32_t>((std::min)(static_cast<uint64_t>(maxWaitMs), untilTickMs)));
	HandOver();
	nowUs = NowUs();
	if (nowUs >= NextTickUs) Tick(nowUs);
	return events;
}

void server_state::HandOver() {
	for (const std::shared_ptr<session_entry>& entry : Staging) {
		bool isFirst;
		{
			std::scoped_lock lock(entry->InboxLock);
			isFirst = entry->Inbox.empty();
			size_t kept = entry->Staged.size();
			// A TCP packet is never dropped: the client sends its COMMANDs once over TCP.
			if (entry->Transport == transport_type::UDP) {
				const size_t room = Config.ReceiveQueueSize - (std::min)(entry->Inbox.size(), size_t{ Config.ReceiveQueueSize });
				kept = (std::min)(kept, room);
				DatagramsDropped.fetch_add(entry->Staged.size() - kept, std::memory_order_relaxed);
			}
			if (isFirst && kept == entry->Staged.size()) entry->Inbox.swap(entry->Staged);
			else std::move(entry->Staged.begin(), entry->Staged.begin() + kept, std::back_inserter(entry->Inbox));
			isFirst = isFirst && !entry->Inbox.empty();
		}
		entry->Staged.clear();
		// Otherwise the Receiver is queued already, or running and takes the packets before it finishes.
		if (isFirst) Scheduler->Schedule(std::shared_ptr<work_item>(entry, &entry->Receiver));
	}
	Staging.clear();
}

void server_state::Tick(uint64_t nowUs) {
	NextTickUs = nowUs + MsToUs(Config.TickIntervalMs);
	for (size_t index = 0; index < Active.size();) {
		session_entry& entry = *Active[index];
		bool isClosed;
		{
			const udp_batch::locked_scope sending(entry.Lock, entry.Batch);
			if (entry.Session && !entry.IsClosed) entry.Session->Tick(nowUs);
			isClosed = entry.IsClosed;
		}
		if (isClosed) RemoveActive(index);
		else ++index;
	}
	if (nowUs >= NextHousekeepingUs) Housekeeping(nowUs);
}

void server_state::Housekeeping(uint64_t nowUs) {
	NextHousekeepingUs = nowUs + HousekeepingIntervalUs;
	if (nowUs - CurrentPeriod.StartUs >= MsToUs(Config.KeyPeriodMs)) {
		PreviousPeriod = CurrentPeriod;
		CurrentPeriod = MakePeriod(nowUs, Identity);
	}

	std::vector<tcp_connection*> expired;
	for (const auto& [pointer, record] : Connections) {
		if (pointer->Tag == 0 && nowUs - record.OpenedUs >= MsToUs(Config.TcpHandshakeTimeoutMs)) expired.push_back(pointer);
	}
	for (tcp_connection* connection : expired) connection->Close(false);
}

// Swaps the entry with the last one: the caller does not advance its index.
void server_state::RemoveActive(size_t index) {
	const std::shared_ptr<session_entry> entry = std::move(Active[index]);
	if (index + 1 != Active.size()) Active[index] = std::move(Active.back());
	Active.pop_back();

	const uint32_t slotIndex = entry->ClientId & SlotMask;
	slot& freed = Slots[slotIndex];
	{
		std::scoped_lock lock(freed.Lock);
		freed.Entry.reset();
	}
	// A new ClientId for the next session of the slot; never 0.
	const uint64_t nextGeneration = uint64_t(freed.Generation) + 1;
	freed.Generation = nextGeneration < GenerationLimit ? static_cast<uint32_t>(nextGeneration) : 1;
	FreeSlots.push_back(slotIndex);

	const uint32_t* handshake = Handshakes.Find(entry->CookieHash);
	if (handshake && *handshake == entry->ClientId) Handshakes.Remove(entry->CookieHash);
	// After the REJECT or DISCONNECT queued on it.
	if (entry->Connection) entry->Connection->Close(true);
	SessionCount.fetch_sub(1, std::memory_order_relaxed);
}

void server_state::FailConnection(tcp_connection& connection) {
	session_entry* entry = connection.Tag != 0 ? FindOnIo(static_cast<uint32_t>(connection.Tag)) : nullptr;
	if (!entry || entry->Connection.get() != &connection) {
		connection.Close(false);
		return;
	}
	// The next Tick removes the entry and closes the connection, once the DISCONNECT is queued.
	std::scoped_lock lock(entry->Lock);
	entry->Close(close_reason::PROTOCOL_ERROR, NowUs());
}

void server_state::Reply(transport_type transport, const endpoint& to, tcp_connection* connection, const packet_header& header,
	data_type type, std::span<const uint8_t> payload) {
	std::array<uint8_t, MaxDatagramSize> bytes;
	const uint32_t size = WriteUnsealed(bytes, header, type, payload);
	if (size == 0) return;
	if (transport == transport_type::UDP) Udp->SendTo(to, { bytes.data(), size });
	else connection->Send({ bytes.data(), size });
}

void server_state::ReplyReject(transport_type transport, const endpoint& to, tcp_connection* connection, close_reason reason) {
	packet_header header;
	header.Timestamp = NowUs();
	reject_payload reject;
	reject.Reason = reason;
	Reply(transport, to, connection, header, data_type::AUTH, BytesOf(reject));
}

void server_state::OnDatagram(udp_socket&, const endpoint& from, message& datagram) {
	Receive(transport_type::UDP, from, datagram, nullptr);
}

void server_state::OnPacket(tcp_connection& connection, message& packet) {
	Receive(transport_type::TCP, connection.Remote(), packet, &connection);
}

void server_state::OnConnected(const std::shared_ptr<tcp_connection>& connection, tcp_listener*) {
	if (IsStopping.load(std::memory_order_acquire)) {
		connection->Close(false);
		return;
	}
	Connections.AddOrReplace(connection.get(), connection_record{ connection, NowUs() });
	ConnectionCount.store(static_cast<uint32_t>(Connections.Size()), std::memory_order_relaxed);
}

void server_state::OnDisconnected(tcp_connection& connection, disconnect_reason reason) {
	if (connection.Tag != 0) {
		session_entry* entry = FindOnIo(static_cast<uint32_t>(connection.Tag));
		if (entry && entry->Connection.get() == &connection) {
			// A TCP session is its connection.
			close_reason closeReason = close_reason::LEAVING;
			if (reason == disconnect_reason::MALFORMED) closeReason = close_reason::PROTOCOL_ERROR;
			// The client does not read what it is sent.
			else if (reason == disconnect_reason::QUEUE_FULL) closeReason = close_reason::RELIABLE_TIMEOUT;
			// After the packets read before the end, which the Receiver has not opened yet: the client's last COMMANDs.
			if (entry->Staged.empty()) Staging.push_back(entry->shared_from_this());
			entry->Staged.emplace_back().Closing = closeReason;
		}
	}
	Connections.Remove(&connection);
	ConnectionCount.store(static_cast<uint32_t>(Connections.Size()), std::memory_order_relaxed);
}

void server_state::OnDrained(tcp_connection& connection) {
	session_entry* entry = connection.Tag != 0 ? FindOnIo(static_cast<uint32_t>(connection.Tag)) : nullptr;
	if (!entry || entry->Connection.get() != &connection) return;
	std::scoped_lock lock(entry->Lock);
	if (entry->IsClosed || !entry->Session || entry->Session->State() == session_state::CLOSED) return;
	entry->IsBulkReady = true;
	entry->Wake();
}

void server_state::Receive(transport_type transport, const endpoint& from, message& datagram, tcp_connection* connection) {
	packet_header header;
	const header_status status = ReadHeader(datagram.Data(), header);
	if (status == header_status::VERSION_MISMATCH) {
		if (connection && connection->Tag != 0) {
			FailConnection(*connection);
			return;
		}
		// Maybe a HELLO of another version: answered only when as large as one, so the answer amplifies nothing.
		if (datagram.Size() == MaxDatagramSize) ReplyReject(transport, from, connection, close_reason::VERSION_MISMATCH);
		if (connection) connection->Close(true);
		return;
	}
	if (status != header_status::VALID) {
		if (connection) FailConnection(*connection);
		return;
	}

	if (header.ClientId != 0) {
		ReceiveSession(transport, from, header, datagram, connection);
		return;
	}
	if (header.PacketNumber != 0) return;
	const std::span<const uint8_t> payload = UnsealedPayloadOf(datagram.Data(), data_type::AUTH);
	if (payload.empty()) return;
	switch (static_cast<auth_type>(payload[0])) {
		case auth_type::HELLO: ReceiveHello(transport, from, payload, connection); break;
		case auth_type::AUTH: ReceiveAuth(transport, from, payload, datagram, connection); break;
		default: break;
	}
}

void server_state::ReceiveHello(transport_type transport, const endpoint& from, std::span<const uint8_t> payload,
	tcp_connection* connection) {
	// Padded to a full datagram, so the CHALLENGE is never larger than what asked for it.
	if (payload.size() != sizeof(hello_payload)) return;
	// A TCP connection carries one session.
	if (connection && connection->Tag != 0) return;
	if (IsStopping.load(std::memory_order_acquire)) {
		ReplyReject(transport, from, connection, close_reason::SERVER_STOPPING);
		return;
	}
	if (FreeSlots.empty()) {
		ReplyReject(transport, from, connection, close_reason::SERVER_FULL);
		return;
	}

	packet_header header;
	header.Timestamp = NowUs();
	challenge_payload challenge;
	challenge.CookieTime = header.Timestamp;
	challenge.CookieHash = CookieOf(CurrentPeriod, from, challenge.CookieTime);
	challenge.CookieLifetimeMs = Config.CookieLifetimeMs;
	std::memcpy(challenge.ServerKey, CurrentPeriod.Exchange.Public.data(), PublicKeySize);
	std::memcpy(challenge.ServerKeySignature, CurrentPeriod.Signature.data(), KeySignatureSize);
	std::memcpy(challenge.ServerIdentity, Identity.Public().data(), PublicKeySize);
	Reply(transport, from, connection, header, data_type::AUTH, BytesOf(challenge));
}

void server_state::ReceiveAuth(transport_type transport, const endpoint& from, std::span<const uint8_t> payload, message& datagram,
	tcp_connection* connection) {
	auth_payload auth;
	if (!ReadPayload(payload, auth) || payload.size() < sizeof(auth_payload) + PacketTagSize) return;
	const uint32_t maxMessageSize = auth.MaxMessageSize;
	const uint32_t maxReliableMessageSize = auth.MaxReliableMessageSize;
	if (maxMessageSize == 0 || maxReliableMessageSize == 0 || maxReliableMessageSize > maxMessageSize) return;
	const uint64_t nowUs = NowUs();
	crypto::public_key clientKey;
	std::memcpy(clientKey.data(), auth.ClientKey, PublicKeySize);

	// The same AUTH again: its PENDING or ACCEPT answer was lost. The session answers it, sealed, so a copy replayed by
	// someone else gets them nothing. Looked up before the cookie, which may have expired meanwhile.
	if (const uint32_t* repeated = Handshakes.Find(auth.CookieHash)) {
		session_entry* entry = FindOnIo(*repeated);
		const bool isSameAuth = entry && entry->Address == from && entry->Transport == transport && entry->ClientKey == clientKey
			&& entry->Connection.get() == connection;
		if (isSameAuth) {
			std::scoped_lock lock(entry->Lock);
			if (entry->Session && entry->Session->State() != session_state::CLOSED) entry->Session->RepeatAuth(nowUs);
		}
		return;
	}

	if (IsStopping.load(std::memory_order_acquire) || (connection && connection->Tag != 0)) return;
	// The cookie proves the client received the CHALLENGE at this address, recently.
	const key_period* period = PeriodOf(auth.CookieTime);
	if (!period || auth.CookieTime > nowUs || nowUs - auth.CookieTime > MsToUs(Config.CookieLifetimeMs)) return;
	if (CookieOf(*period, from, auth.CookieTime) != auth.CookieHash) return;
	if (FreeSlots.empty()) return;

	std::shared_ptr<tcp_connection> sharedConnection;
	if (connection) {
		const connection_record* record = Connections.Find(connection);
		if (record == nullptr) return;
		sharedConnection = record->Connection;
	}

	// The key exchange and the credentials are left to a worker: the I/O thread only checked the cookie.
	auto job = std::make_unique<handshake_job>();
	job->Datagram = std::move(datagram);
	job->ClientKey = clientKey;
	job->ServerPublic = period->Exchange.Public;
	job->ServerSecret = period->Exchange.Secret;
	job->MaxMessageSize = maxMessageSize;
	job->MaxReliableMessageSize = maxReliableMessageSize;

	const uint32_t slotIndex = FreeSlots.back();
	FreeSlots.pop_back();
	slot& taken = Slots[slotIndex];
	const uint32_t clientId = static_cast<uint32_t>(uint64_t(taken.Generation) << SlotBits | slotIndex);
	auto entry = std::make_shared<session_entry>(*this, clientId, transport, from, std::move(sharedConnection), auth.CookieHash,
		clientKey, std::move(job));
	{
		std::scoped_lock lock(taken.Lock);
		taken.Entry = entry;
	}
	Active.push_back(entry);
	Handshakes.Add(auth.CookieHash, clientId);
	SessionCount.fetch_add(1, std::memory_order_relaxed);
	if (connection) connection->Tag = clientId;

	std::scoped_lock lock(entry->Lock);
	entry->Wake();
}

void server_state::ReceiveSession(transport_type transport, const endpoint& from, const packet_header& header, message& datagram,
	tcp_connection* connection) {
	if (connection && connection->Tag != 0 && connection->Tag != header.ClientId) {
		FailConnection(*connection);
		return;
	}
	session_entry* entry = FindOnIo(header.ClientId);
	if (!entry) {
		// The client starts a new handshake. Only sealed packets are answered: two servers cannot keep answering each other.
		if (header.PacketNumber != 0) {
			packet_header reply;
			reply.ClientId = header.ClientId;
			reply.Signature = header.Signature;
			reply.Timestamp = NowUs();
			const control_type unknownSession = control_type::UNKNOWN_SESSION;
			Reply(transport, from, connection, reply, data_type::CONTROL, BytesOf(unknownSession));
		}
		if (connection) connection->Close(true);
		return;
	}
	// A session stays on its transport, and a TCP session on its connection.
	if (entry->Transport != transport || entry->Connection.get() != connection) {
		if (connection) connection->Close(false);
		return;
	}

	// Opened by a worker: decrypting every session's packets here made this thread the server's bottleneck.
	if (entry->Staged.empty()) Staging.push_back(entry->shared_from_this());
	entry->Staged.push_back({ header, from, std::move(datagram) });
}

} // namespace detail

// ====================================================================================================================
// server

server::server(server_handler& handler, const crypto::identity_key& identity, const server_config& config)
	: m_State(std::make_unique<detail::server_state>(*this, handler, identity, config)) {}

server::~server() {
	Stop();
}

bool server::Start() {
	return m_State->Start();
}

void server::Stop() {
	m_State->Stop();
}

bool server::Accept(uint32_t clientId) {
	const std::shared_ptr<detail::session_entry> entry = m_State->FindShared(clientId);
	if (!entry) return false;
	std::scoped_lock lock(entry->Lock);
	if (!entry->Session || entry->Session->State() != session_state::AUTHENTICATING) return false;
	entry->Session->Accept(NowUs());
	return true;
}

bool server::Reject(uint32_t clientId, close_reason reason) {
	const std::shared_ptr<detail::session_entry> entry = m_State->FindShared(clientId);
	if (!entry) return false;
	std::scoped_lock lock(entry->Lock);
	if (!entry->Session || entry->Session->State() != session_state::AUTHENTICATING) return false;
	entry->Session->Reject(reason, NowUs());
	return true;
}

bool server::Disconnect(uint32_t clientId, close_reason reason) {
	const std::shared_ptr<detail::session_entry> entry = m_State->FindShared(clientId);
	if (!entry) return false;
	std::scoped_lock lock(entry->Lock);
	if (!entry->Session || entry->Session->State() == session_state::CLOSED) return false;
	entry->Session->Close(reason, NowUs());
	return true;
}

// send(link, isFlushed) on the client's link, when connected.
template <typename state_type, typename send_type>
static bool SendTo(state_type& owner, uint32_t clientId, bool isFlushed, const send_type& send) {
	const std::shared_ptr<detail::session_entry> entry = owner.FindShared(clientId);
	if (!entry) return false;
	const udp_batch::locked_scope sending(entry->Lock, entry->Batch);
	if (!entry->Session) return false;
	const session_state state = entry->Session->State();
	if (state != session_state::CONNECTED && state != session_state::MIGRATING) return false;
	// The handler's answers wait for it to return.
	return send(entry->Session->Link(), isFlushed && !entry->IsCorked);
}

bool server::Send(uint32_t clientId, data_type type, std::span<const uint8_t> data, bool isFlushed) {
	const bool isSendable = type == data_type::AUDIO || type == data_type::VIDEO || type == data_type::RAW || type == data_type::COMMAND;
	if (!isSendable) return false;
	return SendTo(*m_State, clientId, isFlushed, [&](session_link& link, bool isLinkFlushed) {
		return type == data_type::COMMAND ? link.SendReliable(data, NowUs(), isLinkFlushed) : link.Send(type, data, NowUs(), isLinkFlushed);
	});
}

bool server::SendBulk(uint32_t clientId, std::span<const uint8_t> data, bool isFlushed) {
	if (const std::shared_ptr<detail::session_entry> entry = m_State->FindShared(clientId)) {
		if (entry->Connection && entry->Connection->Stats().QueuedBytes >= BulkStreamQueueLimit
			&& entry->Connection->WatchDrain(BulkStreamReadyMark)) return false;
	}
	return SendTo(*m_State, clientId, isFlushed, [&](session_link& link, bool isLinkFlushed) {
		return link.SendReliable(data, NowUs(), isLinkFlushed, true);
	});
}

bool server::Flush(uint32_t clientId) {
	const std::shared_ptr<detail::session_entry> entry = m_State->FindShared(clientId);
	if (!entry) return false;
	const udp_batch::locked_scope sending(entry->Lock, entry->Batch);
	if (!entry->Session || entry->Session->State() == session_state::CLOSED) return false;
	entry->Session->Link().Flush(NowUs());
	return true;
}

uint32_t server::RunIo(uint32_t maxWaitMs) {
	if (m_State->Config.IoThread || !m_State->IsRunning.load(std::memory_order_acquire)) return 0;
	return m_State->RunIo(maxWaitMs);
}

uint32_t server::RunWork(uint32_t maxItems, uint32_t maxWaitMs) {
	if (!m_State->IsRunning.load(std::memory_order_acquire)) return 0;
	return m_State->Scheduler->RunWork(maxItems, maxWaitMs);
}

endpoint server::UdpAddress() const noexcept {
	return m_State->Udp ? m_State->Udp->Local() : endpoint{};
}

endpoint server::TcpAddress() const noexcept {
	return m_State->Listener ? m_State->Listener->Local() : endpoint{};
}

const crypto::public_key& server::IdentityKey() const noexcept {
	return m_State->Identity.Public();
}

server_stats server::Stats() const noexcept {
	server_stats stats;
	stats.Sessions = m_State->SessionCount.load(std::memory_order_relaxed);
	stats.TcpConnections = m_State->ConnectionCount.load(std::memory_order_relaxed);
	stats.MessagesDropped = m_State->MessagesDropped.load(std::memory_order_relaxed);
	stats.HandshakesFailed = m_State->HandshakesFailed.load(std::memory_order_relaxed);
	stats.DatagramsDropped = m_State->DatagramsDropped.load(std::memory_order_relaxed);
	return stats;
}

bool server::SessionStats(uint32_t clientId, session_stats& stats) const {
	const std::shared_ptr<detail::session_entry> entry = m_State->FindShared(clientId);
	if (!entry) return false;
	std::scoped_lock lock(entry->Lock);
	if (!entry->Session) return false;
	const session_link& link = entry->Session->Link();
	stats.Link = link.Stats();
	stats.RttUs = link.RttUs();
	stats.HasRtt = link.HasRttSample();
	return true;
}

int server::LastError() const noexcept {
	return m_State->Error;
}

} // namespace net
