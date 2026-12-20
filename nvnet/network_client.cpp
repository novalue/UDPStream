#include "network_client.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include "Tools/type_mutex.h"

namespace net {
namespace detail {

static constexpr uint64_t MsToUs(uint64_t milliseconds) noexcept { return milliseconds * 1000; }

static constexpr uint64_t MaxHandshakeResendUs = 1'000'000;
// After a failed reconnection attempt, the next one waits this long, doubling up to MaxReconnectDelayUs.
static constexpr uint64_t FirstReconnectDelayUs = 250'000;
static constexpr uint64_t MaxReconnectDelayUs = 5'000'000;

enum class client_event_type : uint8_t { CONNECTED, MESSAGE, DISCONNECTED, RATE_CHANGED, BULK_READY };

struct client_event {
	client_event_type Type = client_event_type::MESSAGE;
	close_reason Reason = close_reason::NONE;
	bool IsReconnecting = false;
	uint32_t ClientId = 0;
	uint64_t Rate = 0;
	message Data;
};

enum class handshake_phase : uint8_t {
	NONE,     // connected, or disconnected
	WAITING,  // the next attempt starts at NextAttemptUs
	HELLO,    // waiting for the CHALLENGE
	AUTH,     // waiting for ACCEPT or REJECT
};

// Failures worth another attempt while reconnecting: the server may come back, or free a slot.
static bool IsTransient(close_reason reason) noexcept {
	return reason == close_reason::UNREACHABLE || reason == close_reason::CONNECTION_LOST || reason == close_reason::SERVER_FULL
		|| reason == close_reason::SERVER_STOPPING;
}

// A reason received from the server: the local-only ones, or none, mean the server broke the protocol.
static close_reason FromWire(close_reason reason) noexcept {
	const bool isWireReason = reason >= close_reason::LEAVING && reason <= close_reason::VERSION_MISMATCH;
	return isWireReason ? reason : close_reason::PROTOCOL_ERROR;
}

static endpoint AnyAddress(ip_family family) noexcept {
	endpoint any;
	any.Family = family;
	return any;
}

static packet_header AuthHeader(uint64_t nowUs) noexcept {
	packet_header header;
	header.Timestamp = nowUs;
	return header;
}

// The I/O thread receives, runs the handshake and ticks the session; the application sends, connects and disconnects.
// Both work under Lock. Handler calls wait in Events (under EventLock, taken after Lock, never before) until Poll.
struct client_core final : io_handler, link_host {
	client_core(client& owner, client_handler& handler, const client_config& config)
		: Owner(owner), Handler(handler), Config(config),
		  Pool(config.PoolMemoryLimit, (std::max)(config.Session.MaxMessageSize, MaxDatagramSize)),
		  Loop(*this, Pool, config.Io) {
		Identity = config.ServerIdentity;
		for (const uint8_t byte : Identity) HasIdentity |= byte != 0;
	}

	client& Owner;
	client_handler& Handler;
	const client_config Config;
	message_pool Pool;
	io_loop Loop;

	nv::mutex Lock;
	client_state State = client_state::DISCONNECTED;
	bool IsShutDown = false;
	bool IsThreadStarted = false;
	std::vector<uint8_t> Credentials;
	// Opened at the first attempt, on the I/O thread, and kept: the loop has no way to close it.
	udp_socket* Udp = nullptr;
	std::shared_ptr<tcp_connection> Tcp;
	// Connections closed, until their OnDisconnected: the destructor lets them send what they hold.
	std::vector<std::shared_ptr<tcp_connection>> Closing;

	handshake_phase Phase = handshake_phase::NONE;
	uint64_t NextAttemptUs = 0;
	uint64_t ReconnectDeadlineUs = 0;
	uint64_t ReconnectDelayUs = FirstReconnectDelayUs;
	// No answer by then fails the attempt; after PENDING, AuthDeadlineUs replaces it.
	uint64_t AnswerDeadlineUs = 0;
	uint64_t AuthDeadlineUs = 0;
	// The first CHALLENGE of an attempt sets AnswerDeadlineUs; the ones asked for again when a cookie expires keep it.
	bool HasChallenge = false;
	uint64_t CookieExpiryUs = 0;
	bool IsPending = false;
	// From the sealed PENDING: the server holds a session for the client, which a DISCONNECT closes.
	uint32_t PendingClientId = 0;
	uint32_t PendingSignature = 0;
	uint64_t NextResendUs = 0;
	uint64_t ResendDelayUs = 0;
	crypto::session_keys Keys;
	// The identity CHALLENGEs must be signed by: the configured one, or the first one taken under TrustAnyIdentity.
	crypto::public_key Identity{};
	bool HasIdentity = false;
	uint32_t IdentityMismatches = 0;
	// The HELLO or AUTH being resent.
	std::array<uint8_t, MaxDatagramSize> HandshakeDatagram{};
	uint32_t HandshakeSize = 0;

	// The server's settings from ACCEPT. Link refers to it: changed only while Link is empty.
	session_config LinkConfig;
	// Also, briefly, the pending session being left.
	std::optional<session_link> Link;
	// Changes with every Link made or ended.
	uint64_t LinkGeneration = 0;
	uint32_t Reconnects = 0;
	// While Poll makes handler calls: the messages they send are packed, and sent when Poll returns.
	bool IsCorked = false;
	// The datagrams sent under Lock: they leave together once it is released.
	udp_batch Batch;

	// I/O thread only.
	uint64_t NextTickUs = 0;
	// Link's ReceiveKey, to open datagrams before taking Lock; 0 when there was no Link.
	crypto::secret_key IoReceiveKey;
	uint64_t IoKeyGeneration = 0;

	std::atomic<client_state> PublicState{ client_state::DISCONNECTED };
	std::atomic<uint32_t> PublicClientId{ 0 };
	std::atomic<int> Error{ 0 };
	std::atomic<uint64_t> MessagesDropped{ 0 };
	// Connect, Disconnect or a loss asks the I/O thread to tick now.
	std::atomic<bool> IsWorkRequested{ false };
	std::atomic<bool> IsIoStopping{ false };

	std::mutex EventLock;
	std::condition_variable EventReady;
	std::deque<client_event> Events;

	std::thread Thread;

	// --- application calls ---

	bool Connect(std::span<const uint8_t> credentials);
	void Disconnect();
	bool Send(data_type type, std::span<const uint8_t> data, bool isFlushed);
	bool SendBulk(std::span<const uint8_t> data, bool isFlushed);
	bool Flush();
	uint32_t Poll(uint32_t maxCalls, uint32_t maxWaitMs);
	uint32_t RunIo(uint32_t maxWaitMs);
	client_stats Stats();
	crypto::public_key ServerIdentity();
	void Shutdown();

	// --- under Lock ---

	void SetState(client_state state) noexcept {
		State = state;
		PublicState.store(state, std::memory_order_release);
	}
	void RequestWork() noexcept {
		IsWorkRequested.store(true, std::memory_order_release);
		Loop.Wake();
	}
	void Push(client_event&& event);
	void PushMessage(message& received);
	void SendRaw(std::span<const uint8_t> datagram, packet_contents contents = {});
	void CloseTcp(bool flush);
	void EndLink() noexcept;
	void Leave(uint64_t nowUs);
	void Finish(close_reason reason);
	void Lose(close_reason reason, uint64_t nowUs);
	void FailAttempt(close_reason reason, uint64_t nowUs);
	void StartAttempt(uint64_t nowUs);
	void SendHello(uint64_t nowUs);
	void SendHandshake(uint64_t nowUs);
	void Tick();
	void FlushAck();
	void KeepReceiveKey() noexcept;
	void Receive(message& datagram, tcp_connection* connection);
	void ReceiveHandshake(const packet_header& header, std::span<const uint8_t> datagram, uint64_t nowUs);
	void ReceiveChallenge(std::span<const uint8_t> payload, uint64_t nowUs);
	void ReceiveAnswer(const packet_header& header, std::span<const uint8_t> datagram, uint64_t nowUs);
	void WaitForDecision(uint64_t nowUs) noexcept;
	void OpenSession(const packet_header& header, const accept_payload& accept, uint64_t nowUs);

	// --- link_host ---

	void SendDatagram(session_link&, std::span<const uint8_t> datagram, datagram_route, packet_contents contents) override {
		SendRaw(datagram, contents);
	}
	void DeliverMessage(session_link&, message& received) override { PushMessage(received); }
	// Only the server hands out Signatures.
	uint32_t NextSignature() override { return 0; }
	void OnRateChanged(session_link&, uint64_t bytesPerSecond) override {
		client_event event;
		event.Type = client_event_type::RATE_CHANGED;
		event.Rate = bytesPerSecond;
		Push(std::move(event));
	}

	// --- io_handler, on the I/O thread ---

	void OnDatagram(udp_socket&, const endpoint&, message& datagram) override { Receive(datagram, nullptr); }
	void OnConnected(const std::shared_ptr<tcp_connection>&, tcp_listener*) override {}
	void OnPacket(tcp_connection& connection, message& packet) override { Receive(packet, &connection); }
	void OnDisconnected(tcp_connection& connection, disconnect_reason reason) override;
	void OnDrained(tcp_connection& connection) override {
		std::scoped_lock lock(Lock);
		if (Tcp.get() != &connection || !Link) return;
		client_event event;
		event.Type = client_event_type::BULK_READY;
		Push(std::move(event));
	}
};

// ====================================================================================================================
// Application calls

bool client_core::Connect(std::span<const uint8_t> credentials) {
	if (!Config.IsValid() || !Loop.IsValid() || credentials.size() > MaxCredentialsSize) return false;
	std::scoped_lock lock(Lock);
	if (State != client_state::DISCONNECTED || IsShutDown) return false;
	Credentials.assign(credentials.begin(), credentials.end());
	SetState(client_state::CONNECTING);
	Phase = handshake_phase::WAITING;
	NextAttemptUs = 0;
	if (Config.IoThread && !IsThreadStarted) {
		IsThreadStarted = true;
		Thread = std::thread([this] {
			while (!IsIoStopping.load(std::memory_order_acquire)) RunIo(Config.TickIntervalMs);
		});
	}
	RequestWork();
	return true;
}

void client_core::Disconnect() {
	std::scoped_lock lock(Lock);
	if (State == client_state::DISCONNECTED) return;
	Leave(NowUs());
}

bool client_core::Send(data_type type, std::span<const uint8_t> data, bool isFlushed) {
	const udp_batch::locked_scope sending(Lock, Batch);
	if (!Link) return false;
	const uint64_t nowUs = NowUs();
	isFlushed = isFlushed && !IsCorked;
	return IsReliable(type) ? Link->SendReliable(data, nowUs, isFlushed) : Link->Send(type, data, nowUs, isFlushed);
}

bool client_core::SendBulk(std::span<const uint8_t> data, bool isFlushed) {
	const udp_batch::locked_scope sending(Lock, Batch);
	if (!Link) return false;
	if (Tcp && Tcp->Stats().QueuedBytes >= BulkStreamQueueLimit && Tcp->WatchDrain(BulkStreamReadyMark)) return false;
	return Link->SendReliable(data, NowUs(), isFlushed && !IsCorked, true);
}

bool client_core::Flush() {
	const udp_batch::locked_scope sending(Lock, Batch);
	if (!Link) return false;
	Link->Flush(NowUs());
	return true;
}

uint32_t client_core::Poll(uint32_t maxCalls, uint32_t maxWaitMs) {
	uint32_t calls = 0;
	while (calls < maxCalls) {
		client_event event;
		{
			std::unique_lock lock(EventLock);
			if (Events.empty()) {
				if (calls != 0 || maxWaitMs == 0) break;
				EventReady.wait_for(lock, std::chrono::milliseconds(maxWaitMs), [this] { return !Events.empty(); });
				if (Events.empty()) break;
			}
			event = std::move(Events.front());
			Events.pop_front();
		}
		if (calls == 0) {
			std::scoped_lock lock(Lock);
			IsCorked = true;
		}
		switch (event.Type) {
			case client_event_type::CONNECTED: Handler.OnConnected(Owner, event.ClientId); break;
			case client_event_type::MESSAGE: Handler.OnMessage(Owner, event.Data); break;
			case client_event_type::DISCONNECTED: Handler.OnDisconnected(Owner, event.Reason, event.IsReconnecting); break;
			case client_event_type::RATE_CHANGED: Handler.OnRateChanged(Owner, event.Rate); break;
			case client_event_type::BULK_READY: Handler.OnBulkReady(Owner); break;
		}
		++calls;
	}
	if (calls != 0) {
		const udp_batch::locked_scope sending(Lock, Batch);
		IsCorked = false;
		if (Link) Link->Flush(NowUs());
	}
	return calls;
}

uint32_t client_core::RunIo(uint32_t maxWaitMs) {
	uint64_t nowUs = NowUs();
	uint32_t waitMs = 0;
	if (!IsWorkRequested.load(std::memory_order_acquire) && NextTickUs > nowUs) {
		waitMs = static_cast<uint32_t>((std::min)(uint64_t(maxWaitMs), (NextTickUs - nowUs + 999) / 1000));
	}
	const uint32_t events = Loop.RunOnce(waitMs);
	if (events > 0) FlushAck();
	nowUs = NowUs();
	const bool isRequested = IsWorkRequested.exchange(false, std::memory_order_acq_rel);
	if (isRequested || nowUs >= NextTickUs) {
		Tick();
		if (nowUs >= NextTickUs) NextTickUs = nowUs + MsToUs(Config.TickIntervalMs);
	}
	return events;
}

client_stats client_core::Stats() {
	std::scoped_lock lock(Lock);
	client_stats stats;
	if (Link) {
		stats.Link = Link->Stats();
		stats.RttUs = Link->RttUs();
		stats.HasRtt = Link->HasRttSample();
	}
	stats.MessagesDropped = MessagesDropped.load(std::memory_order_relaxed);
	stats.Reconnects = Reconnects;
	stats.IdentityMismatches = IdentityMismatches;
	return stats;
}

crypto::public_key client_core::ServerIdentity() {
	std::scoped_lock lock(Lock);
	return HasIdentity ? Identity : crypto::public_key{};
}

void client_core::Shutdown() {
	{
		std::scoped_lock lock(Lock);
		IsShutDown = true;
		if (State != client_state::DISCONNECTED) Leave(NowUs());
	}
	if (Thread.joinable()) {
		IsIoStopping.store(true, std::memory_order_release);
		Loop.Wake();
		Thread.join();
	}
	// The connections closed with flush send what they hold, until the server closes too or LingerMs passes.
	const uint64_t lingerEndUs = NowUs() + MsToUs(Config.Io.LingerMs);
	while (NowUs() < lingerEndUs) {
		{
			std::scoped_lock lock(Lock);
			if (Closing.empty()) break;
		}
		Loop.RunOnce(10);
	}
}

// ====================================================================================================================
// Session and handshake, under Lock

void client_core::Push(client_event&& event) {
	{
		std::scoped_lock lock(EventLock);
		Events.push_back(std::move(event));
	}
	EventReady.notify_one();
}

void client_core::PushMessage(message& received) {
	{
		std::scoped_lock lock(EventLock);
		if (Events.size() >= Config.Session.QueueSize && received.Info.Type != data_type::COMMAND) {
			MessagesDropped.fetch_add(1, std::memory_order_relaxed);
			return;
		}
		client_event& event = Events.emplace_back();
		event.Data = std::move(received);
	}
	EventReady.notify_one();
}

void client_core::SendRaw(std::span<const uint8_t> datagram, packet_contents contents) {
	if (Config.Transport == transport_type::UDP) {
		if (Udp) Batch.Send(*Udp, Config.ServerAddress, datagram);
	}
	else if (Tcp) {
		Tcp->Send(datagram, contents);
	}
}

void client_core::CloseTcp(bool flush) {
	if (!Tcp) return;
	Tcp->Close(flush);
	Closing.push_back(std::move(Tcp));
	Tcp.reset();
}

void client_core::EndLink() noexcept {
	Link.reset();
	++LinkGeneration;
	PublicClientId.store(0, std::memory_order_release);
}

// The application leaves: the server is told, also while it decides on a pending AUTH, so it does not keep the session.
void client_core::Leave(uint64_t nowUs) {
	if (!Link && Phase == handshake_phase::AUTH && PendingClientId != 0) {
		Link.emplace(session_role::CLIENT, Config.Transport, Config.Session, Pool, *this);
		++LinkGeneration;
		Link->Open(PendingClientId, PendingSignature, Keys, nowUs);
	}
	if (Link) Link->SendDisconnect(close_reason::LEAVING, nowUs);
	Finish(close_reason::LEAVING);
}

// The last call for this Connect.
void client_core::Finish(close_reason reason) {
	EndLink();
	CloseTcp(true);
	Keys = {};
	Phase = handshake_phase::NONE;
	crypto::Wipe(Credentials.data(), Credentials.size());
	Credentials.clear();
	SetState(client_state::DISCONNECTED);
	client_event event;
	event.Type = client_event_type::DISCONNECTED;
	event.Reason = reason;
	Push(std::move(event));
}

// The session is gone, but the server may take the client again.
void client_core::Lose(close_reason reason, uint64_t nowUs) {
	if (Config.ReconnectTimeoutMs == 0) {
		Finish(reason);
		return;
	}
	EndLink();
	CloseTcp(false);
	SetState(client_state::RECONNECTING);
	ReconnectDeadlineUs = nowUs + MsToUs(Config.ReconnectTimeoutMs);
	ReconnectDelayUs = FirstReconnectDelayUs;
	Phase = handshake_phase::WAITING;
	NextAttemptUs = nowUs;
	IsWorkRequested.store(true, std::memory_order_release);

	client_event event;
	event.Type = client_event_type::DISCONNECTED;
	event.Reason = reason;
	event.IsReconnecting = true;
	Push(std::move(event));
}

void client_core::FailAttempt(close_reason reason, uint64_t nowUs) {
	CloseTcp(false);
	Keys = {};
	const bool isRetried = State == client_state::RECONNECTING && IsTransient(reason) && nowUs + ReconnectDelayUs < ReconnectDeadlineUs;
	if (!isRetried) {
		Finish(reason);
		return;
	}
	Phase = handshake_phase::WAITING;
	NextAttemptUs = nowUs + ReconnectDelayUs;
	ReconnectDelayUs = (std::min)(ReconnectDelayUs * 2, MaxReconnectDelayUs);
}

// On the I/O thread: it opens sockets.
void client_core::StartAttempt(uint64_t nowUs) {
	if (Config.Transport == transport_type::UDP) {
		if (!Udp) {
			Udp = Loop.OpenUdp(Config.LocalAddress.IsValid() ? Config.LocalAddress : AnyAddress(Config.ServerAddress.Family));
			if (!Udp) {
				Error.store(Loop.LastError(), std::memory_order_relaxed);
				Finish(close_reason::UNREACHABLE);
				return;
			}
		}
	}
	else {
		Tcp = Loop.Connect(Config.ServerAddress);
		if (!Tcp) {
			Error.store(Loop.LastError(), std::memory_order_relaxed);
			FailAttempt(close_reason::UNREACHABLE, nowUs);
			return;
		}
	}

	Phase = handshake_phase::HELLO;
	IsPending = false;
	PendingClientId = 0;
	PendingSignature = 0;
	HasChallenge = false;
	AnswerDeadlineUs = nowUs + MsToUs(Config.Session.HandshakeTimeoutMs);
	SendHello(nowUs);
}

void client_core::SendHello(uint64_t nowUs) {
	Phase = handshake_phase::HELLO;
	Keys = {};
	const hello_payload hello;
	HandshakeSize = WriteUnsealed(HandshakeDatagram, AuthHeader(nowUs), data_type::AUTH, BytesOf(hello));
	ResendDelayUs = MsToUs(Config.HandshakeResendMs);
	SendHandshake(nowUs);
}

void client_core::SendHandshake(uint64_t nowUs) {
	SendRaw({ HandshakeDatagram.data(), HandshakeSize });
	NextResendUs = nowUs + ResendDelayUs;
	ResendDelayUs = (std::min)(ResendDelayUs * 2, MaxHandshakeResendUs);
}

void client_core::FlushAck() {
	const udp_batch::locked_scope sending(Lock, Batch);
	if (Link) Link->FlushAck(NowUs());
	KeepReceiveKey();
}

void client_core::KeepReceiveKey() noexcept {
	const uint64_t generation = Link ? LinkGeneration : 0;
	if (IoKeyGeneration == generation) return;
	if (Link) IoReceiveKey = Link->ReceiveKey();
	else crypto::Wipe(IoReceiveKey.data(), crypto::KeySize);
	IoKeyGeneration = generation;
}

void client_core::Tick() {
	const udp_batch::locked_scope sending(Lock, Batch);
	KeepReceiveKey();
	// Read under Lock: an application call may have used a later time.
	const uint64_t nowUs = NowUs();
	switch (Phase) {
		case handshake_phase::WAITING:
			if (nowUs >= NextAttemptUs) StartAttempt(nowUs);
			break;
		case handshake_phase::HELLO:
		case handshake_phase::AUTH:
			if (nowUs >= (IsPending ? AuthDeadlineUs : AnswerDeadlineUs)) {
				FailAttempt(IsPending ? close_reason::AUTH_TIMEOUT : close_reason::UNREACHABLE, nowUs);
			}
			// No answer while the cookie lasted: it never arrived, or the client's address changed since the CHALLENGE (a
			// NAT rebinding). The server drops it now, so a new CHALLENGE brings one for the current address.
			else if (Phase == handshake_phase::AUTH && !IsPending && Config.Transport == transport_type::UDP
				&& nowUs >= CookieExpiryUs) {
				SendHello(nowUs);
			}
			// TCP loses nothing: one HELLO and one AUTH are enough.
			else if (Config.Transport == transport_type::UDP && nowUs >= NextResendUs) {
				SendHandshake(nowUs);
			}
			break;
		case handshake_phase::NONE:
			break;
	}

	if (Link) {
		Link->Tick(nowUs);
		if (Link->IsReliableTimedOut(nowUs)) {
			Link->SendDisconnect(close_reason::RELIABLE_TIMEOUT, nowUs);
			Finish(close_reason::RELIABLE_TIMEOUT);
		}
		else if (Link->IsIdle(nowUs)) {
			Lose(close_reason::IDLE_TIMEOUT, nowUs);
		}
	}
}

void client_core::Receive(message& datagram, tcp_connection* connection) {
	packet_header header;
	const header_status status = ReadHeader(datagram.Data(), header);
	// Opened before taking Lock, so the application's calls do not wait for it, with the key of the Link seen last.
	const uint64_t keyGeneration = IoKeyGeneration;
	unseal_result unsealed = unseal_result::SEALED;
	if (keyGeneration != 0 && status == header_status::VALID) unsealed = session_link::Unseal(IoReceiveKey, header, datagram);

	const udp_batch::locked_scope sending(Lock, Batch);
	// Over TCP, only the current connection speaks for the server.
	if (connection != Tcp.get()) return;
	if (unsealed != unseal_result::SEALED && keyGeneration != LinkGeneration) {
		// Opened for a Link since ended: it was that session's.
		if (unsealed == unseal_result::OPENED) return;
		unsealed = unseal_result::SEALED;
	}
	const uint64_t nowUs = NowUs();
	if (status == header_status::VERSION_MISMATCH) {
		if (Phase == handshake_phase::HELLO) FailAttempt(close_reason::VERSION_MISMATCH, nowUs);
		return;
	}
	if (status != header_status::VALID) {
		// The stream is broken.
		if (connection) {
			if (Link) Link->SendDisconnect(close_reason::PROTOCOL_ERROR, nowUs);
			if (Link) Finish(close_reason::PROTOCOL_ERROR);
			else FailAttempt(close_reason::PROTOCOL_ERROR, nowUs);
		}
		return;
	}

	if (Link) {
		const receive_status result = Link->Receive(header, datagram, nowUs, unsealed);
		if (result == receive_status::UNKNOWN_SESSION) {
			Lose(close_reason::SESSION_LOST, nowUs);
		}
		else if (result == receive_status::DISCONNECTED) {
			Finish(FromWire(Link->PeerCloseReason()));
		}
		// Over TCP the stream is the server's alone: a packet not from it means the connection is broken.
		else if (connection && !IsFromPeer(result)) {
			Link->SendDisconnect(close_reason::PROTOCOL_ERROR, nowUs);
			Finish(close_reason::PROTOCOL_ERROR);
		}
		return;
	}
	if (Phase == handshake_phase::HELLO || Phase == handshake_phase::AUTH) ReceiveHandshake(header, datagram.Data(), nowUs);
}

void client_core::ReceiveHandshake(const packet_header& header, std::span<const uint8_t> datagram, uint64_t nowUs) {
	// Not sealed: the server has no keys yet. Only a CHALLENGE, or a REJECT of the HELLO (full, stopping).
	if (header.PacketNumber == 0) {
		if (header.ClientId != 0 || Phase != handshake_phase::HELLO) return;
		const std::span<const uint8_t> payload = UnsealedPayloadOf(datagram, data_type::AUTH);
		if (payload.empty()) return;
		const auto type = static_cast<auth_type>(payload[0]);
		if (type == auth_type::CHALLENGE) {
			ReceiveChallenge(payload, nowUs);
		}
		else if (type == auth_type::REJECT && payload.size() == sizeof(reject_payload)) {
			reject_payload reject;
			if (ReadPayload(payload, reject)) FailAttempt(FromWire(reject.Reason), nowUs);
		}
		return;
	}
	if (Phase == handshake_phase::AUTH && header.ClientId != 0) ReceiveAnswer(header, datagram, nowUs);
}

void client_core::ReceiveChallenge(std::span<const uint8_t> payload, uint64_t nowUs) {
	challenge_payload challenge;
	if (payload.size() != sizeof(challenge_payload) || !ReadPayload(payload, challenge) || challenge.CookieLifetimeMs == 0) return;
	// Signed by the identity it carries, and that one pinned: someone else's answer is ignored, the real one may still come.
	crypto::public_key identity;
	std::memcpy(identity.data(), challenge.ServerIdentity, PublicKeySize);
	crypto::signature signature;
	std::memcpy(signature.data(), challenge.ServerKeySignature, KeySignatureSize);
	const period_key_message signedMessage = PeriodKeyMessage(challenge.ServerKey);
	if (!crypto::Verify(signature, identity, signedMessage)) return;
	if (HasIdentity && identity != Identity) {
		++IdentityMismatches;
		return;
	}
	Identity = identity;
	HasIdentity = true;

	crypto::public_key serverKey;
	std::memcpy(serverKey.data(), challenge.ServerKey, PublicKeySize);
	const crypto::key_exchange_pair exchange = crypto::key_exchange_pair::Generate();
	crypto::secret_key shared;
	if (!crypto::KeyExchange(shared, exchange.Secret, serverKey)) return;
	Keys = crypto::DeriveSessionKeys(shared, exchange.Public, serverKey);

	// AUTH: the cookie and the key, then the credentials sealed with the Auth key, the first two authenticated with them.
	// The Auth key seals this one message, so a zero nonce is safe.
	auth_payload auth;
	auth.CookieTime = challenge.CookieTime;
	auth.CookieHash = challenge.CookieHash;
	std::memcpy(auth.ClientKey, exchange.Public.data(), PublicKeySize);
	auth.MaxMessageSize = Config.Session.MaxMessageSize;
	auth.MaxReliableMessageSize = Config.Session.MaxReliableMessageSize;
	std::array<uint8_t, MaxPayloadSize> authBytes;
	const size_t credentialsSize = Credentials.size();
	std::memcpy(authBytes.data(), &auth, sizeof(auth_payload));
	crypto::mac tag;
	crypto::Seal({ authBytes.data() + sizeof(auth_payload), credentialsSize }, tag, Keys.Auth, crypto::nonce{},
		{ authBytes.data(), sizeof(auth_payload) }, Credentials);
	std::memcpy(authBytes.data() + sizeof(auth_payload) + credentialsSize, tag.data(), PacketTagSize);
	HandshakeSize = WriteUnsealed(HandshakeDatagram, AuthHeader(nowUs), data_type::AUTH,
		{ authBytes.data(), sizeof(auth_payload) + credentialsSize + PacketTagSize });

	Phase = handshake_phase::AUTH;
	if (!HasChallenge) AnswerDeadlineUs = nowUs + MsToUs(Config.Session.HandshakeTimeoutMs);
	HasChallenge = true;
	// From the receipt, not from CookieTime: the clocks differ. The last AUTH sent before then may arrive late; the next
	// CHALLENGE costs a round trip.
	CookieExpiryUs = nowUs + MsToUs(challenge.CookieLifetimeMs);
	// The server sends PENDING in answer to a repeated AUTH, and TCP repeats none: the open connection shows the server
	// is there, so the client waits for the decision at once.
	if (Config.Transport == transport_type::TCP) WaitForDecision(nowUs);
	ResendDelayUs = MsToUs(Config.HandshakeResendMs);
	SendHandshake(nowUs);
}

void client_core::WaitForDecision(uint64_t nowUs) noexcept {
	if (IsPending) return;
	IsPending = true;
	AuthDeadlineUs = nowUs + MsToUs(uint64_t(Config.Session.AuthTimeoutMs) + Config.Session.HandshakeTimeoutMs);
}

// PENDING, ACCEPT or REJECT, sealed by the server's session with the keys of this handshake.
void client_core::ReceiveAnswer(const packet_header& header, std::span<const uint8_t> datagram, uint64_t nowUs) {
	if (header.PayloadSize <= PacketTagSize) return;
	std::array<uint8_t, MaxDatagramSize> opened;
	std::memcpy(opened.data(), datagram.data(), datagram.size());
	const uint32_t textSize = header.PayloadSize - PacketTagSize;
	const std::span<uint8_t> text(opened.data() + HeaderSize, textSize);
	crypto::mac tag;
	std::memcpy(tag.data(), opened.data() + HeaderSize + textSize, PacketTagSize);
	if (!crypto::OpenPacket(text, tag, Keys.ServerToClient, header.PacketNumber, { opened.data(), HeaderSize })) return;
	// The answer travels alone, in one AUTH frame.
	uint32_t offset = 0;
	frame value;
	if (!ReadFrame(text, offset, value) || value.Type != data_type::AUTH || value.Data.empty()) return;
	const std::span<const uint8_t> payload = value.Data;

	switch (static_cast<auth_type>(payload[0])) {
		case auth_type::PENDING:
			PendingClientId = header.ClientId;
			PendingSignature = header.Signature;
			WaitForDecision(nowUs);
			break;
		case auth_type::REJECT: {
			reject_payload reject;
			if (ReadPayload(payload, reject)) FailAttempt(FromWire(reject.Reason), nowUs);
			break;
		}
		case auth_type::ACCEPT: {
			accept_payload accept;
			if (ReadPayload(payload, accept)) OpenSession(header, accept, nowUs);
			break;
		}
		default:
			break;
	}
}

void client_core::OpenSession(const packet_header& header, const accept_payload& accept, uint64_t nowUs) {
	// The server's timing, so both sides expect the same heartbeats, and the message sizes it agreed to: at most ours.
	const uint32_t maxMessageSize = accept.MaxMessageSize;
	const uint32_t maxReliableMessageSize = accept.MaxReliableMessageSize;
	LinkConfig = Config.Session;
	LinkConfig.HeartbeatMs = accept.HeartbeatMs;
	LinkConfig.IdleTimeoutMs = accept.IdleTimeoutMs;
	LinkConfig.MaxMessageSize = maxMessageSize;
	LinkConfig.MaxReliableMessageSize = maxReliableMessageSize;
	const bool isWithinOurs = maxMessageSize <= Config.Session.MaxMessageSize
		&& maxReliableMessageSize <= Config.Session.MaxReliableMessageSize;
	if (!isWithinOurs || !LinkConfig.IsValid()) {
		FailAttempt(close_reason::PROTOCOL_ERROR, nowUs);
		return;
	}

	Link.emplace(session_role::CLIENT, Config.Transport, LinkConfig, Pool, *this);
	++LinkGeneration;
	Link->Open(header.ClientId, header.Signature, Keys, nowUs);
	Keys = {};
	Phase = handshake_phase::NONE;
	if (State == client_state::RECONNECTING) ++Reconnects;
	SetState(client_state::CONNECTED);
	PublicClientId.store(header.ClientId, std::memory_order_release);

	client_event event;
	event.Type = client_event_type::CONNECTED;
	event.ClientId = header.ClientId;
	Push(std::move(event));
}

void client_core::OnDisconnected(tcp_connection& connection, disconnect_reason reason) {
	std::scoped_lock lock(Lock);
	std::erase_if(Closing, [&](const std::shared_ptr<tcp_connection>& closed) { return closed.get() == &connection; });
	if (&connection != Tcp.get()) return;
	Tcp.reset();
	const uint64_t nowUs = NowUs();
	if (Link) Lose(close_reason::CONNECTION_LOST, nowUs);
	else if (Phase == handshake_phase::HELLO || Phase == handshake_phase::AUTH) {
		FailAttempt(reason == disconnect_reason::CONNECT_FAILED ? close_reason::UNREACHABLE : close_reason::CONNECTION_LOST, nowUs);
	}
}

} // namespace detail

// ====================================================================================================================
// client

client::client(client_handler& handler, const client_config& config)
	: m_State(std::make_unique<detail::client_core>(*this, handler, config)) {}

client::~client() {
	m_State->Shutdown();
}

bool client::Connect(std::span<const uint8_t> credentials) {
	return m_State->Connect(credentials);
}

void client::Disconnect() {
	m_State->Disconnect();
}

bool client::Send(data_type type, std::span<const uint8_t> data, bool isFlushed) {
	return m_State->Send(type, data, isFlushed);
}

bool client::SendBulk(std::span<const uint8_t> data, bool isFlushed) {
	return m_State->SendBulk(data, isFlushed);
}

bool client::Flush() {
	return m_State->Flush();
}

uint32_t client::Poll(uint32_t maxCalls, uint32_t maxWaitMs) {
	return m_State->Poll(maxCalls, maxWaitMs);
}

uint32_t client::RunIo(uint32_t maxWaitMs) {
	if (m_State->Config.IoThread) return 0;
	return m_State->RunIo(maxWaitMs);
}

client_state client::State() const noexcept {
	return m_State->PublicState.load(std::memory_order_acquire);
}

uint32_t client::ClientId() const noexcept {
	return m_State->PublicClientId.load(std::memory_order_acquire);
}

client_stats client::Stats() const noexcept {
	return m_State->Stats();
}

crypto::public_key client::ServerIdentity() const noexcept {
	return m_State->ServerIdentity();
}

int client::LastError() const noexcept {
	return m_State->Error.load(std::memory_order_relaxed);
}

} // namespace net
