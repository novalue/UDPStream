// Tests of net::server over loopback. A test client runs the handshake by hand (HELLO, CHALLENGE, AUTH) over UDP or
// TCP, then a session_link, as the real client will.
#include "network_server.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace net;
using steady = std::chrono::steady_clock;

static std::atomic<int> g_Failures{ 0 };
#define CHECK(expression) do { if (!(expression)) { ++g_Failures; std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #expression); } } while (0)

static const crypto::identity_key g_Identity = crypto::identity_key::Generate();

static std::vector<uint8_t> Bytes(std::string_view text) { return { text.begin(), text.end() }; }
static std::string Text(std::span<const uint8_t> bytes) { return { bytes.begin(), bytes.end() }; }

// ====================================================================================================================
// Server side

struct client_record {
	// 'A' OnAuthenticate, 'C' OnConnected, 'M' OnMessage, 'D' OnDisconnected, in the order called.
	std::string Calls;
	std::string Credentials;
	transport_type Transport = transport_type::UDP;
	endpoint Address;
	close_reason Reason = close_reason::NONE;
	std::vector<std::pair<data_type, std::vector<uint8_t>>> Messages;
	std::vector<uint64_t> Rates;
};

enum class auth_mode { ACCEPT, DEFER, REJECT };

struct test_handler final : server_handler {
	std::mutex Lock;
	std::map<uint32_t, client_record> Clients;
	std::set<uint32_t> Running;
	// Two calls for one client at once, or a call after OnDisconnected; a rate told twice in a row.
	int Violations = 0;
	std::atomic<auth_mode> Mode{ auth_mode::ACCEPT };
	close_reason RejectReason = close_reason::BANNED;
	std::atomic<bool> Echo{ true };
	// OnMessage waits while set: the application falling behind.
	std::atomic<bool> Hold{ false };
	std::atomic<uint32_t> LastAuthenticated{ 0 };

	void Enter(uint32_t clientId, char call) {
		std::scoped_lock lock(Lock);
		if (!Running.insert(clientId).second) ++Violations;
		client_record& record = Clients[clientId];
		if (!record.Calls.empty() && record.Calls.back() == 'D') ++Violations;
		record.Calls += call;
	}
	void Leave(uint32_t clientId) {
		std::scoped_lock lock(Lock);
		Running.erase(clientId);
	}

	void OnAuthenticate(server& owner, uint32_t clientId, const auth_request& request) override {
		Enter(clientId, 'A');
		{
			std::scoped_lock lock(Lock);
			client_record& record = Clients[clientId];
			record.Credentials = Text(request.Credentials);
			record.Transport = request.Transport;
			record.Address = request.Address;
		}
		LastAuthenticated = clientId;
		switch (Mode.load()) {
			case auth_mode::ACCEPT: CHECK(owner.Accept(clientId)); break;
			case auth_mode::REJECT: CHECK(owner.Reject(clientId, RejectReason)); break;
			case auth_mode::DEFER: break;
		}
		Leave(clientId);
	}
	void OnConnected(server&, uint32_t clientId) override {
		Enter(clientId, 'C');
		Leave(clientId);
	}
	void OnMessage(server& owner, uint32_t clientId, message& received) override {
		Enter(clientId, 'M');
		while (Hold.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
		const std::vector<uint8_t> bytes(received.Data().begin(), received.Data().end());
		// Recorded before the echo, so a client that has the echo finds the message recorded.
		{
			std::scoped_lock lock(Lock);
			Clients[clientId].Messages.emplace_back(received.Info.Type, bytes);
		}
		if (Echo.load()) CHECK(owner.Send(clientId, received.Info.Type, bytes));
		Leave(clientId);
	}
	void OnDisconnected(server&, uint32_t clientId, close_reason reason) override {
		Enter(clientId, 'D');
		{
			std::scoped_lock lock(Lock);
			Clients[clientId].Reason = reason;
		}
		Leave(clientId);
	}

	void OnRateChanged(server&, uint32_t clientId, uint64_t bytesPerSecond) override {
		std::scoped_lock lock(Lock);
		client_record& record = Clients[clientId];
		if (Running.count(clientId) != 0 || (!record.Calls.empty() && record.Calls.back() == 'D')) ++Violations;
		if (bytesPerSecond == 0 || (!record.Rates.empty() && record.Rates.back() == bytesPerSecond)) ++Violations;
		record.Rates.push_back(bytesPerSecond);
	}

	client_record Get(uint32_t clientId) {
		std::scoped_lock lock(Lock);
		const auto found = Clients.find(clientId);
		return found == Clients.end() ? client_record{} : found->second;
	}
	size_t ClientCount() {
		std::scoped_lock lock(Lock);
		return Clients.size();
	}
	size_t MessageCount(uint32_t clientId, data_type type) {
		std::scoped_lock lock(Lock);
		size_t count = 0;
		for (const auto& [messageType, bytes] : Clients[clientId].Messages) count += messageType == type;
		return count;
	}
	bool IsDisconnected(uint32_t clientId) {
		std::scoped_lock lock(Lock);
		const auto found = Clients.find(clientId);
		return found != Clients.end() && !found->second.Calls.empty() && found->second.Calls.back() == 'D';
	}
	int GetViolations() {
		std::scoped_lock lock(Lock);
		return Violations;
	}
};

static server_config MakeConfig(bool hasUdp, bool hasTcp) {
	server_config config;
	if (hasUdp) config.UdpAddress = endpoint::Ipv4(127, 0, 0, 1, 0);
	if (hasTcp) config.TcpAddress = endpoint::Ipv4(127, 0, 0, 1, 0);
	config.PoolMemoryLimit = size_t(64) << 20;
	return config;
}

// ====================================================================================================================
// Client side

// Opens a sealed datagram: the header with the opened PayloadSize, then the plain payload. Empty if not authentic.
static std::vector<uint8_t> OpenSealed(std::vector<uint8_t> datagram, const crypto::secret_key& key) {
	packet_header header;
	if (ReadHeader(datagram, header) != header_status::VALID || header.PayloadSize < PacketTagSize) return {};
	const size_t textSize = header.PayloadSize - PacketTagSize;
	crypto::mac tag;
	std::memcpy(tag.data(), datagram.data() + HeaderSize + textSize, PacketTagSize);
	if (!crypto::OpenPacket({ datagram.data() + HeaderSize, textSize }, tag, key, header.PacketNumber, { datagram.data(), HeaderSize })) return {};
	header.PayloadSize = static_cast<uint16_t>(textSize);
	std::memcpy(datagram.data(), &header, HeaderSize);
	datagram.resize(HeaderSize + textSize);
	return datagram;
}

static packet_header AuthHeader() {
	packet_header header;
	header.Timestamp = NowUs();
	return header;
}

// A header and any payload, sealed or not: for packets the server must refuse.
static std::vector<uint8_t> RawDatagram(packet_header header, std::span<const uint8_t> payload) {
	header.PayloadSize = static_cast<uint16_t>(payload.size());
	std::vector<uint8_t> datagram(HeaderSize + payload.size());
	std::memcpy(datagram.data(), &header, HeaderSize);
	std::memcpy(datagram.data() + HeaderSize, payload.data(), payload.size());
	return datagram;
}

// The data of the first frame of an opened datagram, when it is an AUTH frame of this type.
static std::span<const uint8_t> AuthFrameOf(std::span<const uint8_t> opened, auth_type type) {
	if (opened.size() <= HeaderSize) return {};
	uint32_t offset = 0;
	frame value;
	if (!ReadFrame(opened.subspan(HeaderSize), offset, value) || value.Type != data_type::AUTH) return {};
	if (value.Data.empty() || value.Data[0] != uint8_t(type)) return {};
	return value.Data;
}

struct received_message {
	message_info Info;
	std::vector<uint8_t> Bytes;
};

struct auth_answer {
	packet_header Header;
	// Opened.
	std::vector<uint8_t> Payload;
	// As received, still sealed.
	std::vector<uint8_t> Raw;
};

struct test_client final : io_handler, link_host {
	message_pool Pool{ size_t(64) << 20, 1u << 20 };
	io_loop Loop{ *this, Pool };
	const transport_type Transport;
	const endpoint ServerAddress;
	session_config Config;
	udp_socket* Udp = nullptr;
	std::shared_ptr<tcp_connection> Tcp;
	bool IsTcpClosed = false;

	// Every packet received, as received.
	std::vector<std::vector<uint8_t>> Inbox;
	std::optional<session_link> Link;
	std::vector<received_message> Delivered;
	std::map<receive_status, int> Statuses;
	// Called at each pump round: runs a manual server.
	std::function<void()> Extra;

	challenge_payload Challenge;
	crypto::session_keys Keys;
	std::vector<uint8_t> AuthDatagram;

	test_client(transport_type transport, const endpoint& serverAddress) : Transport(transport), ServerAddress(serverAddress) {
		if (transport == transport_type::UDP) Udp = Loop.OpenUdp(endpoint::Ipv4(127, 0, 0, 1, 0));
		else Tcp = Loop.Connect(serverAddress);
		CHECK(Udp || Tcp);
	}

	~test_client() {
		Link.reset();
	}

	void SendRaw(std::span<const uint8_t> bytes, packet_contents contents = {}) {
		if (Udp) Udp->SendTo(ServerAddress, bytes);
		else if (Tcp) Tcp->Send(bytes, contents);
	}

	void SendDatagram(session_link&, std::span<const uint8_t> datagram, datagram_route, packet_contents contents) override {
		SendRaw(datagram, contents);
	}
	void DeliverMessage(session_link&, message& received) override {
		Delivered.push_back({ received.Info, { received.Data().begin(), received.Data().end() } });
	}
	uint32_t NextSignature() override { return 0; }

	void OnDatagram(udp_socket&, const endpoint&, message& datagram) override { Receive(datagram); }
	void OnConnected(const std::shared_ptr<tcp_connection>&, tcp_listener*) override {}
	void OnPacket(tcp_connection&, message& packet) override { Receive(packet); }
	void OnDisconnected(tcp_connection&, disconnect_reason) override { IsTcpClosed = true; }

	void Receive(message& datagram) {
		Inbox.emplace_back(datagram.Data().begin(), datagram.Data().end());
		if (!Link) return;
		packet_header header;
		if (ReadHeader(datagram.Data(), header) != header_status::VALID) return;
		++Statuses[Link->Receive(header, datagram, NowUs())];
	}

	// One round of I/O; true when something happened.
	uint32_t RunOnce(uint32_t waitMs) {
		const uint32_t events = Loop.RunOnce(waitMs);
		if (Link) Link->Tick(NowUs());
		if (Extra) Extra();
		return events;
	}

	bool Pump(const std::function<bool()>& isDone, uint32_t timeoutMs = 3000) {
		const auto deadline = steady::now() + std::chrono::milliseconds(timeoutMs);
		while (!isDone()) {
			if (steady::now() > deadline) return false;
			RunOnce(1);
		}
		return true;
	}
	void PumpFor(uint32_t milliseconds) { Pump([] { return false; }, milliseconds); }

	// --- handshake by hand ---

	void SendHello() {
		const hello_payload hello;
		std::vector<uint8_t> datagram(MaxDatagramSize);
		CHECK(WriteUnsealed(datagram, AuthHeader(), data_type::AUTH, BytesOf(hello)) == MaxDatagramSize);
		SendRaw(datagram);
	}

	// Unsealed AUTH-channel packets of this type received.
	std::vector<std::vector<uint8_t>> Plain(auth_type type) const {
		std::vector<std::vector<uint8_t>> found;
		for (const std::vector<uint8_t>& bytes : Inbox) {
			packet_header header;
			if (ReadHeader(bytes, header) != header_status::VALID || header.PacketNumber != 0) continue;
			const std::span<const uint8_t> payload = UnsealedPayloadOf(bytes, data_type::AUTH);
			if (!payload.empty() && payload[0] == uint8_t(type)) found.push_back(bytes);
		}
		return found;
	}

	// Sealed AUTH-channel answers of this type received, opened with the keys of the last AUTH.
	std::vector<auth_answer> Answers(auth_type type) const {
		std::vector<auth_answer> found;
		for (const std::vector<uint8_t>& bytes : Inbox) {
			packet_header header;
			if (ReadHeader(bytes, header) != header_status::VALID || header.PacketNumber == 0) continue;
			const std::vector<uint8_t> opened = OpenSealed(bytes, Keys.ServerToClient);
			const std::span<const uint8_t> payload = AuthFrameOf(opened, type);
			if (payload.empty()) continue;
			found.push_back({ header, { payload.begin(), payload.end() }, bytes });
		}
		return found;
	}

	// Waits for a new CHALLENGE and checks it is signed by the server identity.
	bool WaitChallenge() {
		const size_t before = Plain(auth_type::CHALLENGE).size();
		if (!Pump([&] { return Plain(auth_type::CHALLENGE).size() > before; })) return false;
		const std::vector<uint8_t> datagram = Plain(auth_type::CHALLENGE).back();
		CHECK(datagram.size() == HeaderSize + FrameHeaderSize + sizeof(challenge_payload));
		CHECK(ReadPayload(UnsealedPayloadOf(datagram, data_type::AUTH), Challenge));
		crypto::signature signature;
		std::memcpy(signature.data(), Challenge.ServerKeySignature, KeySignatureSize);
		const period_key_message signedMessage = PeriodKeyMessage(Challenge.ServerKey);
		CHECK(crypto::Verify(signature, g_Identity.Public(), signedMessage));
		return true;
	}

	// AUTH for the last CHALLENGE. corrupt: one byte of the encrypted credentials flipped.
	void SendAuth(std::string_view credentials, bool corrupt = false) {
		const crypto::key_exchange_pair exchange = crypto::key_exchange_pair::Generate();
		crypto::public_key serverKey;
		std::memcpy(serverKey.data(), Challenge.ServerKey, PublicKeySize);
		crypto::secret_key shared;
		CHECK(crypto::KeyExchange(shared, exchange.Secret, serverKey));
		Keys = crypto::DeriveSessionKeys(shared, exchange.Public, serverKey);

		auth_payload auth;
		auth.CookieTime = Challenge.CookieTime;
		auth.CookieHash = Challenge.CookieHash;
		std::memcpy(auth.ClientKey, exchange.Public.data(), PublicKeySize);
		auth.MaxMessageSize = Config.MaxMessageSize;
		auth.MaxReliableMessageSize = Config.MaxReliableMessageSize;
		std::vector<uint8_t> payload(sizeof(auth_payload) + credentials.size() + PacketTagSize);
		std::memcpy(payload.data(), &auth, sizeof(auth_payload));
		const std::vector<uint8_t> plain = Bytes(credentials);
		crypto::mac tag;
		crypto::Seal({ payload.data() + sizeof(auth_payload), plain.size() }, tag, Keys.Auth, crypto::nonce{},
			{ payload.data(), sizeof(auth_payload) }, plain);
		std::memcpy(payload.data() + sizeof(auth_payload) + plain.size(), tag.data(), PacketTagSize);
		if (corrupt) payload[sizeof(auth_payload)] ^= 1;

		AuthDatagram.assign(MaxDatagramSize, 0);
		AuthDatagram.resize(WriteUnsealed(AuthDatagram, AuthHeader(), data_type::AUTH, payload));
		SendRaw(AuthDatagram);
	}

	// The session from the ACCEPT on: its header carries the ClientId and first Signature.
	void OpenLink(const auth_answer& accept) {
		Link.emplace(session_role::CLIENT, Transport, Config, Pool, *this);
		Link->Open(accept.Header.ClientId, accept.Header.Signature, Keys, NowUs());
		message datagram = Pool.Acquire(static_cast<uint32_t>(accept.Raw.size()));
		std::memcpy(datagram.Data().data(), accept.Raw.data(), accept.Raw.size());
		packet_header header;
		CHECK(ReadHeader(datagram.Data(), header) == header_status::VALID);
		// Opened and recorded, so its packet number is not taken again.
		CHECK(Link->Receive(header, datagram, NowUs()) == receive_status::IGNORED);
	}

	// The whole handshake; the ClientId, 0 on failure.
	uint32_t Connect(std::string_view credentials) {
		SendHello();
		if (!WaitChallenge()) return 0;
		SendAuth(credentials);
		if (!Pump([&] { return !Answers(auth_type::ACCEPT).empty(); })) return 0;
		const auth_answer accept = Answers(auth_type::ACCEPT).front();
		accept_payload settings;
		CHECK(ReadPayload(accept.Payload, settings));
		CHECK(settings.HeartbeatMs == Config.HeartbeatMs && settings.IdleTimeoutMs == Config.IdleTimeoutMs);
		// The sizes the server agreed to, as the real client takes them.
		CHECK(settings.MaxMessageSize <= Config.MaxMessageSize && settings.MaxReliableMessageSize <= Config.MaxReliableMessageSize);
		Config.MaxMessageSize = settings.MaxMessageSize;
		Config.MaxReliableMessageSize = settings.MaxReliableMessageSize;
		OpenLink(accept);
		return Link->ClientId();
	}

	size_t DeliveredCount(data_type type) const {
		size_t count = 0;
		for (const received_message& received : Delivered) count += received.Info.Type == type;
		return count;
	}
};

// Runs several clients together.
static bool PumpAll(const std::vector<test_client*>& clients, const std::function<bool()>& isDone, uint32_t timeoutMs = 5000) {
	const auto deadline = steady::now() + std::chrono::milliseconds(timeoutMs);
	while (!isDone()) {
		if (steady::now() > deadline) return false;
		for (size_t index = 0; index < clients.size(); ++index) clients[index]->RunOnce(index == 0 ? 1 : 0);
	}
	return true;
}

// ====================================================================================================================
// Tests

static void TestEcho(transport_type transport) {
	std::printf("Echo %s\n", transport == transport_type::UDP ? "UDP" : "TCP");
	test_handler handler;
	server host(handler, g_Identity, MakeConfig(transport == transport_type::UDP, transport == transport_type::TCP));
	CHECK(host.Start());
	CHECK(host.IdentityKey() == g_Identity.Public());
	const endpoint address = transport == transport_type::UDP ? host.UdpAddress() : host.TcpAddress();
	CHECK(address.Port != 0);

	test_client client(transport, address);
	const uint32_t clientId = client.Connect("alice:secret");
	CHECK(clientId != 0);
	if (clientId == 0) return;
	CHECK(client.Pump([&] { return handler.Get(clientId).Calls == "AC"; }));
	const client_record record = handler.Get(clientId);
	CHECK(record.Credentials == "alice:secret");
	CHECK(record.Transport == transport);
	CHECK(record.Address.Address[0] == 127 && record.Address.Port == (transport == transport_type::UDP ? client.Udp->Local().Port : record.Address.Port));
	CHECK(host.Stats().Sessions == 1);

	// RAW and COMMANDs, some of several fragments, and one large VIDEO; the handler echoes each.
	const uint64_t nowUs = NowUs();
	for (int index = 0; index < 20; ++index) CHECK(client.Link->Send(data_type::RAW, Bytes("raw " + std::to_string(index)), nowUs));
	for (int index = 0; index < 20; ++index) {
		std::string command = "command " + std::to_string(index);
		if (index % 5 == 0) command.append(5000, char('a' + index % 26));
		CHECK(client.Link->SendReliable(Bytes(command), nowUs));
	}
	std::vector<uint8_t> video(20000);
	for (size_t index = 0; index < video.size(); ++index) video[index] = uint8_t(index * 7);
	CHECK(client.Link->Send(data_type::VIDEO, video, nowUs));

	CHECK(client.Pump([&] { return client.Delivered.size() >= 41; }));
	CHECK(handler.MessageCount(clientId, data_type::COMMAND) == 20);
	CHECK(handler.MessageCount(clientId, data_type::RAW) == 20);
	CHECK(handler.MessageCount(clientId, data_type::VIDEO) == 1);
	int nextCommand = 0;
	for (const received_message& received : client.Delivered) {
		if (received.Info.Type == data_type::COMMAND) {
			std::string expected = "command " + std::to_string(nextCommand);
			if (nextCommand % 5 == 0) expected.append(5000, char('a' + nextCommand % 26));
			CHECK(Text(received.Bytes) == expected);
			++nextCommand;
		}
		else if (received.Info.Type == data_type::VIDEO) {
			CHECK(received.Bytes == video);
		}
	}
	CHECK(nextCommand == 20);
	CHECK(client.DeliveredCount(data_type::RAW) == 20);

	// The client leaves.
	client.Link->SendDisconnect(close_reason::LEAVING, NowUs());
	CHECK(client.Pump([&] { return handler.IsDisconnected(clientId); }));
	CHECK(handler.Get(clientId).Reason == close_reason::LEAVING);
	CHECK(client.Pump([&] { return host.Stats().Sessions == 0; }));
	CHECK(!host.Send(clientId, data_type::COMMAND, Bytes("late")));
	if (transport == transport_type::TCP) CHECK(client.Pump([&] { return client.IsTcpClosed; }));
	CHECK(handler.Get(clientId).Calls.front() == 'A' && handler.Get(clientId).Calls[1] == 'C');
	CHECK(handler.GetViolations() == 0);
	host.Stop();
}

static void TestDeferredAccept() {
	std::printf("DeferredAccept\n");
	test_handler handler;
	handler.Mode = auth_mode::DEFER;
	server host(handler, g_Identity, MakeConfig(true, false));
	CHECK(host.Start());
	test_client client(transport_type::UDP, host.UdpAddress());

	client.SendHello();
	CHECK(client.WaitChallenge());
	client.SendAuth("bob");
	CHECK(client.Pump([&] { return handler.LastAuthenticated.load() != 0; }));
	const uint32_t clientId = handler.LastAuthenticated;

	// The application has not decided: the same AUTH again gets PENDING, sealed with the session's key.
	client.SendRaw(client.AuthDatagram);
	CHECK(client.Pump([&] { return !client.Answers(auth_type::PENDING).empty(); }));
	CHECK(!client.Answers(auth_type::PENDING).empty() && client.Answers(auth_type::PENDING).front().Header.ClientId == clientId);
	CHECK(client.Answers(auth_type::ACCEPT).empty());
	CHECK(handler.Get(clientId).Calls == "A");

	CHECK(host.Accept(clientId));
	CHECK(!host.Accept(clientId));
	CHECK(!host.Reject(clientId));
	CHECK(!host.Accept(clientId + 1));
	CHECK(client.Pump([&] { return !client.Answers(auth_type::ACCEPT).empty(); }));
	client.OpenLink(client.Answers(auth_type::ACCEPT).front());
	CHECK(client.Pump([&] { return handler.Get(clientId).Calls == "AC"; }));

	// After the ACCEPT, the same AUTH gets the ACCEPT again (it was lost).
	client.SendRaw(client.AuthDatagram);
	CHECK(client.Pump([&] { return client.Answers(auth_type::ACCEPT).size() == 2; }));

	// Kicked by the server.
	CHECK(host.Disconnect(clientId, close_reason::KICKED));
	CHECK(client.Pump([&] { return client.Statuses[receive_status::DISCONNECTED] == 1; }));
	CHECK(client.Link->PeerCloseReason() == close_reason::KICKED);
	CHECK(client.Pump([&] { return handler.IsDisconnected(clientId); }));
	CHECK(handler.Get(clientId).Reason == close_reason::KICKED);
	CHECK(!host.Disconnect(clientId));
	CHECK(handler.GetViolations() == 0);
}

static void TestReject() {
	std::printf("Reject\n");
	test_handler handler;
	handler.Mode = auth_mode::REJECT;
	handler.RejectReason = close_reason::BANNED;
	server host(handler, g_Identity, MakeConfig(true, false));
	CHECK(host.Start());
	test_client client(transport_type::UDP, host.UdpAddress());

	CHECK(client.Connect("mallory") == 0);
	CHECK(client.Answers(auth_type::REJECT).size() == 1);
	if (!client.Answers(auth_type::REJECT).empty()) {
		reject_payload reject;
		CHECK(ReadPayload(client.Answers(auth_type::REJECT).front().Payload, reject));
		CHECK(reject.Reason == close_reason::BANNED);
	}
	const uint32_t clientId = handler.LastAuthenticated;
	CHECK(client.Pump([&] { return handler.IsDisconnected(clientId); }));
	CHECK(handler.Get(clientId).Calls == "AD" && handler.Get(clientId).Reason == close_reason::BANNED);
	CHECK(client.Pump([&] { return host.Stats().Sessions == 0; }));
}

static void TestAuthTimeout() {
	std::printf("AuthTimeout\n");
	test_handler handler;
	handler.Mode = auth_mode::DEFER;
	server_config config = MakeConfig(true, false);
	config.Session.AuthTimeoutMs = 300;
	server host(handler, g_Identity, config);
	CHECK(host.Start());
	test_client client(transport_type::UDP, host.UdpAddress());

	client.SendHello();
	CHECK(client.WaitChallenge());
	client.SendAuth("slow");
	CHECK(client.Pump([&] { return !client.Answers(auth_type::REJECT).empty(); }, 2000));
	if (!client.Answers(auth_type::REJECT).empty()) {
		reject_payload reject;
		CHECK(ReadPayload(client.Answers(auth_type::REJECT).front().Payload, reject));
		CHECK(reject.Reason == close_reason::AUTH_TIMEOUT);
	}
	const uint32_t clientId = handler.LastAuthenticated;
	CHECK(client.Pump([&] { return handler.IsDisconnected(clientId); }));
	CHECK(handler.Get(clientId).Reason == close_reason::AUTH_TIMEOUT);
	CHECK(!host.Accept(clientId));
}

static void TestCookies() {
	std::printf("Cookies\n");
	test_handler handler;
	server_config config = MakeConfig(true, false);
	config.CookieLifetimeMs = 100;
	server host(handler, g_Identity, config);
	CHECK(host.Start());
	test_client client(transport_type::UDP, host.UdpAddress());
	test_client other(transport_type::UDP, host.UdpAddress());

	// Expired.
	client.SendHello();
	CHECK(client.WaitChallenge());
	client.PumpFor(250);
	client.SendAuth("late");
	client.PumpFor(300);
	CHECK(client.Answers(auth_type::ACCEPT).empty() && handler.ClientCount() == 0);

	// Altered.
	client.SendHello();
	CHECK(client.WaitChallenge());
	client.Challenge.CookieHash ^= 1;
	client.SendAuth("altered");
	client.PumpFor(200);
	CHECK(handler.ClientCount() == 0);

	// Bound to the address it was sent to.
	client.SendHello();
	CHECK(client.WaitChallenge());
	other.Challenge = client.Challenge;
	other.SendAuth("stolen");
	other.PumpFor(200);
	CHECK(handler.ClientCount() == 0 && other.Inbox.empty());

	// A valid cookie but credentials altered: the worker drops it, no handler call.
	client.SendHello();
	CHECK(client.WaitChallenge());
	client.SendAuth("tampered", true);
	CHECK(client.Pump([&] { return host.Stats().HandshakesFailed == 1; }));
	CHECK(client.Pump([&] { return host.Stats().Sessions == 0; }));
	CHECK(handler.ClientCount() == 0);

	// And a valid one goes through.
	CHECK(client.Connect("valid") != 0);
	CHECK(handler.ClientCount() == 1 && handler.Get(handler.LastAuthenticated).Credentials == "valid");
}

static void TestUnknownSession() {
	std::printf("UnknownSession\n");
	test_handler handler;
	server host(handler, g_Identity, MakeConfig(true, false));
	CHECK(host.Start());
	test_client client(transport_type::UDP, host.UdpAddress());

	// A sealed-looking packet of a session the server does not know.
	packet_header header;
	header.ClientId = 0x12345;
	header.Signature = 0x777;
	header.PacketNumber = 5;
	header.Timestamp = NowUs();
	std::vector<uint8_t> payload(40, 0xAB);
	std::vector<uint8_t> datagram = RawDatagram(header, payload);

	// The client's link takes the answer as UNKNOWN_SESSION: it repeats its ClientId and Signature.
	client.Link.emplace(session_role::CLIENT, transport_type::UDP, client.Config, client.Pool, client);
	client.Link->Open(0x12345, 0x777, client.Keys, NowUs());
	client.SendRaw(datagram);
	CHECK(client.Pump([&] { return client.Statuses[receive_status::UNKNOWN_SESSION] == 1; }));

	// Unsealed packets get no answer. The link goes first: its heartbeats get answers too.
	client.Link.reset();
	client.PumpFor(100);
	header.PacketNumber = 0;
	datagram = RawDatagram(header, payload);
	const size_t before = client.Inbox.size();
	client.SendRaw(datagram);
	client.PumpFor(150);
	CHECK(client.Inbox.size() == before);
}

static void TestFullAndVersion() {
	std::printf("FullAndVersion\n");
	test_handler handler;
	server_config config = MakeConfig(true, false);
	config.MaxSessions = 1;
	server host(handler, g_Identity, config);
	CHECK(host.Start());
	test_client first(transport_type::UDP, host.UdpAddress());
	test_client second(transport_type::UDP, host.UdpAddress());
	CHECK(first.Connect("first") != 0);

	second.SendHello();
	CHECK(second.Pump([&] { return !second.Plain(auth_type::REJECT).empty(); }));
	if (!second.Plain(auth_type::REJECT).empty()) {
		reject_payload reject;
		CHECK(ReadPayload(UnsealedPayloadOf(second.Plain(auth_type::REJECT).front(), data_type::AUTH), reject));
		CHECK(reject.Reason == close_reason::SERVER_FULL);
	}

	// Another version: a full-size datagram is answered, a smaller one is not.
	packet_header header = AuthHeader();
	header.Version = ProtocolVersion + 1;
	const hello_payload hello;
	std::vector<uint8_t> datagram(MaxDatagramSize);
	CHECK(WriteUnsealed(datagram, header, data_type::AUTH, BytesOf(hello)) == MaxDatagramSize);
	test_client third(transport_type::UDP, host.UdpAddress());
	third.SendRaw({ datagram.data(), 100 });
	third.PumpFor(100);
	CHECK(third.Inbox.empty());
	third.SendRaw(datagram);
	CHECK(third.Pump([&] { return !third.Plain(auth_type::REJECT).empty(); }));
	if (!third.Plain(auth_type::REJECT).empty()) {
		reject_payload reject;
		CHECK(ReadPayload(UnsealedPayloadOf(third.Plain(auth_type::REJECT).front(), data_type::AUTH), reject));
		CHECK(reject.Reason == close_reason::VERSION_MISMATCH);
	}
}

static void TestQueuePolicy() {
	std::printf("QueuePolicy\n");
	test_handler handler;
	handler.Echo = false;
	server_config config = MakeConfig(true, false);
	config.Session.QueueSize = 8;
	server host(handler, g_Identity, config);
	CHECK(host.Start());
	test_client client(transport_type::UDP, host.UdpAddress());
	const uint32_t clientId = client.Connect("slow reader");
	CHECK(clientId != 0);
	if (clientId == 0) return;
	CHECK(client.Pump([&] { return handler.Get(clientId).Calls == "AC"; }));

	// The application stops reading after the first message.
	handler.Hold = true;
	CHECK(client.Link->Send(data_type::RAW, Bytes("first"), NowUs()));
	CHECK(client.Pump([&] { return handler.Get(clientId).Calls == "ACM"; }));
	constexpr int RawCount = 100, CommandCount = RawCount / 5;
	for (int index = 0; index < RawCount; ++index) {
		CHECK(client.Link->Send(data_type::RAW, Bytes("raw " + std::to_string(index)), NowUs()));
		if (index % 5 == 0) CHECK(client.Link->SendReliable(Bytes("command " + std::to_string(index / 5)), NowUs()));
		if (index % 10 == 0) client.RunOnce(0);
	}
	// The COMMANDs are acknowledged by the network thread, the application or not.
	CHECK(client.Pump([&] { return client.Link->ReliableInFlight() == 0; }));
	handler.Hold = false;
	CHECK(client.Pump([&] { return handler.MessageCount(clientId, data_type::COMMAND) == CommandCount; }));
	client.PumpFor(100);

	const client_record record = handler.Get(clientId);
	int nextCommand = 0;
	for (const auto& [type, bytes] : record.Messages) {
		if (type == data_type::COMMAND) CHECK(Text(bytes) == "command " + std::to_string(nextCommand++));
	}
	const uint64_t dropped = host.Stats().MessagesDropped;
	const size_t rawDelivered = handler.MessageCount(clientId, data_type::RAW);
	std::printf("  RAW delivered %zu, dropped %llu of %d\n", rawDelivered, (unsigned long long)dropped, RawCount + 1);
	CHECK(dropped > 0);
	CHECK(rawDelivered + dropped <= RawCount + 1);
	CHECK(handler.GetViolations() == 0);
}

static void TestReceiveQueue() {
	std::printf("ReceiveQueue\n");
	test_handler handler;
	handler.Echo = false;
	server_config config = MakeConfig(true, false);
	// No worker threads: nothing is opened until this thread runs the work.
	config.Workers = {};
	config.ReceiveQueueSize = 8;
	server host(handler, g_Identity, config);
	CHECK(host.Start());
	test_client client(transport_type::UDP, host.UdpAddress());
	client.Extra = [&] { host.RunWork(64, 0); };
	const uint32_t clientId = client.Connect("queue");
	CHECK(clientId != 0);
	if (clientId == 0) return;
	CHECK(client.Pump([&] { return handler.Get(clientId).Calls == "AC"; }));
	// The first heartbeat and its answer.
	client.PumpFor(100);
	client.Extra = nullptr;

	constexpr int SentCount = 20;
	for (int index = 0; index < SentCount; ++index) CHECK(client.Link->Send(data_type::RAW, Bytes("raw " + std::to_string(index)), NowUs()));
	const auto deadline = steady::now() + std::chrono::seconds(3);
	while (host.Stats().DatagramsDropped < SentCount - 8 && steady::now() < deadline) std::this_thread::sleep_for(std::chrono::milliseconds(1));
	CHECK(host.Stats().DatagramsDropped == SentCount - 8);
	CHECK(handler.MessageCount(clientId, data_type::RAW) == 0);

	// The packets queued first are the ones kept, in order.
	client.Extra = [&] { host.RunWork(64, 0); };
	CHECK(client.Pump([&] { return handler.MessageCount(clientId, data_type::RAW) == 8; }));
	client.PumpFor(100);
	const client_record record = handler.Get(clientId);
	CHECK(record.Messages.size() == 8);
	for (size_t index = 0; index < record.Messages.size(); ++index) CHECK(Text(record.Messages[index].second) == "raw " + std::to_string(index));
	CHECK(host.Stats().DatagramsDropped == SentCount - 8 && host.Stats().MessagesDropped == 0);
	client.Extra = nullptr;
	CHECK(handler.GetViolations() == 0);
}

static void TestTcpRules() {
	std::printf("TcpRules\n");
	test_handler handler;
	server_config config = MakeConfig(false, true);
	config.TcpHandshakeTimeoutMs = 300;
	server host(handler, g_Identity, config);
	CHECK(host.Start());

	// A connection that never authenticates is closed.
	{
		test_client idle(transport_type::TCP, host.TcpAddress());
		CHECK(idle.Pump([&] { return idle.IsTcpClosed; }, 2000));
	}

	// A packet of another session on a session's connection: PROTOCOL_ERROR.
	{
		test_client client(transport_type::TCP, host.TcpAddress());
		const uint32_t clientId = client.Connect("tcp");
		CHECK(clientId != 0);
		CHECK(client.Pump([&] { return handler.Get(clientId).Calls == "AC"; }));
		packet_header header;
		header.ClientId = clientId + 1;
		header.PacketNumber = 100;
		const std::vector<uint8_t> datagram = RawDatagram(header, std::vector<uint8_t>(32, 1));
		client.SendRaw(datagram);
		CHECK(client.Pump([&] { return handler.IsDisconnected(clientId); }));
		CHECK(handler.Get(clientId).Reason == close_reason::PROTOCOL_ERROR);
		CHECK(client.Pump([&] { return client.IsTcpClosed; }));
		CHECK(client.Link->PeerCloseReason() == close_reason::PROTOCOL_ERROR);
	}

	// A forged packet of the session itself (right ClientId and Signature, not sealed by its key): PROTOCOL_ERROR.
	{
		test_client client(transport_type::TCP, host.TcpAddress());
		const uint32_t clientId = client.Connect("tcp");
		CHECK(clientId != 0);
		CHECK(client.Pump([&] { return handler.Get(clientId).Calls == "AC"; }));
		packet_header header;
		header.ClientId = clientId;
		header.Signature = client.Link->Signature();
		header.PacketNumber = 1000;
		const std::vector<uint8_t> datagram = RawDatagram(header, std::vector<uint8_t>(32, 1));
		client.SendRaw(datagram);
		CHECK(client.Pump([&] { return handler.IsDisconnected(clientId); }));
		CHECK(handler.Get(clientId).Reason == close_reason::PROTOCOL_ERROR);
		CHECK(client.Pump([&] { return client.IsTcpClosed; }));
	}
	CHECK(handler.GetViolations() == 0);
}

static void TestStop() {
	std::printf("Stop\n");
	test_handler handler;
	server host(handler, g_Identity, MakeConfig(true, true));
	CHECK(host.Start());
	test_client udp(transport_type::UDP, host.UdpAddress());
	test_client tcp(transport_type::TCP, host.TcpAddress());
	test_client waiting(transport_type::UDP, host.UdpAddress());
	const uint32_t udpId = udp.Connect("udp");
	const uint32_t tcpId = tcp.Connect("tcp");
	CHECK(udpId != 0 && tcpId != 0);
	handler.Mode = auth_mode::DEFER;
	waiting.SendHello();
	CHECK(waiting.WaitChallenge());
	waiting.SendAuth("waiting");
	CHECK(waiting.Pump([&] { return handler.ClientCount() == 3; }));
	const uint32_t waitingId = handler.LastAuthenticated;

	std::atomic<bool> isStopped{ false };
	std::thread stopper([&] {
		host.Stop();
		isStopped = true;
	});
	// The TCP client closes when told, so Stop does not wait for the linger time.
	CHECK(PumpAll({ &udp, &tcp, &waiting }, [&] {
		if (tcp.Link->PeerCloseReason() != close_reason::NONE && tcp.Tcp) tcp.Tcp->Close(true);
		return isStopped.load();
	}));
	stopper.join();

	CHECK(udp.Link->PeerCloseReason() == close_reason::SERVER_STOPPING);
	CHECK(tcp.Link->PeerCloseReason() == close_reason::SERVER_STOPPING);
	CHECK(!waiting.Answers(auth_type::REJECT).empty());
	for (const uint32_t clientId : { udpId, tcpId, waitingId }) {
		CHECK(handler.IsDisconnected(clientId));
		CHECK(handler.Get(clientId).Reason == close_reason::SERVER_STOPPING);
	}
	CHECK(!host.Send(udpId, data_type::COMMAND, Bytes("after")));
	CHECK(host.Stats().Sessions == 0);
	CHECK(!host.Start());
	CHECK(handler.GetViolations() == 0);
}

static void TestManual() {
	std::printf("Manual\n");
	test_handler handler;
	server_config config = MakeConfig(true, false);
	config.IoThread = false;
	config.Workers = {};
	server host(handler, g_Identity, config);
	CHECK(host.Start());
	test_client client(transport_type::UDP, host.UdpAddress());
	client.Extra = [&] {
		host.RunIo(0);
		host.RunWork(64, 0);
	};
	const uint32_t clientId = client.Connect("manual");
	CHECK(clientId != 0);
	if (clientId == 0) return;
	for (int index = 0; index < 10; ++index) CHECK(client.Link->SendReliable(Bytes("manual " + std::to_string(index)), NowUs()));
	CHECK(client.Pump([&] { return client.DeliveredCount(data_type::COMMAND) == 10; }));
	for (int index = 0; index < 10; ++index) CHECK(Text(client.Delivered[index].Bytes) == "manual " + std::to_string(index));
	client.Extra = nullptr;
	host.Stop();
	CHECK(handler.Get(clientId).Calls.back() == 'D' && handler.Get(clientId).Reason == close_reason::SERVER_STOPPING);
	CHECK(host.RunIo(0) == 0 && host.RunWork(1, 0) == 0);
}

static void TestManyClients() {
	std::printf("ManyClients\n");
	test_handler handler;
	server_config config = MakeConfig(true, true);
	config.Workers.Threads = 4;
	server host(handler, g_Identity, config);
	CHECK(host.Start());

	std::vector<std::unique_ptr<test_client>> clients;
	std::vector<test_client*> pointers;
	std::vector<uint32_t> ids;
	for (int index = 0; index < 12; ++index) {
		const transport_type transport = index % 3 == 2 ? transport_type::TCP : transport_type::UDP;
		clients.push_back(std::make_unique<test_client>(transport, transport == transport_type::UDP ? host.UdpAddress() : host.TcpAddress()));
		pointers.push_back(clients.back().get());
		ids.push_back(clients.back()->Connect("client " + std::to_string(index)));
		CHECK(ids.back() != 0);
	}
	constexpr int Count = 100;
	for (int round = 0; round < Count; ++round) {
		for (test_client* client : pointers) {
			CHECK(client->Link->SendReliable(Bytes("c" + std::to_string(round)), NowUs()));
			CHECK(client->Link->Send(data_type::RAW, Bytes("r" + std::to_string(round)), NowUs()));
		}
		if (round % 10 == 0) for (test_client* client : pointers) client->RunOnce(0);
	}
	CHECK(PumpAll(pointers, [&] {
		for (test_client* client : pointers) if (client->DeliveredCount(data_type::COMMAND) < Count) return false;
		return true;
	}));

	size_t rawEchoed = 0;
	for (size_t index = 0; index < clients.size(); ++index) {
		int next = 0;
		for (const received_message& received : clients[index]->Delivered) {
			if (received.Info.Type == data_type::COMMAND) CHECK(Text(received.Bytes) == "c" + std::to_string(next++));
		}
		CHECK(next == Count);
		rawEchoed += clients[index]->DeliveredCount(data_type::RAW);
		const client_record record = handler.Get(ids[index]);
		CHECK(record.Credentials == "client " + std::to_string(index));
	}
	std::printf("  RAW echoed %zu of %zu\n", rawEchoed, clients.size() * Count);
	CHECK(host.Stats().Sessions == clients.size());
	host.Stop();
	for (const uint32_t clientId : ids) CHECK(handler.IsDisconnected(clientId));
	CHECK(handler.GetViolations() == 0);
}

static void TestNegotiatedSizes() {
	std::printf("NegotiatedSizes\n");
	test_handler handler;
	server_config config = MakeConfig(true, false);
	config.Session.MaxMessageSize = 4000;
	config.Session.MaxReliableMessageSize = 2000;
	server host(handler, g_Identity, config);
	CHECK(host.Start());

	// Limits that make no sense: the AUTH is dropped.
	test_client invalid(transport_type::UDP, host.UdpAddress());
	invalid.Config.MaxReliableMessageSize = invalid.Config.MaxMessageSize + 1;
	invalid.SendHello();
	CHECK(invalid.WaitChallenge());
	invalid.SendAuth("invalid");
	invalid.PumpFor(300);
	CHECK(handler.LastAuthenticated.load() == 0 && invalid.Answers(auth_type::ACCEPT).empty());

	// The smaller of each: the server's unreliable limit, the client's reliable one.
	test_client client(transport_type::UDP, host.UdpAddress());
	client.Config.MaxReliableMessageSize = 1000;
	const uint32_t clientId = client.Connect("sizes");
	CHECK(clientId != 0);
	if (clientId == 0) return;
	CHECK(client.Config.MaxMessageSize == 4000 && client.Config.MaxReliableMessageSize == 1000);

	const std::vector<uint8_t> command(1000, 'c');
	const std::vector<uint8_t> raw(4000, 'r');
	CHECK(client.Link->SendReliable(command, NowUs()));
	CHECK(client.Link->Send(data_type::RAW, raw, NowUs()));
	CHECK(client.Pump([&] { return client.DeliveredCount(data_type::COMMAND) == 1 && client.DeliveredCount(data_type::RAW) == 1; }));
	CHECK(!client.Link->SendReliable(std::vector<uint8_t>(1001), NowUs()));
	CHECK(!client.Link->Send(data_type::RAW, std::vector<uint8_t>(4001), NowUs()));
	// The server sends no COMMAND the client would refuse.
	CHECK(!host.Send(clientId, data_type::COMMAND, std::vector<uint8_t>(1001)));
	CHECK(host.Send(clientId, data_type::COMMAND, command));
	CHECK(client.Pump([&] { return client.DeliveredCount(data_type::COMMAND) == 2; }));
	CHECK(handler.GetViolations() == 0);
}

// The client leaves while the application decides: the server must not keep the session for it.
static void TestLeaveWhileAuthenticating(transport_type transport) {
	std::printf("LeaveWhileAuthenticating %s\n", transport == transport_type::UDP ? "UDP" : "TCP");
	test_handler handler;
	handler.Mode = auth_mode::DEFER;
	server host(handler, g_Identity, MakeConfig(transport == transport_type::UDP, transport == transport_type::TCP));
	CHECK(host.Start());
	test_client client(transport, transport == transport_type::UDP ? host.UdpAddress() : host.TcpAddress());

	client.SendHello();
	CHECK(client.WaitChallenge());
	client.SendAuth("leaving");
	CHECK(client.Pump([&] { return handler.LastAuthenticated.load() != 0; }));
	const uint32_t clientId = handler.LastAuthenticated;

	if (transport == transport_type::UDP) {
		client.SendRaw(client.AuthDatagram);
		CHECK(client.Pump([&] { return !client.Answers(auth_type::PENDING).empty(); }));
		if (client.Answers(auth_type::PENDING).empty()) return;
		client.OpenLink(client.Answers(auth_type::PENDING).front());
		// Only a DISCONNECT is taken before the ACCEPT.
		CHECK(client.Link->SendReliable(Bytes("early"), NowUs()));
		client.PumpFor(100);
		CHECK(handler.Get(clientId).Calls == "A");
		client.Link->SendDisconnect(close_reason::LEAVING, NowUs());
	}
	else {
		client.Tcp->Close(false);
	}
	CHECK(client.Pump([&] { return handler.IsDisconnected(clientId); }));
	CHECK(handler.Get(clientId).Calls == "AD" && handler.Get(clientId).Reason == close_reason::LEAVING);
	CHECK(handler.MessageCount(clientId, data_type::COMMAND) == 0);
	CHECK(!host.Accept(clientId));
	CHECK(client.Pump([&] { return host.Stats().Sessions == 0; }));
	CHECK(handler.GetViolations() == 0);
}

// The server sends as fast as it may: its rate doubles from the initial one, and the handler hears the newest only.
static void TestRateEvents() {
	std::printf("Rate events\n");
	test_handler handler;
	server host(handler, g_Identity, MakeConfig(true, false));
	CHECK(host.Start());
	test_client client(transport_type::UDP, host.UdpAddress());
	const uint32_t clientId = client.Connect("alice:secret");
	CHECK(clientId != 0);
	if (clientId == 0) return;
	CHECK(client.Pump([&] { return handler.Get(clientId).Calls == "AC"; }));

	const std::vector<uint8_t> payload(1000, 0x5A);
	uint32_t accepted = 0;
	const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
	CHECK(client.Pump([&] {
		for (int index = 0; index < 64; ++index) accepted += host.Send(clientId, data_type::RAW, payload) ? 1 : 0;
		return std::chrono::steady_clock::now() >= end;
	}, 2000));
	// RAW is not resent: what the client's socket buffer had no room for, at the rates reached, the server hears lost.
	client.Pump([&] { return client.DeliveredCount(data_type::RAW) == accepted; }, 1000);
	const client_record record = handler.Get(clientId);
	session_stats stats;
	CHECK(host.SessionStats(clientId, stats));
	const size_t delivered = client.DeliveredCount(data_type::RAW);
	CHECK(delivered == accepted || (stats.Link.PacketsLost != 0 && delivered != 0));
	std::printf("  %u RAW sent, %zu rate events, last %llu B/s, target now %llu B/s, %llu packets acknowledged, %llu lost, %llu expired, %u delivered\n", accepted, record.Rates.size(),
		record.Rates.empty() ? 0ull : (unsigned long long)record.Rates.back(), (unsigned long long)stats.Link.TargetRate, (unsigned long long)stats.Link.PacketsAcked, (unsigned long long)stats.Link.PacketsLost, (unsigned long long)stats.Link.MessagesExpired, (unsigned)delivered);
	std::printf("  client: %llu duplicates dropped, %llu incomplete dropped\n", (unsigned long long)client.Link->Stats().DuplicatesDropped,
		(unsigned long long)client.Link->Stats().IncompleteDropped);
	CHECK(!record.Rates.empty() && record.Rates.back() > session_config{}.InitialSendRate);
	CHECK(stats.Link.TargetRate > session_config{}.InitialSendRate && stats.Link.PacketsAcked > 0);

	client.Link->SendDisconnect(close_reason::LEAVING, NowUs());
	CHECK(client.Pump([&] { return handler.IsDisconnected(clientId); }));
	CHECK(client.Pump([&] { return !host.SessionStats(clientId, stats); }));
	CHECK(handler.GetViolations() == 0);
	host.Stop();
}

int main() {
	server_config invalid;
	CHECK(!invalid.IsValid());
	test_handler unused;
	server notStarted(unused, g_Identity, invalid);
	CHECK(!notStarted.Start());

	TestEcho(transport_type::UDP);
	TestEcho(transport_type::TCP);
	TestDeferredAccept();
	TestReject();
	TestAuthTimeout();
	TestNegotiatedSizes();
	TestLeaveWhileAuthenticating(transport_type::UDP);
	TestLeaveWhileAuthenticating(transport_type::TCP);
	TestCookies();
	TestUnknownSession();
	TestFullAndVersion();
	TestQueuePolicy();
	TestReceiveQueue();
	TestTcpRules();
	TestStop();
	TestManual();
	TestManyClients();
	TestRateEvents();

	std::printf(g_Failures == 0 ? "ALL PASSED\n" : "%d FAILURES\n", g_Failures.load());
	return g_Failures == 0 ? 0 : 1;
}
