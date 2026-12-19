// Tests of net::client against the real net::server over loopback. A relay between them can silence the path, send it to
// another server, or cut the TCP connections.
#include "network_client.h"
#include "network_server.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

using namespace net;
using steady = std::chrono::steady_clock;

static std::atomic<int> g_Failures{ 0 };
#define CHECK(expression) do { if (!(expression)) { ++g_Failures; std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #expression); } } while (0)

static const crypto::identity_key g_Identity = crypto::identity_key::Generate();

static std::vector<uint8_t> Bytes(std::string_view text) { return { text.begin(), text.end() }; }
static std::string Text(std::span<const uint8_t> bytes) { return { bytes.begin(), bytes.end() }; }
static void SleepMs(int milliseconds) { std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds)); }

// ====================================================================================================================
// Server side

enum class auth_mode { ACCEPT, DEFER, REJECT };

struct server_record {
	std::string Credentials;
	close_reason Reason = close_reason::NONE;
	bool IsDisconnected = false;
	std::vector<std::pair<data_type, std::string>> Messages;
};

struct test_server_handler final : server_handler {
	std::mutex Lock;
	std::map<uint32_t, server_record> Clients;
	std::atomic<auth_mode> Mode{ auth_mode::ACCEPT };
	close_reason RejectReason = close_reason::BANNED;
	std::atomic<bool> Echo{ true };
	std::atomic<uint32_t> LastAuthenticated{ 0 };

	void OnAuthenticate(server& owner, uint32_t clientId, const auth_request& request) override {
		{
			std::scoped_lock lock(Lock);
			Clients[clientId].Credentials = Text(request.Credentials);
		}
		LastAuthenticated = clientId;
		switch (Mode.load()) {
			case auth_mode::ACCEPT: CHECK(owner.Accept(clientId)); break;
			case auth_mode::REJECT: CHECK(owner.Reject(clientId, RejectReason)); break;
			case auth_mode::DEFER: break;
		}
	}
	void OnConnected(server&, uint32_t) override {}
	void OnMessage(server& owner, uint32_t clientId, message& received) override {
		const std::string text = Text(received.Data());
		{
			std::scoped_lock lock(Lock);
			Clients[clientId].Messages.emplace_back(received.Info.Type, text);
		}
		if (Echo.load()) owner.Send(clientId, received.Info.Type, received.Data());
	}
	void OnDisconnected(server&, uint32_t clientId, close_reason reason) override {
		std::scoped_lock lock(Lock);
		Clients[clientId].Reason = reason;
		Clients[clientId].IsDisconnected = true;
	}

	server_record Get(uint32_t clientId) {
		std::scoped_lock lock(Lock);
		const auto found = Clients.find(clientId);
		return found == Clients.end() ? server_record{} : found->second;
	}
};

static server_config MakeServerConfig() {
	server_config config;
	config.UdpAddress = endpoint::Ipv4(127, 0, 0, 1, 0);
	config.TcpAddress = endpoint::Ipv4(127, 0, 0, 1, 0);
	config.PoolMemoryLimit = size_t(64) << 20;
	// Short, so losses show quickly.
	config.Session.HeartbeatMs = 100;
	config.Session.IdleTimeoutMs = 600;
	return config;
}

static endpoint AddressOf(const server& host, transport_type transport) {
	return transport == transport_type::UDP ? host.UdpAddress() : host.TcpAddress();
}

// ====================================================================================================================
// Relay: forwards the client's UDP datagrams and TCP connections to Target.

// HELLO or AUTH from the client; 0 for anything else.
static auth_type HandshakeTypeOf(std::span<const uint8_t> datagram) {
	packet_header header;
	if (ReadHeader(datagram, header) != header_status::VALID || header.PacketNumber != 0) return auth_type{};
	const std::span<const uint8_t> payload = UnsealedPayloadOf(datagram, data_type::AUTH);
	return payload.empty() ? auth_type{} : static_cast<auth_type>(payload[0]);
}

struct relay final : io_handler {
	message_pool Pool{ size_t(32) << 20, MaxDatagramSize };
	io_loop Loop{ *this, Pool };
	udp_socket* Front = nullptr;
	udp_socket* Back = nullptr;
	tcp_listener* Listener = nullptr;
	endpoint ClientAddress;
	// Each connection and the other end of its pair.
	std::unordered_map<tcp_connection*, std::shared_ptr<tcp_connection>> Partners;
	std::vector<std::shared_ptr<tcp_connection>> Inbound;

	std::mutex Lock;
	endpoint UdpTarget;
	endpoint TcpTarget;
	std::atomic<bool> IsDropping{ false };
	std::atomic<bool> IsCutRequested{ false };
	std::atomic<bool> IsStopping{ false };
	std::thread Thread;
	// The client's first AUTHs are dropped; with IsRebindingOnAuth the first one also moves the relay to its other back
	// socket, as a NAT rebinding would. Set before the client starts.
	std::atomic<int> AuthsToDrop{ 0 };
	bool IsRebindingOnAuth = false;
	std::atomic<int> Hellos{ 0 };
	udp_socket* Rebound = nullptr;
	udp_socket* Out = nullptr;

	relay(endpoint udpTarget, endpoint tcpTarget) : UdpTarget(udpTarget), TcpTarget(tcpTarget) {
		Front = Loop.OpenUdp(endpoint::Ipv4(127, 0, 0, 1, 0));
		Back = Loop.OpenUdp(endpoint::Ipv4(127, 0, 0, 1, 0));
		Rebound = Loop.OpenUdp(endpoint::Ipv4(127, 0, 0, 1, 0));
		Out = Back;
		Listener = Loop.Listen(endpoint::Ipv4(127, 0, 0, 1, 0));
		CHECK(Front && Back && Rebound && Listener);
		Thread = std::thread([this] {
			while (!IsStopping) {
				Loop.RunOnce(5);
				if (IsCutRequested.exchange(false)) {
					for (const auto& connection : Inbound) connection->Close(false);
				}
			}
		});
	}
	~relay() {
		IsStopping = true;
		Loop.Wake();
		Thread.join();
	}

	endpoint UdpAddress() const { return Front->Local(); }
	endpoint TcpAddress() const { return Listener->Local(); }
	void SetTargets(endpoint udpTarget, endpoint tcpTarget) {
		std::scoped_lock lock(Lock);
		UdpTarget = udpTarget;
		TcpTarget = tcpTarget;
	}
	void Cut() {
		IsCutRequested = true;
		Loop.Wake();
	}

	void OnDatagram(udp_socket& socket, const endpoint& from, message& datagram) override {
		if (IsDropping) return;
		if (&socket == Front) {
			ClientAddress = from;
			const auth_type type = HandshakeTypeOf(datagram.Data());
			if (type == auth_type::HELLO) ++Hellos;
			if (type == auth_type::AUTH && AuthsToDrop > 0) {
				--AuthsToDrop;
				if (IsRebindingOnAuth) Out = Rebound;
				return;
			}
			std::scoped_lock lock(Lock);
			Out->SendTo(UdpTarget, datagram.Data());
		}
		else if (ClientAddress.IsValid()) {
			Front->SendTo(ClientAddress, datagram.Data());
		}
	}
	void OnConnected(const std::shared_ptr<tcp_connection>& connection, tcp_listener* listener) override {
		if (!listener) return;
		endpoint target;
		{
			std::scoped_lock lock(Lock);
			target = TcpTarget;
		}
		std::shared_ptr<tcp_connection> outbound = Loop.Connect(target);
		if (!outbound) {
			connection->Close(false);
			return;
		}
		Partners[connection.get()] = outbound;
		Partners[outbound.get()] = connection;
		Inbound.push_back(connection);
	}
	void OnPacket(tcp_connection& connection, message& packet) override {
		if (IsDropping) return;
		const auto found = Partners.find(&connection);
		if (found != Partners.end()) found->second->Send(packet.Data());
	}
	void OnDisconnected(tcp_connection& connection, disconnect_reason) override {
		const auto found = Partners.find(&connection);
		if (found == Partners.end()) return;
		const std::shared_ptr<tcp_connection> partner = found->second;
		Partners.erase(found);
		partner->Close(false);
		std::erase_if(Inbound, [&](const auto& inbound) { return inbound.get() == &connection; });
	}
};

// ====================================================================================================================
// Client side

struct client_event_record {
	char Type;  // 'C', 'M', 'D'
	uint32_t ClientId = 0;
	close_reason Reason = close_reason::NONE;
	bool IsReconnecting = false;
	data_type MessageType = data_type::UNKNOWN;
	std::string Text;
};

// Called by Poll on the test thread only.
struct test_client_handler final : client_handler {
	std::vector<client_event_record> Events;
	std::function<void(client&, message&)> OnMessageHook;

	void OnConnected(client& owner, uint32_t clientId) override {
		CHECK(owner.ClientId() == clientId || owner.State() != client_state::CONNECTED);
		Events.push_back({ 'C', clientId });
	}
	void OnMessage(client& owner, message& received) override {
		Events.push_back({ 'M', 0, close_reason::NONE, false, received.Info.Type, Text(received.Data()) });
		if (OnMessageHook) OnMessageHook(owner, received);
	}
	void OnDisconnected(client&, close_reason reason, bool isReconnecting) override {
		Events.push_back({ 'D', 0, reason, isReconnecting });
	}

	std::string Calls() const {
		std::string calls;
		for (const client_event_record& event : Events) if (event.Type != 'M') calls += event.Type;
		return calls;
	}
	size_t Count(data_type type) const {
		size_t count = 0;
		for (const client_event_record& event : Events) count += event.Type == 'M' && event.MessageType == type;
		return count;
	}
	const client_event_record* Last(char type) const {
		for (auto event = Events.rbegin(); event != Events.rend(); ++event) if (event->Type == type) return &*event;
		return nullptr;
	}
	bool HasFinal() const {
		const client_event_record* last = Last('D');
		return last && !last->IsReconnecting;
	}
};

static client_config MakeClientConfig(endpoint address, transport_type transport) {
	client_config config;
	config.ServerAddress = address;
	config.ServerIdentity = g_Identity.Public();
	config.Transport = transport;
	config.Session.HandshakeTimeoutMs = 1000;
	config.PoolMemoryLimit = size_t(32) << 20;
	return config;
}

// Polls until isDone, running the I/O too in manual mode.
static bool PollUntil(client& owner, const client_config& config, const std::function<bool()>& isDone, uint32_t timeoutMs = 5000) {
	const auto deadline = steady::now() + std::chrono::milliseconds(timeoutMs);
	while (!isDone()) {
		if (steady::now() > deadline) return false;
		if (!config.IoThread) owner.RunIo(1);
		owner.Poll(UINT32_MAX, config.IoThread ? 5 : 0);
	}
	return true;
}

static const char* Name(transport_type transport) { return transport == transport_type::UDP ? "UDP" : "TCP"; }

// ====================================================================================================================
// Tests

static void TestInvalid() {
	std::printf("Invalid\n");
	test_client_handler handler;
	client_config config = MakeClientConfig(endpoint::Ipv4(127, 0, 0, 1, 9), transport_type::UDP);
	config.ServerIdentity = {};
	{
		client noKey(handler, config);
		CHECK(!noKey.Connect(Bytes("x")));
		CHECK(noKey.State() == client_state::DISCONNECTED);
	}
	config = MakeClientConfig(endpoint::Ipv4(127, 0, 0, 1, 0), transport_type::UDP);
	{
		client noPort(handler, config);
		CHECK(!noPort.Connect(Bytes("x")));
	}
	config = MakeClientConfig(endpoint::Ipv4(127, 0, 0, 1, 9), transport_type::UDP);
	config.LocalAddress = endpoint{};
	config.LocalAddress.Family = ip_family::IPV6;
	{
		client wrongFamily(handler, config);
		CHECK(!wrongFamily.Connect(Bytes("x")));
	}
	config.LocalAddress = endpoint{};
	// UDP would never resend the AUTH, so never get PENDING.
	config.HandshakeResendMs = config.Session.HandshakeTimeoutMs;
	{
		client noResend(handler, config);
		CHECK(!noResend.Connect(Bytes("x")));
	}
	config.HandshakeResendMs = 250;
	{
		client tooLong(handler, config);
		CHECK(!tooLong.Connect(std::vector<uint8_t>(MaxCredentialsSize + 1, 'x')));
		CHECK(tooLong.Connect(std::vector<uint8_t>(MaxCredentialsSize, 'x')));
		CHECK(!tooLong.Connect(Bytes("again")));
		CHECK(tooLong.State() == client_state::CONNECTING);
		CHECK(!tooLong.Send(data_type::RAW, Bytes("not connected")));
		tooLong.Disconnect();
		CHECK(tooLong.State() == client_state::DISCONNECTED);
		CHECK(tooLong.Poll() == 1);
		CHECK(handler.Calls() == "D" && handler.Last('D')->Reason == close_reason::LEAVING && !handler.Last('D')->IsReconnecting);
		tooLong.Disconnect();
		CHECK(tooLong.Poll() == 0);
	}
	CHECK(handler.Calls() == "D");
}

static void TestEcho(transport_type transport, bool hasIoThread) {
	std::printf("Echo %s%s\n", Name(transport), hasIoThread ? "" : " manual");
	test_server_handler serverHandler;
	server host(serverHandler, g_Identity, MakeServerConfig());
	CHECK(host.Start());

	test_client_handler handler;
	client_config config = MakeClientConfig(AddressOf(host, transport), transport);
	config.IoThread = hasIoThread;
	client peer(handler, config);
	CHECK(peer.RunIo(0) == 0 || !hasIoThread);
	CHECK(peer.Connect(Bytes("alice:secret")));
	CHECK(PollUntil(peer, config, [&] { return !handler.Events.empty(); }));
	CHECK(handler.Calls() == "C");
	const uint32_t clientId = handler.Events.empty() ? 0 : handler.Events[0].ClientId;
	CHECK(clientId != 0 && clientId == serverHandler.LastAuthenticated);
	CHECK(peer.ClientId() == clientId && peer.State() == client_state::CONNECTED);
	CHECK(serverHandler.Get(clientId).Credentials == "alice:secret");

	for (int index = 0; index < 20; ++index) CHECK(peer.Send(data_type::RAW, Bytes("raw " + std::to_string(index))));
	for (int index = 0; index < 20; ++index) {
		std::string command = "command " + std::to_string(index);
		if (index % 5 == 0) command.append(5000, char('a' + index % 26));
		CHECK(peer.Send(data_type::COMMAND, Bytes(command)));
	}
	std::string video(20000, 0);
	for (size_t index = 0; index < video.size(); ++index) video[index] = char(index * 7);
	CHECK(peer.Send(data_type::VIDEO, Bytes(video)));
	CHECK(!peer.Send(data_type::CONTROL, Bytes("no")));
	CHECK(!peer.Send(data_type::AUTH, Bytes("no")));

	CHECK(PollUntil(peer, config, [&] { return handler.Count(data_type::COMMAND) == 20 && handler.Count(data_type::VIDEO) == 1; }));
	int nextCommand = 0;
	for (const client_event_record& event : handler.Events) {
		if (event.Type != 'M') continue;
		if (event.MessageType == data_type::COMMAND) {
			std::string expected = "command " + std::to_string(nextCommand);
			if (nextCommand % 5 == 0) expected.append(5000, char('a' + nextCommand % 26));
			CHECK(event.Text == expected);
			++nextCommand;
		}
		else if (event.MessageType == data_type::VIDEO) {
			CHECK(event.Text == video);
		}
	}
	CHECK(nextCommand == 20);
	// Loopback loses nothing in practice.
	CHECK(PollUntil(peer, config, [&] { return handler.Count(data_type::RAW) == 20; }, 1000));
	const client_stats stats = peer.Stats();
	CHECK(stats.Link.MessagesDelivered >= 41 && stats.Link.MessagesSent >= 41 && stats.Reconnects == 0 && stats.MessagesDropped == 0);

	// Heartbeats keep the session past the idle timeout.
	CHECK(!PollUntil(peer, config, [&] { return handler.Calls() != "C"; }, 1500));
	CHECK(peer.Stats().RttUs > 0);
	// Both ends read the same clock, so the peer clock offset is only the noise of the lowest samples.
	const clock_estimate peerClock = peer.Stats().Link.PeerClock;
	std::printf("  peer clock offset %lld us, out %llu us, in %llu us\n", (long long)peerClock.OffsetUs,
		(unsigned long long)peerClock.OutboundDelayUs, (unsigned long long)peerClock.InboundDelayUs);
	CHECK(peerClock.HasOffset && std::llabs(peerClock.OffsetUs) < 2000);

	peer.Disconnect();
	CHECK(peer.State() == client_state::DISCONNECTED && peer.ClientId() == 0);
	CHECK(PollUntil(peer, config, [&] { return handler.HasFinal(); }));
	CHECK(handler.Calls() == "CD" && handler.Last('D')->Reason == close_reason::LEAVING);
	const auto isServerDone = [&] { return serverHandler.Get(clientId).IsDisconnected; };
	CHECK(PollUntil(peer, config, isServerDone, 2000));
	CHECK(serverHandler.Get(clientId).Reason == close_reason::LEAVING);
	CHECK(!peer.Send(data_type::RAW, Bytes("late")));

	// Connects again after the end.
	CHECK(peer.Connect(Bytes("alice:again")));
	CHECK(PollUntil(peer, config, [&] { return handler.Calls() == "CDC"; }));
	CHECK(handler.Last('C')->ClientId != clientId);
	CHECK(serverHandler.Get(handler.Last('C')->ClientId).Credentials == "alice:again");
}

static void TestWrongKey(transport_type transport) {
	std::printf("WrongKey %s\n", Name(transport));
	test_server_handler serverHandler;
	server host(serverHandler, g_Identity, MakeServerConfig());
	CHECK(host.Start());
	test_client_handler handler;
	client_config config = MakeClientConfig(AddressOf(host, transport), transport);
	config.ServerIdentity = crypto::identity_key::Generate().Public();
	config.Session.HandshakeTimeoutMs = 400;
	client peer(handler, config);
	CHECK(peer.Connect(Bytes("alice")));
	CHECK(PollUntil(peer, config, [&] { return handler.HasFinal(); }));
	CHECK(handler.Calls() == "D" && handler.Last('D')->Reason == close_reason::UNREACHABLE);
	CHECK(serverHandler.LastAuthenticated == 0);
	CHECK(peer.State() == client_state::DISCONNECTED);
	CHECK(peer.Stats().IdentityMismatches > 0 && peer.ServerIdentity() == config.ServerIdentity);
}

// Without a key the client takes the first server's, then holds to it: another identity behind the same address is refused.
static void TestTrustFirst(transport_type transport) {
	std::printf("TrustFirst %s\n", Name(transport));
	test_server_handler firstHandler;
	server first(firstHandler, g_Identity, MakeServerConfig());
	CHECK(first.Start());
	test_server_handler secondHandler;
	server second(secondHandler, crypto::identity_key::Generate(), MakeServerConfig());
	CHECK(second.Start());

	relay path(first.UdpAddress(), first.TcpAddress());
	test_client_handler handler;
	client_config config = MakeClientConfig(transport == transport_type::UDP ? path.UdpAddress() : path.TcpAddress(), transport);
	config.ServerIdentity = {};
	config.ReconnectTimeoutMs = 1500;
	{
		client unpinned(handler, config);
		CHECK(!unpinned.Connect(Bytes("x")) && unpinned.ServerIdentity() == crypto::public_key{});
	}

	config.TrustAnyIdentity = true;
	client trusting(handler, config);
	CHECK(trusting.Connect(Bytes("newcomer")));
	CHECK(PollUntil(trusting, config, [&] { return handler.Calls() == "C"; }));
	CHECK(trusting.ServerIdentity() == g_Identity.Public() && trusting.Stats().IdentityMismatches == 0);

	path.SetTargets(second.UdpAddress(), second.TcpAddress());
	if (transport == transport_type::TCP) path.Cut();
	CHECK(PollUntil(trusting, config, [&] { return handler.HasFinal(); }, 6000));
	CHECK(handler.Calls() == "CDD" && trusting.State() == client_state::DISCONNECTED);
	CHECK(trusting.Stats().IdentityMismatches > 0 && trusting.ServerIdentity() == g_Identity.Public());
	CHECK(secondHandler.LastAuthenticated == 0);
}

static void TestNoServer(transport_type transport) {
	std::printf("NoServer %s\n", Name(transport));
	endpoint address;
	{
		// A port just freed: nothing listens there.
		test_server_handler serverHandler;
		server host(serverHandler, g_Identity, MakeServerConfig());
		CHECK(host.Start());
		address = AddressOf(host, transport);
	}
	test_client_handler handler;
	client_config config = MakeClientConfig(address, transport);
	config.Session.HandshakeTimeoutMs = 400;
	client peer(handler, config);
	CHECK(peer.Connect(Bytes("alice")));
	CHECK(PollUntil(peer, config, [&] { return handler.HasFinal(); }));
	CHECK(handler.Calls() == "D" && handler.Last('D')->Reason == close_reason::UNREACHABLE);
}

static void TestReject(transport_type transport) {
	std::printf("Reject %s\n", Name(transport));
	test_server_handler serverHandler;
	serverHandler.Mode = auth_mode::REJECT;
	server host(serverHandler, g_Identity, MakeServerConfig());
	CHECK(host.Start());
	test_client_handler handler;
	const client_config config = MakeClientConfig(AddressOf(host, transport), transport);
	client peer(handler, config);
	CHECK(peer.Connect(Bytes("mallory")));
	CHECK(PollUntil(peer, config, [&] { return handler.HasFinal(); }));
	CHECK(handler.Calls() == "D" && handler.Last('D')->Reason == close_reason::BANNED);
	CHECK(serverHandler.Get(serverHandler.LastAuthenticated).Credentials == "mallory");
}

static void TestFull(transport_type transport) {
	std::printf("Full %s\n", Name(transport));
	test_server_handler serverHandler;
	server_config serverConfig = MakeServerConfig();
	serverConfig.MaxSessions = 1;
	server host(serverHandler, g_Identity, serverConfig);
	CHECK(host.Start());
	const client_config config = MakeClientConfig(AddressOf(host, transport), transport);
	test_client_handler firstHandler;
	client first(firstHandler, config);
	CHECK(first.Connect(Bytes("first")));
	CHECK(PollUntil(first, config, [&] { return firstHandler.Calls() == "C"; }));
	test_client_handler secondHandler;
	client second(secondHandler, config);
	CHECK(second.Connect(Bytes("second")));
	CHECK(PollUntil(second, config, [&] { return secondHandler.HasFinal(); }));
	CHECK(secondHandler.Calls() == "D" && secondHandler.Last('D')->Reason == close_reason::SERVER_FULL);
}

static void TestDeferred(transport_type transport) {
	std::printf("Deferred %s\n", Name(transport));
	test_server_handler serverHandler;
	serverHandler.Mode = auth_mode::DEFER;
	server host(serverHandler, g_Identity, MakeServerConfig());
	CHECK(host.Start());
	test_client_handler handler;
	client_config config = MakeClientConfig(AddressOf(host, transport), transport);
	config.Session.HandshakeTimeoutMs = 300;
	config.Session.AuthTimeoutMs = 5000;
	client peer(handler, config);
	CHECK(peer.Connect(Bytes("slow")));
	CHECK(PollUntil(peer, config, [&] { return serverHandler.LastAuthenticated != 0; }));
	// Longer than HandshakeTimeoutMs: PENDING keeps the client waiting.
	CHECK(!PollUntil(peer, config, [&] { return !handler.Events.empty(); }, 1000));
	CHECK(peer.State() == client_state::CONNECTING);
	CHECK(host.Accept(serverHandler.LastAuthenticated));
	CHECK(PollUntil(peer, config, [&] { return !handler.Events.empty(); }));
	CHECK(handler.Calls() == "C" && handler.Events[0].ClientId == serverHandler.LastAuthenticated);
	CHECK(peer.Send(data_type::COMMAND, Bytes("hello")));
	CHECK(PollUntil(peer, config, [&] { return handler.Count(data_type::COMMAND) == 1; }));

	// Without a decision, the client gives up after AuthTimeoutMs + HandshakeTimeoutMs.
	test_client_handler waitingHandler;
	config.Session.AuthTimeoutMs = 500;
	client waiting(waitingHandler, config);
	serverHandler.LastAuthenticated = 0;
	const auto start = steady::now();
	CHECK(waiting.Connect(Bytes("never")));
	CHECK(PollUntil(waiting, config, [&] { return waitingHandler.HasFinal(); }));
	CHECK(waitingHandler.Calls() == "D" && waitingHandler.Last('D')->Reason == close_reason::AUTH_TIMEOUT);
	CHECK(steady::now() - start >= std::chrono::milliseconds(700));
	CHECK(serverHandler.LastAuthenticated != 0);

	// Disconnect while waiting for the decision: the server learns it at once (its AuthTimeoutMs is 10 s), and cannot
	// accept the client any more. Over UDP, after the AUTH resend that gets PENDING.
	test_client_handler leavingHandler;
	client leaving(leavingHandler, config);
	serverHandler.LastAuthenticated = 0;
	CHECK(leaving.Connect(Bytes("leaving")));
	CHECK(PollUntil(leaving, config, [&] { return serverHandler.LastAuthenticated != 0; }));
	const uint32_t leavingId = serverHandler.LastAuthenticated;
	SleepMs(500);
	CHECK(leaving.State() == client_state::CONNECTING);
	leaving.Disconnect();
	CHECK(PollUntil(leaving, config, [&] { return leavingHandler.HasFinal(); }));
	CHECK(leavingHandler.Calls() == "D" && leavingHandler.Last('D')->Reason == close_reason::LEAVING);
	CHECK(PollUntil(leaving, config, [&] { return serverHandler.Get(leavingId).IsDisconnected; }, 2000));
	CHECK(serverHandler.Get(leavingId).Reason == close_reason::LEAVING);
	CHECK(!host.Accept(leavingId));

	// The same when the client is destroyed.
	serverHandler.LastAuthenticated = 0;
	{
		test_client_handler destroyedHandler;
		client destroyed(destroyedHandler, config);
		CHECK(destroyed.Connect(Bytes("destroyed")));
		CHECK(PollUntil(destroyed, config, [&] { return serverHandler.LastAuthenticated != 0; }));
		SleepMs(500);
	}
	const uint32_t destroyedId = serverHandler.LastAuthenticated;
	const auto deadline = steady::now() + std::chrono::seconds(2);
	while (!serverHandler.Get(destroyedId).IsDisconnected && steady::now() < deadline) SleepMs(5);
	CHECK(serverHandler.Get(destroyedId).IsDisconnected && serverHandler.Get(destroyedId).Reason == close_reason::LEAVING);
	CHECK(!host.Accept(destroyedId));
}

// Each side's limits are the smaller of both: the server's unreliable one, the client's reliable one here.
static void TestSizes(transport_type transport) {
	std::printf("Sizes %s\n", Name(transport));
	test_server_handler serverHandler;
	server_config serverConfig = MakeServerConfig();
	serverConfig.Session.MaxMessageSize = 4000;
	serverConfig.Session.MaxReliableMessageSize = 2000;
	server host(serverHandler, g_Identity, serverConfig);
	CHECK(host.Start());
	test_client_handler handler;
	client_config config = MakeClientConfig(AddressOf(host, transport), transport);
	config.Session.MaxReliableMessageSize = 1000;
	client peer(handler, config);
	CHECK(peer.Connect(Bytes("sizes")));
	CHECK(PollUntil(peer, config, [&] { return handler.Calls() == "C"; }));
	const uint32_t clientId = peer.ClientId();

	CHECK(peer.Send(data_type::COMMAND, std::vector<uint8_t>(1000, 'c')));
	CHECK(peer.Send(data_type::RAW, std::vector<uint8_t>(4000, 'r')));
	CHECK(!peer.Send(data_type::COMMAND, std::vector<uint8_t>(1001, 'c')));
	CHECK(!peer.Send(data_type::RAW, std::vector<uint8_t>(4001, 'r')));
	// Echoed back: the server sends what the client takes.
	CHECK(PollUntil(peer, config, [&] { return handler.Count(data_type::COMMAND) == 1 && handler.Count(data_type::RAW) == 1; }));
	CHECK(!host.Send(clientId, data_type::COMMAND, std::vector<uint8_t>(1001, 'c')));
	CHECK(host.Send(clientId, data_type::COMMAND, std::vector<uint8_t>(1000, 'c')));
	CHECK(PollUntil(peer, config, [&] { return handler.Count(data_type::COMMAND) == 2; }));
	CHECK(peer.State() == client_state::CONNECTED);
}

static void TestServerCloses(transport_type transport) {
	std::printf("ServerCloses %s\n", Name(transport));
	test_server_handler serverHandler;
	std::optional<server> host;
	host.emplace(serverHandler, g_Identity, MakeServerConfig());
	CHECK(host->Start());
	const client_config config = MakeClientConfig(AddressOf(*host, transport), transport);

	test_client_handler kickedHandler;
	client kicked(kickedHandler, config);
	CHECK(kicked.Connect(Bytes("kicked")));
	CHECK(PollUntil(kicked, config, [&] { return kickedHandler.Calls() == "C"; }));
	CHECK(host->Disconnect(kickedHandler.Events[0].ClientId, close_reason::KICKED));
	CHECK(PollUntil(kicked, config, [&] { return kickedHandler.HasFinal(); }));
	CHECK(kickedHandler.Calls() == "CD" && kickedHandler.Last('D')->Reason == close_reason::KICKED);
	CHECK(kicked.State() == client_state::DISCONNECTED);

	test_client_handler stoppedHandler;
	client stopped(stoppedHandler, config);
	CHECK(stopped.Connect(Bytes("stopped")));
	CHECK(PollUntil(stopped, config, [&] { return stoppedHandler.Calls() == "C"; }));
	host->Stop();
	CHECK(PollUntil(stopped, config, [&] { return stoppedHandler.HasFinal(); }));
	CHECK(stoppedHandler.Calls() == "CD" && stoppedHandler.Last('D')->Reason == close_reason::SERVER_STOPPING);
	host.reset();
}

// The server forgets the session: another server answers at the same address.
static void TestSessionLost(transport_type transport) {
	std::printf("SessionLost %s\n", Name(transport));
	test_server_handler firstHandler;
	server first(firstHandler, g_Identity, MakeServerConfig());
	CHECK(first.Start());
	test_server_handler secondHandler;
	server second(secondHandler, g_Identity, MakeServerConfig());
	CHECK(second.Start());

	relay path(first.UdpAddress(), first.TcpAddress());
	test_client_handler handler;
	const client_config config = MakeClientConfig(transport == transport_type::UDP ? path.UdpAddress() : path.TcpAddress(), transport);
	client peer(handler, config);
	CHECK(peer.Connect(Bytes("roamer")));
	CHECK(PollUntil(peer, config, [&] { return handler.Calls() == "C"; }));
	const uint32_t firstId = handler.Events.empty() ? 0 : handler.Events[0].ClientId;

	path.SetTargets(second.UdpAddress(), second.TcpAddress());
	if (transport == transport_type::TCP) path.Cut();
	CHECK(PollUntil(peer, config, [&] { return handler.Calls() == "CDC"; }));
	const client_event_record* lost = handler.Last('D');
	CHECK(lost && lost->IsReconnecting);
	if (lost) CHECK(lost->Reason == (transport == transport_type::UDP ? close_reason::SESSION_LOST : close_reason::CONNECTION_LOST));
	const uint32_t secondId = handler.Last('C')->ClientId;
	CHECK(secondId == secondHandler.LastAuthenticated && peer.ClientId() == secondId);
	CHECK(secondHandler.Get(secondId).Credentials == "roamer");
	CHECK(peer.Stats().Reconnects == 1 && peer.State() == client_state::CONNECTED);

	CHECK(peer.Send(data_type::COMMAND, Bytes("after")));
	CHECK(PollUntil(peer, config, [&] { return handler.Count(data_type::COMMAND) == 1; }));
	CHECK(secondHandler.Get(secondId).Messages.size() == 1);
	// The first server closes its side by itself.
	CHECK(PollUntil(peer, config, [&] { return firstHandler.Get(firstId).IsDisconnected; }, 3000));
}

// The path goes silent, then comes back; then it stays silent until the client gives up.
static void TestSilence(transport_type transport) {
	std::printf("Silence %s\n", Name(transport));
	test_server_handler serverHandler;
	server host(serverHandler, g_Identity, MakeServerConfig());
	CHECK(host.Start());
	relay path(host.UdpAddress(), host.TcpAddress());
	test_client_handler handler;
	client_config config = MakeClientConfig(transport == transport_type::UDP ? path.UdpAddress() : path.TcpAddress(), transport);
	config.Session.HandshakeTimeoutMs = 300;
	config.ReconnectTimeoutMs = 2000;
	client peer(handler, config);
	CHECK(peer.Connect(Bytes("quiet")));
	CHECK(PollUntil(peer, config, [&] { return handler.Calls() == "C"; }));

	path.IsDropping = true;
	CHECK(PollUntil(peer, config, [&] { return handler.Calls() == "CD"; }));
	// Over TCP the server may find the session idle first and close its connection.
	const close_reason silenceReason = handler.Calls() == "CD" ? handler.Last('D')->Reason : close_reason::NONE;
	const bool isExpected = silenceReason == close_reason::IDLE_TIMEOUT
		|| (transport == transport_type::TCP && silenceReason == close_reason::CONNECTION_LOST);
	if (!isExpected) std::printf("  silence reason %d\n", int(silenceReason));
	CHECK(isExpected && handler.Last('D')->IsReconnecting);
	CHECK(peer.State() == client_state::RECONNECTING && peer.ClientId() == 0);
	CHECK(!peer.Send(data_type::RAW, Bytes("lost")));
	SleepMs(400);
	path.IsDropping = false;
	if (transport == transport_type::TCP) path.Cut();
	CHECK(PollUntil(peer, config, [&] { return handler.Calls() == "CDC"; }));
	CHECK(peer.Stats().Reconnects == 1);

	path.IsDropping = true;
	const auto start = steady::now();
	CHECK(PollUntil(peer, config, [&] { return handler.HasFinal(); }, 6000));
	CHECK(handler.Calls() == "CDCDD");
	CHECK(handler.Last('D')->Reason == close_reason::UNREACHABLE);
	// Idle timeout, then the attempts for up to ReconnectTimeoutMs.
	const auto elapsed = steady::now() - start;
	CHECK(elapsed >= std::chrono::milliseconds(1500) && elapsed < std::chrono::milliseconds(4500));
	CHECK(peer.State() == client_state::DISCONNECTED);
}

// The AUTH is lost until its cookie expired, or the client's address changed after the CHALLENGE: the server drops every
// copy, so the client asks for a new CHALLENGE within the same attempt.
static void TestCookieRefresh(bool isRebinding) {
	std::printf("CookieRefresh %s\n", isRebinding ? "rebinding" : "expiry");
	test_server_handler serverHandler;
	server_config serverConfig = MakeServerConfig();
	serverConfig.CookieLifetimeMs = 300;
	server host(serverHandler, g_Identity, serverConfig);
	CHECK(host.Start());
	relay path(host.UdpAddress(), host.TcpAddress());
	path.IsRebindingOnAuth = isRebinding;
	// AUTHs leave at 0 and 250 ms after the CHALLENGE, then 750 and 1750: the third dropped one is from the second cookie.
	path.AuthsToDrop = isRebinding ? 1 : 3;
	test_client_handler handler;
	client_config config = MakeClientConfig(path.UdpAddress(), transport_type::UDP);
	config.Session.HandshakeTimeoutMs = 2000;
	client peer(handler, config);
	const auto start = steady::now();
	CHECK(peer.Connect(Bytes("patient")));
	CHECK(PollUntil(peer, config, [&] { return !handler.Events.empty(); }, 4000));
	const auto elapsed = steady::now() - start;
	CHECK(handler.Calls() == "C");
	CHECK(path.AuthsToDrop == 0 && path.Hellos >= 2);
	CHECK(elapsed < std::chrono::milliseconds(1500));
	// The dropped AUTHs made no session: the server authenticated the client once.
	CHECK(peer.ClientId() != 0 && peer.ClientId() == serverHandler.LastAuthenticated);
	{
		std::scoped_lock lock(serverHandler.Lock);
		CHECK(serverHandler.Clients.size() == 1);
	}
	CHECK(serverHandler.Get(peer.ClientId()).Credentials == "patient");
	CHECK(peer.Send(data_type::COMMAND, Bytes("after")));
	CHECK(PollUntil(peer, config, [&] { return handler.Count(data_type::COMMAND) == 1; }));
}

static void TestNoReconnect() {
	std::printf("NoReconnect\n");
	test_server_handler serverHandler;
	server host(serverHandler, g_Identity, MakeServerConfig());
	CHECK(host.Start());
	relay path(host.UdpAddress(), host.TcpAddress());
	test_client_handler handler;
	client_config config = MakeClientConfig(path.UdpAddress(), transport_type::UDP);
	config.ReconnectTimeoutMs = 0;
	client peer(handler, config);
	CHECK(peer.Connect(Bytes("once")));
	CHECK(PollUntil(peer, config, [&] { return handler.Calls() == "C"; }));
	path.IsDropping = true;
	CHECK(PollUntil(peer, config, [&] { return handler.HasFinal(); }));
	CHECK(handler.Calls() == "CD" && handler.Last('D')->Reason == close_reason::IDLE_TIMEOUT);
}

static void TestQueuePolicy() {
	std::printf("QueuePolicy\n");
	test_server_handler serverHandler;
	serverHandler.Echo = false;
	server host(serverHandler, g_Identity, MakeServerConfig());
	CHECK(host.Start());
	test_client_handler handler;
	client_config config = MakeClientConfig(host.UdpAddress(), transport_type::UDP);
	config.Session.QueueSize = 8;
	client peer(handler, config);
	CHECK(peer.Connect(Bytes("behind")));
	CHECK(PollUntil(peer, config, [&] { return handler.Calls() == "C"; }));
	const uint32_t clientId = handler.Events[0].ClientId;

	// The application does not poll while these arrive.
	for (int index = 0; index < 50; ++index) {
		CHECK(host.Send(clientId, data_type::RAW, Bytes("raw " + std::to_string(index))));
		if (index % 5 == 0) CHECK(host.Send(clientId, data_type::COMMAND, Bytes("command " + std::to_string(index / 5))));
	}
	const auto deadline = steady::now() + std::chrono::seconds(5);
	while (peer.Stats().Link.MessagesDelivered < 60 && steady::now() < deadline) SleepMs(5);
	CHECK(peer.Stats().Link.MessagesDelivered == 60);
	CHECK(peer.Stats().MessagesDropped > 0);
	CHECK(peer.Poll(3) == 3);
	peer.Poll();
	CHECK(handler.Count(data_type::COMMAND) == 10);
	CHECK(handler.Count(data_type::RAW) + peer.Stats().MessagesDropped == 50);
	int next = 0;
	for (const client_event_record& event : handler.Events) {
		if (event.Type == 'M' && event.MessageType == data_type::COMMAND) CHECK(event.Text == "command " + std::to_string(next++));
	}
}

// The handler calls Send and Disconnect, and other threads send while Poll runs.
static void TestThreads(transport_type transport) {
	std::printf("Threads %s\n", Name(transport));
	test_server_handler serverHandler;
	server host(serverHandler, g_Identity, MakeServerConfig());
	CHECK(host.Start());
	test_client_handler handler;
	const client_config config = MakeClientConfig(AddressOf(host, transport), transport);
	client peer(handler, config);
	int replies = 0;
	handler.OnMessageHook = [&](client& owner, message& received) {
		if (received.Info.Type != data_type::COMMAND || Text(received.Data()).rfind("ping", 0) != 0) return;
		if (++replies < 50) CHECK(owner.Send(data_type::COMMAND, Bytes("ping " + std::to_string(replies))));
		else owner.Disconnect();
	};
	CHECK(peer.Connect(Bytes("threads")));
	CHECK(PollUntil(peer, config, [&] { return handler.Calls() == "C"; }));

	std::atomic<bool> isSending{ true };
	std::vector<std::thread> senders;
	for (int thread = 0; thread < 3; ++thread) {
		senders.emplace_back([&, thread] {
			for (int index = 0; isSending; ++index) {
				peer.Send(data_type::RAW, Bytes("t" + std::to_string(thread) + " " + std::to_string(index)));
				(void)peer.Stats();
				(void)peer.State();
				SleepMs(1);
			}
		});
	}
	CHECK(peer.Send(data_type::COMMAND, Bytes("ping 0")));
	CHECK(PollUntil(peer, config, [&] { return handler.HasFinal(); }));
	isSending = false;
	for (std::thread& sender : senders) sender.join();
	CHECK(replies == 50);
	CHECK(handler.Last('D')->Reason == close_reason::LEAVING);
}

static void TestDestructor(transport_type transport) {
	std::printf("Destructor %s\n", Name(transport));
	test_server_handler serverHandler;
	server host(serverHandler, g_Identity, MakeServerConfig());
	CHECK(host.Start());
	uint32_t clientId = 0;
	{
		test_client_handler handler;
		const client_config config = MakeClientConfig(AddressOf(host, transport), transport);
		client peer(handler, config);
		CHECK(peer.Connect(Bytes("short")));
		CHECK(PollUntil(peer, config, [&] { return handler.Calls() == "C"; }));
		clientId = peer.ClientId();
		CHECK(peer.Send(data_type::COMMAND, Bytes("last words")));
	}
	const auto deadline = steady::now() + std::chrono::seconds(3);
	while (!serverHandler.Get(clientId).IsDisconnected && steady::now() < deadline) SleepMs(5);
	const server_record record = serverHandler.Get(clientId);
	CHECK(record.IsDisconnected && record.Reason == close_reason::LEAVING);
	if (transport == transport_type::TCP) CHECK(record.Messages.size() == 1);

	// Destroyed during the handshake, and never connected.
	{
		test_client_handler handler;
		client peer(handler, MakeClientConfig(AddressOf(host, transport), transport));
		CHECK(peer.Connect(Bytes("gone")));
	}
	{
		test_client_handler handler;
		client peer(handler, MakeClientConfig(AddressOf(host, transport), transport));
	}
}

int main() {
	TestInvalid();
	for (const transport_type transport : { transport_type::UDP, transport_type::TCP }) {
		TestEcho(transport, true);
		TestEcho(transport, false);
		TestWrongKey(transport);
		TestTrustFirst(transport);
		TestNoServer(transport);
		TestReject(transport);
		TestFull(transport);
		TestDeferred(transport);
		TestSizes(transport);
		TestServerCloses(transport);
		TestSessionLost(transport);
		TestSilence(transport);
		TestThreads(transport);
		TestDestructor(transport);
	}
	TestCookieRefresh(false);
	TestCookieRefresh(true);
	TestNoReconnect();
	TestQueuePolicy();

	std::printf(g_Failures == 0 ? "ALL PASSED\n" : "%d FAILURES\n", g_Failures.load());
	return g_Failures == 0 ? 0 : 1;
}
