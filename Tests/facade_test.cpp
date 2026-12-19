// Resolve on both platforms; the Network facade on Windows.
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include "NetWork.h"
#endif
#include "network_client.h"
#include "network_server.h"
#include "network_socket.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace net;

static std::atomic<int> g_Failures{ 0 };
#define CHECK(expression) do { if (!(expression)) { ++g_Failures; std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #expression); } } while (0)

static void TestResolve() {
	int error = -1;
	endpoint found = Resolve("127.0.0.1", 4000, ip_family::IPV4, error);
	CHECK(error == 0 && found.ToString() == "127.0.0.1:4000");
	found = Resolve("127.0.0.1", 4000, ip_family::NONE, error);
	CHECK(found.Family == ip_family::IPV4 && found.Port == 4000);
	found = Resolve("127.0.0.1", 4000, ip_family::IPV6, error);
	CHECK(!found.IsValid() && found.Port == 0);

	found = Resolve("::1", 4001, ip_family::NONE, error);
	CHECK(error == 0 && found.Family == ip_family::IPV6 && found.Port == 4001 && found.Address[15] == 1);
	found = Resolve("::1", 4001, ip_family::IPV6, error);
	CHECK(found.Family == ip_family::IPV6);
	found = Resolve("::1", 4001, ip_family::IPV4, error);
	CHECK(!found.IsValid());

	found = Resolve("localhost", 4002, ip_family::IPV4, error);
	CHECK(error == 0 && found.ToString() == "127.0.0.1:4002");
	found = Resolve("localhost", 4002, ip_family::NONE, error);
	CHECK(found.IsValid() && found.Port == 4002);

	found = Resolve("no-such-host.invalid", 4003, ip_family::NONE, error);
	CHECK(!found.IsValid() && error != 0);
	found = Resolve("", 4003, ip_family::NONE, error);
	CHECK(!found.IsValid() && error != 0);
}

#ifdef _WIN32

static std::vector<uint8_t> Bytes(std::string_view text) { return { text.begin(), text.end() }; }
static std::string Text(std::span<const uint8_t> bytes) { return { bytes.begin(), bytes.end() }; }

struct echo_server final : server_handler {
	std::mutex Lock;
	std::vector<close_reason> Closed;
	std::atomic<int> Connected{ 0 };

	void OnAuthenticate(server& owner, uint32_t clientId, const auth_request& request) override {
		CHECK(Text(request.Credentials) == "secret");
		CHECK(owner.Accept(clientId));
	}
	void OnConnected(server&, uint32_t) override { ++Connected; }
	void OnMessage(server& owner, uint32_t clientId, message& received) override {
		owner.Send(clientId, received.Info.Type, received.Data());
	}
	void OnDisconnected(server&, uint32_t, close_reason reason) override {
		std::scoped_lock lock(Lock);
		Closed.push_back(reason);
	}
	size_t ClosedCount() {
		std::scoped_lock lock(Lock);
		return Closed.size();
	}
	close_reason LastClosed() {
		std::scoped_lock lock(Lock);
		return Closed.empty() ? close_reason::NONE : Closed.back();
	}
};

struct echo_client final : client_handler {
	uint32_t ClientId = 0;
	std::string Echoed;
	close_reason Reason = close_reason::NONE;
	int Disconnects = 0;

	void OnConnected(client&, uint32_t clientId) override { ClientId = clientId; }
	void OnMessage(client&, message& received) override { Echoed = Text(received.Data()); }
	void OnDisconnected(client&, close_reason reason, bool) override {
		Reason = reason;
		++Disconnects;
	}
};

template <class Condition>
static bool PollUntil(Network& network, Condition condition, int timeoutMs = 3000) {
	const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
	while (!condition()) {
		if (std::chrono::steady_clock::now() > end) return false;
		network.Client()->Poll(UINT32_MAX, 5);
	}
	return true;
}

template <class Condition>
static bool WaitUntil(Condition condition, int timeoutMs = 3000) {
	const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
	while (!condition()) {
		if (std::chrono::steady_clock::now() > end) return false;
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
	}
	return true;
}

static bool HasLine(const nv::memory_log_sink& sink, std::string_view text) {
	bool found = false;
	sink.ForEach([&](const nv::memory_log_sink::stored_entry& entry) {
		found |= std::string_view(entry.Text).find(text) != std::string_view::npos;
	});
	return found;
}

static void Exchange(Network& network, echo_client& handler, echo_server& serverHandler, int connectedBefore) {
	CHECK(PollUntil(network, [&] { return handler.ClientId != 0 || handler.Disconnects != 0; }));
	CHECK(handler.ClientId != 0 && network.Client()->State() == client_state::CONNECTED);
	CHECK(WaitUntil([&] { return serverHandler.Connected.load() == connectedBefore + 1; }));
	CHECK(network.Client()->Send(data_type::COMMAND, Bytes("hello")));
	CHECK(PollUntil(network, [&] { return handler.Echoed == "hello"; }));
}

static void TestFacade() {
	const crypto::identity_key identity = crypto::identity_key::Generate();
	const std::vector<uint8_t> credentials = Bytes("secret");
	nv::memory_log_sink sink(256);
	echo_server serverHandler;

	{
		Network network;
		network.SetLogSink(&sink);
		CHECK(network.Server() == nullptr && network.Client() == nullptr);

		// Both transports on "::", which takes IPv4 clients too.
		CHECK(network.CreateServer(serverHandler, identity, IPModelEnum::TCPUDP, IPVersionEnum::IPv4v6, 0));
		CHECK(network.Server() != nullptr);
		const endpoint udp = network.Server()->UdpAddress();
		const endpoint tcp = network.Server()->TcpAddress();
		CHECK(udp.Family == ip_family::IPV6 && udp.Port != 0);
		CHECK(tcp.Family == ip_family::IPV6 && tcp.Port != 0);
		CHECK(!network.CreateServer(serverHandler, identity, IPModelEnum::UDP, IPVersionEnum::IPv4, 0));
		const crypto::public_key serverKey = network.Server()->IdentityKey();

		echo_client clientHandler;
		CHECK(!network.JoinServer(clientHandler, serverKey, IPModelEnum::TCPUDP, IPVersionEnum::IPv4, "127.0.0.1", udp.Port, credentials));
		CHECK(network.Client() == nullptr);
		CHECK(!network.JoinServer(clientHandler, serverKey, IPModelEnum::UDP, IPVersionEnum::IPv4v6, "no-such-host.invalid", udp.Port, credentials));
		CHECK(network.Client() == nullptr && HasLine(sink, "can't find no-such-host.invalid"));
		CHECK(!network.JoinServer(clientHandler, serverKey, IPModelEnum::UDP, IPVersionEnum::IPv4, "::1", udp.Port, credentials));

		// UDP over IPv4, to the dual-stack socket.
		CHECK(network.JoinServer(clientHandler, serverKey, IPModelEnum::UDP, IPVersionEnum::IPv4, "127.0.0.1", udp.Port, credentials));
		Exchange(network, clientHandler, serverHandler, 0);
		CHECK(!network.JoinServer(clientHandler, serverKey, IPModelEnum::TCP, IPVersionEnum::IPv4, "127.0.0.1", tcp.Port, credentials));
		network.LeaveServer();
		CHECK(network.Client() == nullptr);
		CHECK(WaitUntil([&] { return serverHandler.ClosedCount() == 1; }));
		CHECK(serverHandler.LastClosed() == close_reason::LEAVING);
		CHECK(clientHandler.Disconnects == 0);

		// TCP over IPv6, through a name.
		echo_client tcpHandler;
		CHECK(network.JoinServer(tcpHandler, serverKey, IPModelEnum::TCP, IPVersionEnum::IPv6, "::1", tcp.Port, credentials));
		Exchange(network, tcpHandler, serverHandler, 1);

		// Disconnect keeps the client: JoinServer needs LeaveServer first.
		network.Client()->Disconnect();
		CHECK(PollUntil(network, [&] { return tcpHandler.Disconnects == 1; }));
		CHECK(tcpHandler.Reason == close_reason::LEAVING);
		CHECK(!network.JoinServer(tcpHandler, serverKey, IPModelEnum::TCP, IPVersionEnum::IPv6, "::1", tcp.Port, credentials));
		network.LeaveServer();
		CHECK(WaitUntil([&] { return serverHandler.ClosedCount() == 2; }));

		// A wrong key: the handshake fails through Poll, not JoinServer.
		echo_client wrongKey;
		const crypto::public_key otherKey = crypto::identity_key::Generate().Public();
		client_config quick;
		quick.Session.HandshakeTimeoutMs = 400;
		quick.HandshakeResendMs = 100;
		quick.ReconnectTimeoutMs = 0;
		CHECK(network.JoinServer(wrongKey, otherKey, IPModelEnum::UDP, IPVersionEnum::IPv4v6, "localhost", udp.Port, credentials, quick));
		CHECK(PollUntil(network, [&] { return wrongKey.Disconnects == 1; }));
		CHECK(wrongKey.ClientId == 0);
		network.LeaveServer();

		// Left joined: the destructor leaves before stopping the server.
		echo_client last;
		CHECK(network.JoinServer(last, serverKey, IPModelEnum::UDP, IPVersionEnum::IPv4v6, "localhost", udp.Port, credentials));
		Exchange(network, last, serverHandler, 2);
	}
	CHECK(serverHandler.ClosedCount() == 3);
	CHECK(serverHandler.LastClosed() == close_reason::LEAVING);

	CHECK(HasLine(sink, "Server: listening on UDP [::]:"));
	CHECK(HasLine(sink, "Server: listening on TCP [::]:"));
	CHECK(HasLine(sink, "Server: already created"));
	CHECK(HasLine(sink, "Client: choose TCP or UDP"));
	CHECK(HasLine(sink, "Client: joining 127.0.0.1:"));
	CHECK(HasLine(sink, "Client: joining [::1]:"));
	CHECK(HasLine(sink, "Client: connected as"));
	CHECK(HasLine(sink, "disconnected (LEAVING)"));
	CHECK(HasLine(sink, "Client: already joined, leave first"));
	CHECK(HasLine(sink, "Client: left"));
	CHECK(HasLine(sink, "Server: stopped"));

	// IPv4 only, UDP only; a port in use fails and is logged.
	{
		Network first;
		first.SetLogSink(&sink);
		CHECK(first.CreateServer(serverHandler, identity, IPModelEnum::UDP, IPVersionEnum::IPv4, 0));
		CHECK(first.Server()->UdpAddress().Family == ip_family::IPV4 && !first.Server()->TcpAddress().IsValid());
		const uint16_t port = first.Server()->UdpAddress().Port;
		Network second;
		second.SetLogSink(&sink);
		CHECK(!second.CreateServer(serverHandler, identity, IPModelEnum::UDP, IPVersionEnum::IPv4, port));
		CHECK(second.Server() == nullptr && HasLine(sink, "Server: can't start on port"));
		CHECK(second.Log().IssueCount() > 0);
	}

	if (g_Failures.load() != 0) {
		sink.ForEach([](const nv::memory_log_sink::stored_entry& entry) {
			std::printf("  log: %.*s\n", int(std::string_view(entry.Text).size()), std::string_view(entry.Text).data());
		});
	}
}

#endif

int main() {
	TestResolve();
#ifdef _WIN32
	TestFacade();
#endif
	if (g_Failures.load() == 0) std::printf("ALL PASSED\n");
	return g_Failures.load() == 0 ? 0 : 1;
}
