// End to end over loopback: real servers and clients, UDP and TCP, many sessions at once, messages from one byte to the
// largest COMMAND, every byte checked. UDP also crosses a proxy that loses, duplicates and reorders datagrams and changes
// the clients' addresses mid-stream, as a NAT rebinding does.
#include "network_client.h"
#include "network_server.h"
#include "network_session.h"
#include "network_socket.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <random>
#include <string>
#include <thread>
#include <vector>

using namespace net;
using steady = std::chrono::steady_clock;

static std::atomic<int> g_Failures{ 0 };
#define CHECK(expression) do { if (!(expression)) { ++g_Failures; std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #expression); } } while (0)

static const crypto::identity_key g_Identity = crypto::identity_key::Generate();

// ====================================================================================================================
// Payloads: a header, then bytes drawn from the header, so either side can check a message alone.

struct payload_header {
	uint32_t Index;     // the client's
	uint32_t Sequence;  // per client and type
	uint32_t Size;      // the whole message
	uint32_t Type;
};
static_assert(sizeof(payload_header) == 16);

static uint64_t Mix(uint64_t& state) {
	uint64_t value = (state += 0x9E3779B97F4A7C15ull);
	value = (value ^ (value >> 30)) * 0xBF58476D1CE4E5B9ull;
	value = (value ^ (value >> 27)) * 0x94D049BB133111EBull;
	return value ^ (value >> 31);
}

static void FillBody(std::span<uint8_t> body, const payload_header& header) {
	uint64_t state = (uint64_t(header.Index) << 40) ^ (uint64_t(header.Sequence) << 8) ^ header.Type ^ header.Size;
	for (size_t offset = 0; offset < body.size(); offset += 8) {
		const uint64_t value = Mix(state);
		std::memcpy(body.data() + offset, &value, (std::min)(size_t(8), body.size() - offset));
	}
}

static std::vector<uint8_t> MakePayload(uint32_t index, uint32_t sequence, data_type type, uint32_t size) {
	std::vector<uint8_t> data((std::max)(size, uint32_t(sizeof(payload_header))));
	const payload_header header{ index, sequence, uint32_t(data.size()), uint32_t(type) };
	std::memcpy(data.data(), &header, sizeof(header));
	FillBody(std::span(data).subspan(sizeof(header)), header);
	return data;
}

// The header when the message is whole and of this type, otherwise Size 0.
static payload_header ReadPayload(std::span<const uint8_t> data, data_type type) {
	payload_header header{};
	if (data.size() < sizeof(header)) return {};
	std::memcpy(&header, data.data(), sizeof(header));
	if (header.Size != data.size() || header.Type != uint32_t(type)) return {};
	std::vector<uint8_t> expected(data.size() - sizeof(header));
	FillBody(expected, header);
	if (!std::equal(expected.begin(), expected.end(), data.begin() + sizeof(header))) return {};
	return header;
}

// Mostly small, sometimes large, up to maxSize.
static uint32_t DrawSize(std::mt19937& random, uint32_t maxSize) {
	const uint32_t draw = random() % 100;
	if (draw < 70) return 16 + random() % 240;
	if (draw < 95) return 256 + random() % 3840;
	return 4096 + random() % (maxSize - 4096 + 1);
}

static constexpr data_type UnreliableTypes[] = { data_type::RAW, data_type::AUDIO, data_type::VIDEO };
static constexpr uint32_t MaxUnreliableSize = 16 << 10;

// ====================================================================================================================
// Server: echoes everything, checking each message and the order of COMMANDs.

struct server_record {
	uint32_t CommandsReceived = 0;
	uint32_t CommandsOutOfOrder = 0;
	uint32_t Corrupt = 0;
	uint32_t UnreliableReceived = 0;
	uint32_t UnreliableDuplicates = 0;
	std::array<std::vector<bool>, 3> UnreliableSeen;
	bool IsDisconnected = false;
	close_reason Reason = close_reason::NONE;
};

static size_t UnreliableSlot(data_type type) { return type == data_type::RAW ? 0 : type == data_type::AUDIO ? 1 : 2; }

struct echo_server final : server_handler {
	std::mutex Lock;
	std::map<uint32_t, uint32_t> IndexOf;
	std::map<uint32_t, server_record> Records;
	std::atomic<uint32_t> EchoRefused{ 0 };
	std::atomic<uint32_t> Disconnected{ 0 };

	void OnAuthenticate(server& owner, uint32_t clientId, const auth_request& request) override {
		const std::string credentials(request.Credentials.begin(), request.Credentials.end());
		{
			std::scoped_lock lock(Lock);
			IndexOf[clientId] = uint32_t(std::stoul(credentials.substr(4)));
		}
		CHECK(owner.Accept(clientId));
	}
	void OnConnected(server&, uint32_t) override {}
	void OnMessage(server& owner, uint32_t clientId, message& received) override {
		const data_type type = received.Info.Type;
		const payload_header header = ReadPayload(received.Data(), type);
		{
			std::scoped_lock lock(Lock);
			server_record& record = Records[IndexOf[clientId]];
			if (header.Size == 0 || header.Index != IndexOf[clientId]) {
				++record.Corrupt;
				return;
			}
			if (type == data_type::COMMAND) {
				record.CommandsOutOfOrder += header.Sequence != record.CommandsReceived;
				++record.CommandsReceived;
			}
			else {
				std::vector<bool>& seen = record.UnreliableSeen[UnreliableSlot(type)];
				if (seen.size() <= header.Sequence) seen.resize(header.Sequence + 1);
				record.UnreliableDuplicates += seen[header.Sequence];
				seen[header.Sequence] = true;
				++record.UnreliableReceived;
			}
		}
		if (!owner.Send(clientId, type, received.Data()) && type == data_type::COMMAND) ++EchoRefused;
	}
	void OnDisconnected(server&, uint32_t clientId, close_reason reason) override {
		std::scoped_lock lock(Lock);
		server_record& record = Records[IndexOf[clientId]];
		record.IsDisconnected = true;
		record.Reason = reason;
		++Disconnected;
	}

	server_record Get(uint32_t index) {
		std::scoped_lock lock(Lock);
		return Records[index];
	}
};

static server_config MakeServerConfig() {
	server_config config;
	config.UdpAddress = endpoint::Ipv4(127, 0, 0, 1, 0);
	config.TcpAddress = endpoint::Ipv4(127, 0, 0, 1, 0);
	config.Workers.Threads = 4;
	return config;
}

// ====================================================================================================================
// UDP proxy: a NAT in front of the server, one outer socket per client, delaying, losing and duplicating datagrams.

struct impairment {
	double Loss = 0;
	double Duplicate = 0;
	uint32_t MinDelayUs = 0;
	uint32_t MaxDelayUs = 0;  // a delay drawn per datagram reorders them
};

struct udp_proxy final : io_handler {
	struct binding {
		udp_socket* Outer = nullptr;
		uint64_t FromServer = 0;  // datagrams the server sent to the current Outer
	};
	struct delayed {
		uint64_t DueUs;
		uint64_t Order;
		udp_socket* Via;
		endpoint To;
		std::vector<uint8_t> Data;
		bool operator>(const delayed& other) const { return DueUs != other.DueUs ? DueUs > other.DueUs : Order > other.Order; }
	};

	message_pool Pool{ size_t(32) << 20, MaxDatagramSize };
	io_loop Loop{ *this, Pool };
	udp_socket* Front = nullptr;
	endpoint Server;
	impairment ToServer;
	impairment ToClient;

	// Loop thread only.
	std::map<std::array<uint8_t, endpoint::PackedSize>, binding> Bindings;
	std::map<udp_socket*, endpoint> ClientOf;
	std::priority_queue<delayed, std::vector<delayed>, std::greater<>> Queue;
	std::mt19937_64 Random{ 12345 };
	uint64_t Order = 0;
	uint64_t Dropped = 0;
	uint64_t Duplicated = 0;
	uint64_t Forwarded = 0;
	uint64_t ToOldAddress = 0;
	// Bindings the server has sent to since the last rebinding.
	std::atomic<uint32_t> Followed{ 0 };

	std::atomic<uint32_t> RebindsRequested{ 0 };
	std::atomic<uint32_t> Rebinds{ 0 };
	std::atomic<bool> IsStopping{ false };
	std::thread Thread;

	udp_proxy(endpoint server, impairment toServer, impairment toClient) : Server(server), ToServer(toServer), ToClient(toClient) {
		Front = Loop.OpenUdp(endpoint::Ipv4(127, 0, 0, 1, 0));
		CHECK(Front != nullptr);
		Thread = std::thread([this] { Run(); });
	}
	~udp_proxy() { Stop(); }

	void Stop() {
		if (!Thread.joinable()) return;
		IsStopping = true;
		Loop.Wake();
		Thread.join();
	}
	endpoint Address() const { return Front->Local(); }
	// Every client gets a new outer address; what the server sends to the old ones is lost.
	void Rebind() {
		++RebindsRequested;
		Loop.Wake();
	}

	void Run() {
		while (!IsStopping) {
			const uint64_t nowUs = NowUs();
			const bool isDueSoon = !Queue.empty() && Queue.top().DueUs <= nowUs + 1000;
			Loop.RunOnce(isDueSoon ? 0 : 1);
			while (Rebinds < RebindsRequested.load()) {
				Followed = 0;
				++Rebinds;
				for (auto& [key, entry] : Bindings) {
					const endpoint client = ClientOf[entry.Outer];
					ClientOf.erase(entry.Outer);
					entry.Outer = Loop.OpenUdp(endpoint::Ipv4(127, 0, 0, 1, 0));
					CHECK(entry.Outer != nullptr);
					entry.FromServer = 0;
					ClientOf[entry.Outer] = client;
				}
			}
			const uint64_t afterUs = NowUs();
			while (!Queue.empty() && Queue.top().DueUs <= afterUs) {
				const delayed& next = Queue.top();
				next.Via->SendTo(next.To, next.Data);
				Queue.pop();
			}
		}
	}

	void Forward(udp_socket* via, const endpoint& to, std::span<const uint8_t> data, const impairment& path) {
		std::uniform_real_distribution<double> unit(0, 1);
		if (unit(Random) < path.Loss) {
			++Dropped;
			return;
		}
		const int copies = unit(Random) < path.Duplicate ? 2 : 1;
		Duplicated += copies - 1;
		for (int copy = 0; copy < copies; ++copy) {
			const uint64_t delayUs = path.MinDelayUs + (path.MaxDelayUs > path.MinDelayUs ? Random() % (path.MaxDelayUs - path.MinDelayUs) : 0);
			Queue.push({ NowUs() + delayUs, Order++, via, to, { data.begin(), data.end() } });
		}
		++Forwarded;
	}

	void OnDatagram(udp_socket& socket, const endpoint& from, message& datagram) override {
		if (&socket == Front) {
			binding& entry = Bindings[from.Pack()];
			if (!entry.Outer) {
				entry.Outer = Loop.OpenUdp(endpoint::Ipv4(127, 0, 0, 1, 0));
				CHECK(entry.Outer != nullptr);
				ClientOf[entry.Outer] = from;
			}
			Forward(entry.Outer, Server, datagram.Data(), ToServer);
			return;
		}
		const auto client = ClientOf.find(&socket);
		if (client == ClientOf.end()) {
			++ToOldAddress;
			return;
		}
		if (Bindings[client->second.Pack()].FromServer++ == 0) ++Followed;
		Forward(Front, client->second, datagram.Data(), ToClient);
	}
	void OnConnected(const std::shared_ptr<tcp_connection>&, tcp_listener*) override {}
	void OnPacket(tcp_connection&, message&) override {}
	void OnDisconnected(tcp_connection&, disconnect_reason) override {}
};

// ====================================================================================================================
// Clients: each keeps up to Window COMMANDs unanswered, and sends unreliable messages along.

struct echo_client final : client_handler {
	uint32_t Index = 0;
	uint32_t ClientId = 0;
	uint32_t CommandsEchoed = 0;
	uint32_t CommandsOutOfOrder = 0;
	uint32_t Corrupt = 0;
	uint32_t UnreliableEchoed = 0;
	uint32_t UnreliableDuplicates = 0;
	std::array<std::vector<bool>, 3> UnreliableSeen;
	std::vector<close_reason> Disconnects;

	void OnConnected(client&, uint32_t clientId) override { ClientId = clientId; }
	void OnMessage(client&, message& received) override {
		const data_type type = received.Info.Type;
		const payload_header header = ReadPayload(received.Data(), type);
		if (header.Size == 0 || header.Index != Index) {
			++Corrupt;
			return;
		}
		if (type == data_type::COMMAND) {
			CommandsOutOfOrder += header.Sequence != CommandsEchoed;
			++CommandsEchoed;
			return;
		}
		std::vector<bool>& seen = UnreliableSeen[UnreliableSlot(type)];
		if (seen.size() <= header.Sequence) seen.resize(header.Sequence + 1);
		UnreliableDuplicates += seen[header.Sequence];
		seen[header.Sequence] = true;
		++UnreliableEchoed;
	}
	void OnDisconnected(client&, close_reason reason, bool) override { Disconnects.push_back(reason); }
};

struct test_client {
	echo_client Handler;
	std::unique_ptr<client> Client;
	transport_type Transport;
	std::mt19937 Random;
	uint32_t CommandsSent = 0;
	std::array<uint32_t, 3> UnreliableSent{};
	uint32_t Refused = 0;

	test_client(uint32_t index, transport_type transport, const endpoint& server, const client_config& base)
		: Transport(transport), Random(index * 7919 + 1) {
		Handler.Index = index;
		client_config config = base;
		config.ServerAddress = server;
		config.ServerIdentity = g_Identity.Public();
		config.Transport = transport;
		Client = std::make_unique<client>(Handler, config);
		const std::string credentials = "e2e " + std::to_string(index);
		CHECK(Client->Connect(std::span(reinterpret_cast<const uint8_t*>(credentials.data()), credentials.size())));
	}

	uint32_t UnreliableTotal() const { return UnreliableSent[0] + UnreliableSent[1] + UnreliableSent[2]; }

	// Sends what the window allows; unreliable messages keep pace with the COMMANDs.
	void Feed(uint32_t commands, uint32_t unreliable, uint32_t window, uint32_t maxCommandSize) {
		if (Client->State() != client_state::CONNECTED) return;
		while (CommandsSent < commands && CommandsSent - Handler.CommandsEchoed < window) {
			const std::vector<uint8_t> data = MakePayload(Handler.Index, CommandsSent, data_type::COMMAND, DrawSize(Random, maxCommandSize));
			if (!Client->Send(data_type::COMMAND, data)) {
				++Refused;
				break;
			}
			++CommandsSent;
		}
		while (UnreliableTotal() < uint64_t(unreliable) * CommandsSent / commands) {
			const size_t slot = UnreliableTotal() % 3;
			const data_type type = UnreliableTypes[slot];
			const std::vector<uint8_t> data = MakePayload(Handler.Index, UnreliableSent[slot], type, DrawSize(Random, MaxUnreliableSize));
			CHECK(Client->Send(type, data));
			++UnreliableSent[slot];
		}
	}
};

// Polls and feeds every client until all COMMANDs are echoed. onProgress gets the COMMANDs echoed in all.
template <class Progress>
static bool Drive(std::vector<std::unique_ptr<test_client>>& clients, uint32_t commands, uint32_t unreliable, uint32_t window,
	uint32_t maxCommandSize, uint32_t timeoutMs, Progress onProgress) {
	const auto deadline = steady::now() + std::chrono::milliseconds(timeoutMs);
	while (steady::now() < deadline) {
		uint32_t calls = 0;
		uint64_t echoed = 0;
		bool isDone = true;
		for (const auto& entry : clients) {
			calls += entry->Client->Poll();
			entry->Feed(commands, unreliable, window, maxCommandSize);
			echoed += entry->Handler.CommandsEchoed;
			isDone &= entry->Handler.CommandsEchoed == commands;
			if (!entry->Handler.Disconnects.empty()) {
				std::printf("  client %u disconnected: %s at %llu ms, echoed %u\n", entry->Handler.Index, std::string(NameOf(entry->Handler.Disconnects[0])).c_str(), (unsigned long long)NowUs() / 1000, entry->Handler.CommandsEchoed);
				return false;
			}
		}
		onProgress(echoed);
		if (isDone) return true;
		if (calls == 0) clients.front()->Client->Poll(UINT32_MAX, 1);
	}
	return false;
}

// Lets the last unreliable echoes arrive.
static void Settle(std::vector<std::unique_ptr<test_client>>& clients, uint32_t milliseconds) {
	const auto end = steady::now() + std::chrono::milliseconds(milliseconds);
	while (steady::now() < end) {
		for (const auto& entry : clients) entry->Client->Poll();
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
}

// Every message the server and the clients got was whole, COMMANDs all arrived in order, nothing arrived twice.
static void CheckDelivery(echo_server& handler, std::vector<std::unique_ptr<test_client>>& clients, uint32_t commands) {
	uint64_t unreliableSent = 0, unreliableAtServer = 0, unreliableEchoed = 0, refused = 0, resends = 0, fastResends = 0, duplicatesDropped = 0;
	for (const auto& entry : clients) {
		const echo_client& echoed = entry->Handler;
		const server_record record = handler.Get(echoed.Index);
		CHECK(echoed.Disconnects.empty());
		CHECK(echoed.CommandsEchoed == commands && echoed.CommandsOutOfOrder == 0);
		CHECK(echoed.Corrupt == 0 && echoed.UnreliableDuplicates == 0);
		CHECK(record.CommandsReceived == commands && record.CommandsOutOfOrder == 0);
		CHECK(record.Corrupt == 0 && record.UnreliableDuplicates == 0);
		CHECK(echoed.UnreliableEchoed <= record.UnreliableReceived && record.UnreliableReceived <= entry->UnreliableTotal());
		unreliableSent += entry->UnreliableTotal();
		unreliableAtServer += record.UnreliableReceived;
		unreliableEchoed += echoed.UnreliableEchoed;
		refused += entry->Refused;
		const client_stats stats = entry->Client->Stats();
		resends += stats.Link.Resends;
		fastResends += stats.Link.FastResends;
		duplicatesDropped += stats.Link.DuplicatesDropped;
	}
	CHECK(handler.EchoRefused.load() == 0);
	std::printf("  unreliable: %llu sent, %llu reached the server, %llu echoed back\n", (unsigned long long)unreliableSent,
		(unsigned long long)unreliableAtServer, (unsigned long long)unreliableEchoed);
	std::printf("  client side: %llu COMMAND resends (%llu fast), %llu duplicates dropped, %llu sends refused (window full)\n",
		(unsigned long long)resends, (unsigned long long)fastResends, (unsigned long long)duplicatesDropped, (unsigned long long)refused);
}

// Destroying the clients tells the server they leave.
static void CheckLeaving(echo_server& handler, std::vector<std::unique_ptr<test_client>>& clients) {
	const uint32_t before = handler.Disconnected.load();
	const size_t count = clients.size();
	std::vector<uint32_t> indexes;
	for (const auto& entry : clients) indexes.push_back(entry->Handler.Index);
	clients.clear();
	const auto deadline = steady::now() + std::chrono::seconds(10);
	while (handler.Disconnected.load() < before + count && steady::now() < deadline) std::this_thread::sleep_for(std::chrono::milliseconds(2));
	for (const uint32_t index : indexes) {
		const server_record record = handler.Get(index);
		CHECK(record.IsDisconnected && record.Reason == close_reason::LEAVING);
	}
}

// ====================================================================================================================
// Tests

static void TestMixed() {
	constexpr uint32_t UdpClients = 8, TcpClients = 8, Commands = 400, Unreliable = 300, Window = 32;
	std::printf("Mixed: %u UDP + %u TCP clients, %u COMMANDs (up to 64 KiB) and %u unreliable messages each\n", UdpClients, TcpClients,
		Commands, Unreliable);
	echo_server handler;
	server host(handler, g_Identity, MakeServerConfig());
	CHECK(host.Start());

	std::vector<std::unique_ptr<test_client>> clients;
	for (uint32_t index = 0; index < UdpClients + TcpClients; ++index) {
		const transport_type transport = index < UdpClients ? transport_type::UDP : transport_type::TCP;
		clients.push_back(std::make_unique<test_client>(index, transport, transport == transport_type::UDP ? host.UdpAddress() : host.TcpAddress(),
			client_config{}));
	}
	const auto start = steady::now();
	CHECK(Drive(clients, Commands, Unreliable, Window, session_config{}.MaxReliableMessageSize, 60000, [](uint64_t) {}));
	std::printf("  %lld ms\n", (long long)std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - start).count());
	Settle(clients, 200);
	CheckDelivery(handler, clients, Commands);
	std::printf("  server side: %llu datagrams dropped (receive queue full)\n", (unsigned long long)host.Stats().DatagramsDropped);
	CHECK(host.Stats().Sessions == UdpClients + TcpClients);
	CheckLeaving(handler, clients);
	host.Stop();
}

static void TestImpaired() {
	constexpr uint32_t Clients = 8, Commands = 300, Unreliable = 150, Window = 32;
	const impairment path{ .Loss = 0.10, .Duplicate = 0.03, .MinDelayUs = 1000, .MaxDelayUs = 15000 };
	std::printf("Impaired UDP: %u clients, 10%% loss, 3%% duplicates, 1-15 ms delay each way, two rebindings\n", Clients);
	echo_server handler;
	server host(handler, g_Identity, MakeServerConfig());
	CHECK(host.Start());
	udp_proxy proxy(host.UdpAddress(), path, path);

	std::vector<std::unique_ptr<test_client>> clients;
	for (uint32_t index = 0; index < Clients; ++index) clients.push_back(std::make_unique<test_client>(index, transport_type::UDP, proxy.Address(), client_config{}));
	const uint64_t total = uint64_t(Clients) * Commands;
	uint32_t rebinds = 0;
	const auto start = steady::now();
	CHECK(Drive(clients, Commands, Unreliable, Window, 16 << 10, 120000, [&](uint64_t echoed) {
		if (rebinds < 2 && echoed >= total * (rebinds + 1) / 3) {
			proxy.Rebind();
			++rebinds;
		}
	}));
	std::printf("  %lld ms\n", (long long)std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - start).count());
	Settle(clients, 300);
	CheckDelivery(handler, clients, Commands);
	// A client done before the last rebinding sends only heartbeats from its new address: the server follows it at the
	// next one that gets through.
	const auto followDeadline = steady::now() + std::chrono::seconds(5);
	while ((proxy.Rebinds < 2 || proxy.Followed < Clients) && steady::now() < followDeadline) Settle(clients, 10);
	proxy.Stop();
	CHECK(proxy.Rebinds == 2);
	// The server follows every client to its last address.
	for (const auto& [key, entry] : proxy.Bindings) CHECK(entry.FromServer > 0);
	std::printf("  proxy: %llu forwarded, %llu lost, %llu duplicated, %llu sent by the server to dropped addresses\n",
		(unsigned long long)proxy.Forwarded, (unsigned long long)proxy.Dropped, (unsigned long long)proxy.Duplicated,
		(unsigned long long)proxy.ToOldAddress);
	CHECK(proxy.Dropped > 0 && proxy.Duplicated > 0);
	clients.clear();
	host.Stop();
}

// Not checked against a target: loopback on this machine, for orders of magnitude. isPacked: the client sends each burst
// unflushed, then flushes it.
static void TestThroughput(transport_type transport, bool isPacked) {
	echo_server handler;
	server host(handler, g_Identity, MakeServerConfig());
	CHECK(host.Start());
	for (const uint32_t size : { 64u, 16384u }) {
		echo_client echoed;
		echoed.Index = 0;
		client_config config;
		config.ServerAddress = transport == transport_type::UDP ? host.UdpAddress() : host.TcpAddress();
		config.ServerIdentity = g_Identity.Public();
		config.Transport = transport;
		client sender(echoed, config);
		CHECK(sender.Connect(std::span(reinterpret_cast<const uint8_t*>("e2e 0"), 5)));
		while (sender.State() == client_state::CONNECTING) sender.Poll(UINT32_MAX, 1);
		CHECK(sender.State() == client_state::CONNECTED);
		if (isPacked && size == 64) {
			for (uint32_t sequence = 0; sequence < 3; ++sequence) {
				CHECK(host.Send(echoed.ClientId, data_type::RAW, MakePayload(0, sequence, data_type::RAW, 100), false));
			}
			CHECK(host.Flush(echoed.ClientId));
			const auto deadline = steady::now() + std::chrono::milliseconds(2000);
			while (echoed.UnreliableEchoed < 3 && steady::now() < deadline) sender.Poll(UINT32_MAX, 1);
			CHECK(echoed.UnreliableEchoed == 3 && echoed.Corrupt == 0);
		}

		std::vector<std::vector<uint8_t>> payloads;
		for (uint32_t sequence = 0; sequence < 256; ++sequence) payloads.push_back(MakePayload(0, sequence, data_type::COMMAND, size));
		uint32_t sent = 0;
		const auto start = steady::now();
		const auto end = start + std::chrono::milliseconds(1000);
		while (steady::now() < end) {
			while (sent - echoed.CommandsEchoed < 64) {
				// The sequence restarts at every 256: patch it so the echo still checks.
				std::vector<uint8_t>& data = payloads[sent % 256];
				std::memcpy(data.data() + 4, &sent, 4);
				payload_header header{};
				std::memcpy(&header, data.data(), sizeof(header));
				FillBody(std::span(data).subspan(sizeof(header)), header);
				if (!sender.Send(data_type::COMMAND, data, !isPacked)) break;
				++sent;
			}
			if (isPacked) sender.Flush();
			sender.Poll(UINT32_MAX, 1);
		}
		const double seconds = std::chrono::duration<double>(steady::now() - start).count();
		const double rate = echoed.CommandsEchoed / seconds;
		std::printf("  %s%s COMMAND echo, %5u B: %9.0f messages/s, %7.1f MB/s each way, RTT %llu us\n", transport == transport_type::UDP ? "UDP" : "TCP",
			isPacked ? " packed" : "", size, rate, rate * size / 1e6, (unsigned long long)sender.Stats().RttUs);
		CHECK(echoed.Corrupt == 0 && echoed.CommandsOutOfOrder == 0 && echoed.CommandsEchoed > 0);
	}
	host.Stop();
}

int main() {
	TestMixed();
	TestImpaired();
	std::printf("Throughput (one client, 64 COMMANDs in flight)\n");
	for (const bool isPacked : { false, true }) {
		TestThroughput(transport_type::UDP, isPacked);
		TestThroughput(transport_type::TCP, isPacked);
	}
	if (g_Failures.load() == 0) std::printf("ALL PASSED\n");
	return g_Failures.load() == 0 ? 0 : 1;
}
