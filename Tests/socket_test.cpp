// Tests of net::io_loop (network_socket.h) over loopback: IOCP on Windows, epoll on Linux.
#include "network_socket.h"
#include "network_protocol.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <thread>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
using raw_socket = SOCKET;
static void RawClose(raw_socket socket) { closesocket(socket); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using raw_socket = int;
static void RawClose(raw_socket socket) { close(socket); }
#endif

using namespace net;
using steady = std::chrono::steady_clock;

static int g_Failures = 0;
#define CHECK(expression) do { if (!(expression)) { ++g_Failures; std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #expression); } } while (0)

struct recorder final : io_handler {
	struct datagram_event {
		udp_socket* Socket;
		endpoint From;
		std::vector<uint8_t> Bytes;
	};
	std::vector<datagram_event> Datagrams;
	bool KeepDatagrams = false;
	std::vector<message> Kept;
	std::vector<std::shared_ptr<tcp_connection>> Connected;
	std::vector<tcp_listener*> ConnectedListeners;
	std::vector<std::vector<uint8_t>> Packets;
	std::vector<std::pair<tcp_connection*, disconnect_reason>> Disconnected;
	// Pauses the connection when this many packets were received, 0 for never.
	size_t PauseAt = 0;

	void OnDatagram(udp_socket& socket, const endpoint& from, message& datagram) override {
		Datagrams.push_back({ &socket, from, { datagram.Data().begin(), datagram.Data().end() } });
		if (KeepDatagrams) Kept.push_back(std::move(datagram));
	}
	void OnConnected(const std::shared_ptr<tcp_connection>& connection, tcp_listener* listener) override {
		Connected.push_back(connection);
		ConnectedListeners.push_back(listener);
	}
	void OnPacket(tcp_connection& connection, message& packet) override {
		Packets.push_back({ packet.Data().begin(), packet.Data().end() });
		if (PauseAt != 0 && Packets.size() == PauseAt) connection.PauseReceive(true);
	}
	void OnDisconnected(tcp_connection& connection, disconnect_reason reason) override { Disconnected.push_back({ &connection, reason }); }
	// With the bytes queued at the call.
	std::vector<std::pair<tcp_connection*, uint64_t>> Drained;
	void OnDrained(tcp_connection& connection) override { Drained.push_back({ &connection, connection.Stats().QueuedBytes }); }
};

static std::vector<uint8_t> MakePacket(data_type type, uint32_t sequence, uint32_t payloadSize, uint32_t seed,
	uint16_t fragmentIndex = 0, uint16_t fragmentCount = 1) {
	std::vector<uint8_t> payload(payloadSize);
	for (uint32_t index = 0; index < payloadSize; ++index) payload[index] = static_cast<uint8_t>(seed + index * 7);
	if (payloadSize >= 4) std::memcpy(payload.data(), &seed, 4);
	frame value;
	value.Type = type;
	value.Sequence = sequence;
	value.FragmentIndex = fragmentIndex;
	value.FragmentCount = fragmentCount;
	value.Data = payload;
	const uint32_t frameSize = FrameSize(type, fragmentCount > 1, payloadSize);
	std::vector<uint8_t> packet(HeaderSize + frameSize);
	packet_header header;
	header.PayloadSize = static_cast<uint16_t>(frameSize);
	std::memcpy(packet.data(), &header, HeaderSize);
	WriteFrame({ packet.data() + HeaderSize, frameSize }, value);
	return packet;
}

// The one frame of a packet from MakePacket.
static frame FrameOf(const std::vector<uint8_t>& packet) {
	const std::span<const uint8_t> frames(packet.data() + HeaderSize, packet.size() - HeaderSize);
	uint32_t offset = 0;
	frame value;
	CHECK(ReadFrame(frames, offset, value));
	return value;
}

template <typename DONE_T>
static bool Pump(std::initializer_list<io_loop*> loops, DONE_T done, int timeoutMs = 3000) {
	const auto deadline = steady::now() + std::chrono::milliseconds(timeoutMs);
	while (!done()) {
		if (steady::now() > deadline) return false;
		for (io_loop* loop : loops) loop->RunOnce(1);
	}
	return true;
}

static endpoint Loopback(uint16_t port) { return endpoint::Ipv4(127, 0, 0, 1, port); }

static endpoint AnyIpv6() {
	endpoint any;
	any.Family = ip_family::IPV6;
	return any;
}

static raw_socket RawConnect(uint16_t port) {
	raw_socket handle = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	sockaddr_in address{};
	address.sin_family = AF_INET;
	address.sin_port = htons(port);
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	connect(handle, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
#ifdef _WIN32
	DWORD timeout = 20;
#else
	timeval timeout{ 0, 20000 };
#endif
	setsockopt(handle, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
	return handle;
}

static void RawSend(raw_socket handle, const void* data, size_t size) {
	send(handle, static_cast<const char*>(data), static_cast<int>(size), 0);
}

static int RawReceive(raw_socket handle, uint8_t* buffer, size_t size) {
	return static_cast<int>(recv(handle, reinterpret_cast<char*>(buffer), static_cast<int>(size), 0));
}

// A port nobody listens on: bound, read, released.
static uint16_t FreePort() {
	raw_socket handle = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	sockaddr_in address{};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	bind(handle, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
	socklen_t length = sizeof(address);
	getsockname(handle, reinterpret_cast<sockaddr*>(&address), &length);
	RawClose(handle);
	return ntohs(address.sin_port);
}

static void TestUdp() {
	std::printf("TestUdp\n");
	message_pool pool(64 << 20, 1 << 20);
	recorder first, second;
	io_loop firstLoop(first, pool), secondLoop(second, pool);
	CHECK(firstLoop.IsValid() && secondLoop.IsValid());

	udp_socket* ipv4 = firstLoop.OpenUdp(Loopback(0));
	udp_socket* dual = secondLoop.OpenUdp(AnyIpv6());
	CHECK(ipv4 && dual);
	if (!ipv4 || !dual) return;
	CHECK(ipv4->Local().Port != 0 && ipv4->Local().Family == ip_family::IPV4);
	CHECK(dual->Local().Port != 0 && dual->Local().Family == ip_family::IPV6);

	const auto hello = MakePacket(data_type::RAW, 1, 100, 1);
	CHECK(ipv4->SendTo(Loopback(dual->Local().Port), hello));
	CHECK(Pump({ &firstLoop, &secondLoop }, [&] { return second.Datagrams.size() == 1; }));
	if (second.Datagrams.size() != 1) return;
	// The IPv4 sender is seen as IPv4 on the dual-stack socket, and answered there.
	CHECK(second.Datagrams[0].From == ipv4->Local());
	CHECK(second.Datagrams[0].Bytes == hello);
	CHECK(second.Datagrams[0].Socket == dual);

	const auto answer = MakePacket(data_type::RAW, 2, 1152, 2);
	CHECK(dual->SendTo(second.Datagrams[0].From, answer));
	CHECK(Pump({ &firstLoop, &secondLoop }, [&] { return first.Datagrams.size() == 1; }));
	if (first.Datagrams.size() == 1) {
		CHECK(first.Datagrams[0].From == Loopback(dual->Local().Port));
		CHECK(first.Datagrams[0].Bytes == answer);
	}

	// An IPv6 address does not fit an IPv4 socket.
	endpoint ipv6Loopback = AnyIpv6();
	ipv6Loopback.Address[15] = 1;
	ipv6Loopback.Port = dual->Local().Port;
	CHECK(!ipv4->SendTo(ipv6Loopback, hello));

	// A burst, the handler keeping every buffer.
	second.Datagrams.clear();
	second.KeepDatagrams = true;
	const uint32_t buffersBefore = pool.BuffersInUse();
	constexpr uint32_t Burst = 500;
	for (uint32_t index = 0; index < Burst; ++index) ipv4->SendTo(Loopback(dual->Local().Port), MakePacket(data_type::RAW, index + 1, 300, index));
	Pump({ &firstLoop, &secondLoop }, [&] { return second.Datagrams.size() == Burst; }, 2000);
	std::printf("  burst: %zu of %u received\n", second.Datagrams.size(), Burst);
	CHECK(second.Datagrams.size() == Burst);
	std::vector<bool> seen(Burst + 1);
	for (auto& datagram : second.Datagrams) seen[FrameOf(datagram.Bytes).Sequence] = true;
	uint32_t distinct = 0;
	for (bool value : seen) distinct += value;
	CHECK(distinct == second.Datagrams.size());
	// The socket's spare buffer (counted before) went with the first datagram kept.
	CHECK(pool.BuffersInUse() + 1 >= buffersBefore + Burst);
	second.Kept.clear();
	CHECK(pool.BuffersInUse() <= buffersBefore);

	// IPv6 loopback to the dual-stack socket.
	udp_socket* ipv6 = firstLoop.OpenUdp(AnyIpv6());
	CHECK(ipv6 != nullptr);
	if (ipv6) {
		second.Datagrams.clear();
		CHECK(ipv6->SendTo(ipv6Loopback, hello));
		CHECK(Pump({ &firstLoop, &secondLoop }, [&] { return second.Datagrams.size() == 1; }));
		if (!second.Datagrams.empty()) {
			CHECK(second.Datagrams[0].From.Family == ip_family::IPV6);
			CHECK(second.Datagrams[0].From.Port == ipv6->Local().Port);
		}
	}
}

// Distinct bytes per datagram, so order and boundaries show.
static std::vector<uint8_t> MakeRun(uint32_t count, uint32_t size, uint32_t lastSize, uint8_t seed) {
	std::vector<uint8_t> bytes;
	for (uint32_t index = 0; index < count; ++index) {
		const uint32_t length = index + 1 == count ? lastSize : size;
		for (uint32_t offset = 0; offset < length; ++offset) bytes.push_back(static_cast<uint8_t>(seed + index * 13 + offset));
	}
	return bytes;
}

static bool IsSplit(const std::vector<recorder::datagram_event>& received, size_t first, const std::vector<uint8_t>& bytes,
	uint32_t size) {
	size_t offset = 0;
	for (size_t index = first; offset < bytes.size(); ++index) {
		if (index >= received.size()) return false;
		const size_t length = (std::min)(bytes.size() - offset, size_t{ size });
		if (received[index].Bytes != std::vector<uint8_t>(bytes.begin() + offset, bytes.begin() + offset + length)) return false;
		offset += length;
	}
	return true;
}

static void TestUdpBatch() {
	std::printf("TestUdpBatch\n");
	message_pool pool(64 << 20, 1 << 20);
	recorder first, second;
	io_loop firstLoop(first, pool), secondLoop(second, pool);
	udp_socket* sender = firstLoop.OpenUdp(Loopback(0));
	udp_socket* receiver = secondLoop.OpenUdp(Loopback(0));
	udp_socket* other = secondLoop.OpenUdp(Loopback(0));
	CHECK(sender && receiver && other);
	if (!sender || !receiver || !other) return;
	const endpoint to = Loopback(receiver->Local().Port);
	const endpoint otherTo = Loopback(other->Local().Port);

	// The fragments of a large message: full ones and a shorter last.
	const auto fragments = MakeRun(15, 1200, 700, 1);
	CHECK(sender->SendSegments(to, fragments, 1200));
	CHECK(Pump({ &firstLoop, &secondLoop }, [&] { return second.Datagrams.size() == 15; }));
	CHECK(second.Datagrams.size() == 15 && IsSplit(second.Datagrams, 0, fragments, 1200));

	// One datagram, and more than one call may segment: sent one by one.
	second.Datagrams.clear();
	const auto single = MakeRun(1, 500, 500, 2);
	CHECK(sender->SendSegments(to, single, 1200));
	const auto many = MakeRun(udp_socket::MaxSegments + 6, 1000, 1000, 3);
	CHECK(sender->SendSegments(to, many, 1000));
	const size_t expected = 1 + udp_socket::MaxSegments + 6;
	CHECK(Pump({ &firstLoop, &secondLoop }, [&] { return second.Datagrams.size() == expected; }));
	CHECK(second.Datagrams.size() == expected && IsSplit(second.Datagrams, 0, single, 1200) && IsSplit(second.Datagrams, 1, many, 1000));
	CHECK(!sender->SendSegments(to, fragments, 0));

	// Outside a scope, udp_batch sends at once.
	second.Datagrams.clear();
	udp_batch batch;
	CHECK(batch.Send(*sender, to, single));
	CHECK(Pump({ &firstLoop, &secondLoop }, [&] { return second.Datagrams.size() == 1; }));

	// Within: nothing leaves until the outermost scope ends. A run ends where a datagram cannot join it (a larger size, after
	// a shorter one, another address).
	second.Datagrams.clear();
	const auto runA = MakeRun(3, 1200, 1200, 4);
	const auto runB = MakeRun(2, 900, 400, 5);
	const auto runC = MakeRun(4, 1200, 1200, 6);
	{
		const udp_batch::scope outer(batch);
		for (size_t offset = 0; offset < runA.size(); offset += 1200) {
			CHECK(batch.Send(*sender, to, { runA.data() + offset, 1200 }));
		}
		{
			const udp_batch::scope inner(batch);
			CHECK(batch.Send(*sender, to, { runB.data(), 900 }));
			CHECK(batch.Send(*sender, to, { runB.data() + 900, 400 }));
		}
		CHECK(batch.Send(*sender, otherTo, single));
		for (size_t offset = 0; offset < runC.size(); offset += 1200) {
			CHECK(batch.Send(*sender, to, { runC.data() + offset, 1200 }));
		}
		Pump({ &firstLoop, &secondLoop }, [] { return false; }, 50);
		CHECK(second.Datagrams.empty());
	}
	CHECK(Pump({ &firstLoop, &secondLoop }, [&] { return second.Datagrams.size() == 10; }));
	CHECK(second.Datagrams.size() == 10);
	if (second.Datagrams.size() != 10) return;
	std::vector<recorder::datagram_event> toReceiver, toOther;
	for (auto& datagram : second.Datagrams) (datagram.Socket == receiver ? toReceiver : toOther).push_back(datagram);
	CHECK(toOther.size() == 1 && toOther[0].Bytes == single);
	CHECK(toReceiver.size() == 9 && IsSplit(toReceiver, 0, runA, 1200) && IsSplit(toReceiver, 3, runB, 900)
		&& IsSplit(toReceiver, 5, runC, 1200));

	// Larger than MaxDatagramSize: refused, in a scope or not.
	CHECK(!sender->SendTo(to, runB));
	CHECK(!batch.Send(*sender, to, runB));
	CHECK(!sender->SendSegments(to, runB, 1300));

	// A locked scope sends once unlocked, in order.
	second.Datagrams.clear();
	std::mutex lock;
	const std::vector<uint8_t> partB(runB.begin(), runB.begin() + 900);
	{
		const udp_batch::locked_scope sending(lock, batch);
		for (size_t offset = 0; offset < runA.size(); offset += 1200) CHECK(batch.Send(*sender, to, { runA.data() + offset, 1200 }));
		CHECK(batch.Send(*sender, to, single));
		{
			const udp_batch::scope inner(batch);
			CHECK(batch.Send(*sender, to, partB));
			CHECK(!batch.Send(*sender, to, runB));
		}
		Pump({ &firstLoop, &secondLoop }, [] { return false; }, 50);
		CHECK(second.Datagrams.empty());
	}
	const bool isUnlocked = lock.try_lock();
	CHECK(isUnlocked);
	if (isUnlocked) lock.unlock();
	CHECK(Pump({ &firstLoop, &secondLoop }, [&] { return second.Datagrams.size() == 5; }));
	CHECK(second.Datagrams.size() == 5 && IsSplit(second.Datagrams, 0, runA, 1200) && second.Datagrams[3].Bytes == single
		&& second.Datagrams[4].Bytes == partB);
	// Nothing gathered: only the lock.
	{
		const udp_batch::locked_scope sending(lock, batch);
	}
	const bool isFree = lock.try_lock();
	CHECK(isFree);
	if (isFree) lock.unlock();

	// Threads sharing the socket, the receiver not pumped meanwhile: the send and receive rings hold the burst.
	second.Datagrams.clear();
	constexpr uint32_t Threads = 4, PerThread = 500;
	std::vector<std::thread> senders;
	std::atomic<uint32_t> refused{ 0 };
	for (uint32_t thread = 0; thread < Threads; ++thread) {
		senders.emplace_back([&, thread] {
			for (uint32_t index = 0; index < PerThread; ++index) {
				const uint32_t number = thread * PerThread + index;
				const uint8_t datagram[8] = { uint8_t(number), uint8_t(number >> 8), 1, 2, 3, 4, 5, 6 };
				if (!sender->SendTo(to, datagram)) refused.fetch_add(1);
			}
		});
	}
	for (auto& thread : senders) thread.join();
	CHECK(refused.load() == 0);
	Pump({ &firstLoop, &secondLoop }, [&] { return second.Datagrams.size() == Threads * PerThread; }, 2000);
	std::printf("  threaded burst: %zu of %u received\n", second.Datagrams.size(), Threads * PerThread);
	std::vector<bool> got(Threads * PerThread);
	for (auto& datagram : second.Datagrams) {
		if (datagram.Bytes.size() == 8) got[datagram.Bytes[0] | (datagram.Bytes[1] << 8)] = true;
	}
	uint32_t distinct = 0;
	for (bool value : got) distinct += value;
	CHECK(distinct == Threads * PerThread);
}

struct tcp_pair {
	message_pool Pool{ 64 << 20, 1 << 20 };
	recorder Server, Client;
	io_loop ServerLoop, ClientLoop;
	tcp_listener* Listener = nullptr;
	std::shared_ptr<tcp_connection> Outgoing;

	explicit tcp_pair(const io_config& serverConfig = {}, const io_config& clientConfig = {}, bool connect = true)
		: ServerLoop(Server, Pool, serverConfig), ClientLoop(Client, Pool, clientConfig) {
		Listener = ServerLoop.Listen(Loopback(0));
		CHECK(Listener != nullptr);
		if (Listener && connect) {
			Outgoing = ClientLoop.Connect(Loopback(Listener->Local().Port));
			CHECK(Outgoing != nullptr);
		}
	}

	bool Pump(std::function<bool()> done, int timeoutMs = 3000) { return ::Pump({ &ServerLoop, &ClientLoop }, done, timeoutMs); }
	bool WaitConnected() { return Pump([&] { return Server.Connected.size() == 1 && Client.Connected.size() == 1; }); }
};

static void TestTcpBasic() {
	std::printf("TestTcpBasic\n");
	tcp_pair pair;
	if (!pair.Outgoing) return;
	tcp_connection& client = *pair.Outgoing;

	// Queued before the connection is made, every payload size from 0 to the largest.
	std::vector<std::vector<uint8_t>> sent;
	for (uint32_t index = 0; index < 1000; ++index) {
		sent.push_back(MakePacket(data_type::COMMAND, index + 1, (index * 37) % (MaxFramesSize - FrameSize(data_type::COMMAND, false, 0) + 1), index));
		CHECK(client.Send(sent.back()));
	}
	CHECK(pair.WaitConnected());
	CHECK(pair.Pump([&] { return pair.Server.Packets.size() == sent.size(); }));
	CHECK(pair.Server.Packets == sent);
	if (pair.Server.Connected.empty()) return;
	CHECK(pair.Client.ConnectedListeners[0] == nullptr && pair.Server.ConnectedListeners[0] == pair.Listener);
	CHECK(pair.Client.Connected[0].get() == &client);
	CHECK(client.Remote() == Loopback(pair.Listener->Local().Port));
	tcp_connection& server = *pair.Server.Connected[0];
	CHECK(server.Remote().Family == ip_family::IPV4 && server.Remote().Address[0] == 127 && server.Remote().Port != 0);
	// Each end's own address is the other's remote one, the port at least for the side that connected from the wildcard.
	CHECK(server.Local() == Loopback(pair.Listener->Local().Port));
	CHECK(client.Local().Port == server.Remote().Port);
	CHECK(pair.Pump([&] { return client.Stats().PacketsSent == sent.size(); }));
	CHECK(server.Stats().PacketsReceived == sent.size());
	CHECK(client.Stats().QueuedBytes == 0);

	// Not packets: refused, the connection stays.
	const uint8_t tooShort[10] = {};
	CHECK(!client.Send(tooShort));
	auto wrongSize = MakePacket(data_type::COMMAND, 1, 10, 1);
	wrongSize.push_back(0);
	CHECK(!client.Send(wrongSize));
	CHECK(client.IsOpen());

	// The server closes after queuing more: the client gets everything, then the end.
	std::vector<std::vector<uint8_t>> answers;
	for (uint32_t index = 0; index < 50; ++index) {
		answers.push_back(MakePacket(data_type::VIDEO, index + 1, 1000, index));
		CHECK(server.Send(answers.back()));
	}
	server.Close(true);
	CHECK(!server.IsOpen());
	CHECK(!server.Send(answers[0]));
	CHECK(pair.Pump([&] { return pair.Client.Disconnected.size() == 1 && pair.Server.Disconnected.size() == 1; }));
	CHECK(pair.Client.Packets == answers);
	if (pair.Client.Disconnected.size() == 1 && pair.Server.Disconnected.size() == 1) {
		CHECK(pair.Client.Disconnected[0].first == &client && pair.Client.Disconnected[0].second == disconnect_reason::CLOSED_BY_PEER);
		CHECK(pair.Server.Disconnected[0].first == &server && pair.Server.Disconnected[0].second == disconnect_reason::CLOSED_LOCALLY);
	}
	CHECK(!client.IsOpen() && !client.Send(answers[0]));
	// Reported once.
	pair.Pump([] { return false; }, 50);
	CHECK(pair.Client.Disconnected.size() == 1 && pair.Server.Disconnected.size() == 1);
}

static void TestTcpAbort() {
	std::printf("TestTcpAbort\n");
	tcp_pair pair;
	if (!pair.Outgoing || !pair.WaitConnected()) return;
	pair.Outgoing->Close(false);
	CHECK(!pair.Outgoing->IsOpen());
	CHECK(pair.Pump([&] { return pair.Client.Disconnected.size() == 1 && pair.Server.Disconnected.size() == 1; }));
	if (pair.Client.Disconnected.size() == 1 && pair.Server.Disconnected.size() == 1) {
		CHECK(pair.Client.Disconnected[0].second == disconnect_reason::CLOSED_LOCALLY);
		const disconnect_reason reason = pair.Server.Disconnected[0].second;
		CHECK(reason == disconnect_reason::RESET || reason == disconnect_reason::CLOSED_BY_PEER);
	}
}

static void TestTcpThreads() {
	std::printf("TestTcpThreads\n");
	tcp_pair pair;
	if (!pair.Outgoing || !pair.WaitConnected()) return;
	constexpr uint32_t Threads = 4;
	constexpr uint32_t PerThread = 2000;
	std::atomic<uint32_t> refused{ 0 };
	std::vector<std::thread> senders;
	for (uint32_t thread = 0; thread < Threads; ++thread) {
		senders.emplace_back([&, thread] {
			for (uint32_t index = 0; index < PerThread; ++index) {
				if (!pair.Outgoing->Send(MakePacket(data_type::COMMAND, index + 1, 200, thread << 24 | index))) ++refused;
			}
		});
	}
	CHECK(pair.Pump([&] { return pair.Server.Packets.size() == Threads * PerThread; }, 10000));
	for (std::thread& sender : senders) sender.join();
	CHECK(refused == 0);

	// Each thread's packets arrive whole and in its order.
	std::vector<uint32_t> next(Threads, 0);
	bool isOrdered = true;
	for (const auto& packet : pair.Server.Packets) {
		uint32_t seed;
		std::memcpy(&seed, FrameOf(packet).Data.data(), 4);
		const uint32_t thread = seed >> 24;
		const uint32_t index = seed & 0xFFFFFF;
		if (thread >= Threads || index != next[thread] || packet != MakePacket(data_type::COMMAND, index + 1, 200, seed)) isOrdered = false;
		else ++next[thread];
	}
	CHECK(isOrdered);
}

static void TestMalformed() {
	std::printf("TestMalformed\n");
	for (int variant = 0; variant < 2; ++variant) {
		tcp_pair pair({}, {}, false);
		if (!pair.Listener) return;
		raw_socket raw = RawConnect(pair.Listener->Local().Port);
		CHECK(pair.Pump([&] { return pair.Server.Connected.size() == 1; }));
		auto packet = MakePacket(data_type::RAW, 1, 100, 1);
		// A valid packet first: delivered.
		RawSend(raw, packet.data(), packet.size());
		CHECK(pair.Pump([&] { return pair.Server.Packets.size() == 1; }));
		if (variant == 0) {
			packet[0] ^= 0xFF;
		}
		else {
			const uint16_t tooLarge = MaxPayloadSize + 1;
			std::memcpy(packet.data() + offsetof(packet_header, PayloadSize), &tooLarge, 2);
		}
		RawSend(raw, packet.data(), HeaderSize);
		CHECK(pair.Pump([&] { return pair.Server.Disconnected.size() == 1; }));
		if (!pair.Server.Disconnected.empty()) CHECK(pair.Server.Disconnected[0].second == disconnect_reason::MALFORMED);
		CHECK(pair.Server.Packets.size() == 1);
		RawClose(raw);
	}
}

static void TestLinger() {
	std::printf("TestLinger\n");
	io_config config;
	config.LingerMs = 100;
	tcp_pair pair(config, {}, false);
	if (!pair.Listener) return;
	// A peer that never closes.
	raw_socket raw = RawConnect(pair.Listener->Local().Port);
	CHECK(pair.Pump([&] { return pair.Server.Connected.size() == 1; }));
	if (pair.Server.Connected.empty()) return;
	const auto start = steady::now();
	pair.Server.Connected[0]->Close(true);
	CHECK(pair.Pump([&] { return pair.Server.Disconnected.size() == 1; }));
	const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - start).count();
	std::printf("  closed after %lld ms\n", static_cast<long long>(elapsedMs));
	CHECK(elapsedMs >= 90 && elapsedMs < 1000);
	if (!pair.Server.Disconnected.empty()) CHECK(pair.Server.Disconnected[0].second == disconnect_reason::CLOSED_LOCALLY);
	RawClose(raw);
}

// The reader does not read: the server's queue fills, stale VIDEO is dropped, COMMANDs all arrive.
static void TestStaleDrop() {
	std::printf("TestStaleDrop\n");
	io_config config;
	config.SendQueueSoftLimit = 64 << 10;
	config.SendQueueHardLimit = 4 << 20;
	tcp_pair pair(config, {}, false);
	if (!pair.Listener) return;
	raw_socket raw = RawConnect(pair.Listener->Local().Port);
	CHECK(pair.Pump([&] { return pair.Server.Connected.size() == 1; }));
	if (pair.Server.Connected.empty()) return;
	tcp_connection& server = *pair.Server.Connected[0];

	constexpr uint16_t Fragments = 4;
	std::vector<std::vector<uint8_t>> sent;
	uint32_t commands = 0;
	uint32_t videoSequence = 0;
	// 40 MB of VIDEO, a COMMAND every 10 messages.
	for (uint32_t message = 0; message < 8000; ++message) {
		++videoSequence;
		for (uint16_t fragment = 0; fragment < Fragments; ++fragment) {
			sent.push_back(MakePacket(data_type::VIDEO, videoSequence, MaxFragmentPayload, message * 4 + fragment, fragment, Fragments));
			CHECK(server.Send(sent.back(), { data_type::VIDEO, videoSequence }));
		}
		if (message % 10 == 0) {
			sent.push_back(MakePacket(data_type::COMMAND, ++commands, 64, message));
			CHECK(server.Send(sent.back()));
		}
		if (message % 50 == 0) pair.ServerLoop.RunOnce(0);
	}
	const connection_stats stats = server.Stats();
	std::printf("  dropped %llu packets, queued %llu bytes\n", static_cast<unsigned long long>(stats.PacketsDropped),
		static_cast<unsigned long long>(stats.QueuedBytes));
	CHECK(stats.PacketsDropped > 0);
	// The soft limit, the packet that passed it, a write handed to the system (up to 64 packets), and the COMMANDs, which
	// are never dropped.
	CHECK(stats.QueuedBytes <= config.SendQueueSoftLimit + 65 * MaxDatagramSize + commands * (HeaderSize + FrameSize(data_type::COMMAND, false, 64)));
	CHECK(server.IsOpen());

	// Now read everything.
	std::vector<uint8_t> stream;
	std::vector<std::vector<uint8_t>> received;
	uint32_t commandsReceived = 0;
	const auto deadline = steady::now() + std::chrono::seconds(20);
	std::vector<uint8_t> buffer(256 << 10);
	while (commandsReceived < commands && steady::now() < deadline) {
		pair.ServerLoop.RunOnce(0);
		const int size = RawReceive(raw, buffer.data(), buffer.size());
		if (size <= 0) continue;
		stream.insert(stream.end(), buffer.begin(), buffer.begin() + size);
		size_t offset = 0;
		while (stream.size() - offset >= HeaderSize) {
			packet_header header;
			std::memcpy(&header, stream.data() + offset, HeaderSize);
			const size_t packetSize = HeaderSize + header.PayloadSize;
			if (stream.size() - offset < packetSize) break;
			received.emplace_back(stream.begin() + offset, stream.begin() + offset + packetSize);
			if (FrameOf(received.back()).Type == data_type::COMMAND) ++commandsReceived;
			offset += packetSize;
		}
		stream.erase(stream.begin(), stream.begin() + offset);
	}
	CHECK(commandsReceived == commands);

	// What arrived is what was sent, in order, minus drops; and a VIDEO message lost only its end, never its start.
	size_t cursor = 0;
	bool isSubsequence = true;
	for (const auto& packet : received) {
		while (cursor < sent.size() && sent[cursor] != packet) ++cursor;
		if (cursor == sent.size()) {
			isSubsequence = false;
			break;
		}
		++cursor;
	}
	CHECK(isSubsequence);
	std::map<uint32_t, std::vector<uint16_t>> fragmentsBySequence;
	for (const auto& packet : received) {
		const frame value = FrameOf(packet);
		if (value.Type == data_type::VIDEO) fragmentsBySequence[value.Sequence].push_back(value.FragmentIndex);
	}
	uint32_t partial = 0;
	bool isPrefix = true;
	for (const auto& [sequence, fragments] : fragmentsBySequence) {
		for (size_t index = 0; index < fragments.size(); ++index) isPrefix &= fragments[index] == index;
		partial += fragments.size() != Fragments;
	}
	std::printf("  %zu VIDEO messages arrived, %u of them partial\n", fragmentsBySequence.size(), partial);
	CHECK(isPrefix);
	CHECK(received.size() + stats.PacketsDropped == sent.size());
	RawClose(raw);
}

static void TestQueueFull() {
	std::printf("TestQueueFull\n");
	io_config config;
	config.SendQueueSoftLimit = 64 << 10;
	config.SendQueueHardLimit = 512 << 10;
	tcp_pair pair(config, {}, false);
	if (!pair.Listener) return;
	raw_socket raw = RawConnect(pair.Listener->Local().Port);
	CHECK(pair.Pump([&] { return pair.Server.Connected.size() == 1; }));
	if (pair.Server.Connected.empty()) return;
	tcp_connection& server = *pair.Server.Connected[0];
	bool isRefused = false;
	for (uint32_t index = 0; index < 200000 && !isRefused; ++index) {
		isRefused = !server.Send(MakePacket(data_type::COMMAND, index + 1, MaxFragmentPayload, index));
		if (index % 100 == 0) pair.ServerLoop.RunOnce(0);
	}
	CHECK(isRefused);
	CHECK(pair.Pump([&] { return pair.Server.Disconnected.size() == 1; }));
	if (!pair.Server.Disconnected.empty()) CHECK(pair.Server.Disconnected[0].second == disconnect_reason::QUEUE_FULL);
	RawClose(raw);
}

// A paused connection reads nothing: the sender's queue fills; resumed, everything comes in order, the end last.
static void TestPauseReceive() {
	std::printf("TestPauseReceive\n");
	io_config clientConfig;
	clientConfig.SendQueueHardLimit = 256 << 20;
	tcp_pair pair({}, clientConfig);
	if (!pair.Outgoing || !pair.WaitConnected()) return;
	tcp_connection& client = *pair.Outgoing;
	tcp_connection& server = *pair.Server.Connected[0];

	server.PauseReceive(true);
	std::vector<std::vector<uint8_t>> sent;
	uint64_t queued = 0;
	for (uint32_t index = 0; index < 40000 && queued < (1 << 20); ++index) {
		sent.push_back(MakePacket(data_type::COMMAND, index + 1, MaxFragmentPayload, index));
		CHECK(client.Send(sent.back()));
		if (index % 100 == 99) {
			pair.Pump([] { return false; }, 2);
			queued = client.Stats().QueuedBytes;
		}
	}
	std::printf("  %zu packets sent before 1 MiB waited in the sender's queue\n", sent.size());
	CHECK(queued >= (1 << 20));
	CHECK(pair.Server.Packets.empty());
	// Told once, when the queue is down to the mark.
	CHECK(client.WatchDrain(64 << 10));
	pair.Pump([] { return false; }, 20);
	CHECK(pair.Client.Drained.empty());

	// Paused again in the middle of what was read.
	pair.Server.PauseAt = 100;
	server.PauseReceive(false);
	CHECK(pair.Pump([&] { return pair.Server.Packets.size() == 100; }));
	pair.Pump([] { return false; }, 50);
	CHECK(pair.Server.Packets.size() == 100);
	pair.Server.PauseAt = 0;
	server.PauseReceive(false);
	CHECK(pair.Pump([&] { return pair.Server.Packets.size() == sent.size(); }, 10000));
	CHECK(pair.Server.Packets == sent);
	CHECK(pair.Pump([&] { return client.Stats().QueuedBytes == 0; }));
	CHECK(pair.Pump([&] { return !pair.Client.Drained.empty(); }));
	pair.Pump([] { return false; }, 20);
	CHECK(pair.Client.Drained.size() == 1);
	if (!pair.Client.Drained.empty()) CHECK(pair.Client.Drained[0].first == &client && pair.Client.Drained[0].second <= (64 << 10));
	CHECK(!client.WatchDrain(64 << 10));

	// The peer closing while paused is reported once resumed, after its last packet.
	server.PauseReceive(true);
	const auto last = MakePacket(data_type::COMMAND, 1, 100, 1);
	CHECK(client.Send(last));
	client.Close(true);
	pair.Pump([] { return false; }, 200);
	CHECK(pair.Server.Disconnected.empty());
	server.PauseReceive(false);
	CHECK(pair.Pump([&] { return pair.Server.Disconnected.size() == 1; }));
	CHECK(pair.Server.Packets.size() == sent.size() + 1 && pair.Server.Packets.back() == last);
	if (!pair.Server.Disconnected.empty()) CHECK(pair.Server.Disconnected[0].second == disconnect_reason::CLOSED_BY_PEER);
}

static void TestConnectFailed() {
	std::printf("TestConnectFailed\n");
	message_pool pool(1 << 20, 1 << 16);
	recorder client;
	io_loop loop(client, pool);
	auto connection = loop.Connect(Loopback(FreePort()));
	CHECK(connection != nullptr);
	CHECK(connection && connection->Send(MakePacket(data_type::COMMAND, 1, 10, 1)));
	const auto start = steady::now();
	CHECK(Pump({ &loop }, [&] { return client.Disconnected.size() == 1; }, 10000));
	std::printf("  failed after %lld ms\n", static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - start).count()));
	if (!client.Disconnected.empty()) CHECK(client.Disconnected[0].second == disconnect_reason::CONNECT_FAILED);
	CHECK(client.Connected.empty());
	CHECK(connection && !connection->IsOpen());
}

static void TestTcpIpv6() {
	std::printf("TestTcpIpv6\n");
	message_pool pool(16 << 20, 1 << 16);
	recorder server, client;
	io_loop serverLoop(server, pool), clientLoop(client, pool);
	tcp_listener* listener = serverLoop.Listen(AnyIpv6());
	CHECK(listener != nullptr);
	if (!listener) return;
	endpoint ipv6Loopback = AnyIpv6();
	ipv6Loopback.Address[15] = 1;
	ipv6Loopback.Port = listener->Local().Port;
	auto overIpv4 = clientLoop.Connect(Loopback(listener->Local().Port));
	CHECK(Pump({ &serverLoop, &clientLoop }, [&] { return server.Connected.size() == 1 && client.Connected.size() == 1; }));
	auto overIpv6 = clientLoop.Connect(ipv6Loopback);
	CHECK(Pump({ &serverLoop, &clientLoop }, [&] { return server.Connected.size() == 2 && client.Connected.size() == 2; }));
	if (server.Connected.size() != 2) return;
	CHECK(server.Connected[0]->Remote().Family == ip_family::IPV4);
	CHECK(server.Connected[1]->Remote().Family == ip_family::IPV6);
	const auto packet = MakePacket(data_type::AUTH, 0, 30, 9);
	CHECK(overIpv6->Send(packet));
	CHECK(Pump({ &serverLoop, &clientLoop }, [&] { return server.Packets.size() == 1; }));
	CHECK(!server.Packets.empty() && server.Packets[0] == packet);
}

static void TestWake() {
	std::printf("TestWake\n");
	message_pool pool(1 << 20, 1 << 16);
	recorder handler;
	io_loop loop(handler, pool);
	loop.Wake();
	loop.Wake();
	auto start = steady::now();
	loop.RunOnce(5000);
	CHECK(steady::now() - start < std::chrono::milliseconds(500));
	// Consumed: the next wait is a real wait.
	start = steady::now();
	loop.RunOnce(30);
	CHECK(steady::now() - start >= std::chrono::milliseconds(20));

	std::thread waker([&] {
		std::this_thread::sleep_for(std::chrono::milliseconds(50));
		loop.Wake();
	});
	start = steady::now();
	loop.RunOnce(5000);
	const auto elapsed = steady::now() - start;
	CHECK(elapsed >= std::chrono::milliseconds(30) && elapsed < std::chrono::milliseconds(1000));
	waker.join();
}

static void TestDestroyOpen() {
	std::printf("TestDestroyOpen\n");
	std::shared_ptr<tcp_connection> client;
	std::shared_ptr<tcp_connection> server;
	message_pool pool(16 << 20, 1 << 16);
	recorder serverEvents, clientEvents;
	{
		io_loop serverLoop(serverEvents, pool), clientLoop(clientEvents, pool);
		tcp_listener* listener = serverLoop.Listen(Loopback(0));
		CHECK(listener != nullptr);
		if (!listener) return;
		clientLoop.OpenUdp(Loopback(0));
		client = clientLoop.Connect(Loopback(listener->Local().Port));
		CHECK(Pump({ &serverLoop, &clientLoop }, [&] { return serverEvents.Connected.size() == 1 && clientEvents.Connected.size() == 1; }));
		if (serverEvents.Connected.empty()) return;
		server = serverEvents.Connected[0];
		for (uint32_t index = 0; index < 100; ++index) client->Send(MakePacket(data_type::VIDEO, index + 1, 1000, index));
	}
	CHECK(serverEvents.Disconnected.empty() && clientEvents.Disconnected.empty());
	CHECK(!client->IsOpen() && !server->IsOpen());
	CHECK(!client->Send(MakePacket(data_type::COMMAND, 1, 10, 1)));
	client->Close(true);
	server->Close(false);
	serverEvents.Packets.clear();
	serverEvents.Connected.clear();
	clientEvents.Connected.clear();
	client.reset();
	server.reset();
	CHECK(pool.BuffersInUse() == 0);
}

// Closes a socket from its own handler on its first datagram, and counts what reaches it after.
struct closing_handler final : io_handler {
	io_loop* Loop = nullptr;
	udp_socket* Closing = nullptr;
	bool IsClosed = false;
	uint32_t AfterClose = 0;
	uint32_t Others = 0;

	void OnDatagram(udp_socket& socket, const endpoint&, message&) override {
		if (&socket != Closing) {
			++Others;
			return;
		}
		if (IsClosed) {
			++AfterClose;
			return;
		}
		IsClosed = true;
		Loop->CloseUdp(&socket);
	}
	void OnConnected(const std::shared_ptr<tcp_connection>&, tcp_listener*) override {}
	void OnPacket(tcp_connection&, message&) override {}
	void OnDisconnected(tcp_connection&, disconnect_reason) override {}
};

static void TestCloseUdp() {
	std::printf("TestCloseUdp\n");
	message_pool pool(64 << 20, 1 << 20);
	recorder events, senderEvents;
	const auto hello = MakePacket(data_type::RAW, 1, 100, 1);
	auto startedAt = steady::now();
	{
		io_loop loop(events, pool), senderLoop(senderEvents, pool);
		udp_socket* sender = senderLoop.OpenUdp(Loopback(0));
		udp_socket* closed = loop.OpenUdp(Loopback(0));
		udp_socket* kept = loop.OpenUdp(Loopback(0));
		CHECK(sender && closed && kept);
		if (!sender || !closed || !kept) return;
		const uint16_t closedPort = closed->Local().Port;
		const uint16_t keptPort = kept->Local().Port;

		// Closed from outside the handler: its port is free again, what is sent to it no longer arrives, the other one works.
		CHECK(closed->SendTo(Loopback(sender->Local().Port), hello));
		CHECK(Pump({ &loop, &senderLoop }, [&] { return senderEvents.Datagrams.size() == 1; }));
		loop.CloseUdp(closed);
		loop.CloseUdp(nullptr);
		for (int index = 0; index < 10; ++index) sender->SendTo(Loopback(closedPort), hello);
		CHECK(sender->SendTo(Loopback(keptPort), hello));
		CHECK(Pump({ &loop, &senderLoop }, [&] { return events.Datagrams.size() == 1; }));
		Pump({ &loop, &senderLoop }, [] { return false; }, 50);
		CHECK(events.Datagrams.size() == 1 && events.Datagrams[0].Socket == kept);
		udp_socket* reopened = loop.OpenUdp(Loopback(closedPort));
		CHECK(reopened != nullptr);
		if (reopened) loop.CloseUdp(reopened);

		// Opened, used and closed many times: nothing stays behind.
		events.Datagrams.clear();
		for (int cycle = 0; cycle < 500; ++cycle) {
			udp_socket* brief = loop.OpenUdp(Loopback(0));
			CHECK(brief != nullptr);
			if (!brief) break;
			brief->SendTo(Loopback(keptPort), hello);
			sender->SendTo(Loopback(brief->Local().Port), hello);
			loop.RunOnce(0);
			loop.CloseUdp(brief);
			if (cycle % 10 == 0) loop.RunOnce(0);
		}
		Pump({ &loop, &senderLoop }, [&] {
			size_t toKept = 0;
			for (const auto& datagram : events.Datagrams) toKept += datagram.Socket == kept;
			return toKept == 500;
		}, 2000);
		size_t toKept = 0;
		for (const auto& datagram : events.Datagrams) toKept += datagram.Socket == kept;
		CHECK(toKept == 500);
		startedAt = steady::now();
	}
	const auto destroyMs = std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - startedAt).count();
	std::printf("  loop closed in %lld ms\n", static_cast<long long>(destroyMs));
	CHECK(destroyMs < 1000);
	events.Datagrams.clear();
	CHECK(pool.BuffersInUse() == 0);

	// Closed by its own handler on the first of a burst: nothing more reaches it, the other socket still receives.
	closing_handler closer;
	{
		io_loop loop(closer, pool), senderLoop(senderEvents, pool);
		closer.Loop = &loop;
		udp_socket* sender = senderLoop.OpenUdp(Loopback(0));
		closer.Closing = loop.OpenUdp(Loopback(0));
		udp_socket* kept = loop.OpenUdp(Loopback(0));
		CHECK(sender && closer.Closing && kept);
		if (!sender || !closer.Closing || !kept) return;
		const endpoint closing = Loopback(closer.Closing->Local().Port);
		for (int index = 0; index < 200; ++index) sender->SendTo(closing, hello);
		CHECK(sender->SendTo(Loopback(kept->Local().Port), hello));
		CHECK(Pump({ &loop, &senderLoop }, [&] { return closer.IsClosed && closer.Others == 1; }));
		Pump({ &loop, &senderLoop }, [] { return false; }, 50);
		CHECK(closer.AfterClose == 0);
	}
	senderEvents.Datagrams.clear();
	CHECK(pool.BuffersInUse() == 0);
}

int main() {
	TestUdp();
	TestUdpBatch();
	TestCloseUdp();
	TestTcpBasic();
	TestTcpAbort();
	TestTcpThreads();
	TestMalformed();
	TestLinger();
	TestStaleDrop();
	TestQueueFull();
	TestPauseReceive();
	TestConnectFailed();
	TestTcpIpv6();
	TestWake();
	TestDestroyOpen();
	if (g_Failures == 0) std::printf("ALL PASSED\n");
	else std::printf("%d FAILURES\n", g_Failures);
	return g_Failures == 0 ? 0 : 1;
}
