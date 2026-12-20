// Phase 4 tests: session_link and server_session over an in-memory wire with a simulated clock, the crypto wrapper,
// sealed packets, AUTH answers, address migration and the TCP mode.
#if defined(__GNUC__) && !defined(__clang__)
// The counting operator new/delete below pair malloc with free; GCC sees free() on operator new memory once inlined.
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <new>
#include <random>
#include <thread>
#include <vector>

#include "network_aead.h"
#include "network_session.h"
#include "ThirdParty/monocypher/monocypher.h"

static std::atomic<uint64_t> g_Allocations{ 0 };
void* operator new(size_t size) {
	g_Allocations.fetch_add(1, std::memory_order_relaxed);
	if (void* memory = std::malloc(size ? size : 1)) return memory;
	throw std::bad_alloc();
}
void* operator new(size_t size, const std::nothrow_t&) noexcept {
	g_Allocations.fetch_add(1, std::memory_order_relaxed);
	return std::malloc(size ? size : 1);
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, size_t) noexcept { std::free(memory); }
void operator delete(void* memory, const std::nothrow_t&) noexcept { std::free(memory); }

static int g_Failures = 0;
#define CHECK(condition) do { if (!(condition)) { ++g_Failures; std::printf("  FAILED line %d: %s\n", __LINE__, #condition); } } while (0)

using namespace net;

struct received_message {
	message_info Info;
	std::vector<uint8_t> Bytes;
	uint64_t DeliveredUs = 0;
};

struct test_host final : link_host, server_session_host {
	std::vector<std::vector<uint8_t>> Outbox;
	// From a session_link: what each datagram of Outbox holds.
	std::vector<packet_contents> Contents;
	// From a server_session: where each datagram of Outbox goes.
	std::vector<endpoint> Destinations;
	// Every datagram a server_session sent, never cleared.
	std::vector<std::pair<endpoint, size_t>> SentLog;
	std::vector<received_message> Delivered;
	bool IsDiscarding = false;
	uint32_t SignatureSeed = 0x1000;
	int Connected = 0;
	int Closed = 0;
	close_reason LastCloseReason = close_reason::NONE;
	session_state StateWhenClosed = session_state::AUTHENTICATING;
	int Migrated = 0;
	endpoint MigratedFrom;
	session_state StateWhenMigrated = session_state::AUTHENTICATING;
	// The simulated clock, when set: stamps Delivered.
	const uint64_t* Clock = nullptr;
	int RateChanges = 0;
	uint64_t LastRate = 0;

	void SendDatagram(session_link&, std::span<const uint8_t> datagram, datagram_route, packet_contents contents) override {
		if (IsDiscarding) return;
		Outbox.emplace_back(datagram.begin(), datagram.end());
		Contents.push_back(contents);
	}
	void SendDatagram(server_session&, const endpoint& to, std::span<const uint8_t> datagram, packet_contents) override {
		SentLog.emplace_back(to, datagram.size());
		if (IsDiscarding) return;
		Outbox.emplace_back(datagram.begin(), datagram.end());
		Destinations.push_back(to);
	}
	void DeliverMessage(session_link&, message& received) override { Keep(received); }
	void DeliverMessage(server_session&, message& received) override { Keep(received); }
	void Keep(const message& received) {
		Delivered.push_back({ received.Info, { received.Data().begin(), received.Data().end() }, Clock ? *Clock : 0 });
	}
	void OnRateChanged(session_link&, uint64_t bytesPerSecond) override {
		++RateChanges;
		LastRate = bytesPerSecond;
	}
	uint32_t NextSignature() override { SignatureSeed = SignatureSeed * 1664525u + 1013904223u; return SignatureSeed; }
	void OnSessionConnected(server_session&) override { ++Connected; }
	void OnSessionMigrated(server_session& session, const endpoint& previous) override {
		++Migrated;
		MigratedFrom = previous;
		StateWhenMigrated = session.State();
	}
	void OnSessionClosed(server_session& session, close_reason reason) override {
		++Closed;
		LastCloseReason = reason;
		StateWhenClosed = session.State();
	}

	void Clear() {
		Outbox.clear();
		Destinations.clear();
	}
	size_t CountTo(const endpoint& to) const {
		return static_cast<size_t>(std::count_if(SentLog.begin(), SentLog.end(), [&](const auto& sent) { return sent.first == to; }));
	}
	uint64_t BytesTo(const endpoint& to) const {
		uint64_t bytes = 0;
		for (const auto& sent : SentLog) if (sent.first == to) bytes += sent.second;
		return bytes;
	}
};

static crypto::session_keys MakeKeys() {
	const crypto::key_exchange_pair client = crypto::key_exchange_pair::Generate();
	const crypto::key_exchange_pair server = crypto::key_exchange_pair::Generate();
	crypto::secret_key shared;
	if (!crypto::KeyExchange(shared, client.Secret, server.Public)) std::abort();
	return crypto::DeriveSessionKeys(shared, client.Public, server.Public);
}

static const crypto::session_keys g_Keys = MakeKeys();

// Seals a crafted datagram (header and plain payload) as a link does.
static std::vector<uint8_t> SealCrafted(std::vector<uint8_t> datagram, const crypto::secret_key& key, uint64_t packetNumber) {
	packet_header header;
	std::memcpy(&header, datagram.data(), HeaderSize);
	header.PacketNumber = packetNumber;
	header.PayloadSize = static_cast<uint16_t>(datagram.size() - HeaderSize + PacketTagSize);
	std::memcpy(datagram.data(), &header, HeaderSize);
	crypto::mac tag;
	crypto::SealPacket({ datagram.data() + HeaderSize, datagram.size() - HeaderSize }, tag, key, packetNumber, { datagram.data(), HeaderSize });
	datagram.insert(datagram.end(), tag.begin(), tag.end());
	return datagram;
}

// Opens a sealed datagram as its receiver would: the header with the opened PayloadSize, then the plain payload. Empty if not authentic.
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

// The data of the first frame of a sealed datagram, when of this type; empty if not authentic.
static std::vector<uint8_t> OpenedPayload(const std::vector<uint8_t>& datagram, const crypto::secret_key& key, data_type type) {
	const std::vector<uint8_t> opened = OpenSealed(datagram, key);
	if (opened.size() <= HeaderSize) return {};
	uint32_t offset = 0;
	frame value;
	if (!ReadFrame({ opened.data() + HeaderSize, opened.size() - HeaderSize }, offset, value) || value.Type != type) return {};
	return { value.Data.begin(), value.Data.end() };
}

// One frame, as a link writes it.
static std::vector<uint8_t> FrameBytes(data_type type, std::span<const uint8_t> data, uint32_t sequence = 0, uint16_t index = 0,
	uint16_t count = 1) {
	frame value;
	value.Type = type;
	value.Sequence = sequence;
	value.FragmentIndex = index;
	value.FragmentCount = count;
	value.Data = data;
	std::vector<uint8_t> bytes(FrameSize(type, count > 1, data.size()));
	CHECK(WriteFrame(bytes, value) == bytes.size());
	return bytes;
}

// A header and its payload as given, PayloadSize set: sealed by SealCrafted, or never.
static std::vector<uint8_t> Datagram(packet_header header, std::span<const uint8_t> payload) {
	header.PayloadSize = static_cast<uint16_t>(payload.size());
	std::vector<uint8_t> datagram(HeaderSize + payload.size());
	std::memcpy(datagram.data(), &header, HeaderSize);
	if (!payload.empty()) std::memcpy(datagram.data() + HeaderSize, payload.data(), payload.size());
	return datagram;
}

// The tests of the protocol send at once; the pacer has tests of its own.
static session_config WithPacing(session_config config, bool isPaced) {
	config.IsPaced = isPaced;
	return config;
}

struct direction {
	struct in_flight { uint64_t DeliverAtUs; std::vector<uint8_t> Bytes; };
	std::vector<in_flight> Queue;
	double Loss = 0;
	double Duplicate = 0;
	uint64_t LatencyUs = 0;
	uint64_t JitterUs = 0;  // also reorders
	// Jitter in multiples of this: a step's, so that a packet never arrives a whole step faster than the others because it
	// drew a jitter of exactly 0 (between steps, a packet arrives at the next one).
	uint64_t JitterStepUs = 1;
	// As TCP delivers: a packet never passes the one before it, it waits behind it.
	bool IsInOrder = false;
	uint64_t LastDeliverUs = 0;
	// A bottleneck: bytes per second, and the bytes its queue holds before dropping (0: none).
	uint64_t Bandwidth = 0;
	uint64_t QueueLimit = 0;
	uint64_t BusyUntilUs = 0;
	uint64_t Dropped = 0;
};

// Two links of one session over a simulated network.
struct simulation {
	session_config Config;
	transport_type Transport;
	message_pool Pool{ 256u << 20, 1u << 20 };
	test_host ServerHost, ClientHost;
	session_link Server{ session_role::SERVER, Transport, Config, Pool, ServerHost };
	session_link Client{ session_role::CLIENT, Transport, Config, Pool, ClientHost };
	direction ToClient, ToServer;
	uint64_t NowUs = 1'000'000;
	// The client's clock: ClientOffsetUs ahead of NowUs at the start, and running ClientDriftPpm faster.
	int64_t ClientOffsetUs = 0;
	double ClientDriftPpm = 0;
	std::mt19937_64 Random{ 42 };
	std::map<receive_status, int> ServerStatuses, ClientStatuses;

	explicit simulation(session_config config = {}, transport_type transport = transport_type::UDP, bool isPaced = false)
		: Config(WithPacing(config, isPaced)), Transport(transport) {
		Server.Open(7, 0xABCD1234, g_Keys, NowUs);
		Client.Open(7, 0xABCD1234, g_Keys, NowUs);
		ServerHost.Clock = &NowUs;
		ClientHost.Clock = &NowUs;
	}

	double Draw() { return std::uniform_real_distribution<double>(0, 1)(Random); }

	uint64_t ClientNowUs() const {
		return NowUs + ClientOffsetUs + static_cast<int64_t>(ClientDriftPpm * 1e-6 * static_cast<double>(NowUs - 1'000'000));
	}

	void Post(std::vector<std::vector<uint8_t>>& outbox, direction& path) {
		for (auto& bytes : outbox) {
			if (Draw() < path.Loss) continue;
			uint64_t leaveUs = NowUs;
			if (path.Bandwidth != 0) {
				const uint64_t startUs = (std::max)(NowUs, path.BusyUntilUs);
				const uint64_t backlog = (startUs - NowUs) * path.Bandwidth / 1'000'000;
				if (backlog + bytes.size() > path.QueueLimit) {
					++path.Dropped;
					continue;
				}
				path.BusyUntilUs = startUs + bytes.size() * 1'000'000 / path.Bandwidth;
				leaveUs = path.BusyUntilUs;
			}
			const int copies = Draw() < path.Duplicate ? 2 : 1;
			for (int copy = 0; copy < copies; ++copy) {
				const uint64_t jitter = path.JitterUs ? Random() % (path.JitterUs / path.JitterStepUs) * path.JitterStepUs : 0;
				uint64_t deliverUs = leaveUs + path.LatencyUs + jitter;
				if (path.IsInOrder) {
					deliverUs = (std::max)(deliverUs, path.LastDeliverUs);
					path.LastDeliverUs = deliverUs;
				}
				path.Queue.push_back({ deliverUs, bytes });
			}
		}
		outbox.clear();
	}

	static receive_status Inject(session_link& link, message_pool& pool, std::span<const uint8_t> bytes, uint64_t nowUs) {
		message datagram = pool.Acquire(static_cast<uint32_t>(bytes.size()));
		std::memcpy(datagram.Data().data(), bytes.data(), bytes.size());
		packet_header header;
		if (ReadHeader(datagram.Data(), header) != header_status::VALID) return receive_status::MALFORMED;
		return link.Receive(header, datagram, nowUs);
	}

	void Arrive(direction& path, session_link& link, std::map<receive_status, int>& statuses, uint64_t linkNowUs) {
		std::stable_sort(path.Queue.begin(), path.Queue.end(), [](auto& left, auto& right) { return left.DeliverAtUs < right.DeliverAtUs; });
		size_t due = 0;
		while (due < path.Queue.size() && path.Queue[due].DeliverAtUs <= NowUs) ++due;
		std::vector<direction::in_flight> arriving(std::make_move_iterator(path.Queue.begin()), std::make_move_iterator(path.Queue.begin() + static_cast<ptrdiff_t>(due)));
		path.Queue.erase(path.Queue.begin(), path.Queue.begin() + static_cast<ptrdiff_t>(due));
		for (auto& packet : arriving) ++statuses[Inject(link, Pool, packet.Bytes, linkNowUs)];
		if (!arriving.empty()) link.FlushAck(linkNowUs);
	}

	void Pump() {
		for (int round = 0; round < 4; ++round) {
			Post(ServerHost.Outbox, ToClient);
			Post(ClientHost.Outbox, ToServer);
			Arrive(ToClient, Client, ClientStatuses, ClientNowUs());
			Arrive(ToServer, Server, ServerStatuses, NowUs);
		}
	}

	void Step(uint64_t us) {
		NowUs += us;
		Server.Tick(NowUs);
		Client.Tick(ClientNowUs());
		Pump();
	}

	void Run(uint64_t totalUs, uint64_t stepUs = 1000) {
		for (uint64_t elapsed = 0; elapsed < totalUs; elapsed += stepUs) Step(stepUs);
	}
};

static std::vector<uint8_t> Pattern(size_t size, uint32_t seed) {
	std::vector<uint8_t> bytes(size);
	for (size_t index = 0; index < size; ++index) bytes[index] = static_cast<uint8_t>((index * 31 + seed * 7 + (index >> 8)) & 0xFF);
	return bytes;
}

// ====================================================================================================================

static void TestUnreliable() {
	std::printf("unreliable delivery\n");
	simulation sim;
	const std::vector<size_t> sizes = { 0, 1, 1159, 1160, 1161, 5000, 64 * 1024, 1u << 20 };
	uint32_t seed = 1;
	for (size_t size : sizes) CHECK(sim.Client.Send(data_type::VIDEO, Pattern(size, seed++), sim.NowUs));
	CHECK(!sim.Client.Send(data_type::VIDEO, Pattern((1u << 20) + 1, 0), sim.NowUs));
	CHECK(!sim.Client.Send(data_type::COMMAND, Pattern(10, 0), sim.NowUs));
	sim.Step(1000);

	CHECK(sim.ServerHost.Delivered.size() == sizes.size());
	seed = 1;
	for (size_t index = 0; index < sim.ServerHost.Delivered.size() && index < sizes.size(); ++index) {
		const auto& delivered = sim.ServerHost.Delivered[index];
		CHECK(delivered.Bytes == Pattern(sizes[index], seed++));
		CHECK(delivered.Info.Type == data_type::VIDEO && delivered.Info.Sequence == index + 1 && delivered.Info.ClientId == 7);
	}
	CHECK(sim.Pool.BuffersInUse() == 0);

	// Replays of every datagram of a message, and reordered fragments.
	sim.ServerHost.Delivered.clear();
	sim.Client.Send(data_type::AUDIO, Pattern(10'000, 9), sim.NowUs);
	auto datagrams = sim.ClientHost.Outbox;
	sim.ClientHost.Outbox.clear();
	std::shuffle(datagrams.begin(), datagrams.end(), sim.Random);
	for (auto& bytes : datagrams) simulation::Inject(sim.Server, sim.Pool, bytes, sim.NowUs);
	int replayed = 0;
	for (auto& bytes : datagrams) replayed += simulation::Inject(sim.Server, sim.Pool, bytes, sim.NowUs) == receive_status::REPLAYED;
	CHECK(sim.ServerHost.Delivered.size() == 1 && sim.ServerHost.Delivered[0].Bytes == Pattern(10'000, 9));
	CHECK(replayed == static_cast<int>(datagrams.size()));

	// A lost fragment: the message expires, the next one gets through.
	sim.ServerHost.Delivered.clear();
	sim.Client.Send(data_type::RAW, Pattern(5000, 3), sim.NowUs);
	sim.ClientHost.Outbox.erase(sim.ClientHost.Outbox.begin() + 2);
	sim.Pump();
	CHECK(sim.ServerHost.Delivered.empty());
	CHECK(sim.Pool.BuffersInUse() == 1);
	sim.Run(600'000, 10'000);
	CHECK(sim.Server.Stats().IncompleteDropped == 1);
	CHECK(sim.Pool.BuffersInUse() == 0);
	sim.Client.Send(data_type::RAW, Pattern(5000, 4), sim.NowUs);
	sim.Pump();
	CHECK(sim.ServerHost.Delivered.size() == 1);

	// More messages in reassembly than the channel holds: the oldest are dropped.
	sim.ServerHost.Delivered.clear();
	std::vector<std::vector<uint8_t>> lastFragments;
	for (int message = 0; message < 10; ++message) {
		sim.Client.Send(data_type::RAW, Pattern(3000, 20 + message), sim.NowUs);
		lastFragments.push_back(sim.ClientHost.Outbox.back());
		sim.ClientHost.Outbox.pop_back();
	}
	sim.Pump();
	for (auto& bytes : lastFragments) simulation::Inject(sim.Server, sim.Pool, bytes, sim.NowUs);
	CHECK(sim.ServerHost.Delivered.size() == MaxPartialMessages);
	CHECK(sim.Server.Stats().IncompleteDropped == 1 + 10 - MaxPartialMessages);
}

static void TestReplayWindow() {
	std::printf("replay window\n");
	simulation sim;
	std::vector<std::vector<uint8_t>> sent;
	for (int message = 0; message < 200; ++message) {
		sim.Client.Send(data_type::AUDIO, Pattern(100, message), sim.NowUs);
		sent.push_back(sim.ClientHost.Outbox.back());
	}
	sim.ClientHost.Outbox.clear();
	// Newest first, then all again: whole messages older than the channel's window are only late, their copies are dropped
	// by the packet window.
	for (int index = 199; index >= 0; --index) simulation::Inject(sim.Server, sim.Pool, sent[static_cast<size_t>(index)], sim.NowUs);
	CHECK(sim.ServerHost.Delivered.size() == sent.size());
	for (auto& bytes : sent) CHECK(simulation::Inject(sim.Server, sim.Pool, bytes, sim.NowUs) == receive_status::REPLAYED);
	CHECK(sim.ServerHost.Delivered.size() == sent.size() && sim.Server.Stats().DuplicatesDropped == sent.size());

	// A fragment older than the window may belong to a message completed or dropped: it does not open a new one.
	sim.ServerHost.Delivered.clear();
	sim.Client.Send(data_type::AUDIO, Pattern(3000, 1), sim.NowUs);
	const std::vector<std::vector<uint8_t>> fragments = sim.ClientHost.Outbox;
	sim.ClientHost.Outbox.clear();
	CHECK(fragments.size() > 1);
	for (uint32_t message = 0; message < ReplayWindow; ++message) sim.Client.Send(data_type::AUDIO, Pattern(100, message), sim.NowUs);
	sim.Pump();
	CHECK(sim.ServerHost.Delivered.size() == ReplayWindow);
	const uint64_t dropped = sim.Server.Stats().DuplicatesDropped;
	for (auto& bytes : fragments) CHECK(simulation::Inject(sim.Server, sim.Pool, bytes, sim.NowUs) == receive_status::IGNORED);
	CHECK(sim.ServerHost.Delivered.size() == ReplayWindow && sim.Server.Stats().DuplicatesDropped == dropped + fragments.size());
	CHECK(sim.Pool.BuffersInUse() == 0);
}

static void TestReliable(double loss, double duplicate, uint64_t latencyUs, uint64_t jitterUs, int count) {
	std::printf("reliable delivery: loss %.0f%%, duplicates %.0f%%, latency %llu ms, jitter %llu ms, %d COMMANDs\n",
		loss * 100, duplicate * 100, static_cast<unsigned long long>(latencyUs / 1000), static_cast<unsigned long long>(jitterUs / 1000), count);
	session_config config;
	config.ReliableTimeoutMs = 60'000;
	config.IdleTimeoutMs = 60'000;
	simulation sim(config);
	for (direction* path : { &sim.ToClient, &sim.ToServer }) {
		path->Loss = loss;
		path->Duplicate = duplicate;
		path->LatencyUs = latencyUs;
		path->JitterUs = jitterUs;
	}

	std::mt19937 sizes(7);
	std::vector<std::vector<uint8_t>> expected;
	for (int index = 0; index < count; ++index) {
		const size_t size = index % 50 == 0 ? config.MaxReliableMessageSize : sizes() % 3000;
		expected.push_back(Pattern(size, static_cast<uint32_t>(index)));
	}

	size_t nextToSend = 0;
	size_t nextServerToSend = 0;
	int refusals = 0;
	for (int step = 0; step < 600'000 && (sim.ServerHost.Delivered.size() < expected.size() || sim.ClientHost.Delivered.size() < expected.size()); ++step) {
		// Both ways at once: the acknowledgements ride on the other side's COMMANDs.
		while (nextToSend < expected.size() && sim.Client.SendReliable(expected[nextToSend], sim.NowUs)) ++nextToSend;
		while (nextServerToSend < expected.size() && sim.Server.SendReliable(expected[nextServerToSend], sim.NowUs)) ++nextServerToSend;
		if (nextToSend < expected.size()) ++refusals;
		sim.Step(1000);
	}
	sim.Run(5'000'000, 1000);

	CHECK(sim.ServerHost.Delivered.size() == expected.size());
	CHECK(sim.ClientHost.Delivered.size() == expected.size());
	bool isInOrder = true;
	for (size_t index = 0; index < sim.ServerHost.Delivered.size() && index < expected.size(); ++index) {
		isInOrder &= sim.ServerHost.Delivered[index].Bytes == expected[index] && sim.ServerHost.Delivered[index].Info.Sequence == index + 1;
		isInOrder &= sim.ServerHost.Delivered[index].Info.Type == data_type::COMMAND;
	}
	CHECK(isInOrder);
	CHECK(sim.Client.ReliableInFlight() == 0 && sim.Server.ReliableInFlight() == 0);
	CHECK(!sim.Client.IsReliableTimedOut(sim.NowUs));
	CHECK(sim.Pool.BuffersInUse() == 0);
	const link_stats& stats = sim.Client.Stats();
	std::printf("  client: %llu datagrams, %llu resends, window refusals %d, RTT %llu us (+-%llu), server dups %llu\n",
		static_cast<unsigned long long>(stats.DatagramsSent), static_cast<unsigned long long>(stats.Resends), refusals,
		static_cast<unsigned long long>(sim.Client.RttUs()), static_cast<unsigned long long>(sim.Client.RttVariationUs()),
		static_cast<unsigned long long>(sim.Server.Stats().DuplicatesDropped));
}

static void TestReliableLimits() {
	std::printf("reliable window, size and timeout\n");
	simulation sim;
	sim.ToServer.Loss = 1.0;
	for (uint32_t index = 0; index < ReliableWindow; ++index) CHECK(sim.Client.SendReliable(Pattern(10, index), sim.NowUs));
	CHECK(!sim.Client.SendReliable(Pattern(10, 0), sim.NowUs));
	CHECK(sim.Client.ReliableInFlight() == ReliableWindow);
	CHECK(!sim.Client.SendReliable(Pattern(sim.Config.MaxReliableMessageSize + 1, 0), sim.NowUs));

	sim.Run(9'900'000, 10'000);
	CHECK(!sim.Client.IsReliableTimedOut(sim.NowUs));
	sim.Run(200'000, 10'000);
	CHECK(sim.Client.IsReliableTimedOut(sim.NowUs));
	// Doubling up to 1 s: about 6 sends in 1.5 s, then one per second.
	const uint64_t perCommand = sim.Client.Stats().Resends / ReliableWindow;
	std::printf("  resends per COMMAND in 10 s: %llu\n", static_cast<unsigned long long>(perCommand));
	CHECK(perCommand >= 10 && perCommand <= 20);
}

// A receiver's queue delays the acknowledgements beyond the RTT measured: nothing is resent while it keeps the order.
// A COMMAND lost while later ones arrive is resent at about one RTT, before MinResendDelayUs.
static void TestFastResend() {
	std::printf("resends: queueing, fast resend\n");
	simulation sim;
	sim.ToServer.LatencyUs = sim.ToClient.LatencyUs = 500;
	uint32_t sent = 0;
	for (; sent < 20; ++sent) CHECK(sim.Client.SendReliable(Pattern(100, sent), sim.NowUs));
	sim.Run(100'000);
	CHECK(sim.ServerHost.Delivered.size() == sent && sim.Client.RttUs() < 5'000);

	// 40 ms of queueing, in order: above the RTT and the former 20 ms floor.
	sim.ToServer.LatencyUs = 40'000;
	for (; sent < 120; ++sent) CHECK(sim.Client.SendReliable(Pattern(2000, sent), sim.NowUs));
	sim.Run(200'000);
	CHECK(sim.ServerHost.Delivered.size() == sent && sim.Client.ReliableInFlight() == 0);
	CHECK(sim.Client.Stats().Resends == 0 && sim.Server.Stats().DuplicatesDropped == 0);

	// Settles back to a short RTT, then one COMMAND is lost and the next two arrive.
	sim.ToServer.LatencyUs = 500;
	sim.Run(2'000'000);
	for (; sent < 200; ++sent) CHECK(sim.Client.SendReliable(Pattern(100, sent), sim.NowUs));
	sim.Run(100'000);
	CHECK(sim.Client.RttUs() < 5'000);
	sim.ToServer.Loss = 1.0;
	CHECK(sim.Client.SendReliable(Pattern(100, sent++), sim.NowUs));
	sim.Post(sim.ClientHost.Outbox, sim.ToServer);
	sim.ToServer.Loss = 0.0;
	CHECK(sim.Client.SendReliable(Pattern(100, sent++), sim.NowUs));
	CHECK(sim.Client.SendReliable(Pattern(100, sent++), sim.NowUs));
	sim.Run(20'000);
	CHECK(sim.ServerHost.Delivered.size() == sent && sim.Client.ReliableInFlight() == 0);
	CHECK(sim.Client.Stats().Resends == 1 && sim.Client.Stats().FastResends == 1);
	bool isInOrder = true;
	for (uint32_t index = 0; index < sim.ServerHost.Delivered.size(); ++index) {
		isInOrder = isInOrder && sim.ServerHost.Delivered[index].Info.Sequence == index + 1;
	}
	CHECK(isInOrder);
}

// Messages sent with isFlushed false share packets, and a pure acknowledgement is an empty packet.
static void TestPacking() {
	std::printf("packing\n");
	simulation sim;
	sim.Run(100'000);
	const auto take = [&](test_host& host) {
		std::vector<std::vector<uint8_t>> sent = std::move(host.Outbox);
		host.Outbox.clear();
		host.Contents.clear();
		return sent;
	};
	const auto deliver = [&](const std::vector<std::vector<uint8_t>>& datagrams, session_link& link) {
		for (const auto& bytes : datagrams) CHECK(simulation::Inject(link, sim.Pool, bytes, sim.NowUs) == receive_status::ACCEPTED);
		link.FlushAck(sim.NowUs);
	};
	const auto deliveredMatch = [&](size_t from, std::initializer_list<std::pair<data_type, std::vector<uint8_t>>> expected) {
		bool isMatch = sim.ServerHost.Delivered.size() == from + expected.size();
		size_t index = from;
		for (const auto& [type, bytes] : expected) {
			isMatch = isMatch && index < sim.ServerHost.Delivered.size() && sim.ServerHost.Delivered[index].Info.Type == type
				&& sim.ServerHost.Delivered[index].Bytes == bytes;
			++index;
		}
		return isMatch;
	};

	// Three RAWs and a COMMAND in one packet; the COMMAND comes back acknowledged by an empty packet.
	size_t from = sim.ServerHost.Delivered.size();
	for (uint32_t index = 0; index < 3; ++index) CHECK(sim.Client.Send(data_type::RAW, Pattern(100, index), sim.NowUs, false));
	CHECK(sim.Client.SendReliable(Pattern(50, 9), sim.NowUs, false));
	CHECK(sim.ClientHost.Outbox.empty() && sim.Client.IsFlushPending());
	sim.Client.Flush(sim.NowUs);
	CHECK(!sim.Client.IsFlushPending());
	auto sent = take(sim.ClientHost);
	CHECK(sent.size() == 1 && sent[0].size() == HeaderSize + 3 * (SequencedFrameHeaderSize + 100) + FrameSize(data_type::COMMAND, false, 50) + PacketTagSize);
	deliver(sent, sim.Server);
	CHECK(deliveredMatch(from, { { data_type::RAW, Pattern(100, 0) }, { data_type::RAW, Pattern(100, 1) }, { data_type::RAW, Pattern(100, 2) },
		{ data_type::COMMAND, Pattern(50, 9) } }));
	auto acks = take(sim.ServerHost);
	CHECK(acks.size() == 1 && acks[0].size() == HeaderSize + PacketTagSize);
	CHECK(sim.Client.ReliableInFlight() == 1);
	for (const auto& bytes : acks) CHECK(simulation::Inject(sim.Client, sim.Pool, bytes, sim.NowUs) == receive_status::ACCEPTED);
	CHECK(sim.Client.ReliableInFlight() == 0);
	sim.Client.FlushAck(sim.NowUs);
	CHECK(sim.ClientHost.Outbox.empty());  // an acknowledgement is not acknowledged

	// A frame that does not fit sends the packet being filled: ten 100-byte RAWs fill one.
	from = sim.ServerHost.Delivered.size();
	for (uint32_t index = 0; index < 20; ++index) CHECK(sim.Client.Send(data_type::RAW, Pattern(100, index), sim.NowUs, false));
	CHECK(sim.ClientHost.Outbox.size() == 1);
	sim.Client.Flush(sim.NowUs);
	sent = take(sim.ClientHost);
	CHECK(sent.size() == 2 && sent[0].size() == HeaderSize + 10 * (SequencedFrameHeaderSize + 100) + PacketTagSize);
	deliver(sent, sim.Server);
	CHECK(sim.ServerHost.Delivered.size() == from + 20);
	bool isInOrder = true;
	for (uint32_t index = 0; index < 20 && from + index < sim.ServerHost.Delivered.size(); ++index) {
		isInOrder = isInOrder && sim.ServerHost.Delivered[from + index].Bytes == Pattern(100, index);
	}
	CHECK(isInOrder);
	CHECK(sim.ServerHost.Outbox.empty());

	// Full fragments fill their packets; the last one shares its packet with the next message.
	from = sim.ServerHost.Delivered.size();
	const std::vector<uint8_t> video = Pattern(2 * MaxFragmentPayload + 100, 5);
	CHECK(sim.Client.Send(data_type::VIDEO, video, sim.NowUs, false));
	CHECK(sim.ClientHost.Outbox.size() == 2);
	CHECK(sim.Client.Send(data_type::AUDIO, Pattern(40, 6), sim.NowUs));
	CHECK(sim.ClientHost.Contents.size() == 3 && sim.ClientHost.Contents[2].Type == data_type::VIDEO);
	sent = take(sim.ClientHost);
	// A VIDEO fragment leaves the byte a COMMAND fragment's OrderGap takes.
	CHECK(sent.size() == 3 && sent[0].size() == MaxDatagramSize - OrderGapSize && sent[1].size() == MaxDatagramSize - OrderGapSize);
	CHECK(sent[2].size() == HeaderSize + FragmentFrameHeaderSize + 100 + SequencedFrameHeaderSize + 40 + PacketTagSize);
	deliver(sent, sim.Server);
	CHECK(deliveredMatch(from, { { data_type::VIDEO, video }, { data_type::AUDIO, Pattern(40, 6) } }));

	// What a TCP send queue may drop: packets of AUDIO and VIDEO only, named by their first frame.
	CHECK(sim.Client.Send(data_type::AUDIO, Pattern(10, 1), sim.NowUs, false));
	CHECK(sim.Client.Send(data_type::VIDEO, Pattern(10, 2), sim.NowUs));
	CHECK(sim.Client.Send(data_type::AUDIO, Pattern(10, 3), sim.NowUs, false));
	CHECK(sim.Client.Send(data_type::RAW, Pattern(10, 4), sim.NowUs));
	CHECK(sim.Client.Send(data_type::RAW, Pattern(10, 5), sim.NowUs, false));
	CHECK(sim.Client.Send(data_type::VIDEO, Pattern(10, 6), sim.NowUs));
	CHECK(sim.ClientHost.Contents.size() == 3);
	if (sim.ClientHost.Contents.size() == 3) {
		const packet_contents& media = sim.ClientHost.Contents[0];
		CHECK(media.Type == data_type::AUDIO && media.Sequence == sim.ServerHost.Delivered.back().Info.Sequence + 1);
		CHECK(sim.ClientHost.Contents[1].Type == data_type::UNKNOWN && sim.ClientHost.Contents[2].Type == data_type::UNKNOWN);
	}
	from = sim.ServerHost.Delivered.size();
	deliver(take(sim.ClientHost), sim.Server);
	CHECK(sim.ServerHost.Delivered.size() == from + 6);
	CHECK(sim.ServerStatuses[receive_status::MALFORMED] == 0 && sim.ClientStatuses[receive_status::MALFORMED] == 0);
}

static void TestSignatureAndRtt() {
	std::printf("signature roll, RTT, echo\n");
	simulation sim;
	for (direction* path : { &sim.ToClient, &sim.ToServer }) path->LatencyUs = 30'000;
	std::vector<uint32_t> signatures = { sim.Server.Signature() };
	for (int second = 0; second < 10; ++second) {
		for (int step = 0; step < 100; ++step) {
			sim.Client.Send(data_type::AUDIO, Pattern(200, 1), sim.NowUs);
			sim.Server.Send(data_type::AUDIO, Pattern(200, 2), sim.NowUs);
			sim.Step(10'000);
		}
		if (signatures.back() != sim.Server.Signature()) signatures.push_back(sim.Server.Signature());
	}
	std::printf("  signatures used in 10 s: %zu, RTT %llu us\n", signatures.size(), static_cast<unsigned long long>(sim.Client.RttUs()));
	CHECK(signatures.size() >= 6);
	CHECK(sim.Client.Signature() == sim.Server.Signature());
	CHECK(sim.ServerStatuses[receive_status::BAD_SIGNATURE] == 0 && sim.ClientStatuses[receive_status::BAD_SIGNATURE] == 0);
	CHECK(sim.ServerStatuses[receive_status::MALFORMED] == 0 && sim.ClientStatuses[receive_status::MALFORMED] == 0);
	CHECK(sim.ServerStatuses[receive_status::BAD_MAC] == 0 && sim.ClientStatuses[receive_status::BAD_MAC] == 0);
	CHECK(sim.Client.RttUs() >= 59'000 && sim.Client.RttUs() <= 61'000);
	CHECK(sim.Server.RttUs() >= 59'000 && sim.Server.RttUs() <= 61'000);

	sim.Client.SendEchoRequest(sim.NowUs);
	sim.Run(100'000, 1000);
	CHECK(sim.Client.Stats().LastEchoRttUs >= 59'000 && sim.Client.Stats().LastEchoRttUs <= 61'000);

	// A packet with a Signature two rolls old, and one with a wrong ClientId.
	sim.Client.Send(data_type::RAW, Pattern(10, 0), sim.NowUs);
	std::vector<uint8_t> forged = sim.ClientHost.Outbox.back();
	sim.ClientHost.Outbox.clear();
	std::memcpy(forged.data() + offsetof(packet_header, Signature), &signatures[signatures.size() - 3], 4);
	CHECK(simulation::Inject(sim.Server, sim.Pool, forged, sim.NowUs) == receive_status::BAD_SIGNATURE);
	const uint32_t otherClient = 8;
	std::memcpy(forged.data() + offsetof(packet_header, ClientId), &otherClient, 4);
	CHECK(simulation::Inject(sim.Server, sim.Pool, forged, sim.NowUs) == receive_status::BAD_SIGNATURE);

	// Idle after IdleTimeoutMs without a packet.
	sim.ToServer.Loss = 1.0;
	sim.Run(4'900'000, 10'000);
	CHECK(!sim.Server.IsIdle(sim.NowUs));
	sim.Run(200'000, 10'000);
	CHECK(sim.Server.IsIdle(sim.NowUs));
}

// The client's packets wait 3 s behind queued data: the server keeps signing with the old Signature that long.
static void TestSignatureBehindQueue() {
	std::printf("signature roll behind a 3 s queue\n");
	session_config config;
	config.IdleTimeoutMs = 60'000;
	simulation sim(config);
	sim.ToClient.LatencyUs = 30'000;
	sim.ToServer.LatencyUs = 3'000'000;
	const uint32_t first = sim.Server.Signature();
	for (int step = 0; step < 1000; ++step) {
		sim.Client.Send(data_type::AUDIO, Pattern(200, 1), sim.NowUs);
		sim.Server.Send(data_type::AUDIO, Pattern(200, 2), sim.NowUs);
		sim.Step(10'000);
	}
	CHECK(sim.Server.Signature() != first);
	CHECK(sim.ServerStatuses[receive_status::BAD_SIGNATURE] == 0 && sim.ClientStatuses[receive_status::BAD_SIGNATURE] == 0);
}

static void TestMalformedAndControl() {
	std::printf("malformed, too large, control\n");
	session_config config;
	config.MaxMessageSize = 10'000;
	config.MaxReliableMessageSize = 5'000;
	simulation sim(config);

	uint64_t craftedNumber = 600;
	auto craft = [&](data_type type, uint32_t sequence, uint16_t index, uint16_t count, size_t payloadSize, bool isSealed = true) {
		packet_header header;
		header.ClientId = 7;
		header.Signature = sim.Server.Signature();
		header.Timestamp = sim.NowUs;
		const std::vector<uint8_t> payload(payloadSize, 0x5A);
		std::vector<uint8_t> bytes = Datagram(header, FrameBytes(type, payload, sequence, index, count));
		if (isSealed) bytes = SealCrafted(bytes, g_Keys.ClientToServer, ++craftedNumber);
		return simulation::Inject(sim.Server, sim.Pool, bytes, sim.NowUs);
	};

	CHECK(craft(data_type::VIDEO, 0, 0, 1, 10) == receive_status::MALFORMED);
	CHECK(craft(data_type::VIDEO, 1, 0, 3, 100) == receive_status::MALFORMED);       // a middle fragment not full
	CHECK(craft(data_type::VIDEO, 2, 0, 3, MaxFragmentPayload) == receive_status::ACCEPTED);
	CHECK(craft(data_type::VIDEO, 2, 1, 4, MaxFragmentPayload) == receive_status::MALFORMED);  // count changed
	CHECK(craft(data_type::VIDEO, 3, 0, 10, MaxFragmentPayload) == receive_status::TOO_LARGE);  // 10 fragments > 10'000
	CHECK(craft(data_type::VIDEO, 3, 1, 10, MaxFragmentPayload) == receive_status::IGNORED);    // the rest of it
	CHECK(craft(data_type::VIDEO, 4, 8, 9, MaxFragmentPayload) == receive_status::TOO_LARGE);   // a full last fragment passes 10'000
	CHECK(craft(data_type::COMMAND, 1, 0, 6, MaxFragmentPayload) == receive_status::TOO_LARGE);   // 6 fragments > 5'000
	CHECK(craft(data_type::COMMAND, 1, 0, 65, MaxFragmentPayload) == receive_status::TOO_LARGE);
	CHECK(craft(data_type::COMMAND, ReliableWindow + 1, 0, 1, 10) == receive_status::MALFORMED);  // beyond the window
	CHECK(craft(data_type::COMMAND, 1, 0, 1, 10) == receive_status::ACCEPTED);
	CHECK(craft(data_type::COMMAND, 1, 0, 1, 10) == receive_status::IGNORED);
	// Not sealed: too short for a tag, or a tag that is the payload.
	CHECK(craft(data_type::CONTROL, 0, 0, 1, 0, false) == receive_status::BAD_MAC);
	CHECK(craft(data_type::AUTH, 0, 0, 1, 10, false) == receive_status::BAD_MAC);
	CHECK(craft(data_type::RAW, 1, 0, 1, 100, false) == receive_status::BAD_MAC);
	CHECK(sim.Pool.BuffersInUse() == 1);  // message 2 waits for its fragments

	// Control messages, through the links.
	sim.Server.SendProbe(0x1122334455667788ull, sim.NowUs);
	sim.Pump();
	CHECK(sim.ServerStatuses[receive_status::PROBE_ACKED] == 1 && sim.Server.ProbeNonce() == 0x1122334455667788ull);
	sim.Client.SendDisconnect(close_reason::LEAVING, sim.NowUs);
	sim.Pump();
	CHECK(sim.ServerStatuses[receive_status::DISCONNECTED] == 1 && sim.Server.PeerCloseReason() == close_reason::LEAVING);
}

// ====================================================================================================================

struct session_fixture {
	session_config Config;
	transport_type Transport;
	message_pool Pool{ 64u << 20, 1u << 20 };
	test_host Host, ClientHost;
	std::unique_ptr<session_definition> Definition;
	session_link Client{ session_role::CLIENT, Transport, Config, Pool, ClientHost };

	crypto::session_keys Keys = MakeKeys();
	endpoint ClientAddress = endpoint::Ipv4(192, 168, 1, 10, 50000);

	explicit session_fixture(session_config config = {}, transport_type transport = transport_type::UDP, bool isPaced = false)
		: Config(WithPacing(config, isPaced)), Transport(transport), Definition(server_session::MakeDefinition(Config)) {}

	receive_status Inject(server_session& session, std::span<const uint8_t> bytes, const endpoint& from, uint64_t nowUs) {
		message datagram = Pool.Acquire(static_cast<uint32_t>(bytes.size()));
		std::memcpy(datagram.Data().data(), bytes.data(), bytes.size());
		packet_header header;
		if (ReadHeader(datagram.Data(), header) != header_status::VALID) return receive_status::MALFORMED;
		return session.Receive(header, datagram, from, nowUs);
	}

	void Exchange(server_session& session, uint64_t nowUs) { Exchange(session, nowUs, ClientAddress); }

	// The client is at clientAt: it gets what the server sent there, and its packets come from there.
	void Exchange(server_session& session, uint64_t nowUs, const endpoint& clientAt) {
		for (size_t index = 0; index < Host.Outbox.size(); ++index) {
			if (index < Host.Destinations.size() && Host.Destinations[index] != clientAt) continue;
			if (!OpenedPayload(Host.Outbox[index], Keys.ServerToClient, data_type::AUTH).empty()) continue;
			simulation::Inject(Client, Pool, Host.Outbox[index], nowUs);
		}
		Client.FlushAck(nowUs);
		Host.Clear();
		for (auto& bytes : ClientHost.Outbox) Inject(session, bytes, clientAt, nowUs);
		ClientHost.Outbox.clear();
		session.Link().FlushAck(nowUs);
	}

	void Run(server_session& session, uint64_t& nowUs, uint64_t durationUs, const endpoint& clientAt) {
		for (uint64_t elapsed = 0; elapsed < durationUs; elapsed += 10'000) {
			nowUs += 10'000;
			Client.Tick(nowUs);
			session.Tick(nowUs);
			Exchange(session, nowUs, clientAt);
		}
	}

	// Accepted at ClientAddress, the client link opened from the ACCEPT, then a second of traffic.
	void Connect(server_session& session, uint64_t& nowUs) {
		session.Start();
		session.Accept(nowUs);
		accept_payload accept;
		packet_header header;
		LastAuth(accept, header);
		Host.Clear();
		Client.Open(header.ClientId, header.Signature, Keys, nowUs);
		Run(session, nowUs, 1'000'000, ClientAddress);
	}

	template <typename PAYLOAD_T>
	bool LastAuth(PAYLOAD_T& payload, packet_header& header) {
		for (auto it = Host.Outbox.rbegin(); it != Host.Outbox.rend(); ++it) {
			if (ReadHeader(*it, header) != header_status::VALID) continue;
			const std::vector<uint8_t> opened = OpenedPayload(*it, Keys.ServerToClient, data_type::AUTH);
			if (!opened.empty()) return ReadPayload(opened, payload);
		}
		return false;
	}
};

static void TestSessionLifecycle() {
	std::printf("server_session lifecycle\n");
	session_fixture fixture;
	uint64_t now = 5'000'000;

	{   // Accepted, then closed by the server.
		server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 42, 0x5EED, fixture.Keys, fixture.ClientAddress, now);
		CHECK(session.Start());
		CHECK(session.State() == session_state::AUTHENTICATING);
		CHECK(session.Receive(packet_header{}, *std::make_unique<message>(), fixture.ClientAddress, now) == receive_status::MALFORMED);
		session.Accept(now);
		CHECK(session.State() == session_state::CONNECTED && fixture.Host.Connected == 1);
		accept_payload accept;
		packet_header header;
		CHECK(fixture.LastAuth(accept, header) && accept.Type == auth_type::ACCEPT);
		CHECK(header.ClientId == 42 && header.Signature == 0x5EED && accept.HeartbeatMs == fixture.Config.HeartbeatMs);
		fixture.Host.Clear();

		fixture.Client.Open(header.ClientId, header.Signature, fixture.Keys, now);
		for (int step = 0; step < 300; ++step) {
			now += 10'000;
			if (step % 10 == 0) fixture.Client.SendReliable(Pattern(100, static_cast<uint32_t>(step)), now);
			fixture.Client.Tick(now);
			session.Tick(now);
			fixture.Exchange(session, now);
		}
		CHECK(session.State() == session_state::CONNECTED);
		CHECK(fixture.Host.Delivered.size() == 30);
		CHECK(session.Link().Signature() != 0x5EED);

		session.Close(close_reason::KICKED, now);
		CHECK(session.State() == session_state::CLOSED && fixture.Host.Closed == 1);
		CHECK(fixture.Host.LastCloseReason == close_reason::KICKED && fixture.Host.StateWhenClosed == session_state::CLOSED);
		fixture.Exchange(session, now);
		CHECK(fixture.Client.PeerCloseReason() == close_reason::KICKED);
		session.Close(close_reason::KICKED, now);  // ignored in CLOSED
		CHECK(fixture.Host.Closed == 1);
		CHECK(session.Fsm().GetIssuesCount() == 0);
	}

	{   // Rejected.
		fixture.Host = {};
		server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 43, 0x5EEE, fixture.Keys, fixture.ClientAddress, now);
		session.Start();
		session.Reject(close_reason::BANNED, now);
		reject_payload reject;
		packet_header header;
		CHECK(fixture.LastAuth(reject, header) && reject.Type == auth_type::REJECT && reject.Reason == close_reason::BANNED);
		CHECK(session.State() == session_state::CLOSED && fixture.Host.Closed == 1 && fixture.Host.Connected == 0);
		CHECK(session.CloseReason() == close_reason::BANNED);
	}

	{   // The peer leaves.
		fixture.Host = {};
		session_link client(session_role::CLIENT, transport_type::UDP, fixture.Config, fixture.Pool, fixture.ClientHost);
		server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 44, 0x5EEF, fixture.Keys, fixture.ClientAddress, now);
		session.Start();
		session.Accept(now);
		client.Open(44, 0x5EEF, fixture.Keys, now);
		client.SendDisconnect(close_reason::LEAVING, now);
		fixture.Exchange(session, now);
		CHECK(session.State() == session_state::CLOSED && fixture.Host.LastCloseReason == close_reason::LEAVING);
	}

	{   // Idle.
		fixture.Host = {};
		server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 45, 0x5EF0, fixture.Keys, fixture.ClientAddress, now);
		session.Start();
		session.Accept(now);
		session.Tick(now + 4'900'000);
		CHECK(session.State() == session_state::CONNECTED);
		session.Tick(now + 5'000'000);
		CHECK(session.State() == session_state::CLOSED && fixture.Host.LastCloseReason == close_reason::IDLE_TIMEOUT);
	}

	{   // A COMMAND unacknowledged: the reliable timeout wins over idleness.
		session_config config;
		config.ReliableTimeoutMs = 3000;
		session_fixture timeoutFixture(config);
		server_session session(*timeoutFixture.Definition, timeoutFixture.Config, timeoutFixture.Pool, timeoutFixture.Host, timeoutFixture.Transport, 46, 0x5EF1, timeoutFixture.Keys, timeoutFixture.ClientAddress, now);
		session.Start();
		session.Accept(now);
		session.Link().SendReliable(Pattern(10, 0), now);
		session.Tick(now + 2'900'000);
		CHECK(session.State() == session_state::CONNECTED);
		session.Tick(now + 6'000'000);
		CHECK(session.State() == session_state::CLOSED && timeoutFixture.Host.LastCloseReason == close_reason::RELIABLE_TIMEOUT);
	}

	{   // No decision in time (real clock: the fsm timers use steady_clock).
		session_config config;
		config.AuthTimeoutMs = 50;
		session_fixture authFixture(config);
		server_session session(*authFixture.Definition, authFixture.Config, authFixture.Pool, authFixture.Host, authFixture.Transport, 47, 0x5EF2, authFixture.Keys, authFixture.ClientAddress, now);
		session.Start();
		session.Tick(now);
		CHECK(session.State() == session_state::AUTHENTICATING);
		std::this_thread::sleep_for(std::chrono::milliseconds(80));
		session.Tick(now);
		reject_payload reject;
		packet_header header;
		CHECK(authFixture.LastAuth(reject, header) && reject.Reason == close_reason::AUTH_TIMEOUT);
		CHECK(session.State() == session_state::CLOSED && authFixture.Host.LastCloseReason == close_reason::AUTH_TIMEOUT);
		session.Accept(now);  // too late: ignored
		CHECK(authFixture.Host.Connected == 0);
	}
	CHECK(fixture.Definition->GetIssuesCount() == 0 && fixture.Definition->GetWarningsCount() == 0);
}

static void TestDefinitionLog() {
	std::printf("definition log\n");
	std::vector<std::pair<nv::LogLevel, std::string>> entries;
	nv::function_log_sink sink([&entries](const nv::log_entry& entry) {
		CHECK(entry.Source == "fsm");
		entries.emplace_back(entry.Level, std::string(entry.Text));
	});
	const std::unique_ptr<session_definition> definition = server_session::MakeDefinition(session_config{}, &sink);
	CHECK(entries.empty());
	definition->CreateState(session_state::CONNECTED, "CONNECTED");
	definition->AddEvent(session_event::ACCEPT, static_cast<session_state>(99));
	CHECK(entries.size() == 2 && definition->GetWarningsCount() == 1 && definition->GetIssuesCount() == 1);
	CHECK(entries.size() == 2 && entries[0].first == nv::LogLevel::Warning && entries[0].second == "[server_session] State CONNECTED(1) already recorded");
	CHECK(entries.size() == 2 && entries[1].first == nv::LogLevel::Issue && entries[1].second == "[server_session] [fsm::AddEvent(EVENTS_E, STATES_E)] Unknown state [99]");
	CHECK(!definition->IsFunctional());
}

static void TestMemory() {
	std::printf("memory per session\n");
	session_fixture fixture;
	fixture.Host.IsDiscarding = true;
	constexpr int count = 1000;
	std::vector<std::unique_ptr<server_session>> sessions;
	sessions.reserve(count);
	{ auto warmUp = std::make_unique<server_session>(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 0, 1, fixture.Keys, fixture.ClientAddress, 0); warmUp->Start(); }

	const uint64_t before = g_Allocations.load();
	for (int index = 0; index < count; ++index) {
		sessions.push_back(std::make_unique<server_session>(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, static_cast<uint32_t>(index), 1, fixture.Keys, fixture.ClientAddress, 0));
		sessions.back()->Start();
		sessions.back()->Accept(0);
	}
	const uint64_t afterStart = g_Allocations.load();
	// First COMMANDs grow the rings to 8 slots.
	for (auto& session : sessions) session->Link().SendReliable(Pattern(10, 0), 0);
	const uint64_t afterCommand = g_Allocations.load();
	std::printf("  sizeof(session_link) %zu B, sizeof(server_session) %zu B\n", sizeof(session_link), sizeof(server_session));
	std::printf("  allocations per session: %.1f at start + accept, %.1f for the first COMMAND (ring + copy)\n",
		double(afterStart - before) / count, double(afterCommand - afterStart) / count);
	CHECK(fixture.Definition->IsFrozen());
}

// ====================================================================================================================
// Phase 3

template <size_t SIZE>
static std::array<uint8_t, SIZE> FromHex(const char* hex) {
	auto nibble = [](char digit) { return static_cast<uint8_t>(digit <= '9' ? digit - '0' : digit - 'a' + 10); };
	std::array<uint8_t, SIZE> bytes{};
	for (size_t index = 0; index < SIZE; ++index) bytes[index] = static_cast<uint8_t>(nibble(hex[2 * index]) << 4 | nibble(hex[2 * index + 1]));
	return bytes;
}

static std::vector<uint8_t> TakeLast(test_host& host) {
	std::vector<uint8_t> bytes = host.Outbox.empty() ? std::vector<uint8_t>{} : host.Outbox.back();
	host.Clear();
	return bytes;
}

static void TestCrypto() {
	std::printf("crypto\n");
	{   // RFC 7748, 6.1.
		crypto::secret_key alice, bob;
		alice.Bytes = FromHex<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
		bob.Bytes = FromHex<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
		const crypto::public_key alicePublic = FromHex<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
		const crypto::public_key bobPublic = FromHex<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
		const auto expected = FromHex<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
		crypto::secret_key aliceShared, bobShared;
		CHECK(crypto::KeyExchange(aliceShared, alice, bobPublic) && aliceShared.Bytes == expected);
		CHECK(crypto::KeyExchange(bobShared, bob, alicePublic) && bobShared.Bytes == expected);
		// A low-order point would make the secret predictable.
		CHECK(!crypto::KeyExchange(aliceShared, alice, crypto::public_key{}));
	}

	const crypto::key_exchange_pair client = crypto::key_exchange_pair::Generate();
	const crypto::key_exchange_pair server = crypto::key_exchange_pair::Generate();
	CHECK(client.Public != server.Public);
	crypto::secret_key clientShared, serverShared;
	CHECK(crypto::KeyExchange(clientShared, client.Secret, server.Public) && crypto::KeyExchange(serverShared, server.Secret, client.Public));
	CHECK(clientShared.Bytes == serverShared.Bytes);
	const crypto::session_keys clientKeys = crypto::DeriveSessionKeys(clientShared, client.Public, server.Public);
	const crypto::session_keys serverKeys = crypto::DeriveSessionKeys(serverShared, client.Public, server.Public);
	CHECK(clientKeys.Auth.Bytes == serverKeys.Auth.Bytes && clientKeys.ClientToServer.Bytes == serverKeys.ClientToServer.Bytes
		&& clientKeys.ServerToClient.Bytes == serverKeys.ServerToClient.Bytes);
	CHECK(clientKeys.Auth.Bytes != clientKeys.ClientToServer.Bytes && clientKeys.ClientToServer.Bytes != clientKeys.ServerToClient.Bytes
		&& clientKeys.Auth.Bytes != clientKeys.ServerToClient.Bytes);
	// Bound to both public keys, in their roles.
	CHECK(crypto::DeriveSessionKeys(clientShared, server.Public, client.Public).ClientToServer.Bytes != clientKeys.ClientToServer.Bytes);

	{   // The server identity signs its period key.
		const crypto::identity_key identity = crypto::identity_key::Generate();
		const crypto::identity_key restored = crypto::identity_key::FromSeed(identity.Seed());
		CHECK(restored.Public() == identity.Public());
		uint8_t serverKey[PublicKeySize];
		std::memcpy(serverKey, server.Public.data(), PublicKeySize);
		const period_key_message periodMessage = PeriodKeyMessage(serverKey);
		const crypto::signature periodSignature = identity.Sign(periodMessage);
		CHECK(crypto::Verify(periodSignature, identity.Public(), periodMessage));
		CHECK(crypto::Verify(restored.Sign(periodMessage), identity.Public(), periodMessage));
		period_key_message otherKey = periodMessage;
		otherKey[30] ^= 0x01;
		CHECK(!crypto::Verify(periodSignature, identity.Public(), otherKey));
		crypto::signature altered = periodSignature;
		altered[5] ^= 0x01;
		CHECK(!crypto::Verify(altered, identity.Public(), periodMessage));
		CHECK(!crypto::Verify(periodSignature, crypto::identity_key::Generate().Public(), periodMessage));
	}

	{   // MACs, keyed hashes, derived keys.
		const std::vector<uint8_t> data = Pattern(300, 1);
		const std::span<const uint8_t> bytes = data;
		const crypto::secret_key& key = clientKeys.ClientToServer;
		const crypto::mac whole = crypto::ComputeMac(key, bytes);
		CHECK(crypto::Equal(whole, crypto::ComputeMac(key, bytes.first(100), bytes.subspan(100, 50), bytes.subspan(150))));
		CHECK(crypto::CheckMac(whole, key, bytes));
		std::vector<uint8_t> tampered = data;
		tampered[299] ^= 0x80;
		CHECK(!crypto::CheckMac(whole, key, tampered));
		CHECK(!crypto::CheckMac(whole, clientKeys.ServerToClient, bytes));

		CHECK(crypto::KeyedHash64(key, bytes) == crypto::KeyedHash64(key, bytes.first(10), bytes.subspan(10)));
		CHECK(crypto::KeyedHash64(key, bytes) != crypto::KeyedHash64(clientKeys.Auth, bytes));
		CHECK(crypto::KeyedHash64(key, bytes) != crypto::KeyedHash64(key, tampered));

		const uint8_t contextA[] = { 1 }, contextB[] = { 2 };
		CHECK(crypto::DeriveKey(key, "a").Bytes == crypto::DeriveKey(key, "a").Bytes);
		CHECK(crypto::DeriveKey(key, "a").Bytes != crypto::DeriveKey(key, "b").Bytes);
		CHECK(crypto::DeriveKey(key, "a", contextA).Bytes != crypto::DeriveKey(key, "a", contextB).Bytes);
	}

	{   // Credentials sealed in AUTH, authenticated with the AUTH payload before them.
		const std::vector<uint8_t> credentials = Pattern(MaxCredentialsSize, 5);
		auth_payload auth;
		std::memcpy(auth.ClientKey, client.Public.data(), PublicKeySize);
		std::vector<uint8_t> additional(BytesOf(auth).begin(), BytesOf(auth).end());
		const crypto::nonce zero{};
		std::vector<uint8_t> cipher(credentials.size());
		crypto::mac tag;
		crypto::Seal(cipher, tag, clientKeys.Auth, zero, additional, credentials);
		CHECK(cipher != credentials);

		std::vector<uint8_t> opened(credentials.size(), 0);
		CHECK(crypto::Open(opened, tag, serverKeys.Auth, zero, additional, cipher) && opened == credentials);

		std::vector<uint8_t> untouched(credentials.size(), 0xEE);
		std::vector<uint8_t> badCipher = cipher;
		badCipher[100] ^= 0x01;
		CHECK(!crypto::Open(untouched, tag, serverKeys.Auth, zero, additional, badCipher));
		std::vector<uint8_t> badAdditional = additional;
		badAdditional[20] ^= 0x01;
		CHECK(!crypto::Open(untouched, tag, serverKeys.Auth, zero, badAdditional, cipher));
		crypto::mac badTag = tag;
		badTag[0] ^= 0x01;
		CHECK(!crypto::Open(untouched, badTag, serverKeys.Auth, zero, additional, cipher));
		CHECK(!crypto::Open(untouched, tag, serverKeys.ClientToServer, zero, additional, cipher));
		CHECK(std::all_of(untouched.begin(), untouched.end(), [](uint8_t byte) { return byte == 0xEE; }));

		std::vector<uint8_t> inPlace = credentials;
		crypto::mac inPlaceTag;
		crypto::Seal(inPlace, inPlaceTag, clientKeys.Auth, zero, additional, inPlace);
		CHECK(inPlace == cipher && crypto::Equal(inPlaceTag, tag));
	}

	{   // Packets: RFC 8439 A.5, whose nonce is 4 zero bytes and the 64-bit number 0x0807060504030201.
		crypto::secret_key key;
		key.Bytes = FromHex<32>("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0");
		const auto additional = FromHex<12>("f33388860000000000004e91");
		const auto cipherBytes = FromHex<265>("64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c8559797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a1049e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b02709b");
		const auto plainBytes = FromHex<265>("496e7465726e65742d4472616674732061726520647261667420646f63756d656e74732076616c696420666f722061206d6178696d756d206f6620736978206d6f6e74687320616e64206d617920626520757064617465642c207265706c616365642c206f72206f62736f6c65746564206279206f7468657220646f63756d656e747320617420616e792074696d652e20497420697320696e617070726f70726961746520746f2075736520496e7465726e65742d447261667473206173207265666572656e6365206d6174657269616c206f7220746f2063697465207468656d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67726573732e2fe2809d");
		const crypto::mac expectedTag = FromHex<16>("eead9d67890cbb22392336fea1851f38");
		const uint64_t number = 0x0807060504030201ull;
		std::array<uint8_t, 265> text = cipherBytes;
		CHECK(crypto::OpenPacket(text, expectedTag, key, number, additional) && text == plainBytes);
		crypto::mac tag;
		CHECK((crypto::SealPacket(text, tag, key, number, additional), text == cipherBytes) && crypto::Equal(tag, expectedTag));
		std::array<uint8_t, 265> untouched = cipherBytes;
		CHECK(!crypto::OpenPacket(untouched, expectedTag, key, number + 1, additional) && untouched == cipherBytes);
		untouched[0] ^= 0x01;
		CHECK(!crypto::OpenPacket(untouched, expectedTag, key, number, additional));
		auto otherAdditional = additional;
		otherAdditional[11] ^= 0x01;
		untouched = cipherBytes;
		CHECK(!crypto::OpenPacket(untouched, expectedTag, key, number, otherAdditional) && untouched == cipherBytes);
		std::span<uint8_t> empty;
		crypto::SealPacket(empty, tag, key, 1, additional);
		CHECK(crypto::OpenPacket(empty, tag, key, 1, additional) && !crypto::OpenPacket(empty, tag, key, 2, additional));
	}

	{   // Packets of every size, by AVX2 and by SSE2 blocks: as Monocypher seals them.
		std::mt19937_64 random(11);
		const bool hasAvx2 = crypto::detail::EnableAvx2(true);
		for (const bool isAvx2 : { hasAvx2, false }) {
			crypto::detail::EnableAvx2(isAvx2);
			for (size_t size = 0; size <= 1300; ++size) {
				crypto::secret_key key;
				for (uint8_t& byte : key.Bytes) byte = static_cast<uint8_t>(random());
				std::array<uint8_t, HeaderSize> additional;
				for (uint8_t& byte : additional) byte = static_cast<uint8_t>(random());
				const uint64_t number = random();
				std::vector<uint8_t> plain(size);
				for (uint8_t& byte : plain) byte = static_cast<uint8_t>(random());

				std::vector<uint8_t> expected = plain;
				crypto::mac expectedTag;
				uint8_t nonceValue[12] = {};
				for (size_t index = 0; index < 8; ++index) nonceValue[4 + index] = static_cast<uint8_t>(number >> (8 * index));
				crypto_aead_ctx context;
				crypto_aead_init_ietf(&context, key.data(), nonceValue);
				crypto_aead_write(&context, expected.data(), expectedTag.data(), additional.data(), additional.size(), expected.data(), size);

				std::vector<uint8_t> text = plain;
				crypto::mac tag;
				crypto::SealPacket(text, tag, key, number, additional);
				CHECK(text == expected && crypto::Equal(tag, expectedTag));
				if (size > 0) {
					std::vector<uint8_t> altered = text;
					altered[size - 1] ^= 0x80;
					const std::vector<uint8_t> before = altered;
					CHECK(!crypto::OpenPacket(altered, tag, key, number, additional) && altered == before);
				}
				CHECK(crypto::OpenPacket(text, tag, key, number, additional) && text == plain);
			}
		}
		crypto::detail::EnableAvx2(true);
	}

	CHECK(crypto::Random<uint64_t>() != crypto::Random<uint64_t>());
	crypto::secret_key wiped;
	wiped.Bytes.fill(7);
	crypto::Wipe(wiped.data(), crypto::KeySize);
	CHECK(std::all_of(wiped.Bytes.begin(), wiped.Bytes.end(), [](uint8_t byte) { return byte == 0; }));
}

static void TestPacketMac() {
	std::printf("sealed packets\n");
	simulation sim;
	auto inject = [&](session_link& link, const std::vector<uint8_t>& bytes) { return simulation::Inject(link, sim.Pool, bytes, sim.NowUs); };

	// The first HEARTBEAT of each side.
	sim.NowUs += 1'000'000;
	sim.Client.Tick(sim.NowUs);
	sim.Server.Tick(sim.NowUs);
	const std::vector<uint8_t> clientHeartbeat = TakeLast(sim.ClientHost);
	const std::vector<uint8_t> serverHeartbeat = TakeLast(sim.ServerHost);
	CHECK(clientHeartbeat.size() == HeaderSize + FrameHeaderSize + sizeof(heartbeat_payload) + PacketTagSize);
	heartbeat_payload proposal;
	CHECK(ReadPayload(OpenedPayload(serverHeartbeat, g_Keys.ServerToClient, data_type::CONTROL), proposal) && proposal.Type == control_type::HEARTBEAT);
	const uint32_t proposed = proposal.NextSignature;
	const uint32_t firstSignature = sim.Server.Signature();
	CHECK(proposed != 0 && proposed != firstSignature);

	// The payload is encrypted.
	constexpr size_t PayloadAt = HeaderSize + FrameHeaderSize;
	CHECK(std::memcmp(clientHeartbeat.data() + PayloadAt, BytesOf(heartbeat_payload{}).data(), 1) != 0
		|| std::memcmp(clientHeartbeat.data() + PayloadAt + 1, BytesOf(heartbeat_payload{}).data() + 1, 4) != 0);
	// One bit changed anywhere: header, packet number, payload or tag.
	for (const size_t offset : { offsetof(packet_header, Timestamp), offsetof(packet_header, Ack), offsetof(packet_header, PacketNumber),
			size_t{ HeaderSize + 1 }, clientHeartbeat.size() - 1 }) {
		std::vector<uint8_t> altered = clientHeartbeat;
		altered[offset] ^= 0x01;
		CHECK(inject(sim.Server, altered) == receive_status::BAD_MAC);
	}
	// Sent back to its sender: each direction has its key.
	CHECK(inject(sim.Server, serverHeartbeat) == receive_status::BAD_MAC);

	// The proposed Signature rolls in only with an authentic packet.
	std::vector<uint8_t> forged = clientHeartbeat;
	std::memcpy(forged.data() + offsetof(packet_header, Signature), &proposed, 4);
	CHECK(inject(sim.Server, forged) == receive_status::BAD_MAC && sim.Server.Signature() == firstSignature);
	CHECK(inject(sim.Server, clientHeartbeat) == receive_status::ACCEPTED);
	CHECK(inject(sim.Client, serverHeartbeat) == receive_status::ACCEPTED && sim.Client.Signature() == proposed);
	sim.Client.SendEchoRequest(sim.NowUs);
	const std::vector<uint8_t> echoRequest = TakeLast(sim.ClientHost);
	CHECK(inject(sim.Server, echoRequest) == receive_status::ACCEPTED && sim.Server.Signature() == proposed);

	// The echo comes back as it was sent, still sealed by the client, only its Flags changed.
	const std::vector<uint8_t> echoReply = TakeLast(sim.ServerHost);
	CHECK(echoReply.size() == echoRequest.size());
	if (echoReply.size() != echoRequest.size()) return;
	for (size_t index = 0; index < echoReply.size(); ++index) {
		if (index != offsetof(packet_header, Flags) && echoReply[index] != echoRequest[index]) { CHECK(!"reply differs"); break; }
	}
	sim.NowUs += 5000;
	std::vector<uint8_t> alteredReply = echoReply;
	alteredReply[HeaderSize] ^= 0x01;
	CHECK(inject(sim.Client, alteredReply) == receive_status::BAD_MAC);
	CHECK(inject(sim.Client, echoReply) == receive_status::IGNORED && sim.Client.Stats().LastEchoRttUs == 5000);
	// Counted once: a copy cannot fake a later round trip.
	sim.NowUs += 5000;
	CHECK(inject(sim.Client, echoReply) == receive_status::REPLAYED && sim.Client.Stats().LastEchoRttUs == 5000);
	// A packet the client sent without ECHO_REQUEST, made into a reply.
	std::vector<uint8_t> fakeReply = clientHeartbeat;
	fakeReply[offsetof(packet_header, Flags)] = static_cast<uint8_t>(packet_flags::ECHO_REPLY);
	CHECK(inject(sim.Client, fakeReply) == receive_status::REPLAYED);

	// Someone with the Signature and other keys: nothing it sends is opened, nor marks its number as received.
	test_host strangerHost;
	session_link stranger(session_role::CLIENT, transport_type::UDP, sim.Config, sim.Pool, strangerHost);
	stranger.Open(7, sim.Server.Signature(), MakeKeys(), sim.NowUs);
	sim.Client.Send(data_type::RAW, Pattern(20, 100), sim.NowUs);
	const std::vector<uint8_t> clientData = TakeLast(sim.ClientHost);
	packet_header clientHeader, strangerHeader;
	CHECK(ReadHeader(clientData, clientHeader) == header_status::VALID && clientHeader.PacketNumber > 1);
	// The stranger's packet carries the number of the client's next one.
	std::vector<uint8_t> strangerData;
	do {
		stranger.Send(data_type::RAW, Pattern(20, 1), sim.NowUs);
		strangerData = TakeLast(strangerHost);
	} while (ReadHeader(strangerData, strangerHeader) == header_status::VALID && strangerHeader.PacketNumber < clientHeader.PacketNumber);
	CHECK(strangerHeader.PacketNumber == clientHeader.PacketNumber);
	stranger.SendEchoRequest(sim.NowUs);
	CHECK(inject(sim.Server, TakeLast(strangerHost)) == receive_status::BAD_MAC);
	CHECK(inject(sim.Server, strangerData) == receive_status::BAD_MAC);
	CHECK(inject(sim.Server, clientData) == receive_status::ACCEPTED);

	// Packet numbers: reordered ones pass, copies and those older than the window do not.
	std::vector<std::vector<uint8_t>> burst;
	for (uint32_t index = 0; index < PacketReplayWindow + 10; ++index) {
		sim.Client.Send(data_type::RAW, Pattern(10, index), sim.NowUs);
		burst.push_back(TakeLast(sim.ClientHost));
	}
	const size_t last = burst.size() - 1;
	CHECK(inject(sim.Server, burst[last]) == receive_status::ACCEPTED);
	CHECK(inject(sim.Server, burst[last - 5]) == receive_status::ACCEPTED);
	CHECK(inject(sim.Server, burst[last - 5]) == receive_status::REPLAYED);
	CHECK(inject(sim.Server, burst[last]) == receive_status::REPLAYED);
	// Within the packet window: a whole message, however late, is delivered.
	CHECK(inject(sim.Server, burst[last - (PacketReplayWindow - 1)]) == receive_status::ACCEPTED);
	CHECK(inject(sim.Server, burst[last - PacketReplayWindow]) == receive_status::REPLAYED);
	CHECK(inject(sim.Server, burst[0]) == receive_status::REPLAYED);
	std::vector<uint8_t> numberZero = burst[last - 1];
	std::memset(numberZero.data() + offsetof(packet_header, PacketNumber), 0, 8);
	CHECK(inject(sim.Server, numberZero) == receive_status::BAD_MAC);
	CHECK(inject(sim.Server, burst[last - 1]) == receive_status::ACCEPTED);

	// UNKNOWN_SESSION is not sealed: the client believes it for its own Signatures only.
	auto unknownSession = [&](uint32_t signature, packet_flags flags, uint64_t packetNumber = 0) {
		packet_header header;
		header.Flags = flags;
		header.PacketNumber = packetNumber;
		header.ClientId = 7;
		header.Signature = signature;
		const control_type type = control_type::UNKNOWN_SESSION;
		return Datagram(header, FrameBytes(data_type::CONTROL, BytesOf(type)));
	};
	const uint64_t lastReceive = sim.Client.LastReceiveUs();
	sim.NowUs += 1000;
	CHECK(inject(sim.Client, unknownSession(proposed, packet_flags::NONE)) == receive_status::UNKNOWN_SESSION);
	CHECK(inject(sim.Client, unknownSession(firstSignature, packet_flags::NONE)) == receive_status::UNKNOWN_SESSION);
	CHECK(sim.Client.LastReceiveUs() == lastReceive);
	CHECK(inject(sim.Client, unknownSession(0x0BADF00D, packet_flags::NONE)) == receive_status::BAD_SIGNATURE);
	CHECK(inject(sim.Client, unknownSession(proposed, packet_flags::ECHO_REQUEST)) == receive_status::BAD_MAC);
	CHECK(inject(sim.Client, unknownSession(proposed, packet_flags::NONE, 1'000'000)) == receive_status::BAD_MAC);
	CHECK(inject(sim.Server, unknownSession(proposed, packet_flags::NONE)) == receive_status::BAD_MAC);
	sim.NowUs += 2'000'000;
	// Kept until the server is seen signing with the new one, then for two heartbeats.
	CHECK(inject(sim.Client, unknownSession(firstSignature, packet_flags::NONE)) == receive_status::UNKNOWN_SESSION);
	sim.Server.Send(data_type::RAW, Pattern(10, 0), sim.NowUs);
	CHECK(inject(sim.Client, TakeLast(sim.ServerHost)) == receive_status::ACCEPTED);
	sim.NowUs += 1'900'000;
	CHECK(inject(sim.Client, unknownSession(firstSignature, packet_flags::NONE)) == receive_status::UNKNOWN_SESSION);
	sim.NowUs += 200'000;
	CHECK(inject(sim.Client, unknownSession(firstSignature, packet_flags::NONE)) == receive_status::BAD_SIGNATURE);
}

static void TestAuthAnswers() {
	std::printf("AUTH answers: PENDING, ACCEPT again\n");
	session_fixture fixture;
	uint64_t now = 5'000'000;
	server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 60, 0x7000, fixture.Keys, fixture.ClientAddress, now);
	CHECK(session.Start());
	session.RepeatAuth(now);
	auth_type answer = auth_type::HELLO;
	packet_header header;
	CHECK(fixture.LastAuth(answer, header) && answer == auth_type::PENDING);
	CHECK(header.ClientId == 60 && header.Signature == 0x7000 && header.PayloadSize == FrameHeaderSize + 1 + PacketTagSize && header.PacketNumber == 1);
	CHECK(fixture.Host.Destinations.size() == 1 && fixture.Host.Destinations[0] == fixture.ClientAddress);

	// The client checks it with the keys of its handshake.
	fixture.Client.Open(60, 0x7000, fixture.Keys, now);
	const std::vector<uint8_t> pending = fixture.Host.Outbox.back();
	std::vector<uint8_t> tampered = pending;
	tampered[HeaderSize + FrameHeaderSize] ^= static_cast<uint8_t>(auth_type::PENDING) ^ static_cast<uint8_t>(auth_type::ACCEPT);
	CHECK(simulation::Inject(fixture.Client, fixture.Pool, tampered, now) == receive_status::BAD_MAC);
	CHECK(simulation::Inject(fixture.Client, fixture.Pool, pending, now) == receive_status::IGNORED);
	test_host strangerHost;
	session_link stranger(session_role::CLIENT, transport_type::UDP, fixture.Config, fixture.Pool, strangerHost);
	stranger.Open(60, 0x7000, MakeKeys(), now);
	CHECK(simulation::Inject(stranger, fixture.Pool, fixture.Host.Outbox.back(), now) == receive_status::BAD_MAC);
	fixture.Host.Clear();

	// Accepted: a repeated AUTH gets the ACCEPT again, and the host is told once.
	session.Accept(now);
	session.RepeatAuth(now + 1000);
	size_t accepts = 0;
	for (const auto& bytes : fixture.Host.Outbox) {
		packet_header sent;
		accept_payload accept;
		if (ReadHeader(bytes, sent) == header_status::VALID
			&& ReadPayload(OpenedPayload(bytes, fixture.Keys.ServerToClient, data_type::AUTH), accept)
			&& accept.Type == auth_type::ACCEPT) ++accepts;
	}
	CHECK(accepts == 2 && fixture.Host.Connected == 1 && session.State() == session_state::CONNECTED);

	session.Close(close_reason::KICKED, now + 2000);
	fixture.Host.Clear();
	session.RepeatAuth(now + 3000);
	CHECK(fixture.Host.Outbox.empty());
	CHECK(session.Fsm().GetIssuesCount() == 0);
}

static void TestMigration() {
	std::printf("address migration\n");
	const endpoint moved = endpoint::Ipv4(10, 1, 2, 3, 40000);
	const endpoint attacker = endpoint::Ipv4(66, 6, 6, 6, 6666);

	{   // The client's NAT mapping changed: the new address answers the PROBE.
		session_fixture fixture;
		const endpoint home = fixture.ClientAddress;
		uint64_t now = 5'000'000;
		server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 50, 0x6000, fixture.Keys, home, now);
		fixture.Connect(session, now);
		CHECK(session.State() == session_state::CONNECTED && session.Address() == home);

		// A COMMAND leaves for the old address just as the client moves: it is lost there.
		CHECK(session.Link().SendReliable(Pattern(100, 1), now));
		now += 1000;
		fixture.Client.Send(data_type::RAW, Pattern(500, 2), now);
		const size_t delivered = fixture.Host.Delivered.size();
		fixture.Exchange(session, now, moved);
		CHECK(session.State() == session_state::MIGRATING && session.Candidate() == moved && session.Address() == home);
		CHECK(fixture.Host.Delivered.size() == delivered + 1);
		CHECK(fixture.Host.CountTo(moved) == 1);

		now += 1000;
		fixture.Exchange(session, now, moved);
		CHECK(session.State() == session_state::CONNECTED && session.Address() == moved && !session.Candidate().IsValid());
		CHECK(fixture.Host.Migrated == 1 && fixture.Host.MigratedFrom == home && fixture.Host.StateWhenMigrated == session_state::CONNECTED);

		// The lost COMMAND is resent to the new address right away.
		fixture.Run(session, now, 30'000, moved);
		CHECK(fixture.ClientHost.Delivered.size() == 1 && !fixture.ClientHost.Delivered.empty() && fixture.ClientHost.Delivered[0].Bytes == Pattern(100, 1));
		CHECK(session.Link().ReliableInFlight() == 0);
		fixture.Run(session, now, 6'000'000, moved);
		CHECK(session.State() == session_state::CONNECTED && fixture.Host.Migrated == 1);
		CHECK(session.Fsm().GetIssuesCount() == 0);
	}

	{   // An old packet replayed from elsewhere is a copy, not a move.
		session_fixture fixture;
		uint64_t now = 5'000'000;
		server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 51, 0x6001, fixture.Keys, fixture.ClientAddress, now);
		fixture.Connect(session, now);
		fixture.Client.Send(data_type::RAW, Pattern(50, 3), now);
		const std::vector<uint8_t> old = fixture.ClientHost.Outbox.back();
		fixture.Run(session, now, 100'000, fixture.ClientAddress);
		CHECK(fixture.Inject(session, old, attacker, now) == receive_status::REPLAYED);
		CHECK(session.State() == session_state::CONNECTED && fixture.Host.CountTo(attacker) == 0);
		// Not opened, so its Timestamp is not believed: a fresh one does not make the copy a move.
		std::vector<uint8_t> restamped = old;
		const uint64_t fresh = now + 1000;
		std::memcpy(restamped.data() + offsetof(packet_header, Timestamp), &fresh, 8);
		CHECK(fixture.Inject(session, restamped, attacker, now) == receive_status::REPLAYED);
		CHECK(session.State() == session_state::CONNECTED && fixture.Host.CountTo(attacker) == 0);
	}

	{   // An on-path attacker relays a fresh packet from its own address: it cannot answer the PROBE.
		session_fixture fixture;
		const endpoint home = fixture.ClientAddress;
		uint64_t now = 5'000'000;
		server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 52, 0x6002, fixture.Keys, home, now);
		fixture.Connect(session, now);
		now += 1000;
		fixture.Client.Send(data_type::RAW, Pattern(50, 4), now);
		const std::vector<uint8_t> fresh = fixture.ClientHost.Outbox.back();
		fixture.ClientHost.Outbox.clear();
		CHECK(fixture.Inject(session, fresh, attacker, now) == receive_status::ACCEPTED);
		CHECK(session.State() == session_state::MIGRATING && session.Candidate() == attacker);

		std::vector<uint8_t> probe;
		for (size_t index = 0; index < fixture.Host.Outbox.size(); ++index) {
			if (fixture.Host.Destinations[index] == attacker) probe = fixture.Host.Outbox[index];
		}
		CHECK(!probe.empty());
		if (probe.empty()) return;
		probe_payload probeValue;
		packet_header probeHeader;
		CHECK(ReadHeader(probe, probeHeader) == header_status::VALID && ReadPayload(OpenedPayload(probe, fixture.Keys.ServerToClient, data_type::CONTROL), probeValue)
			&& probeValue.Type == control_type::PROBE);
		probe_payload unopened;
		CHECK(ReadPayload(std::span<const uint8_t>(probe).subspan(HeaderSize + FrameHeaderSize), unopened) && unopened.Nonce != probeValue.Nonce);
		CHECK(probeHeader.PacketNumber != 0 && probe.size() == HeaderSize + FrameHeaderSize + sizeof(probe_payload) + PacketTagSize);

		// It can read neither the PROBE nor its nonce, and has no key: it guesses.
		probe_payload answer;
		answer.Type = control_type::PROBE_ACK;
		std::vector<uint8_t> forgedPayload = FrameBytes(data_type::CONTROL, BytesOf(answer));
		forgedPayload.resize(forgedPayload.size() + PacketTagSize);
		packet_header forgedHeader = probeHeader;
		forgedHeader.Timestamp = now;
		forgedHeader.PacketNumber = 1'000'000;
		const std::vector<uint8_t> forged = Datagram(forgedHeader, forgedPayload);
		CHECK(fixture.Inject(session, forged, attacker, now) == receive_status::BAD_MAC);

		// It forwards the PROBE to the client, which answers from its own address: not the candidate.
		CHECK(simulation::Inject(fixture.Client, fixture.Pool, probe, now) == receive_status::ACCEPTED);
		fixture.Exchange(session, now, home);
		CHECK(session.State() == session_state::MIGRATING && session.Address() == home);

		// Traffic goes on at home; the candidate is dropped at the deadline.
		fixture.Run(session, now, 980'000, home);
		CHECK(session.State() == session_state::MIGRATING);
		fixture.Run(session, now, 30'000, home);
		CHECK(session.State() == session_state::CONNECTED && session.Address() == home && fixture.Host.Migrated == 0);
		// What went to the attacker stays within UnvalidatedAmplification times what came from it.
		std::printf("  PROBEs to an address that sent %zu bytes: %zu, %llu bytes\n", fresh.size(), fixture.Host.CountTo(attacker),
			static_cast<unsigned long long>(fixture.Host.BytesTo(attacker)));
		CHECK(fixture.Host.BytesTo(attacker) <= UnvalidatedAmplification * fresh.size());
		CHECK(fixture.Host.CountTo(attacker) == UnvalidatedAmplification * fresh.size() / (HeaderSize + FrameHeaderSize + sizeof(probe_payload) + PacketTagSize));

		// The next candidate waits MigrationRetryDelayUs.
		fixture.Client.Send(data_type::RAW, Pattern(50, 5), now);
		CHECK(fixture.Inject(session, fixture.ClientHost.Outbox.back(), attacker, now) == receive_status::ACCEPTED);
		fixture.ClientHost.Outbox.clear();
		const size_t probesBefore = fixture.Host.CountTo(attacker);
		CHECK(session.State() == session_state::CONNECTED);
		fixture.Run(session, now, MigrationRetryDelayUs, home);
		CHECK(fixture.Host.CountTo(attacker) == probesBefore);
		// Newer than the client's last packet from home.
		now += 1000;
		fixture.Client.Send(data_type::RAW, Pattern(50, 6), now);
		CHECK(fixture.Inject(session, fixture.ClientHost.Outbox.back(), attacker, now) == receive_status::ACCEPTED);
		fixture.ClientHost.Outbox.clear();
		CHECK(session.State() == session_state::MIGRATING);

		// Closed while MIGRATING: the client is told at its validated address.
		fixture.Host.Clear();
		session.Close(close_reason::KICKED, now);
		CHECK(session.State() == session_state::CLOSED && fixture.Host.LastCloseReason == close_reason::KICKED);
		CHECK(!fixture.Host.Destinations.empty() && fixture.Host.Destinations.back() == home);
		CHECK(session.Fsm().GetIssuesCount() == 0);
	}

	{   // PROBEs are resent every 1.5 x RTT, at least MinProbeIntervalUs apart, until the deadline.
		// Heartbeats rarer than the test: the server measures no RTT, the initial one stays.
		session_config config;
		config.HeartbeatMs = 3000;
		config.IdleTimeoutMs = 10000;
		session_fixture fixture(config);
		uint64_t now = 5'000'000;
		server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 53, 0x6003, fixture.Keys, fixture.ClientAddress, now);
		fixture.Connect(session, now);
		now += 1000;
		fixture.Client.Send(data_type::RAW, Pattern(1100, 7), now);
		CHECK(fixture.Inject(session, fixture.ClientHost.Outbox.back(), moved, now) == receive_status::ACCEPTED);
		fixture.ClientHost.Outbox.clear();
		const uint64_t rttUs = session.Link().RttUs();
		const uint64_t intervalUs = (std::max)(rttUs + rttUs / 2, MinProbeIntervalUs);
		fixture.Run(session, now, 1'100'000, fixture.ClientAddress);
		const size_t probes = fixture.Host.CountTo(moved);
		std::printf("  PROBEs in %u ms without an answer: %zu (RTT %llu us, every %llu us)\n", MigrationTimeoutMs, probes,
			static_cast<unsigned long long>(rttUs), static_cast<unsigned long long>(intervalUs));
		CHECK(probes == (MigrationTimeoutMs * 1000ull + intervalUs - 1) / intervalUs);
		CHECK(session.State() == session_state::CONNECTED && session.Address() == fixture.ClientAddress);
	}

	{   // A newer packet from a third address replaces the candidate; the deadline stays.
		session_fixture fixture;
		uint64_t now = 5'000'000;
		server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 54, 0x6004, fixture.Keys, fixture.ClientAddress, now);
		fixture.Connect(session, now);
		now += 1000;
		const uint64_t start = now;
		fixture.Client.Send(data_type::RAW, Pattern(100, 8), now);
		fixture.Inject(session, fixture.ClientHost.Outbox.back(), moved, now);
		fixture.ClientHost.Outbox.clear();
		CHECK(session.State() == session_state::MIGRATING && session.Candidate() == moved);
		now += 100'000;
		session.Tick(now);
		fixture.Client.Send(data_type::RAW, Pattern(100, 9), now);
		fixture.Inject(session, fixture.ClientHost.Outbox.back(), attacker, now);
		fixture.ClientHost.Outbox.clear();
		CHECK(session.State() == session_state::MIGRATING && session.Candidate() == attacker);
		CHECK(fixture.Host.CountTo(attacker) == 1);
		session.Tick(start + MigrationTimeoutMs * 1000ull - 1000);
		CHECK(session.State() == session_state::MIGRATING);
		session.Tick(start + MigrationTimeoutMs * 1000ull);
		CHECK(session.State() == session_state::CONNECTED && session.Address() == fixture.ClientAddress);
		CHECK(session.Fsm().GetIssuesCount() == 0);
	}

	{   // Idle while MIGRATING: closed as idle, the guards staying exclusive.
		session_fixture fixture;
		uint64_t now = 5'000'000;
		server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 55, 0x6005, fixture.Keys, fixture.ClientAddress, now);
		fixture.Connect(session, now);
		now += 1000;
		fixture.Client.Send(data_type::RAW, Pattern(100, 10), now);
		fixture.Inject(session, fixture.ClientHost.Outbox.back(), moved, now);
		CHECK(session.State() == session_state::MIGRATING);
		session.Tick(session.Link().LastReceiveUs() + fixture.Config.IdleTimeoutMs * 1000ull);
		CHECK(session.State() == session_state::CLOSED && fixture.Host.LastCloseReason == close_reason::IDLE_TIMEOUT);
		CHECK(session.Fsm().GetIssuesCount() == 0);
		CHECK(fixture.Definition->GetIssuesCount() == 0 && fixture.Definition->GetWarningsCount() == 0);
	}
}

static void TestTcp() {
	std::printf("TCP: COMMANDs sent once, packet numbers, no migration\n");
	simulation sim({}, transport_type::TCP);
	auto inject = [&](session_link& link, const std::vector<uint8_t>& bytes) { return simulation::Inject(link, sim.Pool, bytes, sim.NowUs); };
	// Ordered and lossless, like a connection.
	sim.ToServer.LatencyUs = sim.ToClient.LatencyUs = 10'000;

	// More COMMANDs than the UDP window, of one and several fragments, between VIDEO messages: none kept by the sender.
	const uint32_t commandCount = 4 * ReliableWindow;
	auto commandSize = [](uint32_t index) { return index % 10 == 0 ? size_t{ 5000 } : size_t{ 100 } + index; };
	int accepted = 0;
	int videos = 0;
	for (uint32_t index = 0; index < commandCount; ++index) {
		accepted += sim.Client.SendReliable(Pattern(commandSize(index), index), sim.NowUs);
		if (index % 7 == 0) videos += sim.Client.Send(data_type::VIDEO, Pattern(3000, index), sim.NowUs);
	}
	CHECK(accepted == static_cast<int>(commandCount) && sim.Client.ReliableInFlight() == 0 && sim.Pool.BuffersInUse() == 0);
	sim.Run(200'000);
	uint32_t commands = 0;
	int videosDelivered = 0;
	bool isInOrder = true;
	for (const auto& delivered : sim.ServerHost.Delivered) {
		if (delivered.Info.Type == data_type::VIDEO) { ++videosDelivered; continue; }
		isInOrder = isInOrder && delivered.Info.Type == data_type::COMMAND && delivered.Info.Sequence == commands + 1
			&& delivered.Bytes == Pattern(commandSize(commands), commands);
		++commands;
	}
	CHECK(commands == commandCount && isInOrder && videosDelivered == videos);
	// No acknowledgement went back (only the answer to the client's first heartbeat), nothing was resent, and every packet
	// was taken.
	CHECK(sim.Server.Stats().DatagramsSent == 1 && sim.Client.Stats().Resends == 0);
	// Measured from that first heartbeat, not a heartbeat period later.
	CHECK(sim.Client.RttUs() >= 20'000 && sim.Client.RttUs() <= 22'000);
	CHECK(sim.ServerStatuses.size() == 1 && sim.ServerStatuses[receive_status::ACCEPTED] == static_cast<int>(sim.Client.Stats().DatagramsSent));
	CHECK(!sim.Client.IsReliableTimedOut(sim.NowUs + 60'000'000));

	// Heartbeats, the echo and the Signature roll as over UDP.
	sim.Run(3'000'000);
	CHECK(sim.Client.Signature() != 0xABCD1234 && sim.Client.RttUs() >= 20'000 && sim.Client.RttUs() <= 22'000);
	sim.Client.SendEchoRequest(sim.NowUs);
	sim.Run(30'000);
	CHECK(sim.Client.Stats().LastEchoRttUs >= 20'000 && sim.Client.Stats().LastEchoRttUs <= 22'000);
	CHECK(!sim.Client.IsIdle(sim.NowUs) && !sim.Server.IsIdle(sim.NowUs));

	// Packet numbers only grow: stale media dropped before writing leaves a gap, a copy or an older packet is refused.
	sim.Client.Send(data_type::VIDEO, Pattern(50, 1), sim.NowUs);
	const std::vector<uint8_t> neverWritten = TakeLast(sim.ClientHost);
	sim.Client.Send(data_type::AUDIO, Pattern(50, 2), sim.NowUs);
	const std::vector<uint8_t> next = TakeLast(sim.ClientHost);
	CHECK(inject(sim.Server, next) == receive_status::ACCEPTED);
	CHECK(inject(sim.Server, next) == receive_status::REPLAYED);
	CHECK(inject(sim.Server, neverWritten) == receive_status::REPLAYED);

	// A COMMAND removed from the connection: the next one is refused.
	sim.Client.SendReliable(Pattern(30, 1), sim.NowUs);
	TakeLast(sim.ClientHost);
	sim.Client.SendReliable(Pattern(30, 2), sim.NowUs);
	CHECK(inject(sim.Server, TakeLast(sim.ClientHost)) == receive_status::MALFORMED);

	// A server session stays on its connection: a packet from elsewhere does not move it.
	session_fixture fixture({}, transport_type::TCP);
	uint64_t now = 5'000'000;
	server_session session(*fixture.Definition, fixture.Config, fixture.Pool, fixture.Host, fixture.Transport, 56, 0x6006, fixture.Keys,
		fixture.ClientAddress, now);
	fixture.Connect(session, now);
	CHECK(session.State() == session_state::CONNECTED && session.Transport() == transport_type::TCP);
	const endpoint elsewhere = endpoint::Ipv4(10, 0, 0, 9, 40000);
	now += 1000;
	fixture.Client.Send(data_type::RAW, Pattern(20, 1), now);
	CHECK(fixture.Inject(session, TakeLast(fixture.ClientHost), elsewhere, now) == receive_status::ACCEPTED);
	session.Tick(now);
	CHECK(session.State() == session_state::CONNECTED && !session.Candidate().IsValid() && session.Address() == fixture.ClientAddress);
	fixture.Run(session, now, 2'000'000, fixture.ClientAddress);
	CHECK(session.State() == session_state::CONNECTED && fixture.Host.CountTo(elsewhere) == 0 && fixture.Host.Migrated == 0);
	CHECK(session.Fsm().GetIssuesCount() == 0);
}

// ====================================================================================================================
// Congestion control and pacing

static void TestFeedbackReports() {
	std::printf("feedback reports: arrivals, gaps, reordering, late packets\n");
	std::array<uint8_t, MaxFeedbackSize> buffer;
	std::map<uint64_t, std::pair<bool, uint64_t>> reported;
	const auto read = [&](uint32_t size) {
		return ReadFeedback({ buffer.data(), size }, [&](uint64_t number, bool isReceived, uint64_t arrivalUs) {
			CHECK(reported.count(number) == 0);
			reported[number] = { isReceived, arrivalUs };
		});
	};
	// Arrivals cross a 32-bit boundary; 6 arrives before 5.
	const uint64_t baseUs = (uint64_t{ 5 } << 32) - 3000;
	const auto arrivalOf = [&](uint64_t number) { return baseUs + number * 1000 - (number == 6 ? 2500 : 0); };
	arrival_recorder recorder;
	CHECK(!recorder.HasReport() && !recorder.IsDue(baseUs));
	for (uint64_t number = 1; number <= 10; ++number) {
		if (number == 4 || number == 7) continue;
		recorder.Record(number, arrivalOf(number));
		recorder.Elicit(arrivalOf(1));
	}
	CHECK(!recorder.IsDue(arrivalOf(1) + FeedbackDelayUs - 1));
	CHECK(recorder.IsDue(arrivalOf(1) + FeedbackDelayUs));
	CHECK(read(recorder.WriteReport(buffer)));
	CHECK(reported.size() == 10);
	for (uint64_t number = 1; number <= 10; ++number) {
		const bool isReceived = number != 4 && number != 7;
		CHECK(reported[number].first == isReceived);
		if (isReceived) CHECK(reported[number].second == arrivalOf(number));
	}
	CHECK(!recorder.HasReport() && !recorder.IsDue(baseUs + 1'000'000));

	// 7 arrives after it was reported missing: told again alone.
	reported.clear();
	recorder.Record(7, baseUs + 50'000);
	CHECK(recorder.HasReport());
	CHECK(read(recorder.WriteReport(buffer)));
	CHECK(reported.size() == 1 && reported[7] == std::make_pair(true, baseUs + 50'000));
	CHECK(!recorder.HasReport());

	// Malformed: cut short, a byte too many, an arrival delta beyond 32 bits.
	recorder.Record(11, baseUs + 60'000);
	recorder.Record(12, baseUs + 61'000);
	const uint32_t size = recorder.WriteReport(buffer);
	reported.clear();
	CHECK(!read(size - 1));
	buffer[size] = 0;
	reported.clear();
	CHECK(!read(size + 1));
	reported.clear();
	CHECK(read(size) && reported.size() == 2);
	feedback_payload header;
	header.Count = 1;
	std::memcpy(buffer.data(), &header, sizeof(header));
	const uint8_t tooLarge[] = { 0x82, 0x80, 0x80, 0x80, 0x10 };
	std::memcpy(buffer.data() + sizeof(header), tooLarge, sizeof(tooLarge));
	reported.clear();
	CHECK(!read(static_cast<uint32_t>(sizeof(header) + sizeof(tooLarge))));

	// A full window of packets, with irregular gaps: told over several reports, each number once.
	arrival_recorder wide;
	std::mt19937_64 random{ 7 };
	std::map<uint64_t, uint64_t> arrivals;
	uint64_t arrivalUs = 1'000'000;
	for (uint64_t number = 1; number <= arrival_recorder::PacketWindow; ++number) {
		arrivalUs += random() % 5000;
		if (number > 1 && random() % 10 == 0) continue;
		wide.Record(number, arrivalUs);
		arrivals[number] = arrivalUs;
	}
	reported.clear();
	int reports = 0;
	while (wide.HasReport()) {
		const uint32_t written = wide.WriteReport(buffer);
		CHECK(written <= MaxFeedbackSize && read(written));
		++reports;
	}
	CHECK(reports > 1 && reported.size() == arrival_recorder::PacketWindow);
	bool isExact = true;
	for (const auto& [number, value] : reported) {
		const auto found = arrivals.find(number);
		isExact &= value.first == (found != arrivals.end()) && (!value.first || value.second == found->second);
	}
	CHECK(isExact);

	// Beyond the window: the oldest not reported are never told.
	arrival_recorder far;
	far.Record(1, 1000);
	far.Record(5000, 2000);
	reported.clear();
	while (far.HasReport()) CHECK(read(far.WriteReport(buffer)));
	CHECK(reported.size() == arrival_recorder::PacketWindow && reported.begin()->first == 5000 - arrival_recorder::PacketWindow + 1);
	CHECK(reported.rbegin()->first == 5000 && reported.rbegin()->second.second == 2000);

	// Reports start at the first packet recorded: the numbers before (a handshake answer) are not told missing; one late
	// is told alone.
	arrival_recorder starting;
	starting.Record(5, 1000);
	starting.Record(6, 1100);
	starting.Record(4, 1200);
	reported.clear();
	while (starting.HasReport()) CHECK(read(starting.WriteReport(buffer)));
	CHECK(reported.size() == 3 && reported.begin()->first == 4);
	CHECK(reported[4].first && reported[5].first && reported[6].first);
}

// Packets of `size` sent every `intervalUs` through a bottleneck of `bandwidth` bytes per second (0: none) and a fixed
// delay, with a share lost; reported every 20 ms. Returns the target rate after `durationUs`.
static uint64_t RunController(congestion_controller& controller, uint64_t bandwidth, double loss, uint64_t durationUs,
	uint64_t intervalUs = 1000, uint32_t size = 1200) {
	std::mt19937_64 random{ 11 };
	uint64_t nowUs = 1'000'000;
	uint64_t busyUntilUs = 0;
	const uint64_t endUs = nowUs + durationUs;
	uint64_t nextReportUs = nowUs + 20'000;
	struct pending { uint64_t SentUs; uint64_t ArrivalUs; bool IsLost; };
	std::vector<pending> batch;
	for (; nowUs < endUs; nowUs += intervalUs) {
		uint64_t arrival = nowUs + 20'000;
		if (bandwidth != 0) {
			busyUntilUs = (std::max)(busyUntilUs, nowUs) + uint64_t{ size } * 1'000'000 / bandwidth;
			arrival = busyUntilUs + 20'000;
		}
		batch.push_back({ nowUs, arrival, std::uniform_real_distribution<double>(0, 1)(random) < loss });
		if (nowUs >= nextReportUs) {
			for (const pending& packet : batch) {
				if (packet.IsLost) controller.OnPacketLost();
				else controller.OnPacketReceived(packet.SentUs, packet.ArrivalUs, size);
			}
			batch.clear();
			controller.Update(40'000, nowUs);
			nextReportUs = nowUs + 20'000;
		}
	}
	return controller.TargetRate();
}

static void TestCongestionController() {
	std::printf("congestion controller: ramp-up, delay overuse, loss\n");
	{   // 1.2 MB/s offered, no bottleneck: the rate grows past it, but no further than 1.5 x what arrives.
		congestion_controller controller(500'000, 32'768, UINT32_MAX);
		const uint64_t rate = RunController(controller, 0, 0, 5'000'000);
		CHECK(rate > 1'200'000 && rate <= 1'200'000 * 3 / 2 + 1250 + 60'000);
		CHECK(controller.Delay().Usage() != bandwidth_usage::OVERUSING);
	}
	{   // 1.2 MB/s into 400 KB/s: the queue builds, the delay grows, the rate drops near what gets through.
		congestion_controller controller(1'200'000, 32'768, UINT32_MAX);
		const uint64_t rate = RunController(controller, 400'000, 0, 3'000'000);
		CHECK(rate < 500'000 && rate > 200'000);
	}
	{   // 20 % lost, no queue: the loss-based rate comes down.
		congestion_controller controller(1'000'000, 32'768, UINT32_MAX);
		const uint64_t rate = RunController(controller, 0, 0.2, 5'000'000);
		CHECK(rate < 600'000);
		CHECK(controller.LossFraction() > 0.12 && controller.LossFraction() < 0.28);
	}
	{   // 1 % lost: no decrease.
		congestion_controller controller(1'000'000, 32'768, UINT32_MAX);
		CHECK(RunController(controller, 0, 0.01, 3'000'000) >= 1'000'000);
	}
	{   // The bounds hold.
		congestion_controller controller(100'000, 64'000, 150'000);
		CHECK(RunController(controller, 0, 0, 3'000'000) == 150'000);
		CHECK(RunController(controller, 0, 0.5, 5'000'000) == 64'000);
	}
}

struct bottleneck_result {
	uint64_t TargetRate = 0;
	double Throughput = 0;
	double AverageLatencyMs = 0;
	double MaxLatencyMs = 0;
	uint64_t Expired = 0;
	uint64_t NetworkDropped = 0;
	uint64_t PacketsSent = 0;
	bool AreCommandsComplete = false;
};

// The client offers VIDEO at 2 MB/s (2000 bytes a millisecond) and a COMMAND every 100 ms, through 500 KB/s with a queue of
// 250 KB (half a second) and 20 ms each way. Measured over the last 10 of 20 seconds.
static bottleneck_result RunBottleneck(bool isPaced) {
	session_config config;
	config.IdleTimeoutMs = 60'000;
	config.ReliableTimeoutMs = 60'000;
	simulation sim(config, transport_type::UDP, isPaced);
	sim.ToClient.LatencyUs = 20'000;
	sim.ToServer.LatencyUs = 20'000;
	sim.ToServer.Bandwidth = 500'000;
	sim.ToServer.QueueLimit = 250'000;

	const uint64_t measureFromUs = sim.NowUs + 10'000'000;
	bottleneck_result result;
	uint64_t latencySumUs = 0;
	uint64_t latencyCount = 0;
	uint64_t bytes = 0;
	uint32_t commandsSent = 0;
	uint32_t commandsDelivered = 0;
	bool isInOrder = true;
	const auto drain = [&] {
		for (const received_message& received : sim.ServerHost.Delivered) {
			if (received.Info.Type == data_type::COMMAND) {
				isInOrder &= received.Bytes == Pattern(300, commandsDelivered);
				++commandsDelivered;
				continue;
			}
			uint64_t sentUs;
			std::memcpy(&sentUs, received.Bytes.data(), sizeof(sentUs));
			if (sentUs < measureFromUs) continue;
			const uint64_t latencyUs = received.DeliveredUs - sentUs;
			latencySumUs += latencyUs;
			++latencyCount;
			result.MaxLatencyMs = (std::max)(result.MaxLatencyMs, static_cast<double>(latencyUs) / 1000);
			bytes += received.Bytes.size();
		}
		sim.ServerHost.Delivered.clear();
	};
	std::vector<uint8_t> payload(2000);
	uint64_t droppedBefore = 0;
	uint64_t sentBefore = 0;
	for (int ms = 0; ms < 20'000; ++ms) {
		if (ms == 10'000) {
			droppedBefore = sim.ToServer.Dropped;
			sentBefore = sim.Client.Stats().DatagramsSent;
		}
		std::memcpy(payload.data(), &sim.NowUs, sizeof(sim.NowUs));
		sim.Client.Send(data_type::VIDEO, payload, sim.NowUs);
		if (ms % 100 == 0) CHECK(sim.Client.SendReliable(Pattern(300, commandsSent++), sim.NowUs));
		sim.Step(1000);
		drain();
	}
	sim.Run(3'000'000);
	drain();
	result.TargetRate = sim.Client.TargetRate();
	result.Throughput = static_cast<double>(bytes) / 10;
	result.AverageLatencyMs = latencyCount ? static_cast<double>(latencySumUs) / static_cast<double>(latencyCount) / 1000 : 0;
	result.Expired = sim.Client.Stats().MessagesExpired;
	result.NetworkDropped = sim.ToServer.Dropped - droppedBefore;
	result.PacketsSent = sim.Client.Stats().DatagramsSent - sentBefore;
	result.AreCommandsComplete = commandsDelivered == commandsSent && isInOrder && sim.Client.ReliableInFlight() == 0;
	if (isPaced) CHECK(sim.ClientHost.RateChanges > 0 && sim.ClientHost.LastRate != 0);
	std::printf("  %s: target %llu B/s, VIDEO through %.0f B/s, latency avg %.0f ms max %.0f ms, %llu expired in queue, %llu of %llu packets dropped by the path\n",
		isPaced ? "paced  " : "unpaced", static_cast<unsigned long long>(result.TargetRate), result.Throughput, result.AverageLatencyMs,
		result.MaxLatencyMs, static_cast<unsigned long long>(result.Expired), static_cast<unsigned long long>(result.NetworkDropped),
		static_cast<unsigned long long>(result.PacketsSent));
	return result;
}

static void TestPacedBottleneck() {
	std::printf("pacing: VIDEO at 2 MB/s into a 500 KB/s bottleneck\n");
	const bottleneck_result paced = RunBottleneck(true);
	CHECK(paced.AreCommandsComplete);
	CHECK(paced.TargetRate > 250'000 && paced.TargetRate < 650'000);
	CHECK(paced.Throughput > 300'000);
	// The path's queue stays short: the wait is in the pacer, where stale VIDEO is dropped before it is sent.
	CHECK(paced.AverageLatencyMs < 250 && paced.MaxLatencyMs < 400);
	CHECK(paced.Expired > 0);
	CHECK(paced.NetworkDropped * 50 < paced.PacketsSent);
	const bottleneck_result unpaced = RunBottleneck(false);
	// Tail drops hit nearly every 2-fragment VIDEO.
	CHECK(unpaced.Throughput < paced.Throughput / 2);
}

static void TestPacedQueues() {
	std::printf("pacing: queue limits, priorities, expiry\n");
	session_config config;
	config.InitialSendRate = 100'000;
	config.MaxQueuedBytes = 64 * 1024;
	config.IdleTimeoutMs = 60'000;
	config.ReliableTimeoutMs = 60'000;

	{   // RAW is refused once the queue is full; all it took arrives.
		simulation sim(config, transport_type::UDP, true);
		uint32_t accepted = 0;
		uint32_t refused = 0;
		std::vector<uint32_t> seeds;
		for (uint32_t index = 0; index < 100; ++index) {
			if (sim.Client.Send(data_type::RAW, Pattern(4000, index), sim.NowUs)) {
				++accepted;
				seeds.push_back(index);
			}
			else {
				++refused;
			}
		}
		CHECK(refused > 0 && accepted >= 16 && sim.Client.HasQueued());
		CHECK(sim.Client.Stats().SendsRefused == refused && sim.Client.Stats().QueuedBytes <= config.MaxQueuedBytes);
		sim.Run(5'000'000, 5000);
		CHECK(!sim.Client.HasQueued() && sim.Client.Stats().QueuedBytes == 0);
		CHECK(sim.ServerHost.Delivered.size() == accepted);
		bool isExact = sim.ServerHost.Delivered.size() == seeds.size();
		for (size_t index = 0; isExact && index < seeds.size(); ++index) isExact = sim.ServerHost.Delivered[index].Bytes == Pattern(4000, seeds[index]);
		CHECK(isExact);
		CHECK(sim.Pool.BuffersInUse() == 0);
	}
	{   // VIDEO: the oldest make room, or expire after MaxQueueDelayMs; never refused. A COMMAND and AUDIO go first.
		simulation sim(config, transport_type::UDP, true);
		for (uint32_t index = 0; index < 100; ++index) CHECK(sim.Client.Send(data_type::VIDEO, Pattern(4000, index), sim.NowUs));
		CHECK(sim.Client.Stats().MessagesExpired > 0 && sim.Client.Stats().SendsRefused == 0);
		CHECK(sim.Client.SendReliable(Pattern(50, 1), sim.NowUs));
		CHECK(sim.Client.Send(data_type::AUDIO, Pattern(50, 2), sim.NowUs));
		const size_t sent = sim.ClientHost.Outbox.size();
		sim.NowUs += 30'000;
		sim.Client.Tick(sim.NowUs);
		CHECK(sim.ClientHost.Outbox.size() > sent);
		if (sim.ClientHost.Outbox.size() > sent) {
			const std::vector<uint8_t> opened = OpenSealed(sim.ClientHost.Outbox[sent], g_Keys.ClientToServer);
			std::vector<data_type> types;
			uint32_t offset = 0;
			frame value;
			while (opened.size() > HeaderSize && ReadFrame({ opened.data() + HeaderSize, opened.size() - HeaderSize }, offset, value)) {
				if (value.Type != data_type::CONTROL) types.push_back(value.Type);
			}
			CHECK(types.size() >= 2 && types[0] == data_type::AUDIO && types[1] == data_type::COMMAND);
		}
		sim.Run(5'000'000, 5000);
		uint64_t videos = 0;
		for (const received_message& received : sim.ServerHost.Delivered) videos += received.Info.Type == data_type::VIDEO;
		CHECK(videos + sim.Client.Stats().MessagesExpired == 100);
		CHECK(videos > 0 && sim.Client.Stats().MessagesExpired > 50);
		CHECK(sim.Pool.BuffersInUse() == 0);
	}
	{   // Over TCP nothing is paced: no rate, no queue.
		simulation sim(config, transport_type::TCP, true);
		for (uint32_t index = 0; index < 100; ++index) CHECK(sim.Client.Send(data_type::RAW, Pattern(4000, index), sim.NowUs));
		CHECK(!sim.Client.HasQueued() && sim.Client.TargetRate() == 0);
		sim.Step(1000);
		CHECK(sim.ServerHost.Delivered.size() == 100);
	}
}

// Bulk COMMANDs wait behind everything, RAW included, without timing out while they wait; another COMMAND passes them,
// and they are refused past BulkReliableWindow in flight.
static void TestPacedBulk() {
	std::printf("pacing: bulk COMMANDs\n");
	session_config config;
	config.InitialSendRate = config.MaxSendRate = 100'000;
	config.IdleTimeoutMs = 60'000;
	config.ReliableTimeoutMs = 1000;

	{
		simulation sim(config, transport_type::UDP, true);
		for (uint32_t index = 0; index < 30; ++index) CHECK(sim.Client.Send(data_type::RAW, Pattern(4000, index), sim.NowUs));
		for (uint32_t index = 0; index < 3; ++index) CHECK(sim.Client.SendReliable(Pattern(4000, 100 + index), sim.NowUs, true, true));
		CHECK(sim.Client.SendReliable(Pattern(50, 200), sim.NowUs));
		for (uint32_t index = 30; index < 40; ++index) CHECK(sim.Client.Send(data_type::RAW, Pattern(4000, index), sim.NowUs));
		bool isTimedOut = false;
		for (int step = 0; step < 600; ++step) {
			sim.Step(5000);
			isTimedOut = isTimedOut || sim.Client.IsReliableTimedOut(sim.NowUs);
		}
		// 160 kB of RAW at 100 kB/s: the bulk waited 1.6 s, past ReliableTimeoutMs, before its first transmission.
		CHECK(!isTimedOut && sim.Client.ReliableInFlight() == 0 && !sim.Client.HasQueued());
		CHECK(sim.ServerHost.Delivered.size() == 44);
		if (sim.ServerHost.Delivered.size() == 44) {
			uint32_t rawCount = 0;
			for (uint32_t index = 0; index < 41; ++index) {
				const received_message& received = sim.ServerHost.Delivered[index];
				if (received.Info.Type == data_type::RAW) ++rawCount;
				else CHECK(received.Info.Sequence == 4 && received.Bytes == Pattern(50, 200));
			}
			CHECK(rawCount == 40);
			for (uint32_t index = 0; index < 3; ++index) {
				const received_message& received = sim.ServerHost.Delivered[41 + index];
				CHECK(received.Info.Type == data_type::COMMAND && received.Info.Sequence == index + 1);
				CHECK(received.Bytes == Pattern(4000, 100 + index));
			}
		}
		CHECK(sim.Pool.BuffersInUse() == 0);
	}
	{   // Once sent, a bulk COMMAND times out as any other.
		simulation sim(config, transport_type::UDP, true);
		sim.ToServer.Loss = 1.0;
		uint32_t accepted = 0;
		while (accepted < ReliableWindow && sim.Client.SendReliable(Pattern(10, accepted), sim.NowUs, true, true)) ++accepted;
		CHECK(accepted == BulkReliableWindow);
		CHECK(sim.Client.SendReliable(Pattern(10, 0), sim.NowUs));
		sim.Run(900'000, 10'000);
		CHECK(!sim.Client.IsReliableTimedOut(sim.NowUs));
		sim.Run(200'000, 10'000);
		CHECK(sim.Client.IsReliableTimedOut(sim.NowUs));
	}
	{   // Over TCP, as any COMMAND.
		simulation sim(config, transport_type::TCP, true);
		CHECK(sim.Client.Send(data_type::RAW, Pattern(4000, 1), sim.NowUs));
		CHECK(sim.Client.SendReliable(Pattern(4000, 2), sim.NowUs, true, true));
		sim.Step(1000);
		CHECK(sim.ServerHost.Delivered.size() == 2 && !sim.Client.HasQueued());
	}
}

// Each lane (bulk or not) keeps its order, and a COMMAND lost in one does not hold the other back.
static void TestReliableLanes() {
	std::printf("reliable lanes\n");
	session_config config;
	config.ReliableTimeoutMs = 60'000;
	config.IdleTimeoutMs = 60'000;
	{
		simulation sim(config);
		sim.ToServer.LatencyUs = sim.ToClient.LatencyUs = 1000;
		sim.ToServer.Loss = 1.0;
		// No acknowledgement yet: nothing is resent before the check.
		sim.ToClient.Loss = 1.0;
		CHECK(sim.Client.SendReliable(Pattern(100, 1), sim.NowUs, true, true));
		sim.Post(sim.ClientHost.Outbox, sim.ToServer);
		sim.ToServer.Loss = 0.0;
		CHECK(sim.Client.SendReliable(Pattern(50, 2), sim.NowUs));
		CHECK(sim.Client.SendReliable(Pattern(100, 3), sim.NowUs, true, true));
		CHECK(sim.Client.SendReliable(Pattern(50, 4), sim.NowUs));
		sim.Run(5000);
		const auto& delivered = sim.ServerHost.Delivered;
		CHECK(delivered.size() == 2 && delivered[0].Info.Sequence == 2 && delivered[1].Info.Sequence == 4);
		sim.ToClient.Loss = 0.0;
		sim.Run(500'000);
		CHECK(delivered.size() == 4 && sim.Client.ReliableInFlight() == 0);
		if (delivered.size() == 4) {
			CHECK(delivered[2].Info.Sequence == 1 && delivered[2].Bytes == Pattern(100, 1));
			CHECK(delivered[3].Info.Sequence == 3 && delivered[3].Bytes == Pattern(100, 3));
		}
		CHECK(sim.Pool.BuffersInUse() == 0);
	}
	{   // Lossy, both lanes mixed: a bulk COMMAND every 1500 at first, further back than ReliableWindow, then every other.
		simulation sim(config);
		for (direction* path : { &sim.ToClient, &sim.ToServer }) {
			path->Loss = 0.2;
			path->LatencyUs = 5000;
			path->JitterUs = 4000;
		}
		const uint32_t count = 4000;
		const auto isBulk = [](uint32_t index) { return index % 1500 == 0 || (index >= 3000 && index % 2 == 0); };
		uint32_t nextToSend = 0;
		for (int step = 0; step < 600'000 && sim.ServerHost.Delivered.size() < count; ++step) {
			while (nextToSend < count && sim.Client.SendReliable(Pattern(nextToSend % 7 * 300, nextToSend), sim.NowUs, true, isBulk(nextToSend))) {
				++nextToSend;
			}
			sim.Step(1000);
		}
		CHECK(sim.ServerHost.Delivered.size() == count);
		std::array<uint32_t, 2> lastOfLane{};
		bool isLaneOrdered = true;
		bool isPassed = false;
		uint32_t highest = 0;
		for (const received_message& received : sim.ServerHost.Delivered) {
			const uint32_t index = received.Info.Sequence - 1;
			uint32_t& last = lastOfLane[isBulk(index) ? 1 : 0];
			isLaneOrdered = isLaneOrdered && received.Info.Sequence > last && received.Bytes == Pattern(index % 7 * 300, index);
			last = received.Info.Sequence;
			isPassed = isPassed || received.Info.Sequence < highest;
			highest = (std::max)(highest, received.Info.Sequence);
		}
		CHECK(isLaneOrdered && isPassed);
		sim.Run(5'000'000);
		CHECK(sim.Client.ReliableInFlight() == 0 && sim.Pool.BuffersInUse() == 0);
	}
}

// A COMMAND lost ahead of a nearly full window: RECEIVED acknowledges those past the reach of AckBits, only it is resent.
static void TestReceived() {
	std::printf("RECEIVED: a deep window, one COMMAND lost\n");
	simulation sim;
	sim.ToServer.LatencyUs = sim.ToClient.LatencyUs = 20'000;
	uint32_t sent = 0;
	for (; sent < 20; ++sent) CHECK(sim.Client.SendReliable(Pattern(100, sent), sim.NowUs));
	sim.Run(200'000);
	CHECK(sim.ServerHost.Delivered.size() == sent && sim.Client.Stats().Resends == 0);

	sim.ToServer.Loss = 1.0;
	CHECK(sim.Client.SendReliable(Pattern(100, sent++), sim.NowUs));
	sim.Post(sim.ClientHost.Outbox, sim.ToServer);
	sim.ToServer.Loss = 0.0;
	while (sent < ReliableWindow && sim.Client.SendReliable(Pattern(100, sent), sim.NowUs)) ++sent;
	CHECK(sent == ReliableWindow);
	sim.Run(300'000);
	CHECK(sim.ServerHost.Delivered.size() == sent && sim.Client.ReliableInFlight() == 0);
	std::printf("  resends: %llu\n", static_cast<unsigned long long>(sim.Client.Stats().Resends));
	CHECK(sim.Client.Stats().Resends == 1 && sim.Client.Stats().FastResends == 1);
	bool isInOrder = true;
	for (uint32_t index = 0; index < sim.ServerHost.Delivered.size(); ++index) {
		isInOrder = isInOrder && sim.ServerHost.Delivered[index].Info.Sequence == index + 1;
	}
	CHECK(isInOrder && sim.Pool.BuffersInUse() == 0);
}

// The client keeps RAW waiting for the pacer, through a path of `bandwidth` with a 100 ms queue. Returns the microseconds
// until the target rate reached half the bandwidth.
static uint64_t RunStartup(const char* label, uint64_t bandwidth, uint64_t latencyUs, uint64_t stepUs) {
	session_config config;
	config.IdleTimeoutMs = 60'000;
	config.ReliableTimeoutMs = 60'000;
	simulation sim(config, transport_type::UDP, true);
	sim.ToServer.LatencyUs = latencyUs;
	sim.ToClient.LatencyUs = latencyUs;
	sim.ToServer.Bandwidth = bandwidth;
	sim.ToServer.QueueLimit = bandwidth / 10;
	const std::vector<uint8_t> payload(1100, 0x3C);
	const uint64_t startUs = sim.NowUs;
	uint64_t reachedUs = 0;
	uint64_t lateBytes = 0;
	uint64_t maxRate = 0;
	for (uint64_t elapsedUs = 0; elapsedUs < 1'000'000; elapsedUs += stepUs) {
		while (sim.Client.Stats().QueuedBytes < 256 * 1024 && sim.Client.Send(data_type::RAW, payload, sim.NowUs)) {}
		sim.Step(stepUs);
		if (reachedUs == 0 && sim.Client.TargetRate() >= bandwidth / 2) reachedUs = sim.NowUs - startUs;
		maxRate = (std::max)(maxRate, sim.Client.TargetRate());
		if (elapsedUs >= 500'000) {
			for (const received_message& received : sim.ServerHost.Delivered) lateBytes += received.Bytes.size();
		}
		sim.ServerHost.Delivered.clear();
	}
	std::printf("  %s: half the bandwidth after %llu ms, %.0f %% of it used over 0.5-1 s, rate max %.2f x, %llu packets dropped by the path\n",
		label, static_cast<unsigned long long>(reachedUs / 1000), 100.0 * static_cast<double>(lateBytes) * 2 / static_cast<double>(bandwidth),
		static_cast<double>(maxRate) / static_cast<double>(bandwidth), static_cast<unsigned long long>(sim.ToServer.Dropped));
	CHECK(reachedUs != 0);
	CHECK(lateBytes * 2 > bandwidth * 8 / 10);
	// Above the bandwidth only where InitialSendRate is: probes overshoot for a few milliseconds, the target does not.
	CHECK(maxRate <= (std::max)(bandwidth * 11 / 10, uint64_t{ 1u << 20 }));
	return reachedUs == 0 ? UINT64_MAX : reachedUs;
}

static void TestStartup() {
	std::printf("start-up: from InitialSendRate to the path's bandwidth\n");
	CHECK(RunStartup("LAN      120 MB/s, RTT 0.4 ms", 120'000'000, 200, 200) < 120'000);
	CHECK(RunStartup("internet  20 MB/s, RTT 40 ms ", 20'000'000, 20'000, 1000) < 300'000);
	CHECK(RunStartup("slow     500 KB/s, RTT 80 ms ", 500'000, 40'000, 1000) < 300'000);
}

// ====================================================================================================================
// Peer clock

static void TestClockEstimator() {
	std::printf("clock estimator: drift, offset and one-way delays from the lowest samples\n");
	// The peer's clock is offsetUs from ours at startUs and runs driftPpm faster. The path takes 4 ms out and 6 ms back,
	// plus 2 ms of queueing on average each way.
	const uint64_t startUs = 5'000'000'000;
	const int64_t offsetUs = -3'700'000;
	const double driftPpm = 25;
	auto peerClock = [&](uint64_t localUs) {
		return static_cast<uint64_t>(static_cast<int64_t>(localUs) + offsetUs + static_cast<int64_t>(driftPpm * 1e-6 * static_cast<double>(localUs - startUs)));
	};
	std::mt19937_64 random{ 7 };
	std::exponential_distribution<double> queueing(1.0 / 2000);
	clock_estimator estimator;
	CHECK(!estimator.Estimate().HasOffset);
	uint64_t nowUs = startUs;
	auto run = [&](uint64_t durationUs, uint64_t extraInboundUs) {
		for (const uint64_t endUs = nowUs + durationUs; nowUs < endUs; nowUs += 5000) {
			estimator.AddOutbound(nowUs, peerClock(nowUs + 4000 + static_cast<uint64_t>(queueing(random))));
			estimator.AddInbound(peerClock(nowUs), nowUs + 6000 + extraInboundUs + static_cast<uint64_t>(queueing(random)));
		}
	};

	run(5'000'000, 0);
	const clock_estimate early = estimator.Estimate();
	CHECK(early.HasOffset && !early.HasDrift && early.DriftPpm == 0);

	run(85'000'000, 0);
	const clock_estimate settled = estimator.Estimate();
	// The smallest round trip (10 ms) is split evenly: the offset is off by half the difference, (4 - 6) / 2 ms.
	const int64_t expectedOffsetUs = static_cast<int64_t>(peerClock(nowUs) - nowUs) - 1000;
	std::printf("  offset %+lld us (expected %+lld), drift %+.3f ppm (true %+.1f), out %llu us, in %llu us\n",
		static_cast<long long>(settled.OffsetUs), static_cast<long long>(expectedOffsetUs), settled.DriftPpm, driftPpm,
		static_cast<unsigned long long>(settled.OutboundDelayUs), static_cast<unsigned long long>(settled.InboundDelayUs));
	CHECK(settled.HasDrift && std::abs(settled.DriftPpm - driftPpm) < 0.5);
	CHECK(std::llabs(settled.OffsetUs - expectedOffsetUs) < 100);
	CHECK(settled.OutboundDelayUs >= 5000 && settled.OutboundDelayUs < 12'000);
	CHECK(settled.InboundDelayUs >= 5000 && settled.InboundDelayUs < 12'000);

	// A queue of 20 ms on the way back only: that direction's delay, not the clock.
	run(2'000'000, 20'000);
	const clock_estimate queued = estimator.Estimate();
	CHECK(queued.InboundDelayUs >= 25'000 && queued.OutboundDelayUs < 12'000);
	CHECK(std::llabs(queued.OffsetUs - (static_cast<int64_t>(peerClock(nowUs) - nowUs) - 1000)) < 100);
	CHECK(std::abs(queued.DriftPpm - driftPpm) < 0.5);
	run(1'000'000, 0);
	CHECK(estimator.Estimate().InboundDelayUs < 12'000);

	// A report older than every bucket kept changes nothing.
	const clock_estimate before = estimator.Estimate();
	estimator.AddOutbound(nowUs - 100'000'000, peerClock(nowUs - 100'000'000) - 50'000);
	CHECK(estimator.Estimate().OffsetUs == before.OffsetUs && estimator.Estimate().DriftPpm == before.DriftPpm);

	estimator.Reset();
	CHECK(!estimator.Estimate().HasOffset && !estimator.Estimate().HasDrift);
}

// The client's clock is 250 ms ahead and runs 40 ppm faster: each side's estimate of the other's, over UDP with more
// queueing towards the server, over TCP without queueing, and over TCP with the same queueing, delivered in order.
static void TestPeerClock() {
	std::printf("peer clock: offset, drift and one-way delays between two links\n");
	struct peer_clock_case {
		transport_type Transport;
		bool IsJittered;
		const char* Name;
	};
	static constexpr peer_clock_case Cases[] = { { transport_type::UDP, true, "UDP" }, { transport_type::TCP, false, "TCP" },
		{ transport_type::TCP, true, "TCP, jitter" } };
	for (const peer_clock_case& test : Cases) {
		const bool isUdp = test.Transport == transport_type::UDP;
		simulation sim({}, test.Transport);
		sim.ClientOffsetUs = 250'000;
		sim.ClientDriftPpm = 40;
		sim.Client.Open(7, 0xABCD1234, g_Keys, sim.ClientNowUs());
		sim.ToServer.LatencyUs = sim.ToClient.LatencyUs = 3000;
		if (test.IsJittered) {
			sim.ToServer.JitterUs = 20'000;
			sim.ToClient.JitterUs = 2000;
			sim.ToServer.IsInOrder = sim.ToClient.IsInOrder = !isUdp;
			sim.ToServer.JitterStepUs = sim.ToClient.JitterStepUs = 1000;
		}
		const std::vector<uint8_t> data = Pattern(200, 1);
		for (int step = 0; step < 70'000; ++step) {
			if (step % 10 == 0) {
				sim.Server.Send(data_type::RAW, data, sim.NowUs);
				sim.Client.Send(data_type::RAW, data, sim.ClientNowUs());
				sim.ServerHost.Delivered.clear();
				sim.ClientHost.Delivered.clear();
				// Leaving at their Timestamp, as the heartbeats do: not a step later.
				sim.Pump();
			}
			sim.Step(1000);
		}
		const clock_estimate& server = sim.Server.Stats().PeerClock;
		const clock_estimate& client = sim.Client.Stats().PeerClock;
		const int64_t offsetUs = static_cast<int64_t>(sim.ClientNowUs() - sim.NowUs);
		std::printf("  %s: true offset %+lld us; server sees %+lld us, %+.2f ppm, out %llu us, in %llu us; client sees %+lld us, "
			"%+.2f ppm, out %llu us, in %llu us\n", test.Name, static_cast<long long>(offsetUs),
			static_cast<long long>(server.OffsetUs), server.DriftPpm, static_cast<unsigned long long>(server.OutboundDelayUs),
			static_cast<unsigned long long>(server.InboundDelayUs), static_cast<long long>(client.OffsetUs), client.DriftPpm,
			static_cast<unsigned long long>(client.OutboundDelayUs), static_cast<unsigned long long>(client.InboundDelayUs));
		CHECK(server.HasDrift && client.HasDrift);
		CHECK(std::abs(server.DriftPpm - 40) < 0.5 && std::abs(client.DriftPpm + 40) < 0.5);
		CHECK(std::llabs(server.OffsetUs - offsetUs) < 200 && std::llabs(client.OffsetUs + offsetUs) < 200);
		for (const clock_estimate* estimate : { &server, &client }) {
			CHECK(estimate->OutboundDelayUs >= 2500 && estimate->OutboundDelayUs < 30'000);
			CHECK(estimate->InboundDelayUs >= 2500 && estimate->InboundDelayUs < 30'000);
		}
		// The client's packets queue longer: both sides see it on that direction.
		if (test.IsJittered) CHECK(server.InboundDelayUs > server.OutboundDelayUs + 4000 && client.OutboundDelayUs > client.InboundDelayUs + 4000);
	}
}

// A busy loop takes its time, then reads datagrams stamped later: its heartbeat can answer an echo received after its
// own time. Held 0 then, not a wrapped 71 minutes that would put the peer's clock 35 minutes off.
static void TestEchoReceivedLater() {
	std::printf("peer clock: an echo received after the time the answer is sent\n");
	simulation sim;
	// A clock past 2^32 us, as one counting from boot after 71 minutes.
	sim.NowUs = 10'000'000'000;
	sim.Server.Open(7, 0xABCD1234, g_Keys, sim.NowUs);
	sim.Client.Open(7, 0xABCD1234, g_Keys, sim.NowUs);
	const std::vector<uint8_t> data = Pattern(200, 1);
	// Read half a step late at first, which sets the server's heartbeats a step after the client's; then a step and a
	// half: the client's heartbeat is read after the server's time for its own.
	constexpr uint64_t ReadLaterUs = 1500;
	for (int step = 0; step < 20'000; ++step) {
		if (step % 10 == 0) {
			sim.Server.Send(data_type::RAW, data, sim.NowUs);
			sim.Client.Send(data_type::RAW, data, sim.NowUs);
		}
		sim.Server.Tick(sim.NowUs);
		sim.Client.Tick(sim.NowUs);
		sim.Post(sim.ServerHost.Outbox, sim.ToClient);
		sim.Post(sim.ClientHost.Outbox, sim.ToServer);
		sim.Arrive(sim.ToClient, sim.Client, sim.ClientStatuses, sim.NowUs);
		sim.Arrive(sim.ToServer, sim.Server, sim.ServerStatuses, sim.NowUs + (step < 100 ? 500 : ReadLaterUs));
		sim.ServerHost.Delivered.clear();
		sim.ClientHost.Delivered.clear();
		sim.NowUs += 1000;
	}
	const clock_estimate& client = sim.Client.Stats().PeerClock;
	std::printf("  client sees the server %+lld us ahead, RTT %llu us\n", static_cast<long long>(client.OffsetUs),
		static_cast<unsigned long long>(sim.Client.RttUs()));
	CHECK(client.HasOffset && std::llabs(client.OffsetUs) <= static_cast<int64_t>(ReadLaterUs));
	CHECK(sim.Client.RttUs() <= 2 * ReadLaterUs);
}

int main() {
	TestCrypto();
	TestUnreliable();
	TestReplayWindow();
	TestReliable(0.0, 0.0, 10'000, 0, 2000);
	TestReliable(0.2, 0.1, 30'000, 20'000, 2000);
	TestReliable(0.5, 0.2, 50'000, 50'000, 500);
	TestReliableLimits();
	TestFastResend();
	TestReliableLanes();
	TestReceived();
	TestPacking();
	TestSignatureAndRtt();
	TestSignatureBehindQueue();
	TestMalformedAndControl();
	TestPacketMac();
	TestSessionLifecycle();
	TestAuthAnswers();
	TestDefinitionLog();
	TestMigration();
	TestTcp();
	TestMemory();
	TestFeedbackReports();
	TestCongestionController();
	TestPacedQueues();
	TestPacedBulk();
	TestPacedBottleneck();
	TestStartup();
	TestClockEstimator();
	TestPeerClock();
	TestEchoReceivedLater();
	std::printf(g_Failures == 0 ? "ALL PASSED\n" : "%d FAILURES\n", g_Failures);
	return g_Failures == 0 ? 0 : 1;
}
