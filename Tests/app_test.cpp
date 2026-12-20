// Tests of the application layer: the sums the console and the window show for several clients, a local node running
// several clients against its own server over loopback, TCP through the impairment proxy, the proxy forgetting silent UDP
// clients and rebinding, the proxy in front of a server alone or of a client alone, and the clients' reports. The proxy's
// entrances give the local clients traffic and networks of their own.
#include "app_local.h"
#include "app_stats.h"
#include "app_traffic.h"
#include "app_transfer.h"
#include "network_protocol.h"
#include "network_socket.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <numeric>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace app;
using steady = std::chrono::steady_clock;

static int g_Failures = 0;
#define CHECK(expression) do { if (!(expression)) { ++g_Failures; std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #expression); } } while (0)

static const net::crypto::identity_key g_Identity = net::crypto::identity_key::Generate();

static bool SameHistogram(const delay_histogram& left, const delay_histogram& right) {
	if (left.Count() != right.Count()) return false;
	for (uint32_t index = 0; index < delay_histogram::BucketCount; ++index) {
		if (left.Bucket(index) != right.Bucket(index)) return false;
	}
	return true;
}

static void TestHistogramMerge() {
	std::printf("delay histogram: merged counts as if added to one\n");
	std::mt19937_64 random{ 3 };
	std::lognormal_distribution<double> fast(std::log(2000.0), 0.5);
	std::lognormal_distribution<double> slow(std::log(80'000.0), 0.8);
	delay_histogram first, second, all;
	for (int index = 0; index < 5000; ++index) {
		const uint64_t delayUs = static_cast<uint64_t>(fast(random));
		first.Add(delayUs);
		all.Add(delayUs);
	}
	// Also beyond both ends, which the first and last buckets take.
	for (const uint64_t delayUs : { uint64_t{ 0 }, uint64_t{ 3 }, uint64_t{ 50'000'000 }, uint64_t{ UINT64_MAX } }) {
		second.Add(delayUs);
		all.Add(delayUs);
	}
	for (int index = 0; index < 3000; ++index) {
		const uint64_t delayUs = static_cast<uint64_t>(slow(random));
		second.Add(delayUs);
		all.Add(delayUs);
	}

	delay_histogram merged;
	merged.Merge(first);
	merged.Merge(second);
	CHECK(merged.Count() == 8004);
	CHECK(SameHistogram(merged, all));
	for (const double fraction : { 0.0, 0.25, 0.5, 0.95, 0.99, 1.0 }) CHECK(merged.PercentileUs(fraction) == all.PercentileUs(fraction));
	// The slow client shows in the tail: the merged median is the fast one's, its 99th percentile far above it.
	CHECK(merged.PercentileUs(0.5) < 10'000 && merged.PercentileUs(0.99) > 40'000);

	// Merging nothing changes nothing; merging into nothing copies.
	const delay_histogram empty;
	merged.Merge(empty);
	CHECK(SameHistogram(merged, all));
	delay_histogram copy;
	copy.Merge(first);
	CHECK(SameHistogram(copy, first));
	copy.Clear();
	CHECK(copy.Count() == 0 && copy.PercentileUs(0.5) == 0);
}

static void TestTotalsSum() {
	std::printf("traffic totals: summed field by field\n");
	traffic_totals sum;
	const traffic_totals one{ 1, 2, 3, 4, 5, 6, 7 };
	const traffic_totals other{ 100, 200, 300, 400, 500, 600, 700 };
	traffic_totals& result = (sum += one);
	CHECK(&result == &sum);
	sum += other;
	CHECK(sum.Sent == 101 && sum.Refused == 202 && sum.Echoed == 303 && sum.Lost == 404 && sum.Late == 505 && sum.Reordered == 606
		&& sum.Duplicates == 707);
	sum += traffic_totals{};
	CHECK(sum.Sent == 101 && sum.Duplicates == 707);
}

static local_config MakeLocalConfig(net::transport_type transport, uint32_t clients) {
	local_config config;
	config.Host.BindHost = "127.0.0.1";
	config.Host.Port = 0;
	config.Transport = transport;
	config.Name = "tester";
	config.Clients = clients;
	config.Traffic.IsEnabled = true;
	config.Traffic.Size = 200;
	config.Traffic.Rate = 100;
	return config;
}

static bool HasEvent(const event_log& log, std::string_view text) {
	std::vector<event_log::event> events;
	log.CopySince(0, events);
	return std::any_of(events.begin(), events.end(), [&](const event_log::event& entry) { return entry.Text.View().find(text) != std::string_view::npos; });
}

static void TestClientCount() {
	std::printf("local node: 1 to %u clients\n", MaxLocalClients);
	for (const uint32_t clients : { 0u, MaxLocalClients + 1 }) {
		event_log log;
		local_node node(log);
		std::string error;
		CHECK(!node.Start(MakeLocalConfig(net::transport_type::UDP, clients), g_Identity, error));
		CHECK(error.find("clients") != std::string::npos);
		CHECK(node.Joins.empty() && !node.Host.IsRunning() && !node.Proxy.IsRunning());
	}
}

// Waits until every client joined and had echoes, and the server sampled traffic from each.
static bool WaitForTraffic(const std::vector<std::unique_ptr<joiner>>& joins, const host& server, uint32_t clients,
	std::chrono::seconds limit) {
	const steady::time_point deadline = steady::now() + limit;
	std::vector<peer_info> peers;
	while (steady::now() < deadline) {
		const bool isEveryEchoed = std::all_of(joins.begin(), joins.end(), [](const std::unique_ptr<joiner>& join) {
			const join_status status = join->Status();
			return status.State == join_state::CONNECTED && status.Totals.Echoed >= 20;
		});
		server.Peers(peers);
		const bool isEverySampled = peers.size() == clients
			&& std::all_of(peers.begin(), peers.end(), [](const peer_info& peer) { return peer.Last.MessagesReceivedRate > 0; });
		if (isEveryEchoed && isEverySampled) return true;
		std::this_thread::sleep_for(std::chrono::milliseconds(50));
	}
	return false;
}

static bool WaitForTraffic(local_node& node, uint32_t clients, std::chrono::seconds limit) {
	return WaitForTraffic(node.Joins, node.Host, clients, limit);
}

template <typename DONE_T>
static bool WaitUntil(DONE_T done, std::chrono::milliseconds limit) {
	const steady::time_point deadline = steady::now() + limit;
	while (!done()) {
		if (steady::now() >= deadline) return false;
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
	}
	return true;
}

static join_config MakeJoinConfig(net::transport_type transport, std::string name, const net::crypto::public_key& identity) {
	join_config config;
	config.Transport = transport;
	config.Name = std::move(name);
	config.Traffic.IsEnabled = true;
	config.Traffic.Size = 200;
	config.Traffic.Rate = 100;
	config.HasIdentity = true;
	config.Identity = identity;
	return config;
}

static double RoundTripMedianMs(const joiner& join) {
	join_histograms histograms;
	join.Histograms(histograms);
	return histograms.RoundTrips.PercentileUs(0.5) / 1000;
}

static void TestServerBehindProxy() {
	std::printf("server behind the proxy: clients over UDP and TCP, seen at their own addresses, told when it stops\n");
	event_log log;
	proxy front;
	host server(log);
	host_config config;
	config.BindHost = "127.0.0.1";
	config.Port = 0;
	impairment delayed;
	delayed.DelayMs = 10;
	std::string error;
	CHECK(StartBehindProxy(server, front, config, delayed, delayed, g_Identity, error));
	CHECK(error.empty());
	if (!server.IsRunning() || !front.IsRunning()) return;
	CHECK(front.Address().Port != 0 && front.Address().Port != server.UdpAddress().Port && front.Address().Port != server.TcpAddress().Port);

	std::vector<std::unique_ptr<joiner>> joins;
	for (const net::transport_type transport : { net::transport_type::UDP, net::transport_type::TCP }) {
		join_config join = MakeJoinConfig(transport, transport == net::transport_type::UDP ? "udp" : "tcp", server.IdentityKey());
		join.Address = front.Address();
		joins.push_back(std::make_unique<joiner>(log));
		CHECK(joins.back()->Start(join, error));
	}
	CHECK(WaitForTraffic(joins, server, 2, std::chrono::seconds(15)));
	CHECK(front.Clients() == 2);
	std::vector<peer_info> peers;
	server.Peers(peers);
	CHECK(peers.size() == 2);
	for (const peer_info& peer : peers) {
		// The proxy's outer ports map to the clients; the clients' own do not.
		CHECK(peer.Address.Family == net::ip_family::IPV4 && peer.Address.Address[0] == 127 && peer.Address.Port != 0);
		CHECK(peer.Address.Port != front.Address().Port);
		CHECK(!front.ClientOf(peer.Transport, peer.Address).IsValid());
	}
	// Both ways delayed: 20 ms at least.
	for (const std::unique_ptr<joiner>& join : joins) CHECK(RoundTripMedianMs(*join) >= 20);
	std::printf("  round trip p50: UDP %.2f ms, TCP %.2f ms\n", RoundTripMedianMs(*joins[0]), RoundTripMedianMs(*joins[1]));

	// The server's goodbyes pass the proxy's delay before it stops: each client hears why.
	const steady::time_point stopStart = steady::now();
	StopBehindProxy(server, front);
	const double stopSeconds = std::chrono::duration<double>(steady::now() - stopStart).count();
	std::printf("  stopped in %.3f s\n", stopSeconds);
	CHECK(!server.IsRunning() && !front.IsRunning());
	CHECK(stopSeconds < 2);
	CHECK(WaitUntil([&] {
		return std::all_of(joins.begin(), joins.end(), [](const std::unique_ptr<joiner>& join) { return join->Status().State == join_state::DISCONNECTED; });
	}, std::chrono::seconds(3)));
	for (const std::unique_ptr<joiner>& join : joins) CHECK(join->Status().Reason == net::close_reason::SERVER_STOPPING);
	for (const std::unique_ptr<joiner>& join : joins) join->RequestStop();
	for (const std::unique_ptr<joiner>& join : joins) join->Stop();
}

static void TestClientThroughProxy() {
	std::printf("client through the proxy: the server keeps its name, the proxy stops after the goodbye\n");
	event_log log;
	host server(log);
	host_config config;
	config.BindHost = "127.0.0.1";
	config.Port = 0;
	std::string error;
	CHECK(server.Start(config, g_Identity, error));
	if (!server.IsRunning()) return;
	impairment delayed;
	delayed.DelayMs = 10;
	for (const net::transport_type transport : { net::transport_type::UDP, net::transport_type::TCP }) {
		const bool isUdp = transport == net::transport_type::UDP;
		proxy front;
		joiner join(log);
		join_config joinConfig = MakeJoinConfig(transport, isUdp ? "udp" : "tcp", server.IdentityKey());
		joinConfig.Host = "127.0.0.1";
		joinConfig.Port = isUdp ? server.UdpAddress().Port : server.TcpAddress().Port;
		CHECK(JoinThroughProxy(join, front, joinConfig, delayed, delayed, error));
		CHECK(error.empty());
		if (!join.IsRunning()) continue;
		CHECK(WaitUntil([&] { return join.Status().State == join_state::CONNECTED && join.Status().Totals.Echoed >= 20; }, std::chrono::seconds(15)));
		const join_status status = join.Status();
		CHECK(status.Server == nv::string::Format<"127.0.0.1:%^">(joinConfig.Port).View());
		CHECK(status.Address == front.Address());
		CHECK(front.Server() == net::endpoint::Ipv4(127, 0, 0, 1, joinConfig.Port));
		CHECK(RoundTripMedianMs(join) >= 20);
		std::vector<peer_info> peers;
		server.Peers(peers);
		CHECK(peers.size() == 1 && peers[0].Transport == transport);
		std::printf("  %s: round trip p50 %.2f ms\n", isUdp ? "UDP" : "TCP", RoundTripMedianMs(join));

		LeaveThroughProxy(join, front);
		CHECK(!join.IsRunning() && !front.IsRunning());
		CHECK(join.Status().Reason == net::close_reason::LEAVING);
		// Told, the server forgets the client at once, long before an idle timeout.
		CHECK(WaitUntil([&] { server.Peers(peers); return peers.empty(); }, std::chrono::seconds(1)));
	}
	server.Stop();
}

static void TestLocalClients(net::transport_type transport) {
	const bool isUdp = transport == net::transport_type::UDP;
	std::printf("local node: 3 clients over %s, named and seen one by one\n", isUdp ? "UDP" : "TCP");
	static constexpr uint32_t Clients = 3;
	event_log log;
	local_node node(log);
	std::string error;
	CHECK(node.Start(MakeLocalConfig(transport, Clients), g_Identity, error));
	CHECK(error.empty());
	CHECK(node.Joins.size() == Clients);
	CHECK(node.Proxy.IsRunning());
	if (node.Joins.size() != Clients) return;

	CHECK(WaitForTraffic(node, Clients, std::chrono::seconds(15)));
	std::vector<peer_info> peers;
	node.Host.Peers(peers);
	std::vector<std::string> names;
	for (const peer_info& peer : peers) {
		names.push_back(peer.Name);
		CHECK(peer.Transport == transport);
	}
	std::sort(names.begin(), names.end());
	CHECK((names == std::vector<std::string>{ "tester-1", "tester-2", "tester-3" }));

	// What the console prints for all of them: each client's own counts, summed.
	traffic_totals sum;
	join_histograms merged;
	uint64_t echoes = 0;
	std::vector<uint32_t> clientIds;
	for (const std::unique_ptr<joiner>& join : node.Joins) {
		const join_status status = join->Status();
		join_histograms histograms;
		join->Histograms(histograms);
		CHECK(status.Totals.Echoed > 0 && histograms.RoundTrips.Count() > 0);
		sum += status.Totals;
		echoes += status.Totals.Echoed;
		merged.RoundTrips.Merge(histograms.RoundTrips);
		clientIds.push_back(status.ClientId);
	}
	CHECK(sum.Echoed == echoes && merged.RoundTrips.Count() > 0);
	std::sort(clientIds.begin(), clientIds.end());
	CHECK(std::adjacent_find(clientIds.begin(), clientIds.end()) == clientIds.end() && clientIds.front() != 0);

	// Each client's log lines tell which it is.
	for (uint32_t index = 1; index <= Clients; ++index) {
		CHECK(HasEvent(log, nv::string::Format<"tester-%^: joining ">(index).View()));
		CHECK(HasEvent(log, nv::string::Format<"tester-%^: joined ">(index).View()));
	}

	// They leave together; what they did stays readable.
	const steady::time_point stopStart = steady::now();
	node.Stop();
	const double stopSeconds = std::chrono::duration<double>(steady::now() - stopStart).count();
	std::printf("  %llu echoes, round trip p50 %.2f ms; stopped in %.2f s\n", static_cast<unsigned long long>(echoes),
		merged.RoundTrips.PercentileUs(0.5) / 1000, stopSeconds);
	CHECK(stopSeconds < 5);
	CHECK(!node.Host.IsRunning() && !node.Proxy.IsRunning());
	for (const std::unique_ptr<joiner>& join : node.Joins) {
		CHECK(!join->IsRunning());
		CHECK(join->Status().Totals.Echoed > 0);
	}
}

static void TestSingleClientName() {
	std::printf("local node: one client keeps the name, and reports\n");
	event_log log;
	local_node node(log);
	std::string error;
	local_config config = MakeLocalConfig(net::transport_type::TCP, 1);
	config.IsReporting = true;
	CHECK(node.Start(config, g_Identity, error));
	CHECK(node.Joins.size() == 1);
	if (node.Joins.size() != 1) return;
	CHECK(WaitForTraffic(node, 1, std::chrono::seconds(15)));
	std::vector<peer_info> peers;
	node.Host.Peers(peers);
	CHECK(peers.size() == 1 && peers[0].Name == "tester");
	CHECK(HasEvent(log, "tester: joined "));
	CHECK(WaitUntil([&] { node.Host.Peers(peers); return peers.size() == 1 && peers[0].HasReport && peers[0].Report.Echoes > 0; },
		std::chrono::seconds(3)));
	node.Stop();
}

static void TestLocalClientTraffic() {
	std::printf("local node: each client its own traffic, taken in turn, and changed alone\n");
	event_log log;
	local_node node(log);
	std::string error;
	local_config config = MakeLocalConfig(net::transport_type::UDP, 4);
	config.ClientTraffic.resize(3, config.Traffic);
	config.ClientTraffic[0].Rate = 400;
	config.ClientTraffic[1].Type = net::data_type::COMMAND;
	config.ClientTraffic[1].Size = 1000;
	config.ClientTraffic[1].Rate = 50;
	config.ClientTraffic[2].IsEnabled = false;

	local_config invalid = config;
	invalid.ClientTraffic[2].Size = 1;
	CHECK(!node.Start(invalid, g_Identity, error));
	CHECK(error.find("invalid traffic 3") != std::string::npos && !node.Host.IsRunning());

	CHECK(node.Start(config, g_Identity, error));
	CHECK(node.Joins.size() == 4);
	if (node.Joins.size() != 4) return;
	// The fourth takes the first again.
	const traffic_config expected[] = { config.ClientTraffic[0], config.ClientTraffic[1], config.ClientTraffic[2], config.ClientTraffic[0] };
	for (size_t index = 0; index < 4; ++index) CHECK(node.Joins[index]->Status().Traffic == expected[index]);

	// Message rates as each sends: about 400, 50, none and 400 a second.
	auto receivedRate = [&](std::string_view name) {
		std::vector<peer_info> peers;
		node.Host.Peers(peers);
		for (const peer_info& peer : peers) {
			if (peer.Name == name) {
				std::vector<sample> samples;
				node.Host.PeerHistory(peer.ClientId, samples);
				return Average(samples, 10).MessagesReceivedRate;
			}
		}
		return -1.0f;
	};
	CHECK(WaitUntil([&] {
		return node.Joins[0]->Status().Totals.Echoed >= 400 && node.Joins[1]->Status().Totals.Echoed >= 50 && receivedRate("tester-1") > 300
			&& receivedRate("tester-2") > 30 && receivedRate("tester-4") > 300;
	}, std::chrono::seconds(15)));
	const float rates[] = { receivedRate("tester-1"), receivedRate("tester-2"), receivedRate("tester-3"), receivedRate("tester-4") };
	std::printf("  messages received a second: %.0f, %.0f, %.0f, %.0f\n", rates[0], rates[1], rates[2], rates[3]);
	CHECK(rates[0] > 300 && rates[0] < 500 && rates[3] > 300 && rates[3] < 500);
	CHECK(rates[1] > 30 && rates[1] < 70);
	CHECK(node.Joins[2]->Status().Totals.Sent == 0);

	// One changed: the others go on as they were.
	traffic_config changed = config.ClientTraffic[2];
	changed.IsEnabled = true;
	changed.Rate = 200;
	node.Joins[2]->SetTraffic(changed);
	CHECK(WaitUntil([&] { return node.Joins[2]->Status().Totals.Echoed >= 100; }, std::chrono::seconds(5)));
	CHECK(node.Joins[0]->Status().Traffic == config.ClientTraffic[0] && node.Joins[1]->Status().Traffic == config.ClientTraffic[1]);
	node.Stop();
}

static void TestLocalClientImpairment() {
	std::printf("local node: each client its own network, kept as TCP joins again, or the shared one\n");
	event_log log;
	local_node node(log);
	std::string error;
	local_config config = MakeLocalConfig(net::transport_type::TCP, 3);
	config.ClientImpairment.resize(2);
	config.ClientImpairment[1].ToServer.DelayMs = 60;

	local_config invalid = config;
	invalid.ClientImpairment[1].ToClient.LossPercent = 200;
	CHECK(!node.Start(invalid, g_Identity, error));
	CHECK(error.find("invalid impairment 2") != std::string::npos && !node.Host.IsRunning());

	CHECK(node.Start(config, g_Identity, error));
	CHECK(node.Joins.size() == 3 && node.Proxy.Entrances() == 3);
	if (node.Joins.size() != 3) return;
	// The third takes the first again, its own.
	for (uint32_t index = 0; index < 3; ++index) CHECK(node.Proxy.HasOwnImpairment(index));
	CHECK(node.Proxy.Impairment(proxy_direction::TO_SERVER, 1).DelayMs == 60 && node.Proxy.Impairment(proxy_direction::TO_SERVER, 2).DelayMs == 0);
	CHECK(WaitForTraffic(node, 3, std::chrono::seconds(15)));

	// The round trips each client measures from now: enough echoes since.
	auto measure = [&](double (&medians)[3]) {
		for (const std::unique_ptr<joiner>& join : node.Joins) join->ClearHistograms();
		std::this_thread::sleep_for(std::chrono::milliseconds(200));
		for (const std::unique_ptr<joiner>& join : node.Joins) join->ClearHistograms();
		const bool isMeasured = WaitUntil([&] {
			return std::all_of(node.Joins.begin(), node.Joins.end(), [](const std::unique_ptr<joiner>& join) {
				join_histograms histograms;
				join->Histograms(histograms);
				return histograms.RoundTrips.Count() >= 50;
			});
		}, std::chrono::seconds(10));
		for (size_t index = 0; index < 3; ++index) medians[index] = RoundTripMedianMs(*node.Joins[index]);
		return isMeasured;
	};
	double medians[3] = {};
	CHECK(measure(medians));
	std::printf("  round trips p50: %.1f, %.1f, %.1f ms\n", medians[0], medians[1], medians[2]);
	CHECK(medians[0] < 30 && medians[1] >= 55 && medians[2] < 30);

	// Moved, the TCP clients join again from new ports, by the same entrances: the second keeps its delay.
	node.Proxy.Rebind();
	CHECK(WaitUntil([&] {
		return std::all_of(node.Joins.begin(), node.Joins.end(), [](const std::unique_ptr<joiner>& join) {
			const join_status status = join->Status();
			return status.Reconnects >= 1 && status.State == join_state::CONNECTED;
		});
	}, std::chrono::seconds(15)));
	CHECK(measure(medians));
	std::printf("  joined again: %.1f, %.1f, %.1f ms\n", medians[0], medians[1], medians[2]);
	CHECK(medians[0] < 30 && medians[1] >= 55 && medians[2] < 30);

	// The shared one changed reaches the first only, sharing it again.
	impairment shared;
	shared.DelayMs = 40;
	node.Proxy.SetImpairment(proxy_direction::TO_SERVER, shared);
	node.Proxy.ShareImpairment(0);
	CHECK(measure(medians));
	std::printf("  the first sharing 40 ms: %.1f, %.1f, %.1f ms\n", medians[0], medians[1], medians[2]);
	CHECK(medians[0] >= 37 && medians[0] < 55 && medians[1] >= 55 && medians[2] < 30);
	node.Stop();
}

static void TestReportMessage() {
	std::printf("client report: written and read, told apart from traffic\n");
	sample value;
	value.RttMs = 12.5f;
	value.DriftPpm = -3.25f;
	value.HasDrift = true;
	value.LossPercent = 1.5f;
	value.EchoP95Ms = 40;
	value.Echoes = 77;
	const client_report report = MakeReport(value);
	std::vector<uint8_t> bytes(sizeof(report));
	std::memcpy(bytes.data(), &report, sizeof(report));

	sample read;
	read.TimeUs = 5;
	CHECK(ReadReport(bytes, read));
	CHECK(read.RttMs == 12.5f && read.DriftPpm == -3.25f && read.HasDrift && !read.HasClock && read.LossPercent == 1.5f);
	CHECK(read.EchoP95Ms == 40 && read.Echoes == 77 && read.TimeUs == 5);
	// A later version appends fields.
	std::vector<uint8_t> longer = bytes;
	longer.resize(bytes.size() + 16, 0xEE);
	CHECK(ReadReport(longer, read) && read.Echoes == 77);
	CHECK(!ReadReport(std::span<const uint8_t>(bytes).first(bytes.size() - 1), read));

	// Not traffic: an old server echoes it back as it came, unstamped, and the client ignores it.
	CHECK(!StampEcho(bytes, 1));
	echo_tracker tracker;
	std::vector<uint8_t> message(MinTrafficSize);
	tracker.Prepare(message, 1);
	tracker.Sent();
	tracker.Echo(bytes, 2, false, 0);
	CHECK(tracker.Totals().Echoed == 0 && tracker.Totals().Late == 0 && tracker.Totals().Duplicates == 0);
	// And traffic is not a report.
	CHECK(!ReadReport(message, read));
	message.resize(sizeof(client_report));
	CHECK(!ReadReport(message, read));
}

static void TestClientReports() {
	std::printf("client reports: the server keeps them, unechoed, until they stop\n");
	event_log log;
	host server(log);
	host_config config;
	config.BindHost = "127.0.0.1";
	config.Port = 0;
	std::string error;
	CHECK(server.Start(config, g_Identity, error));
	if (!server.IsRunning()) return;

	struct member {
		const char* Name;
		net::transport_type Transport;
		bool IsReporting;
		bool IsSending;
	};
	static constexpr member Members[] = { { "udp", net::transport_type::UDP, true, true }, { "tcp", net::transport_type::TCP, true, true },
		{ "quiet", net::transport_type::UDP, true, false }, { "silent", net::transport_type::UDP, false, true } };
	std::vector<std::unique_ptr<joiner>> joins;
	for (const member& entry : Members) {
		join_config join = MakeJoinConfig(entry.Transport, entry.Name, server.IdentityKey());
		join.Address = entry.Transport == net::transport_type::UDP ? server.UdpAddress() : server.TcpAddress();
		join.IsReporting = entry.IsReporting;
		join.Traffic.IsEnabled = entry.IsSending;
		joins.push_back(std::make_unique<joiner>(log));
		CHECK(joins.back()->Start(join, error));
	}

	auto find = [](const std::vector<peer_info>& peers, std::string_view name) -> const peer_info* {
		for (const peer_info& peer : peers) {
			if (peer.Name == name) return &peer;
		}
		return nullptr;
	};
	std::vector<peer_info> peers;
	CHECK(WaitUntil([&] {
		server.Peers(peers);
		const peer_info* udp = find(peers, "udp");
		const peer_info* tcp = find(peers, "tcp");
		const peer_info* quiet = find(peers, "quiet");
		return peers.size() == 4 && udp != nullptr && udp->HasReport && udp->Report.Echoes > 0 && tcp != nullptr && tcp->HasReport
			&& tcp->Report.Echoes > 0 && quiet != nullptr && quiet->HasReport;
	}, std::chrono::seconds(15)));
	for (const char* name : { "udp", "tcp" }) {
		const peer_info* peer = find(peers, name);
		if (peer == nullptr) continue;
		const sample& report = peer->Report;
		std::printf("  %s reports: rtt %.2f ms, echo p50 %.2f ms, p95 %.2f ms, %u echoes, %.1f%% messages lost\n", name, report.RttMs, report.EchoP50Ms,
			report.EchoP95Ms, report.Echoes, report.MessageLossPercent);
		CHECK(report.EchoP50Ms > 0 && report.EchoP95Ms >= report.EchoP50Ms && report.MessagesEchoedRate > 0);
		CHECK(report.MessageLossPercent < 5);
		// A second's worth: about 100 echoes.
		CHECK(report.Echoes >= 50 && report.Echoes <= 150);
	}
	const peer_info* silent = find(peers, "silent");
	CHECK(silent != nullptr && !silent->HasReport);
	const peer_info* quiet = find(peers, "quiet");
	CHECK(quiet != nullptr && quiet->Report.Echoes == 0);

	// The quiet client sends reports only: none comes back, as the samples after one arrived would show.
	std::vector<sample> samples;
	joins[2]->History(samples);
	const size_t reportedAt = samples.size();
	CHECK(WaitUntil([&] { joins[2]->History(samples); return samples.size() >= reportedAt + 3; }, std::chrono::seconds(2)));
	double received = 0;
	for (const sample& value : samples) received += value.MessagesReceivedRate;
	CHECK(received == 0);
	CHECK(joins[2]->Status().Totals.Echoed == 0);

	// Turned off, the report is no longer shown once stale.
	joins[0]->SetReporting(false);
	CHECK(WaitUntil([&] {
		server.Peers(peers);
		const peer_info* udp = find(peers, "udp");
		return udp != nullptr && !udp->HasReport;
	}, std::chrono::milliseconds(ReportStaleUs / 1000 + 2000)));
	server.Peers(peers);
	const peer_info* tcp = find(peers, "tcp");
	CHECK(tcp != nullptr && tcp->HasReport);

	for (const std::unique_ptr<joiner>& join : joins) join->RequestStop();
	for (const std::unique_ptr<joiner>& join : joins) join->Stop();
	server.Stop();
}

// One end of a TCP stream over loopback, keeping the numbers of the packets it gets.
struct stream_end final : net::io_handler {
	net::message_pool Pool{ size_t(32) << 20, net::MaxDatagramSize };
	net::io_loop Loop;
	std::vector<std::shared_ptr<net::tcp_connection>> Connected;
	std::vector<uint32_t> Received;
	size_t Disconnected = 0;

	explicit stream_end(const net::io_config& config = {}) : Loop(*this, Pool, config) {}
	void OnDatagram(net::udp_socket&, const net::endpoint&, net::message&) override {}
	void OnConnected(const std::shared_ptr<net::tcp_connection>& connection, net::tcp_listener*) override { Connected.push_back(connection); }
	void OnPacket(net::tcp_connection&, net::message& packet) override {
		uint32_t number;
		std::memcpy(&number, packet.Data().data() + net::HeaderSize, sizeof(number));
		Received.push_back(number);
	}
	void OnDisconnected(net::tcp_connection&, net::disconnect_reason) override { ++Disconnected; }
};

static std::vector<uint8_t> StreamPacket(uint32_t number, uint32_t payloadSize) {
	std::vector<uint8_t> packet(net::HeaderSize + payloadSize, static_cast<uint8_t>(number));
	net::packet_header header;
	header.PayloadSize = static_cast<uint16_t>(payloadSize);
	std::memcpy(packet.data(), &header, net::HeaderSize);
	std::memcpy(packet.data() + net::HeaderSize, &number, sizeof(number));
	return packet;
}

template <typename DONE_T>
static bool PumpEnds(stream_end& server, stream_end& client, DONE_T done, std::chrono::milliseconds timeout) {
	const auto deadline = steady::now() + timeout;
	while (!done()) {
		if (steady::now() > deadline) return false;
		server.Loop.RunOnce(1);
		client.Loop.RunOnce(1);
	}
	return true;
}

static std::vector<uint32_t> Numbers(uint32_t count) {
	std::vector<uint32_t> numbers(count);
	std::iota(numbers.begin(), numbers.end(), 0u);
	return numbers;
}

static const net::endpoint LoopbackAny = net::endpoint::Ipv4(127, 0, 0, 1, 0);

static void TestProxyTcpOrder() {
	std::printf("proxy, TCP: everything in order both ways through losses and jitter, then the close\n");
	stream_end server, client;
	net::tcp_listener* listener = server.Loop.Listen(LoopbackAny);
	CHECK(listener != nullptr);
	if (listener == nullptr) return;
	impairment path;
	path.LossPercent = 5;
	path.DelayMs = 10;
	path.JitterMs = 20;
	proxy_config config;
	config.TcpServer = listener->Local();
	config.Listen = LoopbackAny;
	config.ToServer = config.ToClient = path;
	proxy relay;
	std::string error;
	CHECK(relay.Start(config, error));
	if (!relay.IsRunning()) return;

	constexpr uint32_t Count = 300;
	const auto start = steady::now();
	std::shared_ptr<net::tcp_connection> outgoing = client.Loop.Connect(relay.Address());
	for (uint32_t number = 0; number < Count; ++number) outgoing->Send(StreamPacket(number, 500));
	CHECK(PumpEnds(server, client, [&] { return server.Received.size() == Count; }, std::chrono::seconds(20)));
	const auto elapsed = steady::now() - start;
	CHECK(server.Received == Numbers(Count));
	CHECK(elapsed >= std::chrono::milliseconds(10));
	CHECK(relay.Clients() == 1);
	if (server.Connected.size() != 1) return;
	for (uint32_t number = 0; number < Count; ++number) server.Connected[0]->Send(StreamPacket(number, 500));
	CHECK(PumpEnds(server, client, [&] { return client.Received.size() == Count; }, std::chrono::seconds(20)));
	CHECK(client.Received == Numbers(Count));

	const path_counters up = relay.Counters(proxy_direction::TO_SERVER), down = relay.Counters(proxy_direction::TO_CLIENT);
	std::printf("  %llu and %llu losses resent, up first in %lld ms\n", static_cast<unsigned long long>(up.Lost),
		static_cast<unsigned long long>(down.Lost), static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count()));
	CHECK(up.Lost > 0 && down.Lost > 0);
	CHECK(up.Received == Count && up.Forwarded == Count && down.Received == Count && down.Forwarded == Count);
	CHECK(up.Duplicated == 0 && up.Overflowed == 0);

	// The client leaving closes the proxy's connection to the server.
	outgoing->Close(true);
	CHECK(PumpEnds(server, client, [&] { return server.Disconnected == 1 && client.Disconnected == 1 && relay.Clients() == 0; },
		std::chrono::seconds(5)));
	relay.Stop();
}

static void TestProxyTcpBottleneck() {
	std::printf("proxy, TCP: a full bottleneck makes the sender wait, nothing dropped\n");
	net::io_config clientConfig;
	clientConfig.SendQueueHardLimit = 64 << 20;
	stream_end server, client(clientConfig);
	net::tcp_listener* listener = server.Loop.Listen(LoopbackAny);
	CHECK(listener != nullptr);
	if (listener == nullptr) return;
	proxy_config config;
	config.TcpServer = listener->Local();
	config.Listen = LoopbackAny;
	config.ToServer.BandwidthKbps = 4000;
	config.ToServer.QueueMs = 50;
	proxy relay;
	std::string error;
	CHECK(relay.Start(config, error));
	if (!relay.IsRunning()) return;

	constexpr uint32_t Count = 1000;
	constexpr uint32_t PayloadSize = 1000;
	const auto start = steady::now();
	std::shared_ptr<net::tcp_connection> outgoing = client.Loop.Connect(relay.Address());
	for (uint32_t number = 0; number < Count; ++number) outgoing->Send(StreamPacket(number, PayloadSize));
	uint64_t mostInFlight = 0;
	CHECK(PumpEnds(server, client, [&] {
		mostInFlight = (std::max)(mostInFlight, relay.Counters(proxy_direction::TO_SERVER).InFlight);
		return server.Received.size() == Count;
	}, std::chrono::seconds(20)));
	const double seconds = std::chrono::duration<double>(steady::now() - start).count();
	const double expectedSeconds = static_cast<double>(Count) * (net::HeaderSize + PayloadSize) * 8 / 4'000'000;
	const path_counters up = relay.Counters(proxy_direction::TO_SERVER);
	std::printf("  %.2f s for %.2f s of bandwidth, at most %llu packets in the proxy\n", seconds, expectedSeconds,
		static_cast<unsigned long long>(mostInFlight));
	CHECK(server.Received == Numbers(Count));
	CHECK(up.Overflowed == 0 && up.Lost == 0);
	CHECK(seconds >= expectedSeconds * 0.9 && seconds <= expectedSeconds + 2);
	// The queue's 50 ms at 4 Mb/s is 24 packets of 1 KB; what was read already when it filled adds a few.
	CHECK(mostInFlight <= 40);
	relay.Stop();
}

static void TestProxyTcpNoServer() {
	std::printf("proxy, TCP: a server that cannot be reached closes the client\n");
	net::endpoint nowhere;
	{
		stream_end gone;
		if (net::tcp_listener* listener = gone.Loop.Listen(LoopbackAny)) nowhere = listener->Local();
	}
	CHECK(nowhere.IsValid());
	proxy_config config;
	config.TcpServer = nowhere;
	config.Listen = LoopbackAny;
	proxy relay;
	std::string error;
	CHECK(relay.Start(config, error));
	if (!relay.IsRunning()) return;
	stream_end server, client;
	std::shared_ptr<net::tcp_connection> outgoing = client.Loop.Connect(relay.Address());
	outgoing->Send(StreamPacket(0, 100));
	CHECK(PumpEnds(server, client, [&] { return client.Disconnected == 1 && relay.Clients() == 0; }, std::chrono::seconds(10)));
	relay.Stop();
}

// A UDP socket over loopback counting what it gets and who sent it, answering when it is the server.
struct datagram_end final : net::io_handler {
	net::message_pool Pool{ size_t(8) << 20, net::MaxDatagramSize };
	net::io_loop Loop;
	net::udp_socket* Socket;
	const bool IsEcho;
	std::vector<net::endpoint> Senders;

	explicit datagram_end(bool isEcho = false) : Loop(*this, Pool), Socket(Loop.OpenUdp(LoopbackAny)), IsEcho(isEcho) {}
	void OnDatagram(net::udp_socket& socket, const net::endpoint& from, net::message& datagram) override {
		Senders.push_back(from);
		if (IsEcho) socket.SendTo(from, datagram.Data());
	}
	void OnConnected(const std::shared_ptr<net::tcp_connection>&, net::tcp_listener*) override {}
	void OnPacket(net::tcp_connection&, net::message&) override {}
	void OnDisconnected(net::tcp_connection&, net::disconnect_reason) override {}
};

template <typename DONE_T>
static bool PumpLoops(std::initializer_list<net::io_loop*> loops, DONE_T done, std::chrono::milliseconds timeout) {
	const auto deadline = steady::now() + timeout;
	while (!done()) {
		if (steady::now() > deadline) return false;
		for (net::io_loop* loop : loops) loop->RunOnce(1);
	}
	return true;
}

// Whether the port can be bound again: whoever had it closed it.
static bool IsPortFree(net::io_loop& loop, uint16_t port) {
	net::udp_socket* socket = loop.OpenUdp(net::endpoint::Ipv4(0, 0, 0, 0, port));
	if (socket == nullptr) return false;
	loop.CloseUdp(socket);
	return true;
}

static void TestProxyUdpExpiry() {
	std::printf("proxy, UDP: a silent client is forgotten and its outer socket closed, as are those Rebind replaces\n");
	datagram_end server(true), first, second;
	CHECK(server.Socket && first.Socket && second.Socket);
	if (!server.Socket || !first.Socket || !second.Socket) return;
	proxy_config config;
	config.UdpServer = server.Socket->Local();
	config.Listen = LoopbackAny;
	config.MaxClients = 1;
	config.UdpIdleMs = 300;
	proxy relay;
	std::string error;
	CHECK(relay.Start(config, error));
	if (!relay.IsRunning()) return;
	const auto pump = [&](auto done, std::chrono::milliseconds timeout) {
		return PumpLoops({ &server.Loop, &first.Loop, &second.Loop }, done, timeout);
	};
	const std::vector<uint8_t> hello = StreamPacket(0, 100);

	const auto silentSince = steady::now();
	CHECK(first.Socket->SendTo(relay.Address(), hello));
	CHECK(pump([&] { return first.Senders.size() == 1; }, std::chrono::seconds(2)));
	if (server.Senders.empty()) return;
	const net::endpoint firstOuter = server.Senders.back();
	CHECK(relay.Clients() == 1);
	CHECK(relay.ClientOf(net::transport_type::UDP, firstOuter) == first.Socket->Local());
	// The only place is taken.
	CHECK(second.Socket->SendTo(relay.Address(), hello));
	pump([] { return false; }, std::chrono::milliseconds(100));
	CHECK(second.Senders.empty() && server.Senders.size() == 1);

	CHECK(pump([&] { return relay.Clients() == 0; }, std::chrono::seconds(3)));
	const auto silentMs = std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - silentSince).count();
	std::printf("  forgotten after %lld ms of silence\n", static_cast<long long>(silentMs));
	CHECK(silentMs >= 300);
	CHECK(!relay.ClientOf(net::transport_type::UDP, firstOuter).IsValid());
	CHECK(IsPortFree(server.Loop, firstOuter.Port));

	// The place is free again.
	CHECK(second.Socket->SendTo(relay.Address(), hello));
	CHECK(pump([&] { return second.Senders.size() == 1; }, std::chrono::seconds(2)));
	CHECK(relay.Clients() == 1);
	const net::endpoint secondOuter = server.Senders.back();

	// Rebound, the client reaches the server from a new address, and the old one is closed.
	relay.Rebind();
	CHECK(pump([&] {
		if (server.Senders.back() != secondOuter) return true;
		second.Socket->SendTo(relay.Address(), hello);
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
		return false;
	}, std::chrono::seconds(2)));
	const net::endpoint reboundOuter = server.Senders.back();
	CHECK(reboundOuter.Port != secondOuter.Port);
	CHECK(relay.Clients() == 1);
	CHECK(relay.ClientOf(net::transport_type::UDP, reboundOuter) == second.Socket->Local());
	CHECK(!relay.ClientOf(net::transport_type::UDP, secondOuter).IsValid());
	pump([] { return false; }, std::chrono::milliseconds(50));
	const size_t answered = second.Senders.size();
	CHECK(second.Socket->SendTo(relay.Address(), hello));
	CHECK(pump([&] { return second.Senders.size() > answered; }, std::chrono::seconds(2)));
	CHECK(IsPortFree(server.Loop, secondOuter.Port));
	relay.Stop();
}

static void TestProxyTcpRebind() {
	std::printf("proxy, TCP: Rebind resets the connections, a new one works\n");
	stream_end server, client;
	net::tcp_listener* listener = server.Loop.Listen(LoopbackAny);
	CHECK(listener != nullptr);
	if (listener == nullptr) return;
	proxy_config config;
	config.TcpServer = listener->Local();
	config.Listen = LoopbackAny;
	proxy relay;
	std::string error;
	CHECK(relay.Start(config, error));
	if (!relay.IsRunning()) return;

	std::shared_ptr<net::tcp_connection> outgoing = client.Loop.Connect(relay.Address());
	outgoing->Send(StreamPacket(0, 100));
	CHECK(PumpEnds(server, client, [&] { return server.Received.size() == 1; }, std::chrono::seconds(5)));
	CHECK(relay.Clients() == 1);
	relay.Rebind();
	CHECK(PumpEnds(server, client, [&] { return server.Disconnected == 1 && client.Disconnected == 1 && relay.Clients() == 0; },
		std::chrono::seconds(5)));

	outgoing = client.Loop.Connect(relay.Address());
	outgoing->Send(StreamPacket(1, 100));
	CHECK(PumpEnds(server, client, [&] { return server.Received.size() == 2; }, std::chrono::seconds(5)));
	CHECK(relay.Clients() == 1);
	outgoing->Close(false);
	relay.Stop();
}

static void TestProxyEntrances() {
	std::printf("proxy: entrances, each counted, with impairment of its own or the shared one, UDP and TCP on each port\n");
	datagram_end server(true), first, second;
	CHECK(server.Socket && first.Socket && second.Socket);
	if (!server.Socket || !first.Socket || !second.Socket) return;
	proxy_config config;
	config.UdpServer = server.Socket->Local();
	config.Listen = LoopbackAny;
	proxy relay;
	std::string error;
	config.Entrances = 0;
	CHECK(!relay.Start(config, error) && !relay.IsRunning());
	config.Entrances = MaxProxyEntrances + 1;
	CHECK(!relay.Start(config, error) && !relay.IsRunning());
	config.Entrances = 2;
	CHECK(relay.Start(config, error));
	if (!relay.IsRunning()) return;
	CHECK(relay.Entrances() == 2 && relay.Address(1).IsValid() && relay.Address(0).Port != relay.Address(1).Port);
	CHECK(!relay.Address(2).IsValid());
	const auto pump = [&](auto done, std::chrono::milliseconds timeout) {
		return PumpLoops({ &server.Loop, &first.Loop, &second.Loop }, done, timeout);
	};
	const auto settle = [&] { pump([] { return false; }, std::chrono::milliseconds(50)); };
	const std::vector<uint8_t> hello = StreamPacket(0, 100);
	constexpr uint32_t Count = 20;
	const auto sendBoth = [&] {
		for (uint32_t number = 0; number < Count; ++number) {
			first.Socket->SendTo(relay.Address(0), hello);
			second.Socket->SendTo(relay.Address(1), hello);
		}
	};

	// The second's own: everything it sends lost; the first keeps the shared one, none.
	impairment lost;
	lost.LossPercent = 100;
	relay.SetImpairment(1, lost, impairment{});
	CHECK(relay.HasOwnImpairment(1) && !relay.HasOwnImpairment(0));
	CHECK(relay.Impairment(proxy_direction::TO_SERVER, 1) == lost && relay.Impairment(proxy_direction::TO_SERVER, 0) == impairment{});
	settle();
	sendBoth();
	CHECK(pump([&] { return first.Senders.size() == Count; }, std::chrono::seconds(2)));
	settle();
	CHECK(second.Senders.empty());
	const path_counters up0 = relay.Counters(proxy_direction::TO_SERVER, 0), up1 = relay.Counters(proxy_direction::TO_SERVER, 1);
	const path_counters up = relay.Counters(proxy_direction::TO_SERVER), down1 = relay.Counters(proxy_direction::TO_CLIENT, 1);
	CHECK(up0.Received == Count && up0.Forwarded == Count && up0.Lost == 0);
	CHECK(up1.Received == Count && up1.Forwarded == 0 && up1.Lost == Count);
	CHECK(up.Received == 2 * Count && up.Forwarded == Count && up.Lost == Count);
	CHECK(relay.Counters(proxy_direction::TO_CLIENT, 0).Forwarded == Count && down1.Received == 0);

	// The shared one lost: the first, now with its own (none), passes; the second, sharing again, does not.
	relay.SetImpairment(0, impairment{}, impairment{});
	relay.SetImpairment(proxy_direction::TO_SERVER, lost);
	relay.ShareImpairment(1);
	CHECK(relay.HasOwnImpairment(0) && !relay.HasOwnImpairment(1));
	CHECK(relay.Impairment(proxy_direction::TO_SERVER, 1) == lost && relay.Impairment(proxy_direction::TO_SERVER, 0) == impairment{});
	settle();
	sendBoth();
	CHECK(pump([&] { return first.Senders.size() == 2 * Count; }, std::chrono::seconds(2)));
	settle();
	CHECK(second.Senders.empty() && relay.Counters(proxy_direction::TO_SERVER, 1).Lost == 2 * Count);

	// Back to none: the second passes.
	relay.SetImpairment(proxy_direction::TO_SERVER, impairment{});
	settle();
	CHECK(second.Socket->SendTo(relay.Address(1), hello));
	CHECK(pump([&] { return second.Senders.size() == 1; }, std::chrono::seconds(2)));
	// Answered from the port each sent to.
	CHECK(!second.Senders.empty() && second.Senders[0] == relay.Address(1));
	CHECK(std::all_of(first.Senders.begin(), first.Senders.end(), [&](const net::endpoint& from) { return from == relay.Address(0); }));
	relay.Stop();

	// UDP and TCP relayed: each entrance takes both on one port.
	stream_end tcpServer, tcpClient;
	net::tcp_listener* listener = tcpServer.Loop.Listen(LoopbackAny);
	CHECK(listener != nullptr);
	if (listener == nullptr) return;
	config.TcpServer = listener->Local();
	config.Entrances = 3;
	CHECK(relay.Start(config, error));
	if (!relay.IsRunning()) return;
	CHECK(relay.Address(0).Port != relay.Address(1).Port && relay.Address(1).Port != relay.Address(2).Port
		&& relay.Address(0).Port != relay.Address(2).Port);
	std::shared_ptr<net::tcp_connection> outgoing = tcpClient.Loop.Connect(relay.Address(2));
	outgoing->Send(StreamPacket(7, 100));
	CHECK(PumpEnds(tcpServer, tcpClient, [&] { return tcpServer.Received.size() == 1; }, std::chrono::seconds(5)));
	CHECK(relay.Counters(proxy_direction::TO_SERVER, 2).Received == 1 && relay.Counters(proxy_direction::TO_SERVER, 0).Received == 0);
	outgoing->Close(false);
	relay.Stop();
}

// ==================================================================================================================== files

static void TestFileNames() {
	std::printf("file names: a name alone, valid on Windows and Linux\n");
	for (const std::string_view name : { "a.bin", "report 2024.txt", ".hidden", "conf.d", "icon", "COM0", "LPT10", "\xC3\xA9t\xC3\xA9.txt", "\xF0\x9F\x98\x80" }) {
		CHECK(IsValidFileName(name));
	}
	const std::string tooLong(MaxFileNameSize + 1, 'a');
	for (const std::string_view name : { std::string_view(), std::string_view("."), std::string_view(".."), std::string_view("../a"), std::string_view("a/b"),
			 std::string_view("a\\b"), std::string_view("c:a"), std::string_view("a?"), std::string_view("a*"), std::string_view("a|b"),
			 std::string_view("a\"b"), std::string_view("a<b"), std::string_view("a."), std::string_view("a "), std::string_view("a\tb"),
			 std::string_view("a\x7F"), std::string_view("CON"), std::string_view("nul.txt"), std::string_view("Com1"), std::string_view("lpt9.log"),
			 std::string_view("aux .txt"), std::string_view("\xC3"), std::string_view("\xC0\xAF"), std::string_view("\xED\xA0\x80"),
			 std::string_view("\xF4\x90\x80\x80"), std::string_view(tooLong) }) {
		CHECK(!IsValidFileName(name));
	}
	CHECK(IsValidFileName(std::string(MaxFileNameSize, 'a')));
}

static std::filesystem::path TestFolder(const char* name) {
	std::random_device random;
	const std::filesystem::path folder = std::filesystem::temp_directory_path() / nv::string::Format<"nvnet_%^_%^">(name, random()).View();
	std::error_code error;
	std::filesystem::remove_all(folder, error);
	return folder;
}

static std::vector<uint8_t> WriteRandomFile(const std::filesystem::path& path, size_t size, uint32_t seed) {
	std::vector<uint8_t> bytes(size);
	std::mt19937 random(seed);
	for (uint8_t& byte : bytes) byte = static_cast<uint8_t>(random());
	std::filesystem::create_directories(path.parent_path());
	std::ofstream output(path, std::ios::binary | std::ios::trunc);
	output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
	return bytes;
}

static std::vector<uint8_t> ReadFile(const std::filesystem::path& path) {
	std::ifstream input(path, std::ios::binary);
	return std::vector<uint8_t>(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

// The last with that name and direction.
static const transfer_status* FindTransfer(const std::vector<transfer_status>& transfers, std::string_view name, transfer_direction direction) {
	const transfer_status* found = nullptr;
	for (const transfer_status& status : transfers) {
		if (status.Name == name && status.Direction == direction) found = &status;
	}
	return found;
}

static bool IsState(const transfer_status* status, transfer_state state, transfer_error error = transfer_error::NONE) {
	return status != nullptr && status->State == state && status->Error == error;
}

static void TestFileTransfers(net::transport_type transport) {
	const bool isUdp = transport == net::transport_type::UDP;
	std::printf("files, %s: upload, download, push on joining and later, the server's list, refusals\n", isUdp ? "UDP" : "TCP");
	const std::filesystem::path root = TestFolder("files");
	const std::vector<uint8_t> served = WriteRandomFile(root / "server" / "up" / "served.bin", 700'000, 1);
	const std::vector<uint8_t> pushed = WriteRandomFile(root / "server" / "up" / "pushed.bin", 300'000, 2);
	const std::vector<uint8_t> uploaded = WriteRandomFile(root / "client" / "up" / "upload.bin", 900'000, 3);
	WriteRandomFile(root / "client" / "up" / "huge.bin", 1'200'000, 4);
	const std::vector<uint8_t> empty = WriteRandomFile(root / "client" / "up" / "empty.bin", 0, 5);

	event_log log;
	host server(log);
	host_config config;
	config.BindHost = "127.0.0.1";
	config.Port = 0;
	config.UploadDir = root / "server" / "up";
	config.DownloadDir = root / "server" / "down";
	config.MaxFileSize = 1'000'000;
	config.PushOnJoin = { "pushed.bin" };
	std::string error;
	CHECK(server.Start(config, g_Identity, error));
	CHECK(std::filesystem::is_directory(config.DownloadDir));
	if (!server.IsRunning()) return;

	join_config joinConfig = MakeJoinConfig(transport, "files", server.IdentityKey());
	joinConfig.Traffic.IsEnabled = false;
	joinConfig.Address = isUdp ? server.UdpAddress() : server.TcpAddress();
	joinConfig.UploadDir = root / "client" / "up";
	joinConfig.DownloadDir = root / "client" / "down";
	joinConfig.Uploads = { "absent.bin" };
	joiner join(log);
	CHECK(!join.Start(joinConfig, error) && error.find("absent.bin") != std::string::npos);
	joinConfig.Uploads = { "upload.bin", "huge.bin", "empty.bin" };
	joinConfig.Downloads = { "served.bin", "missing.bin" };
	joinConfig.IsListing = true;
	CHECK(join.Start(joinConfig, error));
	CHECK(join.Upload("../escape.bin", error) == 0 && join.Download("a/b", error) == 0);

	std::vector<transfer_status> transfers;
	// The push starts at the server's next pump: six transfers, all ended.
	const auto isSettled = [&] {
		join.Transfers(transfers);
		return join.Status().State == join_state::CONNECTED && transfers.size() == 6 && !join.IsTransferring() && join.RemoteFiles().IsKnown;
	};
	CHECK(WaitUntil(isSettled, std::chrono::seconds(20)));
	join.Transfers(transfers);
	CHECK(transfers.size() == 6);
	CHECK(IsState(FindTransfer(transfers, "upload.bin", transfer_direction::SEND), transfer_state::DONE));
	CHECK(IsState(FindTransfer(transfers, "empty.bin", transfer_direction::SEND), transfer_state::DONE));
	CHECK(IsState(FindTransfer(transfers, "huge.bin", transfer_direction::SEND), transfer_state::FAILED, transfer_error::TOO_LARGE));
	CHECK(IsState(FindTransfer(transfers, "served.bin", transfer_direction::RECEIVE), transfer_state::DONE));
	CHECK(IsState(FindTransfer(transfers, "missing.bin", transfer_direction::RECEIVE), transfer_state::FAILED, transfer_error::NOT_FOUND));
	const transfer_status* push = FindTransfer(transfers, "pushed.bin", transfer_direction::RECEIVE);
	CHECK(IsState(push, transfer_state::DONE) && push->IsPeerStarted && push->Size == pushed.size());
	CHECK(ReadFile(config.DownloadDir / "upload.bin") == uploaded);
	CHECK(std::filesystem::exists(config.DownloadDir / "empty.bin") && ReadFile(config.DownloadDir / "empty.bin").empty());
	CHECK(!std::filesystem::exists(config.DownloadDir / "huge.bin"));
	CHECK(ReadFile(joinConfig.DownloadDir / "served.bin") == served);
	CHECK(ReadFile(joinConfig.DownloadDir / "pushed.bin") == pushed);

	const remote_files files = join.RemoteFiles();
	CHECK(files.Error == transfer_error::NONE && files.Files.size() == 2);
	if (files.Files.size() == 2) {
		CHECK(files.Files[0].Name == "pushed.bin" && files.Files[0].Size == pushed.size());
		CHECK(files.Files[1].Name == "served.bin" && files.Files[1].Size == served.size());
	}

	// The server's side, named after the client.
	server.Transfers(transfers);
	const transfer_status* upload = FindTransfer(transfers, "upload.bin", transfer_direction::RECEIVE);
	CHECK(IsState(upload, transfer_state::DONE) && upload->Peer == "files" && upload->ClientId == join.Status().ClientId && upload->IsPeerStarted);
	CHECK(IsState(FindTransfer(transfers, "huge.bin", transfer_direction::RECEIVE), transfer_state::FAILED, transfer_error::TOO_LARGE));
	const transfer_status* serverPush = FindTransfer(transfers, "pushed.bin", transfer_direction::SEND);
	CHECK(IsState(serverPush, transfer_state::DONE) && !serverPush->IsPeerStarted);

	// Pushed later, over the copy the client has.
	WriteRandomFile(config.UploadDir / "served.bin", 400'000, 6);
	const std::vector<uint8_t> changed = ReadFile(config.UploadDir / "served.bin");
	CHECK(server.Push(join.Status().ClientId, "served.bin", error) != 0);
	CHECK(server.Push(join.Status().ClientId, "nothing.bin", error) == 0 && server.Push(12345, "served.bin", error) == 0);
	// The status, not the file: reading it while it is replaced would fail the rename on Windows.
	CHECK(WaitUntil([&] { join.Transfers(transfers); return transfers.size() == 7 && !join.IsTransferring(); }, std::chrono::seconds(10)));
	join.Transfers(transfers);
	const transfer_status* later = FindTransfer(transfers, "served.bin", transfer_direction::RECEIVE);
	CHECK(IsState(later, transfer_state::DONE) && later->IsPeerStarted);
	CHECK(ReadFile(joinConfig.DownloadDir / "served.bin") == changed);

	join.Stop();
	server.Stop();
	std::error_code removeError;
	std::filesystem::remove_all(root, removeError);
}

static void TestTransferResume() {
	std::printf("files, TCP behind a 2 MB/s proxy: resumed after the clients join again, the same file one at a time, cancelled\n");
	const std::filesystem::path root = TestFolder("resume");
	const std::vector<uint8_t> served = WriteRandomFile(root / "server" / "up" / "served.bin", 3'000'000, 11);
	const std::vector<uint8_t> same = WriteRandomFile(root / "a" / "up" / "same.bin", 1'500'000, 12);
	WriteRandomFile(root / "b" / "up" / "same.bin", 1'500'000, 12);
	WriteRandomFile(root / "b" / "up" / "cancel.bin", 4'000'000, 13);

	event_log log;
	proxy front;
	host server(log);
	host_config config;
	config.BindHost = "127.0.0.1";
	config.Port = 0;
	config.UploadDir = root / "server" / "up";
	config.DownloadDir = root / "server" / "down";
	impairment narrow;
	narrow.BandwidthKbps = 16'000;
	std::string error;
	CHECK(StartBehindProxy(server, front, config, narrow, narrow, g_Identity, error));
	if (!server.IsRunning()) return;

	std::unique_ptr<joiner> joins[2];
	for (int index = 0; index < 2; ++index) {
		const char* name = index == 0 ? "a" : "b";
		join_config joinConfig = MakeJoinConfig(net::transport_type::TCP, name, server.IdentityKey());
		joinConfig.Traffic.IsEnabled = false;
		joinConfig.Address = front.Address();
		joinConfig.UploadDir = root / name / "up";
		joinConfig.DownloadDir = root / name / "down";
		joinConfig.Uploads = { "same.bin" };
		if (index == 0) joinConfig.Downloads = { "served.bin" };
		else joinConfig.Uploads.push_back("cancel.bin");
		joins[index] = std::make_unique<joiner>(log);
		CHECK(joins[index]->Start(joinConfig, error));
	}
	joiner& first = *joins[0];
	joiner& second = *joins[1];
	std::vector<transfer_status> transfers;
	const auto progress = [&](joiner& join, std::string_view name, transfer_direction direction) {
		join.Transfers(transfers);
		const transfer_status* status = FindTransfer(transfers, name, direction);
		return status != nullptr ? status->Done : 0;
	};

	CHECK(WaitUntil([&] { return progress(second, "cancel.bin", transfer_direction::SEND) >= 256'000; }, std::chrono::seconds(20)));
	second.Transfers(transfers);
	const transfer_status* cancelled = FindTransfer(transfers, "cancel.bin", transfer_direction::SEND);
	CHECK(cancelled != nullptr && second.CancelTransfer(cancelled->Id));

	CHECK(WaitUntil([&] { return progress(first, "served.bin", transfer_direction::RECEIVE) >= 1'000'000; }, std::chrono::seconds(20)));
	front.Rebind();
	CHECK(WaitUntil([&] {
		return first.Status().Reconnects >= 1 && second.Status().Reconnects >= 1 && !first.IsTransferring() && !second.IsTransferring();
	}, std::chrono::seconds(60)));

	first.Transfers(transfers);
	const transfer_status* download = FindTransfer(transfers, "served.bin", transfer_direction::RECEIVE);
	CHECK(IsState(download, transfer_state::DONE) && download->Attempts >= 2 && download->ResumedAt >= 1'000'000);
	if (download != nullptr) std::printf("  download resumed at %llu of %llu in attempt %u\n", static_cast<unsigned long long>(download->ResumedAt),
		static_cast<unsigned long long>(download->Size), download->Attempts);
	CHECK(IsState(FindTransfer(transfers, "same.bin", transfer_direction::SEND), transfer_state::DONE));
	second.Transfers(transfers);
	CHECK(IsState(FindTransfer(transfers, "same.bin", transfer_direction::SEND), transfer_state::DONE));
	CHECK(IsState(FindTransfer(transfers, "cancel.bin", transfer_direction::SEND), transfer_state::FAILED, transfer_error::CANCELLED));
	CHECK(ReadFile(root / "a" / "down" / "served.bin") == served);
	CHECK(ReadFile(config.DownloadDir / "same.bin") == same);
	// One waited for the other: the server refused it busy, once at least.
	CHECK(HasEvent(log, "same.bin by") && HasEvent(log, "failed: busy"));
	CHECK(HasEvent(log, "resumes at"));
	// The cancelled upload's partial file is kept, not moved into place.
	std::error_code sizeError;
	CHECK(!std::filesystem::exists(config.DownloadDir / "cancel.bin"));
	CHECK(std::filesystem::file_size(config.DownloadDir / ".nvnet-partial" / "data" / "cancel.bin", sizeError) >= 256'000 && !sizeError);
	server.Transfers(transfers);
	CHECK(IsState(FindTransfer(transfers, "cancel.bin", transfer_direction::RECEIVE), transfer_state::FAILED, transfer_error::CANCELLED));

	for (std::unique_ptr<joiner>& join : joins) join->RequestStop();
	for (std::unique_ptr<joiner>& join : joins) join->Stop();
	StopBehindProxy(server, front);
	std::error_code removeError;
	std::filesystem::remove_all(root, removeError);
}

int main() {
	TestFileNames();
	TestHistogramMerge();
	TestTotalsSum();
	TestClientCount();
	TestProxyTcpOrder();
	TestProxyTcpBottleneck();
	TestProxyTcpNoServer();
	TestProxyUdpExpiry();
	TestProxyTcpRebind();
	TestProxyEntrances();
	TestServerBehindProxy();
	TestClientThroughProxy();
	TestReportMessage();
	TestClientReports();
	TestSingleClientName();
	TestLocalClientTraffic();
	TestLocalClientImpairment();
	TestLocalClients(net::transport_type::UDP);
	TestLocalClients(net::transport_type::TCP);
	TestFileTransfers(net::transport_type::UDP);
	TestFileTransfers(net::transport_type::TCP);
	TestTransferResume();
	if (g_Failures != 0) std::printf("%d FAILURES\n", g_Failures);
	else std::printf("all passed\n");
	return g_Failures == 0 ? 0 : 1;
}
