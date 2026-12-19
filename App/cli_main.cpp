// nvnet_cli: the application without a window. Runs a server, a client, the impairment proxy, or all three at once, and
// prints what happens and a line of statistics every second.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "app_host.h"
#include "app_join.h"
#include "app_local.h"
#include "app_proxy.h"
#include "app_store.h"

using namespace app;

static volatile std::sig_atomic_t g_IsInterrupted = 0;

static void OnInterrupt(int) {
	g_IsInterrupted = 1;
}

static const char* const Usage =
	"nvnet_cli: a server, a client, or a network impairment proxy\n"
	"\n"
	"  nvnet_cli server [--bind HOST] [--port N] [--udp | --tcp] [--password P]\n"
	"  nvnet_cli client HOST[:PORT] [--tcp] [--name N] [--password P] [--forget] [traffic]\n"
	"  nvnet_cli proxy LISTEN_PORT SERVER_HOST[:PORT] [impairment]\n"
	"  nvnet_cli local [--port N] [--tcp] [--password P] [traffic] [impairment]\n"
	"\n"
	"local runs a server, the proxy in front of it and a client through the proxy (UDP) or straight (TCP).\n"
	"\n"
	"traffic: messages the server echoes back, for delays and losses\n"
	"  --rate N        messages per second, 0 for none (100)\n"
	"  --size N        bytes per message, 32 to 65536 (200)\n"
	"  --type T        raw, audio, video (unreliable) or command (reliable) (raw)\n"
	"\n"
	"impairment: each applies both ways; prefix with up- (to the server) or down- (to the client) for one\n"
	"  --loss P        percent of datagrams lost\n"
	"  --burst N       average run of losses (1: apart)\n"
	"  --delay MS      added delay\n"
	"  --jitter MS     random delay up to this, reordering\n"
	"  --duplicate P   percent of datagrams sent twice\n"
	"  --bandwidth K   kilobits per second through a bottleneck (0: none)\n"
	"  --queue MS      the bottleneck's queue (100)\n"
	"\n"
	"  --duration S    stop after S seconds (otherwise Ctrl+C)\n"
	"  --quiet         no line per second\n"
	"\n"
	"The server's identity is kept in server.key, the identities of the servers joined in known_hosts, in:\n"
	"  %s\n";

struct options {
	std::vector<std::string> Positional;
	std::string Bind = "0.0.0.0";
	int Port = -1;
	bool IsUdpOnly = false;
	bool IsTcpOnly = false;
	bool IsTcp = false;
	std::string Name;
	std::string Password;
	bool IsForget = false;
	traffic_config Traffic{ true };
	impairment Up;
	impairment Down;
	double DurationS = 0;
	bool IsQuiet = false;
};

static bool ParseNumber(std::string_view text, double& value) {
	const std::string copy(text);
	char* end = nullptr;
	value = std::strtod(copy.c_str(), &end);
	return !copy.empty() && end == copy.c_str() + copy.size();
}

// The impairment options, for both directions or one.
static bool ParseImpairment(std::string_view name, double value, options& parsed) {
	impairment* targets[2] = { &parsed.Up, &parsed.Down };
	size_t first = 0, last = 2;
	if (name.starts_with("up-")) {
		name.remove_prefix(3);
		last = 1;
	}
	else if (name.starts_with("down-")) {
		name.remove_prefix(5);
		first = 1;
	}
	for (size_t index = first; index < last; ++index) {
		impairment& target = *targets[index];
		if (name == "loss") target.LossPercent = static_cast<float>(value);
		else if (name == "burst") target.BurstLength = static_cast<float>(value);
		else if (name == "delay") target.DelayMs = static_cast<uint32_t>(value);
		else if (name == "jitter") target.JitterMs = static_cast<uint32_t>(value);
		else if (name == "duplicate") target.DuplicatePercent = static_cast<float>(value);
		else if (name == "bandwidth") target.BandwidthKbps = static_cast<uint32_t>(value);
		else if (name == "queue") target.QueueMs = static_cast<uint32_t>(value);
		else return false;
	}
	return true;
}

static bool ParseOptions(int argc, char** argv, options& parsed, std::string& error) {
	for (int index = 2; index < argc; ++index) {
		const std::string_view argument = argv[index];
		if (!argument.starts_with("--")) {
			parsed.Positional.emplace_back(argument);
			continue;
		}
		const std::string_view name = argument.substr(2);
		if (name == "udp") parsed.IsUdpOnly = true;
		else if (name == "tcp") parsed.IsTcp = parsed.IsTcpOnly = true;
		else if (name == "forget") parsed.IsForget = true;
		else if (name == "quiet") parsed.IsQuiet = true;
		else {
			if (index + 1 >= argc) {
				error = "--" + std::string(name) + " needs a value";
				return false;
			}
			const std::string_view text = argv[++index];
			double value = 0;
			const bool isNumber = ParseNumber(text, value) && value >= 0;
			if (name == "bind") parsed.Bind = text;
			else if (name == "name") parsed.Name = text;
			else if (name == "password") parsed.Password = text;
			else if (name == "type") {
				if (!ParseTrafficType(text, parsed.Traffic.Type)) {
					error = "unknown message type " + std::string(text);
					return false;
				}
			}
			else if (!isNumber) {
				error = "--" + std::string(name) + ": " + std::string(text) + " is not a number, or an unknown option";
				return false;
			}
			else if (name == "port" && value <= 65535) parsed.Port = static_cast<int>(value);
			else if (name == "rate") {
				parsed.Traffic.IsEnabled = value >= 1;
				parsed.Traffic.Rate = value >= 1 ? static_cast<uint32_t>(value) : parsed.Traffic.Rate;
			}
			else if (name == "size") parsed.Traffic.Size = static_cast<uint32_t>(value);
			else if (name == "duration") parsed.DurationS = value;
			else if (!ParseImpairment(name, value, parsed)) {
				error = "unknown option --" + std::string(name);
				return false;
			}
		}
	}
	if (parsed.IsUdpOnly && parsed.IsTcpOnly) {
		error = "--udp and --tcp together: leave both out for both";
		return false;
	}
	if (!parsed.Up.IsValid() || !parsed.Down.IsValid()) {
		error = "impairment out of range: loss and duplicate 0 to 100, burst at least 1, delays and queue up to 60000 ms";
		return false;
	}
	if (parsed.Traffic.IsEnabled && !parsed.Traffic.IsValid()) {
		error = "traffic out of range: size 32 to 65536, rate up to " + std::to_string(MaxTrafficRate);
		return false;
	}
	return true;
}

static std::string Rate(double bytesPerSecond) {
	char text[32];
	if (bytesPerSecond >= 1e6) std::snprintf(text, sizeof(text), "%.2f MB/s", bytesPerSecond / 1e6);
	else std::snprintf(text, sizeof(text), "%.1f kB/s", bytesPerSecond / 1e3);
	return text;
}

static double Seconds(uint64_t fromUs) {
	return static_cast<double>(net::NowUs() - fromUs) / 1e6;
}

// Prints the log, and waits a second; false once interrupted or past the duration.
class runner {
public:
	runner(event_log& log, const options& parsed) : m_Log(log), m_DurationS(parsed.DurationS), m_StartUs(net::NowUs()) {}

	void PrintEvents() {
		m_Events.clear();
		m_LastEvent = m_Log.CopySince(m_LastEvent, m_Events);
		for (const event_log::event& value : m_Events) {
			std::printf("%7.2fs  %s\n", value.TimeUs >= m_StartUs ? static_cast<double>(value.TimeUs - m_StartUs) / 1e6 : 0.0, value.Text.c_str());
		}
		std::fflush(stdout);
	}

	bool Wait() {
		PrintEvents();
		const uint64_t endUs = m_StartUs + ++m_Ticks * 1'000'000;
		while (g_IsInterrupted == 0) {
			const uint64_t nowUs = net::NowUs();
			if (m_DurationS > 0 && Seconds(m_StartUs) >= m_DurationS) return false;
			if (nowUs >= endUs) return true;
			std::this_thread::sleep_for(std::chrono::milliseconds((std::min)(uint64_t(50), (endUs - nowUs) / 1000 + 1)));
			PrintEvents();
		}
		return false;
	}

	uint64_t Second() const noexcept { return m_Ticks; }

private:
	event_log& m_Log;
	double m_DurationS;
	uint64_t m_StartUs;
	uint64_t m_Ticks = 0;
	uint64_t m_LastEvent = 0;
	std::vector<event_log::event> m_Events;
};

static void PrintJoin(uint64_t second, const join_status& status, const std::vector<sample>& samples, const traffic_totals& previous) {
	const sample value = Average(samples, 10);
	std::string line = std::to_string(second) + "s " + NameOf(status.State);
	char text[256];
	if (status.State == join_state::CONNECTED) {
		std::snprintf(text, sizeof(text), " | rtt %.1f ms", value.RttMs);
		line += text;
		if (value.HasClock) {
			std::snprintf(text, sizeof(text), " (up %.1f, down %.1f) | clock %+.3f ms", value.OutboundDelayMs, value.InboundDelayMs, value.OffsetMs);
			line += text;
			if (value.HasDrift) {
				std::snprintf(text, sizeof(text), " %+.1f ppm", value.DriftPpm);
				line += text;
			}
		}
		line += " | out " + Rate(value.SendRate) + " in " + Rate(value.ReceiveRate);
		if (status.Address.IsValid() && value.TargetRate > 0) line += " allowed " + Rate(value.TargetRate);
		std::snprintf(text, sizeof(text), " | packets lost %.1f%%", value.LossPercent);
		line += text;
	}
	if (status.Traffic.IsEnabled) {
		const uint64_t sent = status.Totals.Sent - previous.Sent;
		const uint64_t echoed = status.Totals.Echoed - previous.Echoed;
		const uint64_t lost = status.Totals.Lost - previous.Lost;
		const double lossPercent = echoed + lost != 0 ? 100.0 * static_cast<double>(lost) / static_cast<double>(echoed + lost) : 0.0;
		std::snprintf(text, sizeof(text), " | %s %llu sent %llu echoed, %.1f%% lost", TrafficTypeName(status.Traffic.Type),
			static_cast<unsigned long long>(sent), static_cast<unsigned long long>(echoed), lossPercent);
		line += text;
		if (value.Echoes != 0) {
			std::snprintf(text, sizeof(text), ", echo %.1f/%.1f/%.1f ms (p50/p95/max)", value.EchoP50Ms, value.EchoP95Ms, value.EchoMaxMs);
			line += text;
		}
		if (status.Totals.Refused != previous.Refused) line += ", " + std::to_string(status.Totals.Refused - previous.Refused) + " refused";
	}
	std::printf("%s\n", line.c_str());
	std::fflush(stdout);
}

static void PrintTotals(const join_status& status, const join_histograms& histograms) {
	const traffic_totals& totals = status.Totals;
	std::printf("traffic: %llu sent, %llu echoed, %llu lost, %llu late, %llu reordered, %llu duplicated, %llu refused\n",
		static_cast<unsigned long long>(totals.Sent), static_cast<unsigned long long>(totals.Echoed), static_cast<unsigned long long>(totals.Lost),
		static_cast<unsigned long long>(totals.Late), static_cast<unsigned long long>(totals.Reordered),
		static_cast<unsigned long long>(totals.Duplicates), static_cast<unsigned long long>(totals.Refused));
	if (histograms.RoundTrips.Count() != 0) {
		std::printf("round trip: p50 %.2f ms, p95 %.2f ms, p99 %.2f ms, p99.9 %.2f ms\n", histograms.RoundTrips.PercentileUs(0.5) / 1000,
			histograms.RoundTrips.PercentileUs(0.95) / 1000, histograms.RoundTrips.PercentileUs(0.99) / 1000,
			histograms.RoundTrips.PercentileUs(0.999) / 1000);
	}
	if (histograms.Up.Count() != 0) {
		std::printf("one way: up p50 %.2f ms p99 %.2f ms, down p50 %.2f ms p99 %.2f ms\n", histograms.Up.PercentileUs(0.5) / 1000,
			histograms.Up.PercentileUs(0.99) / 1000, histograms.Down.PercentileUs(0.5) / 1000, histograms.Down.PercentileUs(0.99) / 1000);
	}
}

static void PrintHost(uint64_t second, host& server, std::vector<peer_info>& peers) {
	server.Peers(peers);
	std::vector<sample> total;
	server.TotalHistory(total);
	const sample value = Average(total, 10);
	std::printf("%llus %zu client%s | in %s out %s | %.0f msg/s in, %.0f out\n", static_cast<unsigned long long>(second), peers.size(),
		peers.size() == 1 ? "" : "s", Rate(value.ReceiveRate).c_str(), Rate(value.SendRate).c_str(), value.MessagesReceivedRate,
		value.MessagesSentRate);
	for (const peer_info& peer : peers) {
		std::printf("    %s %s %s | rtt %.1f ms | in %s out %s | packets lost %.1f%%\n", peer.Name.c_str(), peer.Address.ToString().c_str(),
			peer.Transport == net::transport_type::UDP ? "UDP" : "TCP", peer.Last.RttMs, Rate(peer.Last.ReceiveRate).c_str(),
			Rate(peer.Last.SendRate).c_str(), peer.Last.LossPercent);
	}
	std::fflush(stdout);
}

static void PrintProxy(uint64_t second, const proxy& relay, path_counters previous[2]) {
	std::string line = std::to_string(second) + "s proxy " + std::to_string(relay.Clients()) + " client" + (relay.Clients() == 1 ? "" : "s");
	const char* const names[2] = { "up", "down" };
	for (int index = 0; index < 2; ++index) {
		const path_counters now = relay.Counters(static_cast<proxy_direction>(index));
		char text[160];
		std::snprintf(text, sizeof(text), " | %s %llu in, %llu out (%s), %llu lost, %llu overflowed, %llu duplicated", names[index],
			static_cast<unsigned long long>(now.Received - previous[index].Received),
			static_cast<unsigned long long>(now.Forwarded - previous[index].Forwarded),
			Rate(static_cast<double>(now.BytesForwarded - previous[index].BytesForwarded)).c_str(),
			static_cast<unsigned long long>(now.Lost - previous[index].Lost),
			static_cast<unsigned long long>(now.Overflowed - previous[index].Overflowed),
			static_cast<unsigned long long>(now.Duplicated - previous[index].Duplicated));
		line += text;
		previous[index] = now;
	}
	std::printf("%s\n", line.c_str());
	std::fflush(stdout);
}

static host_config MakeHostConfig(const options& parsed, uint16_t defaultPort) {
	host_config config;
	config.BindHost = parsed.Bind;
	config.Port = parsed.Port >= 0 ? static_cast<uint16_t>(parsed.Port) : defaultPort;
	config.IsUdp = !parsed.IsTcpOnly;
	config.IsTcp = !parsed.IsUdpOnly;
	config.Password = parsed.Password;
	return config;
}

static net::crypto::identity_key LoadServerIdentity() {
	std::string warning;
	net::crypto::identity_key identity = LoadIdentity(warning);
	if (!warning.empty()) std::printf("warning: %s\n", warning.c_str());
	std::printf("server identity %s\n", Fingerprint(identity.Public()).c_str());
	return identity;
}

static int RunServer(const options& parsed) {
	event_log log;
	host server(log);
	std::string error;
	if (!server.Start(MakeHostConfig(parsed, DefaultPort), LoadServerIdentity(), error)) {
		std::printf("error: %s\n", error.c_str());
		return 1;
	}
	runner run(log, parsed);
	std::vector<peer_info> peers;
	while (run.Wait()) {
		if (!parsed.IsQuiet) PrintHost(run.Second(), server, peers);
	}
	server.Stop();
	run.PrintEvents();
	return 0;
}

// The joiner's exit code: 1 when it never joined, or traffic got no echo.
static int FinishJoin(joiner& join, runner& run) {
	const join_status status = join.Status();
	join_histograms histograms;
	join.Histograms(histograms);
	join.Stop();
	run.PrintEvents();
	if (status.Traffic.IsEnabled) PrintTotals(status, histograms);
	if (status.ClientId == 0 && status.State != join_state::CONNECTED) return 1;
	return status.Traffic.IsEnabled && status.Totals.Echoed == 0 ? 1 : 0;
}

static int RunClient(const options& parsed) {
	if (parsed.Positional.size() != 1) {
		std::printf("error: client needs the server, HOST[:PORT]\n");
		return 2;
	}
	join_config config;
	if (!ParseHostPort(parsed.Positional[0], config.Host, config.Port)) {
		std::printf("error: %s is not HOST[:PORT]\n", parsed.Positional[0].c_str());
		return 2;
	}
	known_hosts hosts;
	if (parsed.IsForget && hosts.Forget(HostName(config.Host, config.Port))) {
		std::printf("forgot the identity of %s\n", HostName(config.Host, config.Port).c_str());
	}
	config.Transport = parsed.IsTcp ? net::transport_type::TCP : net::transport_type::UDP;
	config.Name = parsed.Name;
	config.Password = parsed.Password;
	config.Traffic = parsed.Traffic;
	config.Hosts = &hosts;

	event_log log;
	joiner join(log);
	std::string error;
	if (!join.Start(config, error)) {
		std::printf("error: %s\n", error.c_str());
		return 1;
	}
	runner run(log, parsed);
	std::vector<sample> samples;
	traffic_totals previous;
	while (run.Wait()) {
		const join_status status = join.Status();
		if (!parsed.IsQuiet) {
			join.History(samples);
			PrintJoin(run.Second(), status, samples, previous);
		}
		previous = status.Totals;
		if (status.State == join_state::DISCONNECTED) break;
	}
	return FinishJoin(join, run);
}

static int RunProxy(const options& parsed) {
	if (parsed.Positional.size() != 2) {
		std::printf("error: proxy needs the port to listen on and the server, HOST[:PORT]\n");
		return 2;
	}
	double listenPort = 0;
	std::string host;
	uint16_t port = DefaultPort;
	if (!ParseNumber(parsed.Positional[0], listenPort) || listenPort > 65535 || !ParseHostPort(parsed.Positional[1], host, port)) {
		std::printf("error: proxy LISTEN_PORT SERVER_HOST[:PORT]\n");
		return 2;
	}
	int resolveError = 0;
	proxy_config config;
	config.Server = net::Resolve(host, port, net::ip_family::NONE, resolveError);
	if (!config.Server.IsValid()) {
		std::printf("error: cannot resolve %s (error %d)\n", host.c_str(), resolveError);
		return 1;
	}
	config.Listen = net::Resolve(parsed.Bind, static_cast<uint16_t>(listenPort), config.Server.Family, resolveError);
	if (!config.Listen.IsValid()) {
		// A server reached over IPv6 is served on IPv6.
		config.Listen = {};
		config.Listen.Family = config.Server.Family;
		config.Listen.Port = static_cast<uint16_t>(listenPort);
	}
	config.ToServer = parsed.Up;
	config.ToClient = parsed.Down;

	proxy relay;
	std::string error;
	if (!relay.Start(config, error)) {
		std::printf("error: %s\n", error.c_str());
		return 1;
	}
	std::printf("proxy on %s to %s\n", relay.Address().ToString().c_str(), config.Server.ToString().c_str());
	event_log log;
	runner run(log, parsed);
	path_counters previous[2];
	while (run.Wait()) {
		if (!parsed.IsQuiet) PrintProxy(run.Second(), relay, previous);
	}
	relay.Stop();
	return 0;
}

static int RunLocal(const options& parsed) {
	local_config config;
	config.Host = MakeHostConfig(parsed, 0);
	if (parsed.Bind == "0.0.0.0" && parsed.Port < 0) config.Host.BindHost = "127.0.0.1";
	config.ToServer = parsed.Up;
	config.ToClient = parsed.Down;
	config.Transport = parsed.IsTcp ? net::transport_type::TCP : net::transport_type::UDP;
	config.Host.IsUdp = config.Host.IsTcp = true;
	if (!parsed.Name.empty()) config.Name = parsed.Name;
	config.Traffic = parsed.Traffic;

	event_log log;
	local_node node(log);
	std::string error;
	if (!node.Start(config, LoadServerIdentity(), error)) {
		std::printf("error: %s\n", error.c_str());
		return 1;
	}
	if (node.Proxy.IsRunning()) std::printf("proxy on %s\n", node.Proxy.Address().ToString().c_str());
	runner run(log, parsed);
	std::vector<sample> samples;
	traffic_totals previous;
	path_counters counters[2];
	while (run.Wait()) {
		if (parsed.IsQuiet) continue;
		const join_status status = node.Join.Status();
		node.Join.History(samples);
		PrintJoin(run.Second(), status, samples, previous);
		previous = status.Totals;
		if (node.Proxy.IsRunning()) PrintProxy(run.Second(), node.Proxy, counters);
	}
	const int result = FinishJoin(node.Join, run);
	node.Stop();
	run.PrintEvents();
	return result;
}

int main(int argc, char** argv) {
	const std::string mode = argc >= 2 ? argv[1] : "";
	if (mode != "server" && mode != "client" && mode != "proxy" && mode != "local") {
		std::printf(Usage, ConfigDirectory().string().c_str());
		return mode.empty() || mode == "--help" || mode == "-h" ? 0 : 2;
	}
	options parsed;
	std::string error;
	if (!ParseOptions(argc, argv, parsed, error)) {
		std::printf("error: %s\n", error.c_str());
		return 2;
	}
	std::signal(SIGINT, OnInterrupt);
	std::signal(SIGTERM, OnInterrupt);

	if (mode == "server") return RunServer(parsed);
	if (mode == "client") return RunClient(parsed);
	if (mode == "proxy") return RunProxy(parsed);
	return RunLocal(parsed);
}
