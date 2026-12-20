// nvnet_cli: the application without a window. Runs a server, a client, the impairment proxy, or all three at once, and
// prints what happens and a line of statistics every second.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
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
#include "Tools/type_string.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

using namespace app;

static volatile std::sig_atomic_t g_IsInterrupted = 0;

static void OnInterrupt(int) {
	g_IsInterrupted = 1;
}

static constexpr nv::FormatLiteral Usage =
	"nvnet_cli: a server, a client, or a network impairment proxy\n"
	"\n"
	"  nvnet_cli server [--bind HOST] [--port N] [--udp | --tcp] [--password P] [files] [--push NAMES] [impairment]\n"
	"  nvnet_cli client HOST[:PORT] [--tcp] [--name N] [--password P] [--forget] [--report] [files] [--upload NAMES]\n"
	"                  [--download NAMES] [--list] [traffic] [impairment]\n"
	"  nvnet_cli proxy LISTEN_PORT SERVER_HOST[:PORT] [impairment]\n"
	"  nvnet_cli local [--port N] [--tcp] [--password P] [--clients N] [--report] [traffic] [impairment]\n"
	"\n"
	"  --report        clients tell the server what they measure; its lines show their losses, echoes and drift\n"
	"\n"
	"files: each side sends from its upload folder and receives into its download folder, a transfer cut by a lost session\n"
	"resuming once the client joined again. The server keeps what it receives; one folder for both makes it downloadable.\n"
	"  --upload-dir D    (client %^, server %^)\n"
	"  --download-dir D  (client %^, server %^)\n"
	"  --push NAMES      the server sends these to every client that joins\n"
	"  --upload NAMES    the client sends these, then leaves once every transfer ended; NAMES: a,b,c or repeated\n"
	"  --download NAMES  the client fetches these from the server's upload folder\n"
	"  --list            the client shows the server's upload folder\n"
	"  a client given files sends no traffic unless --rate is given\n"
	"\n"
	"local runs a server, the proxy in front of it and clients through the proxy, over UDP or TCP:\n"
	"  --clients N     1 to 64 alike, named NAME-1, NAME-2... with a line for all and the server's for each (1)\n"
	"\n"
	"traffic: messages the server echoes back, for delays and losses\n"
	"  --rate N        messages per second, 0 for none (100)\n"
	"  --size N        bytes per message, 32 to 65536 (200)\n"
	"  --type T        raw, audio, video (unreliable) or command (reliable) (raw)\n"
	"  local takes lists, its clients taking their values in turn: --clients 4 --rate 1000,0 --type raw,command\n"
	"\n"
	"impairment: each applies both ways; prefix with up- (to the server) or down- (to the client) for one\n"
	"  a server given any runs behind the proxy, which takes its address; a client, through the proxy run here\n"
	"  --loss P        percent of packets lost (TCP resends them, holding back the ones after)\n"
	"  --burst N       average run of losses (1: apart)\n"
	"  --delay MS      added delay\n"
	"  --jitter MS     random delay up to this, reordering UDP\n"
	"  --duplicate P   percent of datagrams sent twice (UDP)\n"
	"  --bandwidth K   kilobits per second through a bottleneck (0: none)\n"
	"  --queue MS      the bottleneck's queue: UDP overflows, TCP's sender waits (100)\n"
	"  local takes lists, each client with a list then having its own network: --clients 3 --loss 0,5 --up-delay 20,100\n"
	"\n"
	"  --duration S    stop after S seconds (otherwise Ctrl+C)\n"
	"  --quiet         no line per second\n"
	"\n"
	"The server's identity is kept in server.key, the identities of the servers joined in known_hosts, in:\n"
	"  %^\n";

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
	bool IsReport = false;
	traffic_config Traffic{ true };
	// What --rate, --size and --type list: one value each, or for local several, which its clients take in turn.
	std::vector<double> Rates;
	std::vector<double> Sizes;
	std::vector<net::data_type> Types;
	impairment Up;
	impairment Down;
	// The impairment options in the order given, each one value or for local several, which its clients take in turn.
	std::vector<std::pair<std::string, std::vector<double>>> Impairments;
	// An impairment option was given: a server or a client goes through the proxy.
	bool IsImpaired = false;
	double DurationS = 0;
	bool IsQuiet = false;
	// Local only: 0 when not given.
	uint32_t Clients = 0;
	// Empty: the default under FilesDirectory.
	std::string UploadDir;
	std::string DownloadDir;
	std::vector<std::string> Pushes;
	std::vector<std::string> Uploads;
	std::vector<std::string> Downloads;
	bool IsList = false;
};

static bool ParseNumber(std::string_view text, double& value) {
	const std::string copy(text);
	char* end = nullptr;
	value = std::strtod(copy.c_str(), &end);
	return !copy.empty() && end == copy.c_str() + copy.size();
}

// "a,b,c": the items in turn, empty ones included.
static std::vector<std::string_view> SplitList(std::string_view text) {
	std::vector<std::string_view> items;
	for (;;) {
		const size_t comma = text.find(',');
		items.push_back(text.substr(0, comma));
		if (comma == std::string_view::npos) return items;
		text.remove_prefix(comma + 1);
	}
}

static bool HasTrafficLists(const options& parsed) {
	return parsed.Rates.size() > 1 || parsed.Sizes.size() > 1 || parsed.Types.size() > 1;
}

// The traffic of the client at that index, each list taken in turn.
static traffic_config TrafficFor(const options& parsed, size_t index) {
	traffic_config traffic{ true };
	if (!parsed.Rates.empty()) {
		const double rate = parsed.Rates[index % parsed.Rates.size()];
		traffic.IsEnabled = rate >= 1;
		if (rate >= 1) traffic.Rate = static_cast<uint32_t>(rate);
	}
	if (!parsed.Sizes.empty()) traffic.Size = static_cast<uint32_t>(parsed.Sizes[index % parsed.Sizes.size()]);
	if (!parsed.Types.empty()) traffic.Type = parsed.Types[index % parsed.Types.size()];
	return traffic;
}

// An impairment option, for both directions or, prefixed, for one.
static bool IsImpairmentName(std::string_view name) {
	if (name.starts_with("up-")) name.remove_prefix(3);
	else if (name.starts_with("down-")) name.remove_prefix(5);
	for (const std::string_view known : { "loss", "burst", "delay", "jitter", "duplicate", "bandwidth", "queue" }) {
		if (name == known) return true;
	}
	return false;
}

static void ApplyImpairment(std::string_view name, double value, impairment& up, impairment& down) {
	impairment* targets[2] = { &up, &down };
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
	}
}

static bool HasImpairmentLists(const options& parsed) {
	return std::any_of(parsed.Impairments.begin(), parsed.Impairments.end(), [](const auto& option) { return option.second.size() > 1; });
}

// The impairment of the client at that index, each list taken in turn.
static client_impairment ImpairmentFor(const options& parsed, size_t index) {
	client_impairment result;
	for (const auto& [name, values] : parsed.Impairments) ApplyImpairment(name, values[index % values.size()], result.ToServer, result.ToClient);
	return result;
}

static bool TakesValue(std::string_view name) {
	for (const std::string_view known : { "bind", "name", "password", "type", "port", "rate", "size", "duration", "clients", "upload-dir",
			 "download-dir", "push", "upload", "download" }) {
		if (name == known) return true;
	}
	return IsImpairmentName(name);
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
		else if (name == "report") parsed.IsReport = true;
		else if (name == "quiet") parsed.IsQuiet = true;
		else if (name == "list") parsed.IsList = true;
		else {
			if (!TakesValue(name)) {
				error = "unknown option --" + std::string(name);
				return false;
			}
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
			else if (name == "upload-dir") parsed.UploadDir = text;
			else if (name == "download-dir") parsed.DownloadDir = text;
			else if (name == "push" || name == "upload" || name == "download") {
				std::vector<std::string>& names = name == "push" ? parsed.Pushes : name == "upload" ? parsed.Uploads : parsed.Downloads;
				for (const std::string_view item : SplitList(text)) {
					if (!IsValidFileName(item)) {
						error = "--" + std::string(name) + ": " + std::string(item) + " is not a file name (no folder, no reserved name)";
						return false;
					}
					names.emplace_back(item);
				}
			}
			else if (name == "type") {
				parsed.Types.clear();
				for (const std::string_view item : SplitList(text)) {
					net::data_type type = net::data_type::RAW;
					if (!ParseTrafficType(item, type)) {
						error = "unknown message type " + std::string(item);
						return false;
					}
					parsed.Types.push_back(type);
				}
			}
			else if (name == "rate" || name == "size" || IsImpairmentName(name)) {
				std::vector<double> list;
				for (const std::string_view item : SplitList(text)) {
					double number = 0;
					if (!ParseNumber(item, number) || number < 0) {
						error = "--" + std::string(name) + ": " + std::string(item) + " is not a number";
						return false;
					}
					list.push_back(number);
				}
				if (name == "rate") parsed.Rates = std::move(list);
				else if (name == "size") parsed.Sizes = std::move(list);
				else parsed.Impairments.emplace_back(std::string(name), std::move(list));
			}
			else if (!isNumber) {
				error = "--" + std::string(name) + ": " + std::string(text) + " is not a number";
				return false;
			}
			else if (name == "port") {
				if (value > 65535) {
					error = "--port: " + std::string(text) + " is out of range, up to 65535";
					return false;
				}
				parsed.Port = static_cast<int>(value);
			}
			else if (name == "duration") parsed.DurationS = value;
			else if (name == "clients") {
				if (value < 1 || value > MaxLocalClients || value != static_cast<double>(static_cast<uint32_t>(value))) {
					error = nv::string::Format<"--clients: %^ is out of range, 1 to %^">(text, MaxLocalClients);
					return false;
				}
				parsed.Clients = static_cast<uint32_t>(value);
			}
		}
	}
	if (parsed.IsUdpOnly && parsed.IsTcpOnly) {
		error = "--udp and --tcp together: leave both out for both";
		return false;
	}
	size_t longest = 1;
	for (const auto& option : parsed.Impairments) longest = (std::max)(longest, option.second.size());
	for (size_t index = 0; index < longest; ++index) {
		const client_impairment value = ImpairmentFor(parsed, index);
		if (!value.ToServer.IsValid() || !value.ToClient.IsValid()) {
			error = "impairment out of range: loss and duplicate 0 to 100, burst at least 1, delays and queue up to 60000 ms";
			return false;
		}
	}
	const client_impairment first = ImpairmentFor(parsed, 0);
	parsed.Up = first.ToServer;
	parsed.Down = first.ToClient;
	parsed.IsImpaired = !parsed.Impairments.empty();
	const bool isRateValid = std::all_of(parsed.Rates.begin(), parsed.Rates.end(), [](double rate) { return rate <= MaxTrafficRate; });
	const bool isSizeValid = std::all_of(parsed.Sizes.begin(), parsed.Sizes.end(), [](double size) {
		return size >= MinTrafficSize && size <= MaxTrafficSize;
	});
	if (!isRateValid || !isSizeValid) {
		error = nv::string::Format<"traffic out of range: size %^ to %^, rate up to %^">(MinTrafficSize, MaxTrafficSize, MaxTrafficRate);
		return false;
	}
	parsed.Traffic = TrafficFor(parsed, 0);
	return true;
}

static nv::string Rate(double bytesPerSecond) {
	if (bytesPerSecond >= 1e6) return nv::string::Format<"%.2^ MB/s">(bytesPerSecond / 1e6);
	return nv::string::Format<"%.1^ kB/s">(bytesPerSecond / 1e3);
}

// What printf's '+' flag adds: -0 keeps its own sign.
static const char* PlusSign(double value) {
	return std::signbit(value) ? "" : "+";
}

static void Print(std::string_view text, FILE* stream = stdout) {
	std::fwrite(text.data(), 1, text.size(), stream);
}

// True for a terminal that shows colours, unless NO_COLOR is set (no-color.org).
static bool ShowsColors(FILE* stream) {
#ifdef _WIN32
	// The size it needs, ending zero included: 0 when NO_COLOR is not set, 1 when it is empty.
	if (GetEnvironmentVariableA("NO_COLOR", nullptr, 0) > 1) return false;
	// Fails for a file or a pipe.
	const HANDLE handle = GetStdHandle(stream == stderr ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
	DWORD mode = 0;
	return GetConsoleMode(handle, &mode) != 0 && SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
#else
	if (const char* noColor = std::getenv("NO_COLOR"); noColor != nullptr && noColor[0] != '\0') return false;
	const char* terminal = std::getenv("TERM");
	return isatty(fileno(stream)) != 0 && (terminal == nullptr || std::string_view(terminal) != "dumb");
#endif
}

static bool g_IsOutputColored = false;
static bool g_IsErrorColored = false;

// "warning: " or "error: ", coloured when asked; nothing for the other levels.
static std::string_view LevelLabel(nv::LogLevel level, bool isColored) {
	switch (level) {
	case nv::LogLevel::Warning: return isColored ? "\x1b[1;33mwarning:\x1b[0m " : "warning: ";
	case nv::LogLevel::Issue: return isColored ? "\x1b[1;31merror:\x1b[0m " : "error: ";
	default: return {};
	}
}

// What the program itself has to say about a problem: to stderr, after what was printed so far.
static void Report(nv::LogLevel level, std::string_view text) {
	std::fflush(stdout);
	Print(nv::string::Format<"%^%^\n">(LevelLabel(level, g_IsErrorColored), text), stderr);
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
			// At least 7 wide, as printf's %7.2f: a longer value would lose its first digits.
			const nv::string seconds = nv::string::Format<"%.2^">(value.TimeUs >= m_StartUs ? static_cast<double>(value.TimeUs - m_StartUs) / 1e6 : 0.0);
			Print(nv::string::Format<"%>*^s  %^%^\n">((std::max)(uint64_t{ 7 }, seconds.Size()), seconds, LevelLabel(value.Level, g_IsOutputColored),
				value.Text));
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
	nv::string line = nv::string::Format<"%^s %^">(second, NameOf(status.State));
	if (status.State == join_state::CONNECTED) {
		line.AppendFormat<" | rtt %.1^ ms">(value.RttMs);
		if (value.HasClock) {
			line.AppendFormat<" (up %.1^, down %.1^) | clock %^%.3^ ms">(value.OutboundDelayMs, value.InboundDelayMs, PlusSign(value.OffsetMs),
				value.OffsetMs);
			if (value.HasDrift) line.AppendFormat<" %^%.1^ ppm">(PlusSign(value.DriftPpm), value.DriftPpm);
		}
		line.AppendFormat<" | out %^ in %^">(Rate(value.SendRate), Rate(value.ReceiveRate));
		if (status.Address.IsValid() && value.TargetRate > 0) line.AppendFormat<" allowed %^">(Rate(value.TargetRate));
		line.AppendFormat<" | packets lost %.1^\\%">(value.LossPercent);
	}
	if (status.Traffic.IsEnabled) {
		const uint64_t sent = status.Totals.Sent - previous.Sent;
		const uint64_t echoed = status.Totals.Echoed - previous.Echoed;
		const uint64_t lost = status.Totals.Lost - previous.Lost;
		const double lossPercent = echoed + lost != 0 ? 100.0 * static_cast<double>(lost) / static_cast<double>(echoed + lost) : 0.0;
		line.AppendFormat<" | %^ %^ sent %^ echoed, %.1^\\% lost">(TrafficTypeName(status.Traffic.Type), sent, echoed, lossPercent);
		if (value.Echoes != 0) line.AppendFormat<", echo %.1^/%.1^/%.1^ ms (p50/p95/max)">(value.EchoP50Ms, value.EchoP95Ms, value.EchoMaxMs);
		if (status.Totals.Refused != previous.Refused) line.AppendFormat<", %^ refused">(status.Totals.Refused - previous.Refused);
	}
	line += '\n';
	Print(line);
	std::fflush(stdout);
}

static void PrintTotals(const join_status& status, const join_histograms& histograms) {
	const traffic_totals& totals = status.Totals;
	Print(nv::string::Format<"traffic: %^ sent, %^ echoed, %^ lost, %^ late, %^ reordered, %^ duplicated, %^ refused\n">(totals.Sent, totals.Echoed,
		totals.Lost, totals.Late, totals.Reordered, totals.Duplicates, totals.Refused));
	if (histograms.RoundTrips.Count() != 0) {
		Print(nv::string::Format<"round trip: p50 %.2^ ms, p95 %.2^ ms, p99 %.2^ ms, p99.9 %.2^ ms\n">(histograms.RoundTrips.PercentileUs(0.5) / 1000,
			histograms.RoundTrips.PercentileUs(0.95) / 1000, histograms.RoundTrips.PercentileUs(0.99) / 1000,
			histograms.RoundTrips.PercentileUs(0.999) / 1000));
	}
	if (histograms.Up.Count() != 0) {
		Print(nv::string::Format<"one way: up p50 %.2^ ms p99 %.2^ ms, down p50 %.2^ ms p99 %.2^ ms\n">(histograms.Up.PercentileUs(0.5) / 1000,
			histograms.Up.PercentileUs(0.99) / 1000, histograms.Down.PercentileUs(0.5) / 1000, histograms.Down.PercentileUs(0.99) / 1000));
	}
}

// Local clients together: how many are connected, their round trips, and their traffic summed.
static void PrintClients(uint64_t second, const std::vector<std::unique_ptr<joiner>>& joins, std::vector<traffic_totals>& previous) {
	size_t connected = 0;
	double rttSum = 0, rttMin = 0, rttMax = 0, sendRate = 0, receiveRate = 0;
	traffic_totals delta;
	bool isTraffic = false;
	std::vector<sample> samples;
	previous.resize(joins.size());
	for (size_t index = 0; index < joins.size(); ++index) {
		const join_status status = joins[index]->Status();
		isTraffic |= status.Traffic.IsEnabled;
		delta.Sent += status.Totals.Sent - previous[index].Sent;
		delta.Echoed += status.Totals.Echoed - previous[index].Echoed;
		delta.Lost += status.Totals.Lost - previous[index].Lost;
		delta.Refused += status.Totals.Refused - previous[index].Refused;
		previous[index] = status.Totals;
		if (status.State != join_state::CONNECTED) continue;
		joins[index]->History(samples);
		const sample value = Average(samples, 10);
		rttMin = connected == 0 ? value.RttMs : (std::min)(rttMin, static_cast<double>(value.RttMs));
		rttMax = connected == 0 ? value.RttMs : (std::max)(rttMax, static_cast<double>(value.RttMs));
		rttSum += value.RttMs;
		sendRate += value.SendRate;
		receiveRate += value.ReceiveRate;
		++connected;
	}
	nv::string line = nv::string::Format<"%^s clients %^/%^ connected">(second, connected, joins.size());
	if (connected != 0) {
		line.AppendFormat<" | rtt %.1^ ms (%.1^ to %.1^) | out %^ in %^">(rttSum / static_cast<double>(connected), rttMin, rttMax, Rate(sendRate),
			Rate(receiveRate));
	}
	if (isTraffic) {
		const double lossPercent =
			delta.Echoed + delta.Lost != 0 ? 100.0 * static_cast<double>(delta.Lost) / static_cast<double>(delta.Echoed + delta.Lost) : 0.0;
		line.AppendFormat<" | %^ sent %^ echoed, %.1^\\% lost">(delta.Sent, delta.Echoed, lossPercent);
		if (delta.Refused != 0) line.AppendFormat<", %^ refused">(delta.Refused);
	}
	line += '\n';
	Print(line);
	std::fflush(stdout);
}

static void PrintHost(uint64_t second, host& server, std::vector<peer_info>& peers) {
	server.Peers(peers);
	std::vector<sample> total;
	server.TotalHistory(total);
	const sample value = Average(total, 10);
	Print(nv::string::Format<"%^s %^ client%^ | in %^ out %^ | %.0^ msg/s in, %.0^ out\n">(second, peers.size(), peers.size() == 1 ? "" : "s",
		Rate(value.ReceiveRate), Rate(value.SendRate), value.MessagesReceivedRate, value.MessagesSentRate));
	for (const peer_info& peer : peers) {
		nv::string line = nv::string::Format<"    %^ %^ %^ | rtt %.1^ ms | in %^ out %^ | packets lost %.1^\\%">(peer.Name, peer.Address.ToString(),
			peer.Transport == net::transport_type::UDP ? "UDP" : "TCP", peer.Last.RttMs, Rate(peer.Last.ReceiveRate), Rate(peer.Last.SendRate),
			peer.Last.LossPercent);
		if (peer.HasReport) {
			const sample& report = peer.Report;
			line.AppendFormat<" | reported: packets lost up %.1^\\%">(report.LossPercent);
			if (report.Echoes != 0) {
				line.AppendFormat<", echo p50 %.1^ ms p95 %.1^ ms, messages lost %.1^\\%">(report.EchoP50Ms, report.EchoP95Ms,
					report.MessageLossPercent);
			}
			if (report.HasDrift) line.AppendFormat<", drift %.1^ ppm">(report.DriftPpm);
		}
		line += '\n';
		Print(line);
	}
	std::fflush(stdout);
}

// What passed the proxy since previous, both ways: by every entrance, or by one.
static void AppendProxyCounts(nv::string& line, const proxy& relay, const uint32_t* entrance, path_counters previous[2]) {
	const char* const names[2] = { "up", "down" };
	for (int index = 0; index < 2; ++index) {
		const auto direction = static_cast<proxy_direction>(index);
		const path_counters now = entrance != nullptr ? relay.Counters(direction, *entrance) : relay.Counters(direction);
		line.AppendFormat<" | %^ %^ in, %^ out (%^), %^ lost, %^ overflowed, %^ duplicated">(names[index], now.Received - previous[index].Received,
			now.Forwarded - previous[index].Forwarded, Rate(static_cast<double>(now.BytesForwarded - previous[index].BytesForwarded)),
			now.Lost - previous[index].Lost, now.Overflowed - previous[index].Overflowed, now.Duplicated - previous[index].Duplicated);
		previous[index] = now;
	}
	line += '\n';
}

static void PrintProxy(uint64_t second, const proxy& relay, path_counters previous[2]) {
	nv::string line = nv::string::Format<"%^s proxy %^ client%^">(second, relay.Clients(), relay.Clients() == 1 ? "" : "s");
	AppendProxyCounts(line, relay, nullptr, previous);
	Print(line);
	std::fflush(stdout);
}

static nv::string Describe(const impairment& value) {
	nv::string text;
	auto add = [&text](const nv::string& part) {
		if (text.Size() != 0) text += ", ";
		text += part;
	};
	if (value.LossPercent > 0) {
		add(value.BurstLength > 1 ? nv::string::Format<"loss %.1^\\% in runs of %.1^">(value.LossPercent, value.BurstLength)
								  : nv::string::Format<"loss %.1^\\%">(value.LossPercent));
	}
	if (value.DelayMs > 0) add(nv::string::Format<"delay %^ ms">(value.DelayMs));
	if (value.JitterMs > 0) add(nv::string::Format<"jitter %^ ms">(value.JitterMs));
	if (value.DuplicatePercent > 0) add(nv::string::Format<"duplicate %.1^\\%">(value.DuplicatePercent));
	if (value.BandwidthKbps > 0) add(nv::string::Format<"bandwidth %^ kbit/s, queue %^ ms">(value.BandwidthKbps, value.QueueMs));
	return text.Size() == 0 ? nv::string("none") : text;
}

// The folder given, or the default: the client's under FilesDirectory, the server's in its server folder.
static std::filesystem::path FolderFor(const std::string& given, bool isServer, const char* name) {
	if (!given.empty()) return std::filesystem::path(given);
	const std::filesystem::path base = FilesDirectory();
	if (base.empty()) return {};
	return isServer ? base / "server" / name : base / name;
}

static bool HasClientFiles(const options& parsed) {
	return !parsed.Uploads.empty() || !parsed.Downloads.empty() || parsed.IsList;
}

static void PrintFolders(const transfer_folders& folders) {
	Print(nv::string::Format<"files: sent from %^, received into %^\n">(folders.Upload.empty() ? std::string("(none)") : PathText(folders.Upload),
		folders.Download.empty() ? std::string("(none)") : PathText(folders.Download)));
}

// A line for each transfer under way.
static void PrintTransfers(const std::vector<transfer_status>& transfers, bool isServer) {
	for (const transfer_status& status : transfers) {
		if (status.State != transfer_state::STARTING && status.State != transfer_state::ACTIVE) continue;
		const bool isSend = status.Direction == transfer_direction::SEND;
		nv::string line;
		if (!isServer) line = nv::string::Format<"    %^ of %^">(isSend ? "upload" : status.IsPeerStarted ? "push" : "download", status.Name);
		else if (!isSend) line = nv::string::Format<"    upload of %^ by %^">(status.Name, status.Peer);
		else line = nv::string::Format<"    %^ of %^ %^ %^">(status.IsPeerStarted ? "download" : "push", status.Name, status.IsPeerStarted ? "by" : "to", status.Peer);
		if (status.State == transfer_state::STARTING) line += ": starting";
		else {
			const double percent = status.Size != 0 ? 100.0 * static_cast<double>(status.Done) / static_cast<double>(status.Size) : 100.0;
			line.AppendFormat<": %^ of %^ (%.0^\\%), %^">(SizeText(status.Done), SizeText(status.Size), percent, Rate(status.Rate));
		}
		line += '\n';
		Print(line);
	}
	std::fflush(stdout);
}

static void PrintRemoteFiles(const remote_files& files) {
	if (files.Error != transfer_error::NONE) Print(nv::string::Format<"the server's files: %^\n">(NameOf(files.Error)));
	else if (files.Files.empty()) Print("the server's upload folder is empty\n");
	else {
		Print(nv::string::Format<"the server's files (%^):\n">(files.Files.size()));
		for (const file_entry& file : files.Files) Print(nv::string::Format<"  %>10^  %^\n">(SizeText(file.Size), file.Name));
	}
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
	if (!warning.empty()) Report(nv::LogLevel::Warning, warning);
	Print(nv::string::Format<"server identity %^\n">(Fingerprint(identity.Public())));
	return identity;
}

static int RunServer(const options& parsed) {
	event_log log;
	// Before the server: it asks the proxy for its clients' addresses until it stops.
	proxy front;
	host server(log);
	std::string error;
	host_config config = MakeHostConfig(parsed, DefaultPort);
	config.UploadDir = FolderFor(parsed.UploadDir, true, "upload");
	config.DownloadDir = FolderFor(parsed.DownloadDir, true, "download");
	config.PushOnJoin = parsed.Pushes;
	const net::crypto::identity_key identity = LoadServerIdentity();
	const bool isStarted = parsed.IsImpaired ? StartBehindProxy(server, front, config, parsed.Up, parsed.Down, identity, error)
											 : server.Start(config, identity, error);
	if (!isStarted) {
		Report(nv::LogLevel::Issue, error);
		return 1;
	}
	PrintFolders(server.Folders());
	if (front.IsRunning()) Print(nv::string::Format<"impairment proxy on %^, in front of the server\n">(front.Address().ToString()));
	runner run(log, parsed);
	std::vector<peer_info> peers;
	std::vector<transfer_status> transfers;
	path_counters counters[2];
	while (run.Wait()) {
		if (parsed.IsQuiet) continue;
		PrintHost(run.Second(), server, peers);
		server.Transfers(transfers);
		PrintTransfers(transfers, true);
		if (front.IsRunning()) PrintProxy(run.Second(), front, counters);
	}
	if (front.IsRunning()) StopBehindProxy(server, front);
	else server.Stop();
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
		Report(nv::LogLevel::Issue, "client needs the server, HOST[:PORT]");
		return 2;
	}
	join_config config;
	if (!ParseHostPort(parsed.Positional[0], config.Host, config.Port)) {
		Report(nv::LogLevel::Issue, nv::string::Format<"%^ is not HOST[:PORT]">(parsed.Positional[0]));
		return 2;
	}
	known_hosts hosts;
	if (parsed.IsForget && hosts.Forget(HostName(config.Host, config.Port))) {
		Print(nv::string::Format<"forgot the identity of %^\n">(HostName(config.Host, config.Port)));
	}
	config.Transport = parsed.IsTcp ? net::transport_type::TCP : net::transport_type::UDP;
	config.Name = parsed.Name;
	config.Password = parsed.Password;
	config.Traffic = parsed.Traffic;
	if (HasClientFiles(parsed) && parsed.Rates.empty()) config.Traffic.IsEnabled = false;
	config.IsReporting = parsed.IsReport;
	config.Hosts = &hosts;
	config.UploadDir = FolderFor(parsed.UploadDir, false, "upload");
	config.DownloadDir = FolderFor(parsed.DownloadDir, false, "download");
	config.Uploads = parsed.Uploads;
	config.Downloads = parsed.Downloads;
	config.IsListing = parsed.IsList;

	event_log log;
	proxy front;
	joiner join(log);
	std::string error;
	const bool isStarted = parsed.IsImpaired ? JoinThroughProxy(join, front, config, parsed.Up, parsed.Down, error) : join.Start(config, error);
	if (!isStarted) {
		Report(nv::LogLevel::Issue, error);
		return 1;
	}
	PrintFolders(join.Folders());
	if (front.IsRunning()) {
		Print(nv::string::Format<"impairment proxy on %^, to %^\n">(front.Address().ToString(), front.Server().ToString()));
	}
	runner run(log, parsed);
	std::vector<sample> samples;
	std::vector<transfer_status> transfers;
	traffic_totals previous;
	path_counters counters[2];
	bool isListShown = false;
	const bool isFileRun = HasClientFiles(parsed);
	while (run.Wait()) {
		const join_status status = join.Status();
		join.Transfers(transfers);
		if (!parsed.IsQuiet) {
			join.History(samples);
			PrintJoin(run.Second(), status, samples, previous);
			PrintTransfers(transfers, false);
			if (front.IsRunning()) PrintProxy(run.Second(), front, counters);
		}
		previous = status.Totals;
		if (status.State == join_state::DISCONNECTED) break;
		const remote_files files = join.RemoteFiles();
		if (parsed.IsList && files.IsKnown && !isListShown) {
			isListShown = true;
			PrintRemoteFiles(files);
		}
		if (isFileRun && (!parsed.IsList || isListShown) && !join.IsTransferring()) break;
	}
	join.Transfers(transfers);
	int result = FinishJoin(join, run);
	if (front.IsRunning()) LeaveThroughProxy(join, front);
	if (isFileRun) {
		const size_t done = static_cast<size_t>(std::count_if(transfers.begin(), transfers.end(), [](const transfer_status& status) {
			return status.State == transfer_state::DONE;
		}));
		if (!transfers.empty()) Print(nv::string::Format<"files: %^ of %^ transferred\n">(done, transfers.size()));
		if (done != transfers.size() || (parsed.IsList && !isListShown)) result = 1;
	}
	return result;
}

static int RunProxy(const options& parsed) {
	if (parsed.Positional.size() != 2) {
		Report(nv::LogLevel::Issue, "proxy needs the port to listen on and the server, HOST[:PORT]");
		return 2;
	}
	double listenPort = 0;
	std::string host;
	uint16_t port = DefaultPort;
	if (!ParseNumber(parsed.Positional[0], listenPort) || listenPort > 65535 || !ParseHostPort(parsed.Positional[1], host, port)) {
		Report(nv::LogLevel::Issue, "proxy LISTEN_PORT SERVER_HOST[:PORT]");
		return 2;
	}
	int resolveError = 0;
	proxy_config config;
	const net::endpoint server = net::Resolve(host, port, net::ip_family::NONE, resolveError);
	if (!server.IsValid()) {
		Report(nv::LogLevel::Issue, nv::string::Format<"cannot resolve %^ (error %^)">(host, resolveError));
		return 1;
	}
	config.UdpServer = config.TcpServer = server;
	config.Listen = net::Resolve(parsed.Bind, static_cast<uint16_t>(listenPort), server.Family, resolveError);
	if (!config.Listen.IsValid()) {
		// A server reached over IPv6 is served on IPv6.
		config.Listen = {};
		config.Listen.Family = server.Family;
		config.Listen.Port = static_cast<uint16_t>(listenPort);
	}
	config.ToServer = parsed.Up;
	config.ToClient = parsed.Down;

	proxy relay;
	std::string error;
	if (!relay.Start(config, error)) {
		Report(nv::LogLevel::Issue, error);
		return 1;
	}
	Print(nv::string::Format<"proxy on %^ to %^ (UDP and TCP)\n">(relay.Address().ToString(), server.ToString()));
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
	config.IsReporting = parsed.IsReport;
	config.Clients = (std::max)(parsed.Clients, 1u);
	if (HasTrafficLists(parsed)) {
		for (uint32_t index = 0; index < config.Clients; ++index) config.ClientTraffic.push_back(TrafficFor(parsed, index));
	}
	if (HasImpairmentLists(parsed)) {
		for (uint32_t index = 0; index < config.Clients; ++index) config.ClientImpairment.push_back(ImpairmentFor(parsed, index));
	}

	event_log log;
	local_node node(log);
	std::string error;
	if (!node.Start(config, LoadServerIdentity(), error)) {
		Report(nv::LogLevel::Issue, error);
		return 1;
	}
	if (node.Proxy.IsRunning()) {
		if (node.Proxy.Entrances() == 1) Print(nv::string::Format<"proxy on %^\n">(node.Proxy.Address().ToString()));
		else Print(nv::string::Format<"proxy on %^ and %^ more ports, one per client\n">(node.Proxy.Address().ToString(), node.Proxy.Entrances() - 1));
	}
	for (size_t index = 0; index < config.ClientImpairment.size() && node.Joins.size() > 1; ++index) {
		const client_impairment& own = config.ClientImpairment[index];
		if (own.ToServer == own.ToClient) Print(nv::string::Format<"%^-%^ network, both ways: %^\n">(config.Name, index + 1, Describe(own.ToServer)));
		else {
			Print(nv::string::Format<"%^-%^ network, up: %^; down: %^\n">(config.Name, index + 1, Describe(own.ToServer),
				Describe(own.ToClient)));
		}
	}
	for (size_t index = 0; index < config.ClientTraffic.size() && node.Joins.size() > 1; ++index) {
		const traffic_config& traffic = config.ClientTraffic[index];
		if (traffic.IsEnabled) {
			Print(nv::string::Format<"%^-%^ sends %^ messages of %^ bytes, %^ per second\n">(config.Name, index + 1, TrafficTypeName(traffic.Type),
				traffic.Size, traffic.Rate));
		}
		else {
			Print(nv::string::Format<"%^-%^ sends no traffic\n">(config.Name, index + 1));
		}
	}
	runner run(log, parsed);
	const bool isSingle = node.Joins.size() == 1;
	std::vector<sample> samples;
	std::vector<traffic_totals> previous(node.Joins.size());
	std::vector<peer_info> peers;
	path_counters counters[2];
	std::vector<std::array<path_counters, 2>> entranceCounters(node.Joins.size());
	const bool isProxyPerClient = !isSingle && !config.ClientImpairment.empty();
	while (run.Wait()) {
		if (parsed.IsQuiet) continue;
		if (isSingle) {
			const join_status status = node.Joins[0]->Status();
			node.Joins[0]->History(samples);
			PrintJoin(run.Second(), status, samples, previous[0]);
			previous[0] = status.Totals;
		}
		else {
			PrintClients(run.Second(), node.Joins, previous);
			PrintHost(run.Second(), node.Host, peers);
		}
		if (!node.Proxy.IsRunning()) continue;
		PrintProxy(run.Second(), node.Proxy, counters);
		for (uint32_t index = 0; isProxyPerClient && index < entranceCounters.size(); ++index) {
			nv::string line = nv::string::Format<"    %^-%^">(config.Name, index + 1);
			AppendProxyCounts(line, node.Proxy, &index, entranceCounters[index].data());
			Print(line);
		}
	}
	if (isSingle) {
		const int result = FinishJoin(*node.Joins[0], run);
		node.Stop();
		run.PrintEvents();
		return result;
	}

	join_status sum;
	join_histograms merged;
	int result = 0;
	for (size_t index = 0; index < node.Joins.size(); ++index) {
		const join_status status = node.Joins[index]->Status();
		join_histograms histograms;
		node.Joins[index]->Histograms(histograms);
		if (status.Traffic.IsEnabled) sum.Traffic.IsEnabled = true;
		sum.Totals += status.Totals;
		merged.RoundTrips.Merge(histograms.RoundTrips);
		merged.Up.Merge(histograms.Up);
		merged.Down.Merge(histograms.Down);
		const nv::string name = nv::string::Format<"%^-%^">(config.Name, index + 1);
		if (status.ClientId == 0 && status.State != join_state::CONNECTED) {
			Report(nv::LogLevel::Issue, nv::string::Format<"%^ never joined">(name));
			result = 1;
		}
		else if (status.Traffic.IsEnabled && status.Totals.Echoed == 0) {
			Report(nv::LogLevel::Issue, nv::string::Format<"%^ got no echo">(name));
			result = 1;
		}
	}
	node.Stop();
	run.PrintEvents();
	if (sum.Traffic.IsEnabled) {
		Print(nv::string::Format<"%^ clients together:\n">(node.Joins.size()));
		PrintTotals(sum, merged);
	}
	return result;
}

int main(int argc, char** argv) {
	g_IsOutputColored = ShowsColors(stdout);
	g_IsErrorColored = ShowsColors(stderr);
	const std::string mode = argc >= 2 ? argv[1] : "";
	if (mode != "server" && mode != "client" && mode != "proxy" && mode != "local") {
		const bool isAsked = mode.empty() || mode == "--help" || mode == "-h";
		const auto folder = [](bool isServer, const char* name) { return PathText(FolderFor("", isServer, name)); };
		Print(nv::string::Format<Usage>(folder(false, "upload"), folder(true, "upload"), folder(false, "download"), folder(true, "download"),
				  ConfigDirectory().string()),
			isAsked ? stdout : stderr);
		return isAsked ? 0 : 2;
	}
	options parsed;
	std::string error;
	if (!ParseOptions(argc, argv, parsed, error)) {
		Report(nv::LogLevel::Issue, error);
		return 2;
	}
	if (parsed.Clients != 0 && mode != "local") {
		Report(nv::LogLevel::Issue, "--clients is for local");
		return 2;
	}
	if ((HasTrafficLists(parsed) || HasImpairmentLists(parsed)) && mode != "local") {
		Report(nv::LogLevel::Issue, "lists of values are for local");
		return 2;
	}
	if (!parsed.Pushes.empty() && mode != "server") {
		Report(nv::LogLevel::Issue, "--push is for server");
		return 2;
	}
	if (HasClientFiles(parsed) && mode != "client") {
		Report(nv::LogLevel::Issue, "--upload, --download and --list are for client");
		return 2;
	}
	if ((!parsed.UploadDir.empty() || !parsed.DownloadDir.empty()) && mode != "server" && mode != "client") {
		Report(nv::LogLevel::Issue, "--upload-dir and --download-dir are for server and client");
		return 2;
	}
	std::signal(SIGINT, OnInterrupt);
	std::signal(SIGTERM, OnInterrupt);

	if (mode == "server") return RunServer(parsed);
	if (mode == "client") return RunClient(parsed);
	if (mode == "proxy") return RunProxy(parsed);
	return RunLocal(parsed);
}
