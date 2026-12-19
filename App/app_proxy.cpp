#include "app_proxy.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <random>
#include <string_view>
#include <vector>

#include "app_timer.h"
#include "network_session.h"
#include "Tools/type_map.h"
#include "Tools/type_string.h"

using packed_endpoint = std::array<uint8_t, net::endpoint::PackedSize>;

template <>
struct nv::Hash<packed_endpoint> {
	uint64_t operator()(const packed_endpoint& key) const {
		return nv::Hash<std::string_view>{}(std::string_view(reinterpret_cast<const char*>(key.data()), key.size()));
	}
};

namespace app {

struct proxy::state {
	struct binding {
		net::udp_socket* Outer = nullptr;
	};
	struct delayed {
		uint64_t DueUs;
		uint64_t Order;
		net::udp_socket* Via;
		net::endpoint To;
		net::message Data;
		proxy_direction Direction;
	};
	// Its own state per direction, kept across datagrams.
	struct path {
		impairment Settings;
		// Gilbert-Elliott: in the bad state every datagram is lost.
		bool IsBad = false;
		// When the bottleneck has sent what it holds.
		uint64_t LinkFreeUs = 0;
	};

	net::message_pool Pool{ size_t(64) << 20, net::MaxDatagramSize };
	net::io_loop Loop;
	net::udp_socket* Front = nullptr;
	nv::map<packed_endpoint, binding, nv::MapKind::Unordered> Bindings;
	nv::map<net::udp_socket*, net::endpoint, nv::MapKind::Unordered> ClientOf;
	// A heap on DueUs, then Order: equal times leave in arrival order.
	std::vector<delayed> Queue;
	std::mt19937_64 Random{ std::random_device{}() };
	uint64_t Order = 0;
	path Paths[2];
	uint32_t SettingsVersion = UINT32_MAX;
	uint32_t Rebinds = 0;

	explicit state(proxy& owner) : Loop(owner, Pool) {}

	static bool IsLater(const delayed& left, const delayed& right) noexcept {
		return left.DueUs != right.DueUs ? left.DueUs > right.DueUs : left.Order > right.Order;
	}
	double Unit() { return std::uniform_real_distribution<double>(0, 1)(Random); }
};

static net::endpoint AnyAddress(net::ip_family family) {
	net::endpoint any;
	any.Family = family;
	return any;
}

proxy::proxy() = default;

proxy::~proxy() {
	Stop();
}

bool proxy::Start(const proxy_config& config, std::string& error) {
	error.clear();
	if (m_Thread.joinable()) {
		error = "the proxy runs already";
		return false;
	}
	if (!config.Listen.IsValid() || !config.Server.IsValid() || config.Server.Port == 0) {
		error = "the proxy needs an address to listen on and the server's";
		return false;
	}
	if (!config.ToServer.IsValid() || !config.ToClient.IsValid()) {
		error = "invalid impairment";
		return false;
	}
	m_Config = config;
	{
		std::scoped_lock lock(m_SettingsLock);
		m_Settings[0] = config.ToServer;
		m_Settings[1] = config.ToClient;
		++m_SettingsVersion;
	}
	for (atomic_counters& counters : m_Counters) {
		counters.Received = counters.Forwarded = counters.BytesForwarded = counters.Lost = counters.Overflowed = counters.Duplicated = counters.InFlight = 0;
	}
	m_ClientCount = 0;
	m_RebindsRequested = 0;

	m_State = std::make_unique<state>(*this);
	if (!m_State->Loop.IsValid()) {
		error = nv::string::Format<"the system refused the proxy's event loop (error %^)">(m_State->Loop.LastError());
		m_State.reset();
		return false;
	}
	m_State->Front = m_State->Loop.OpenUdp(config.Listen);
	if (m_State->Front == nullptr) {
		error = nv::string::Format<"cannot open the proxy's socket on %^ (error %^)">(config.Listen.ToString(), m_State->Loop.LastError());
		m_State.reset();
		return false;
	}
	m_IsStopping = false;
	m_Thread = std::thread([this] { Run(); });
	return true;
}

void proxy::Stop() {
	if (!m_Thread.joinable()) return;
	m_IsStopping = true;
	m_State->Loop.Wake();
	m_Thread.join();
	m_State.reset();
	for (atomic_counters& counters : m_Counters) counters.InFlight = 0;
}

net::endpoint proxy::Address() const noexcept {
	return m_State && m_State->Front ? m_State->Front->Local() : net::endpoint{};
}

void proxy::SetImpairment(proxy_direction direction, const impairment& value) {
	if (!value.IsValid()) return;
	{
		std::scoped_lock lock(m_SettingsLock);
		m_Settings[static_cast<size_t>(direction)] = value;
		++m_SettingsVersion;
	}
	if (m_State) m_State->Loop.Wake();
}

impairment proxy::Impairment(proxy_direction direction) const {
	std::scoped_lock lock(m_SettingsLock);
	return m_Settings[static_cast<size_t>(direction)];
}

path_counters proxy::Counters(proxy_direction direction) const noexcept {
	const atomic_counters& counters = m_Counters[static_cast<size_t>(direction)];
	path_counters result;
	result.Received = counters.Received.load(std::memory_order_relaxed);
	result.Forwarded = counters.Forwarded.load(std::memory_order_relaxed);
	result.BytesForwarded = counters.BytesForwarded.load(std::memory_order_relaxed);
	result.Lost = counters.Lost.load(std::memory_order_relaxed);
	result.Overflowed = counters.Overflowed.load(std::memory_order_relaxed);
	result.Duplicated = counters.Duplicated.load(std::memory_order_relaxed);
	result.InFlight = counters.InFlight.load(std::memory_order_relaxed);
	return result;
}

void proxy::Rebind() noexcept {
	++m_RebindsRequested;
	if (m_State) m_State->Loop.Wake();
}

void proxy::Run() {
	[[maybe_unused]] const timer_resolution resolution;
	state& current = *m_State;
	while (!m_IsStopping) {
		if (m_SettingsVersion.load() != current.SettingsVersion) {
			std::scoped_lock lock(m_SettingsLock);
			current.SettingsVersion = m_SettingsVersion.load();
			current.Paths[0].Settings = m_Settings[0];
			current.Paths[1].Settings = m_Settings[1];
		}
		const uint64_t nowUs = net::NowUs();
		const bool isDueSoon = !current.Queue.empty() && current.Queue.front().DueUs <= nowUs + 1000;
		current.Loop.RunOnce(isDueSoon ? 0 : 1);

		while (current.Rebinds != m_RebindsRequested.load()) {
			++current.Rebinds;
			for (auto [key, entry] : current.Bindings) {
				net::udp_socket* outer = current.Loop.OpenUdp(AnyAddress(m_Config.Server.Family));
				if (outer == nullptr) continue;
				const net::endpoint* client = current.ClientOf.Find(entry.Outer);
				const net::endpoint address = client != nullptr ? *client : net::endpoint{};
				current.ClientOf.Remove(entry.Outer);
				current.ClientOf.AddOrReplace(outer, address);
				entry.Outer = outer;
			}
		}

		const uint64_t afterUs = net::NowUs();
		while (!current.Queue.empty() && current.Queue.front().DueUs <= afterUs) {
			std::pop_heap(current.Queue.begin(), current.Queue.end(), state::IsLater);
			state::delayed& next = current.Queue.back();
			atomic_counters& counters = m_Counters[static_cast<size_t>(next.Direction)];
			if (next.Via->SendTo(next.To, next.Data.Data())) {
				counters.Forwarded.fetch_add(1, std::memory_order_relaxed);
				counters.BytesForwarded.fetch_add(next.Data.Size(), std::memory_order_relaxed);
			}
			counters.InFlight.fetch_sub(1, std::memory_order_relaxed);
			current.Queue.pop_back();
		}
	}
	current.Queue.clear();
}

void proxy::OnDatagram(net::udp_socket& socket, const net::endpoint& from, net::message& datagram) {
	state& current = *m_State;
	net::udp_socket* via = nullptr;
	net::endpoint to;
	proxy_direction direction;
	if (&socket == current.Front) {
		direction = proxy_direction::TO_SERVER;
		const packed_endpoint key = from.Pack();
		state::binding* found = current.Bindings.Find(key);
		if (found == nullptr) {
			if (current.Bindings.Size() >= m_Config.MaxClients) return;
			net::udp_socket* outer = current.Loop.OpenUdp(AnyAddress(m_Config.Server.Family));
			if (outer == nullptr) return;
			found = current.Bindings.Add(key, state::binding{ outer });
			current.ClientOf.AddOrReplace(outer, from);
			m_ClientCount.store(static_cast<uint32_t>(current.Bindings.Size()), std::memory_order_relaxed);
		}
		via = found->Outer;
		to = m_Config.Server;
	}
	else {
		direction = proxy_direction::TO_CLIENT;
		const net::endpoint* client = current.ClientOf.Find(&socket);
		// Sent to an outer address given up by Rebind.
		if (client == nullptr) return;
		via = current.Front;
		to = *client;
	}

	state::path& path = current.Paths[static_cast<size_t>(direction)];
	const impairment& settings = path.Settings;
	atomic_counters& counters = m_Counters[static_cast<size_t>(direction)];
	counters.Received.fetch_add(1, std::memory_order_relaxed);

	const double loss = settings.LossPercent / 100.0;
	bool isLost = false;
	if (loss >= 1) isLost = true;
	else if (loss <= 0) path.IsBad = false;
	else if (settings.BurstLength <= 1) isLost = current.Unit() < loss;
	else {
		// Bad runs last BurstLength on average, and the share of time spent in them is the loss.
		const double toGood = 1.0 / settings.BurstLength;
		const double toBad = (std::min)(1.0, loss / (settings.BurstLength * (1 - loss)));
		path.IsBad = path.IsBad ? current.Unit() >= toGood : current.Unit() < toBad;
		isLost = path.IsBad;
	}
	if (isLost) {
		counters.Lost.fetch_add(1, std::memory_order_relaxed);
		return;
	}

	const uint64_t nowUs = net::NowUs();
	uint64_t departureUs = nowUs;
	if (settings.BandwidthKbps != 0) {
		const uint64_t startUs = (std::max)(nowUs, path.LinkFreeUs);
		if (startUs - nowUs > uint64_t(settings.QueueMs) * 1000) {
			counters.Overflowed.fetch_add(1, std::memory_order_relaxed);
			return;
		}
		path.LinkFreeUs = startUs + uint64_t(datagram.Size()) * 8000 / settings.BandwidthKbps;
		departureUs = path.LinkFreeUs;
	}

	const bool isDuplicated = settings.DuplicatePercent > 0 && current.Unit() * 100 < settings.DuplicatePercent;
	net::message copies[2];
	int copyCount = 1;
	if (isDuplicated) {
		copies[1] = current.Pool.Acquire(datagram.Size());
		if (copies[1]) {
			std::memcpy(copies[1].Data().data(), datagram.Data().data(), datagram.Size());
			counters.Duplicated.fetch_add(1, std::memory_order_relaxed);
			copyCount = 2;
		}
	}
	copies[0] = std::move(datagram);
	for (int copy = 0; copy < copyCount; ++copy) {
		const uint64_t jitterUs = settings.JitterMs != 0 ? current.Random() % (uint64_t(settings.JitterMs) * 1000 + 1) : 0;
		const uint64_t dueUs = departureUs + uint64_t(settings.DelayMs) * 1000 + jitterUs;
		current.Queue.push_back({ dueUs, current.Order++, via, to, std::move(copies[copy]), direction });
		std::push_heap(current.Queue.begin(), current.Queue.end(), state::IsLater);
		counters.InFlight.fetch_add(1, std::memory_order_relaxed);
	}
}

} // namespace app
