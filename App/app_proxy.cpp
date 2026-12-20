#include "app_proxy.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <random>
#include <string_view>
#include <vector>

#include "app_timer.h"
#include "Tools/type_string.h"

// A client's address, then the entrance it came by.
using binding_key = std::array<uint8_t, net::endpoint::PackedSize + 1>;

template <>
struct nv::Hash<binding_key> {
	uint64_t operator()(const binding_key& key) const {
		return nv::Hash<std::string_view>{}(std::string_view(reinterpret_cast<const char*>(key.data()), key.size()));
	}
};

namespace app {

// A packet lost again after this many resends resets its connection, as TCP gives up.
static constexpr uint32_t MaxResends = 8;
// The kernel's receive buffer of the relayed connections: while a stream is paused, the system holds no more than this
// ahead of the bottleneck's queue, which would otherwise outgrow QueueMs.
static constexpr uint32_t RelayReceiveBufferSize = 32 << 10;

static net::io_config RelayIoConfig() noexcept {
	net::io_config config;
	config.TcpReceiveBufferSize = RelayReceiveBufferSize;
	// The path emulated: the system's buffering, as a router behind it would see.
	config.TcpUnsentLimit = 0;
	return config;
}

struct proxy::stream {
	std::shared_ptr<net::tcp_connection> Client;
	std::shared_ptr<net::tcp_connection> Server;
	// Per direction: when its last packet leaves, so the next ones keep the order.
	uint64_t LastDueUs[2] = {};
	uint32_t Waiting[2] = {};
	// The side sending in that direction is gone: the other one closes once the packets waiting have left.
	bool IsSourceGone[2] = {};
	// The side sending in that direction is not read, the bottleneck being full.
	bool IsPaused[2] = {};
	size_t Index = 0;
	uint32_t Entrance = 0;
	// Of the connection to the server, as the server sees it.
	uint16_t OuterPort = 0;

	net::tcp_connection& Source(proxy_direction direction) const noexcept { return direction == proxy_direction::TO_SERVER ? *Client : *Server; }
	net::tcp_connection& Target(proxy_direction direction) const noexcept { return direction == proxy_direction::TO_SERVER ? *Server : *Client; }
};

struct proxy::state {
	struct binding {
		net::udp_socket* Outer = nullptr;
		// When the client last sent: silent for UdpIdleMs, it is forgotten.
		uint64_t LastReceiveUs = 0;
	};
	// An outer socket: its client, and the datagrams queued to leave by it, which keep it open once retired (its binding
	// forgotten or rebound).
	struct outer_socket {
		net::endpoint Client;
		uint32_t Entrance = 0;
		uint32_t Waiting = 0;
		bool IsRetired = false;
	};
	struct delayed {
		uint64_t DueUs;
		uint64_t Order;
		net::udp_socket* Via;
		net::endpoint To;
		net::message Data;
		proxy_direction Direction;
		uint32_t Entrance;
		std::shared_ptr<stream> Relayed;
	};
	// Its own state per direction, kept across packets.
	struct path {
		impairment Settings;
		// Gilbert-Elliott: in the bad state every packet is lost.
		bool IsBad = false;
		// When the bottleneck has sent what it holds.
		uint64_t LinkFreeUs = 0;
	};
	struct entrance {
		net::udp_socket* Front = nullptr;
		net::tcp_listener* Listener = nullptr;
		// Its own paths, or the shared ones.
		bool IsOwn = false;
		path Paths[2];
	};

	net::message_pool Pool{ size_t(64) << 20, net::MaxDatagramSize };
	net::io_loop Loop;
	std::vector<entrance> Entrances;
	nv::map<net::udp_socket*, uint32_t, nv::MapKind::Unordered> Fronts;
	nv::map<binding_key, binding, nv::MapKind::Unordered> Bindings;
	nv::map<net::udp_socket*, outer_socket, nv::MapKind::Unordered> Outers;
	std::vector<std::shared_ptr<stream>> Streams;
	// A heap on DueUs, then Order: equal times leave in arrival order.
	std::vector<delayed> Queue;
	std::mt19937_64 Random{ std::random_device{}() };
	uint64_t Order = 0;
	// The shared ones.
	path Paths[2];
	uint32_t SettingsVersion = UINT32_MAX;
	uint32_t Rebinds = 0;
	uint64_t NextExpiryUs = 0;

	explicit state(proxy& owner) : Loop(owner, Pool, RelayIoConfig()) {}

	path& PathOf(uint32_t at, size_t index) noexcept { return Entrances[at].IsOwn ? Entrances[at].Paths[index] : Paths[index]; }
	const path& PathOf(uint32_t at, size_t index) const noexcept {
		return Entrances[at].IsOwn ? Entrances[at].Paths[index] : Paths[index];
	}

	static bool IsLater(const delayed& left, const delayed& right) noexcept {
		return left.DueUs != right.DueUs ? left.DueUs > right.DueUs : left.Order > right.Order;
	}
	double Unit() { return std::uniform_real_distribution<double>(0, 1)(Random); }

	bool IsLost(path& path) {
		const impairment& settings = path.Settings;
		const double loss = settings.LossPercent / 100.0;
		if (loss >= 1) return true;
		if (loss <= 0) {
			path.IsBad = false;
			return false;
		}
		if (settings.BurstLength <= 1) return Unit() < loss;
		// Bad runs last BurstLength on average, and the share of time spent in them is the loss.
		const double toGood = 1.0 / settings.BurstLength;
		const double toBad = (std::min)(1.0, loss / (settings.BurstLength * (1 - loss)));
		path.IsBad = path.IsBad ? Unit() >= toGood : Unit() < toBad;
		return path.IsBad;
	}

	// RFC 6298's: the smoothed round trip (the delays and the mean jitter both ways) plus four mean deviations (about the
	// jitter both ways), at least Linux's 200 ms.
	uint64_t RetransmitTimeoutUs(uint32_t at) const noexcept {
		const impairment& up = PathOf(at, 0).Settings;
		const impairment& down = PathOf(at, 1).Settings;
		const uint64_t timeoutUs = (uint64_t(up.DelayMs) + down.DelayMs) * 1000 + (uint64_t(up.JitterMs) + down.JitterMs) * 1500;
		return (std::max)(timeoutUs, uint64_t(200'000));
	}

	// The bottleneck holds less than QueueMs: a sender paused may go on.
	bool IsBottleneckClear(proxy_direction direction, uint32_t at, uint64_t nowUs) const noexcept {
		const path& through = PathOf(at, static_cast<size_t>(direction));
		return through.Settings.BandwidthKbps == 0 || through.LinkFreeUs <= nowUs + uint64_t(through.Settings.QueueMs) * 1000;
	}

	void UpdateClientCount(std::atomic<uint32_t>& count) const noexcept {
		count.store(static_cast<uint32_t>(Bindings.Size() + Streams.size()), std::memory_order_relaxed);
	}
};

static net::endpoint AnyAddress(net::ip_family family) {
	net::endpoint any;
	any.Family = family;
	return any;
}

static uint32_t OriginKey(net::transport_type transport, uint16_t port) noexcept {
	return (uint32_t(transport) << 16) | port;
}

static binding_key BindingKey(const net::endpoint& client, uint32_t entrance) noexcept {
	binding_key key{};
	const auto packed = client.Pack();
	std::copy(packed.begin(), packed.end(), key.begin());
	key.back() = static_cast<uint8_t>(entrance);
	return key;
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
	if (!config.Listen.IsValid() || (!config.UdpServer.IsValid() && !config.TcpServer.IsValid())
		|| (config.UdpServer.IsValid() && config.UdpServer.Port == 0) || (config.TcpServer.IsValid() && config.TcpServer.Port == 0)) {
		error = "the proxy needs an address to listen on and the server's";
		return false;
	}
	if (!config.ToServer.IsValid() || !config.ToClient.IsValid()) {
		error = "invalid impairment";
		return false;
	}
	if (config.UdpIdleMs == 0) {
		error = "the proxy needs a time after which a silent UDP client is forgotten";
		return false;
	}
	if (config.Entrances < 1 || config.Entrances > MaxProxyEntrances) {
		error = nv::string::Format<"the proxy takes 1 to %^ entrances">(MaxProxyEntrances);
		return false;
	}
	m_Config = config;
	{
		std::scoped_lock lock(m_SettingsLock);
		m_Settings[0] = config.ToServer;
		m_Settings[1] = config.ToClient;
		for (own_impairment& own : m_Own) own.IsOwn = false;
		++m_SettingsVersion;
	}
	for (atomic_counters (&entrance)[2] : m_Counters) {
		for (atomic_counters& counters : entrance) {
			counters.Received = counters.Forwarded = counters.BytesForwarded = counters.Lost = counters.Overflowed = counters.Duplicated =
				counters.InFlight = 0;
		}
	}
	m_ClientCount = 0;
	m_RebindsRequested = 0;
	{
		std::scoped_lock lock(m_OriginsLock);
		m_Origins.Clear();
	}

	if (!Open(config, error)) return false;
	m_IsStopping = false;
	m_Thread = std::thread([this] { Run(); });
	return true;
}

bool proxy::Open(const proxy_config& config, std::string& error) {
	m_State = std::make_unique<state>(*this);
	if (!m_State->Loop.IsValid()) {
		error = nv::string::Format<"the system refused the proxy's event loop (error %^)">(m_State->Loop.LastError());
		m_State.reset();
		return false;
	}
	for (uint32_t index = 0; index < config.Entrances; ++index) {
		net::endpoint listen = config.Listen;
		if (index != 0) listen.Port = 0;
		if (!OpenEntrance(config, listen, error)) {
			m_State.reset();
			return false;
		}
	}
	return true;
}

// UDP and TCP share a port: the one the system gives UDP may be taken for TCP, then another is tried.
bool proxy::OpenEntrance(const proxy_config& config, net::endpoint listen, std::string& error) {
	state& current = *m_State;
	const bool isPortChosen = config.UdpServer.IsValid() && config.TcpServer.IsValid() && listen.Port == 0;
	const uint16_t port = listen.Port;
	for (uint32_t attempt = 0;; ++attempt) {
		state::entrance opened;
		listen.Port = port;
		if (config.UdpServer.IsValid()) {
			opened.Front = current.Loop.OpenUdp(listen);
			if (opened.Front == nullptr) {
				error = nv::string::Format<"cannot open the proxy's socket on %^ (error %^)">(listen.ToString(), current.Loop.LastError());
				return false;
			}
			listen.Port = opened.Front->Local().Port;
		}
		if (config.TcpServer.IsValid()) {
			opened.Listener = current.Loop.Listen(listen);
			if (opened.Listener == nullptr) {
				error = nv::string::Format<"cannot listen for TCP on %^ (error %^)">(listen.ToString(), current.Loop.LastError());
				if (opened.Front != nullptr) current.Loop.CloseUdp(opened.Front);
				if (isPortChosen && attempt < 8) continue;
				return false;
			}
		}
		if (opened.Front != nullptr) current.Fronts.Add(opened.Front, static_cast<uint32_t>(current.Entrances.size()));
		current.Entrances.push_back(opened);
		error.clear();
		return true;
	}
}

void proxy::Stop() {
	if (!m_Thread.joinable()) return;
	m_IsStopping = true;
	m_State->Loop.Wake();
	m_Thread.join();
	m_State.reset();
	for (atomic_counters (&entrance)[2] : m_Counters) {
		for (atomic_counters& counters : entrance) counters.InFlight = 0;
	}
}

net::endpoint proxy::Address(uint32_t entrance) const noexcept {
	if (!m_State || entrance >= m_State->Entrances.size()) return {};
	const state::entrance& at = m_State->Entrances[entrance];
	if (at.Front != nullptr) return at.Front->Local();
	return at.Listener != nullptr ? at.Listener->Local() : net::endpoint{};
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

void proxy::SetImpairment(uint32_t entrance, const impairment& toServer, const impairment& toClient) {
	if (entrance >= MaxProxyEntrances || !toServer.IsValid() || !toClient.IsValid()) return;
	{
		std::scoped_lock lock(m_SettingsLock);
		own_impairment& own = m_Own[entrance];
		own.IsOwn = true;
		own.Settings[0] = toServer;
		own.Settings[1] = toClient;
		++m_SettingsVersion;
	}
	if (m_State) m_State->Loop.Wake();
}

void proxy::ShareImpairment(uint32_t entrance) {
	if (entrance >= MaxProxyEntrances) return;
	{
		std::scoped_lock lock(m_SettingsLock);
		m_Own[entrance].IsOwn = false;
		++m_SettingsVersion;
	}
	if (m_State) m_State->Loop.Wake();
}

bool proxy::HasOwnImpairment(uint32_t entrance) const {
	if (entrance >= MaxProxyEntrances) return false;
	std::scoped_lock lock(m_SettingsLock);
	return m_Own[entrance].IsOwn;
}

impairment proxy::Impairment(proxy_direction direction, uint32_t entrance) const {
	const size_t index = static_cast<size_t>(direction);
	std::scoped_lock lock(m_SettingsLock);
	return entrance < MaxProxyEntrances && m_Own[entrance].IsOwn ? m_Own[entrance].Settings[index] : m_Settings[index];
}

path_counters proxy::Counters(proxy_direction direction) const noexcept {
	path_counters result;
	for (uint32_t entrance = 0; entrance < m_Config.Entrances; ++entrance) {
		const path_counters one = Counters(direction, entrance);
		result.Received += one.Received;
		result.Forwarded += one.Forwarded;
		result.BytesForwarded += one.BytesForwarded;
		result.Lost += one.Lost;
		result.Overflowed += one.Overflowed;
		result.Duplicated += one.Duplicated;
		result.InFlight += one.InFlight;
	}
	return result;
}

path_counters proxy::Counters(proxy_direction direction, uint32_t entrance) const noexcept {
	if (entrance >= MaxProxyEntrances) return {};
	const atomic_counters& counters = m_Counters[entrance][static_cast<size_t>(direction)];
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

net::endpoint proxy::ClientOf(net::transport_type transport, const net::endpoint& seen) const {
	std::scoped_lock lock(m_OriginsLock);
	const net::endpoint* found = m_Origins.Find(OriginKey(transport, seen.Port));
	return found != nullptr ? *found : net::endpoint{};
}

void proxy::SetOrigin(net::transport_type transport, uint16_t outerPort, const net::endpoint& client) {
	if (outerPort == 0) return;
	std::scoped_lock lock(m_OriginsLock);
	m_Origins.AddOrReplace(OriginKey(transport, outerPort), client);
}

void proxy::ClearOrigin(net::transport_type transport, uint16_t outerPort) {
	std::scoped_lock lock(m_OriginsLock);
	m_Origins.Remove(OriginKey(transport, outerPort));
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
			for (size_t at = 0; at < current.Entrances.size(); ++at) {
				state::entrance& entrance = current.Entrances[at];
				entrance.IsOwn = m_Own[at].IsOwn;
				entrance.Paths[0].Settings = m_Own[at].Settings[0];
				entrance.Paths[1].Settings = m_Own[at].Settings[1];
			}
		}
		const uint64_t nowUs = net::NowUs();
		const bool isDueSoon = !current.Queue.empty() && current.Queue.front().DueUs <= nowUs + 1000;
		current.Loop.RunOnce(isDueSoon ? 0 : 1);

		while (current.Rebinds != m_RebindsRequested.load()) {
			++current.Rebinds;
			for (auto [key, entry] : current.Bindings) {
				net::udp_socket* outer = current.Loop.OpenUdp(AnyAddress(m_Config.UdpServer.Family));
				if (outer == nullptr) continue;
				const state::outer_socket old = *current.Outers.Find(entry.Outer);
				RetireOuter(entry.Outer);
				current.Outers.Add(outer, state::outer_socket{ old.Client, old.Entrance });
				SetOrigin(net::transport_type::UDP, outer->Local().Port, old.Client);
				entry.Outer = outer;
			}
			// A move breaks TCP's connections: reset both ends, as the client's network would.
			for (const std::shared_ptr<stream>& relayed : current.Streams) {
				relayed->Client->Close(false);
				relayed->Server->Close(false);
			}
		}

		const uint64_t afterUs = net::NowUs();
		if (afterUs >= current.NextExpiryUs) {
			ExpireBindings(afterUs);
			current.NextExpiryUs = afterUs + 100'000;
		}
		while (!current.Queue.empty() && current.Queue.front().DueUs <= afterUs) {
			std::pop_heap(current.Queue.begin(), current.Queue.end(), state::IsLater);
			state::delayed& next = current.Queue.back();
			atomic_counters& counters = m_Counters[next.Entrance][static_cast<size_t>(next.Direction)];
			bool isSent;
			if (next.Relayed) {
				stream& relayed = *next.Relayed;
				const size_t index = static_cast<size_t>(next.Direction);
				net::tcp_connection& target = relayed.Target(next.Direction);
				isSent = target.Send(next.Data.Data());
				if (--relayed.Waiting[index] == 0 && relayed.IsSourceGone[index]) target.Close(true);
			}
			else {
				isSent = next.Via->SendTo(next.To, next.Data.Data());
				if (next.Direction == proxy_direction::TO_SERVER) ReleaseOuter(next.Via);
			}
			if (isSent) {
				counters.Forwarded.fetch_add(1, std::memory_order_relaxed);
				counters.BytesForwarded.fetch_add(next.Data.Size(), std::memory_order_relaxed);
			}
			counters.InFlight.fetch_sub(1, std::memory_order_relaxed);
			current.Queue.pop_back();
		}
		ResumeStreams(afterUs);
	}
	current.Queue.clear();
}

void proxy::ResumeStreams(uint64_t nowUs) {
	state& current = *m_State;
	for (const std::shared_ptr<stream>& relayed : current.Streams) {
		for (size_t index = 0; index < 2; ++index) {
			const auto direction = static_cast<proxy_direction>(index);
			if (!relayed->IsPaused[index] || !current.IsBottleneckClear(direction, relayed->Entrance, nowUs)) continue;
			relayed->IsPaused[index] = false;
			relayed->Source(direction).PauseReceive(false);
		}
	}
}

void proxy::ExpireBindings(uint64_t nowUs) {
	state& current = *m_State;
	const uint64_t idleUs = uint64_t(m_Config.UdpIdleMs) * 1000;
	std::vector<binding_key> expired;
	for (auto [key, entry] : current.Bindings) {
		if (entry.LastReceiveUs + idleUs <= nowUs) expired.push_back(key);
	}
	if (expired.empty()) return;
	for (const binding_key& key : expired) {
		RetireOuter(current.Bindings.Find(key)->Outer);
		current.Bindings.Remove(key);
	}
	current.UpdateClientCount(m_ClientCount);
}

void proxy::RetireOuter(net::udp_socket* outer) {
	state& current = *m_State;
	ClearOrigin(net::transport_type::UDP, outer->Local().Port);
	state::outer_socket* found = current.Outers.Find(outer);
	if (found->Waiting != 0) {
		found->IsRetired = true;
		return;
	}
	current.Outers.Remove(outer);
	current.Loop.CloseUdp(outer);
}

void proxy::ReleaseOuter(net::udp_socket* outer) {
	state& current = *m_State;
	state::outer_socket* found = current.Outers.Find(outer);
	if (--found->Waiting != 0 || !found->IsRetired) return;
	current.Outers.Remove(outer);
	current.Loop.CloseUdp(outer);
}

void proxy::OnDatagram(net::udp_socket& socket, const net::endpoint& from, net::message& datagram) {
	state& current = *m_State;
	net::udp_socket* via = nullptr;
	net::endpoint to;
	proxy_direction direction;
	uint32_t entrance = 0;
	if (const uint32_t* front = current.Fronts.Find(&socket)) {
		direction = proxy_direction::TO_SERVER;
		entrance = *front;
		const binding_key key = BindingKey(from, entrance);
		state::binding* found = current.Bindings.Find(key);
		if (found == nullptr) {
			if (current.Bindings.Size() + current.Streams.size() >= m_Config.MaxClients) return;
			net::udp_socket* outer = current.Loop.OpenUdp(AnyAddress(m_Config.UdpServer.Family));
			if (outer == nullptr) return;
			found = current.Bindings.Add(key, state::binding{ outer });
			current.Outers.Add(outer, state::outer_socket{ from, entrance });
			SetOrigin(net::transport_type::UDP, outer->Local().Port, from);
			current.UpdateClientCount(m_ClientCount);
		}
		found->LastReceiveUs = net::NowUs();
		via = found->Outer;
		to = m_Config.UdpServer;
	}
	else {
		direction = proxy_direction::TO_CLIENT;
		const state::outer_socket* outer = current.Outers.Find(&socket);
		// Sent to an outer address given up: rebound, or its client silent too long.
		if (outer == nullptr || outer->IsRetired) return;
		entrance = outer->Entrance;
		via = current.Entrances[entrance].Front;
		to = outer->Client;
	}
	Forward(direction, entrance, datagram, via, to, nullptr);
}

void proxy::OnConnected(const std::shared_ptr<net::tcp_connection>& connection, net::tcp_listener* listener) {
	// The proxy's own connections to the server are made with their stream.
	if (listener == nullptr) return;
	state& current = *m_State;
	std::shared_ptr<net::tcp_connection> server;
	if (current.Bindings.Size() + current.Streams.size() < m_Config.MaxClients) server = current.Loop.Connect(m_Config.TcpServer);
	if (!server) {
		connection->Close(false);
		return;
	}
	auto relayed = std::make_shared<stream>();
	relayed->Client = connection;
	relayed->Server = std::move(server);
	relayed->Index = current.Streams.size();
	for (size_t at = 0; at < current.Entrances.size(); ++at) {
		if (current.Entrances[at].Listener == listener) relayed->Entrance = static_cast<uint32_t>(at);
	}
	relayed->OuterPort = relayed->Server->Local().Port;
	SetOrigin(net::transport_type::TCP, relayed->OuterPort, connection->Remote());
	connection->Tag = relayed->Server->Tag = reinterpret_cast<uintptr_t>(relayed.get());
	current.Streams.push_back(std::move(relayed));
	current.UpdateClientCount(m_ClientCount);
}

void proxy::OnPacket(net::tcp_connection& connection, net::message& packet) {
	const auto* relayed = reinterpret_cast<const stream*>(connection.Tag);
	if (relayed == nullptr) return;
	const proxy_direction direction = &connection == relayed->Client.get() ? proxy_direction::TO_SERVER : proxy_direction::TO_CLIENT;
	Forward(direction, relayed->Entrance, packet, nullptr, {}, m_State->Streams[relayed->Index]);
}

void proxy::OnDisconnected(net::tcp_connection& connection, net::disconnect_reason) {
	auto* relayed = reinterpret_cast<stream*>(connection.Tag);
	if (relayed == nullptr) return;
	connection.Tag = 0;
	const proxy_direction direction = &connection == relayed->Client.get() ? proxy_direction::TO_SERVER : proxy_direction::TO_CLIENT;
	const size_t index = static_cast<size_t>(direction);
	relayed->IsSourceGone[index] = true;
	if (relayed->Waiting[index] == 0) relayed->Target(direction).Close(true);
	if (!relayed->IsSourceGone[0] || !relayed->IsSourceGone[1]) return;

	// Both sides gone; the packets still waiting keep the stream until they leave, to nobody.
	state& current = *m_State;
	const size_t at = relayed->Index;
	ClearOrigin(net::transport_type::TCP, relayed->OuterPort);
	const std::shared_ptr<stream> kept = std::move(current.Streams[at]);
	if (at != current.Streams.size() - 1) {
		current.Streams[at] = std::move(current.Streams.back());
		current.Streams[at]->Index = at;
	}
	current.Streams.pop_back();
	current.UpdateClientCount(m_ClientCount);
}

void proxy::Forward(proxy_direction direction, uint32_t entrance, net::message& packet, net::udp_socket* via, const net::endpoint& to,
	const std::shared_ptr<stream>& relayed) {
	state& current = *m_State;
	const size_t index = static_cast<size_t>(direction);
	state::path& path = current.PathOf(entrance, index);
	const impairment& settings = path.Settings;
	atomic_counters& counters = m_Counters[entrance][index];
	counters.Received.fetch_add(1, std::memory_order_relaxed);

	// TCP resends a lost packet one retransmission timeout later, the timeout doubling at each new loss of it.
	uint64_t resendUs = 0;
	uint64_t timeoutUs = current.RetransmitTimeoutUs(entrance);
	for (uint32_t resends = 0; current.IsLost(path); ++resends) {
		counters.Lost.fetch_add(1, std::memory_order_relaxed);
		if (!relayed) return;
		if (resends == MaxResends) {
			relayed->Client->Close(false);
			relayed->Server->Close(false);
			return;
		}
		resendUs += timeoutUs;
		timeoutUs *= 2;
	}

	const uint64_t nowUs = net::NowUs();
	uint64_t departureUs = nowUs;
	if (settings.BandwidthKbps != 0) {
		const uint64_t startUs = (std::max)(nowUs, path.LinkFreeUs);
		const uint64_t queueUs = uint64_t(settings.QueueMs) * 1000;
		if (!relayed && startUs - nowUs > queueUs) {
			counters.Overflowed.fetch_add(1, std::memory_order_relaxed);
			return;
		}
		path.LinkFreeUs = startUs + uint64_t(packet.Size()) * 8000 / settings.BandwidthKbps;
		departureUs = path.LinkFreeUs;
		// TCP's sender waits instead, as its flow control makes it.
		if (relayed && !relayed->IsPaused[index] && path.LinkFreeUs - nowUs > queueUs) {
			relayed->IsPaused[index] = true;
			relayed->Source(direction).PauseReceive(true);
		}
	}
	departureUs += resendUs;

	const bool isDuplicated = !relayed && settings.DuplicatePercent > 0 && current.Unit() * 100 < settings.DuplicatePercent;
	net::message copies[2];
	int copyCount = 1;
	if (isDuplicated) {
		copies[1] = current.Pool.Acquire(packet.Size());
		if (copies[1]) {
			std::memcpy(copies[1].Data().data(), packet.Data().data(), packet.Size());
			counters.Duplicated.fetch_add(1, std::memory_order_relaxed);
			copyCount = 2;
		}
	}
	copies[0] = std::move(packet);
	for (int copy = 0; copy < copyCount; ++copy) {
		const uint64_t jitterUs = settings.JitterMs != 0 ? current.Random() % (uint64_t(settings.JitterMs) * 1000 + 1) : 0;
		uint64_t dueUs = departureUs + uint64_t(settings.DelayMs) * 1000 + jitterUs;
		if (relayed) {
			dueUs = (std::max)(dueUs, relayed->LastDueUs[index]);
			relayed->LastDueUs[index] = dueUs;
			++relayed->Waiting[index];
		}
		else if (direction == proxy_direction::TO_SERVER) {
			++current.Outers.Find(via)->Waiting;
		}
		current.Queue.push_back({ dueUs, current.Order++, via, to, std::move(copies[copy]), direction, entrance, relayed });
		std::push_heap(current.Queue.begin(), current.Queue.end(), state::IsLater);
		counters.InFlight.fetch_add(1, std::memory_order_relaxed);
	}
}

} // namespace app
