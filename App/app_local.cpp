#include "app_local.h"

#include <chrono>
#include <thread>

namespace app {

// The address bound, reached on this machine: a wildcard becomes the loopback.
static net::endpoint Loopback(net::endpoint address) {
	if (address.Address == std::array<uint8_t, 16>{}) {
		if (address.Family == net::ip_family::IPV4) address = net::endpoint::Ipv4(127, 0, 0, 1, address.Port);
		else address.Address[15] = 1;
	}
	return address;
}

static net::endpoint Loopback(net::ip_family family) {
	net::endpoint any;
	any.Family = family;
	return Loopback(any);
}

static auto ClientsOf(const proxy& front) {
	return [&front](net::transport_type transport, const net::endpoint& seen) { return front.ClientOf(transport, seen); };
}

bool local_node::Start(const local_config& config, const net::crypto::identity_key& identity, std::string& error) {
	if (config.Clients < 1 || config.Clients > MaxLocalClients) {
		error = nv::string::Format<"1 to %^ clients">(MaxLocalClients);
		return false;
	}
	const bool isUdp = config.Transport == net::transport_type::UDP;
	if (isUdp ? !config.Host.IsUdp : !config.Host.IsTcp) {
		error = isUdp ? "the server does not take UDP" : "the server does not take TCP";
		return false;
	}
	for (size_t index = 0; index < config.ClientTraffic.size(); ++index) {
		if (!config.ClientTraffic[index].IsValid()) {
			error = nv::string::Format<"invalid traffic %^: size %^ to %^ bytes, rate 1 to %^ messages per second">(index + 1, MinTrafficSize,
				MaxTrafficSize, MaxTrafficRate);
			return false;
		}
	}
	for (size_t index = 0; index < config.ClientImpairment.size(); ++index) {
		if (!config.ClientImpairment[index].ToServer.IsValid() || !config.ClientImpairment[index].ToClient.IsValid()) {
			error = nv::string::Format<"invalid impairment %^">(index + 1);
			return false;
		}
	}
	host_config hostConfig = config.Host;
	hostConfig.ClientAddress = ClientsOf(Proxy);
	if (!Host.Start(hostConfig, identity, error)) return false;

	join_config join;
	join.Transport = config.Transport;
	join.Name = config.Name;
	join.Password = config.Host.Password;
	join.Traffic = config.Traffic;
	join.IsReporting = config.IsReporting;
	join.HasIdentity = true;
	join.Identity = Host.IdentityKey();
	proxy_config proxyConfig;
	if (isUdp) proxyConfig.UdpServer = Loopback(Host.UdpAddress());
	else proxyConfig.TcpServer = Loopback(Host.TcpAddress());
	proxyConfig.Listen = isUdp ? proxyConfig.UdpServer : proxyConfig.TcpServer;
	proxyConfig.Listen.Port = 0;
	proxyConfig.ToServer = config.ToServer;
	proxyConfig.ToClient = config.ToClient;
	proxyConfig.Entrances = config.Clients;
	if (!Proxy.Start(proxyConfig, error)) {
		Host.Stop();
		return false;
	}
	for (uint32_t index = 0; index < config.Clients && !config.ClientImpairment.empty(); ++index) {
		const client_impairment& own = config.ClientImpairment[index % config.ClientImpairment.size()];
		Proxy.SetImpairment(index, own.ToServer, own.ToClient);
	}
	Joins.clear();
	for (uint32_t index = 1; index <= config.Clients; ++index) {
		if (config.Clients > 1) join.Name = nv::string::Format<"%^-%^">(config.Name, index);
		if (!config.ClientTraffic.empty()) join.Traffic = config.ClientTraffic[(index - 1) % config.ClientTraffic.size()];
		join.Address = Proxy.Address(index - 1);
		Joins.push_back(std::make_unique<joiner>(m_Log));
		if (!Joins.back()->Start(join, error)) {
			Stop();
			return false;
		}
	}
	return true;
}

void local_node::Stop() {
	for (const std::unique_ptr<joiner>& join : Joins) join->RequestStop();
	for (const std::unique_ptr<joiner>& join : Joins) join->Stop();
	Proxy.Stop();
	Host.Stop();
}

bool StartBehindProxy(host& server, proxy& front, host_config config, const impairment& toServer, const impairment& toClient,
	const net::crypto::identity_key& identity, std::string& error) {
	int resolveError = 0;
	const net::endpoint address = net::Resolve(config.BindHost, config.Port, net::ip_family::NONE, resolveError);
	if (!address.IsValid()) {
		error = nv::string::Format<"cannot resolve %^ (error %^)">(config.BindHost, resolveError);
		return false;
	}
	config.BindHost = address.Family == net::ip_family::IPV6 ? "::1" : "127.0.0.1";
	config.Port = 0;
	config.ClientAddress = ClientsOf(front);
	if (!server.Start(config, identity, error)) return false;

	proxy_config relay;
	relay.Listen = address;
	if (config.IsUdp) relay.UdpServer = server.UdpAddress();
	if (config.IsTcp) relay.TcpServer = server.TcpAddress();
	relay.ToServer = toServer;
	relay.ToClient = toClient;
	relay.MaxClients = config.MaxClients;
	if (!front.Start(relay, error)) {
		server.Stop();
		return false;
	}
	return true;
}

// What the proxy holds in that direction leaves, a second at most, then it stops. What was just sent may not have reached
// it yet: nothing held and nothing more received over a poll.
static void DrainAndStop(proxy& front, proxy_direction direction) {
	const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
	uint64_t received = UINT64_MAX;
	while (front.IsRunning() && std::chrono::steady_clock::now() < deadline) {
		const path_counters counters = front.Counters(direction);
		if (counters.InFlight == 0 && counters.Received == received) break;
		received = counters.Received;
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
	}
	front.Stop();
}

void StopBehindProxy(host& server, proxy& front) {
	server.Stop();
	DrainAndStop(front, proxy_direction::TO_CLIENT);
}

bool JoinThroughProxy(joiner& join, proxy& front, join_config config, const impairment& toServer, const impairment& toClient,
	std::string& error) {
	if (config.Host.empty()) {
		error = "no server given";
		return false;
	}
	int resolveError = 0;
	const net::endpoint server = net::Resolve(config.Host, config.Port, net::ip_family::NONE, resolveError);
	if (!server.IsValid()) {
		error = nv::string::Format<"cannot resolve %^ (error %^)">(config.Host, resolveError);
		return false;
	}
	proxy_config relay;
	(config.Transport == net::transport_type::UDP ? relay.UdpServer : relay.TcpServer) = server;
	relay.Listen = Loopback(server.Family);
	relay.ToServer = toServer;
	relay.ToClient = toClient;
	if (!front.Start(relay, error)) return false;
	config.Address = front.Address();
	if (!join.Start(config, error)) {
		front.Stop();
		return false;
	}
	return true;
}

void LeaveThroughProxy(joiner& join, proxy& front) {
	join.Stop();
	DrainAndStop(front, proxy_direction::TO_SERVER);
}

} // namespace app
