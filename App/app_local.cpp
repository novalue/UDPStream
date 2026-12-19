#include "app_local.h"

namespace app {

// The address bound, reached on this machine: a wildcard becomes the loopback.
static net::endpoint Loopback(net::endpoint address) {
	if (address.Address == std::array<uint8_t, 16>{}) {
		if (address.Family == net::ip_family::IPV4) address = net::endpoint::Ipv4(127, 0, 0, 1, address.Port);
		else address.Address[15] = 1;
	}
	return address;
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
	if (!Host.Start(config.Host, identity, error)) return false;

	join_config join;
	join.Transport = config.Transport;
	join.Name = config.Name;
	join.Password = config.Host.Password;
	join.Traffic = config.Traffic;
	join.HasIdentity = true;
	join.Identity = Host.IdentityKey();
	if (isUdp) {
		proxy_config proxyConfig;
		proxyConfig.Server = Loopback(Host.UdpAddress());
		proxyConfig.Listen = proxyConfig.Server;
		proxyConfig.Listen.Port = 0;
		proxyConfig.ToServer = config.ToServer;
		proxyConfig.ToClient = config.ToClient;
		if (!Proxy.Start(proxyConfig, error)) {
			Host.Stop();
			return false;
		}
		join.Address = Proxy.Address();
	}
	else {
		join.Address = Loopback(Host.TcpAddress());
	}
	Joins.clear();
	for (uint32_t index = 1; index <= config.Clients; ++index) {
		if (config.Clients > 1) join.Name = nv::string::Format<"%^-%^">(config.Name, index);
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

} // namespace app
