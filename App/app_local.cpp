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
	if (!Join.Start(join, error)) {
		Stop();
		return false;
	}
	return true;
}

void local_node::Stop() {
	Join.Stop();
	Proxy.Stop();
	Host.Stop();
}

} // namespace app
