#pragma once

// Everything in one process: a server, the impairment proxy in front of it, and clients joining through the proxy (UDP)
// or straight (TCP), the clients trusting the server's identity as it is known here. Others may join the server too.

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "app_host.h"
#include "app_join.h"
#include "app_proxy.h"

namespace app {

inline constexpr uint32_t MaxLocalClients = 64;

struct local_config {
	host_config Host;
	impairment ToServer;
	impairment ToClient;
	net::transport_type Transport = net::transport_type::UDP;
	// One client takes the name; several are Name-1, Name-2...
	std::string Name = "local";
	traffic_config Traffic;
	// 1 to MaxLocalClients, all alike.
	uint32_t Clients = 1;
};

class local_node {
public:
	explicit local_node(nv::log_sink& log) : Host(log), m_Log(log) {}
	~local_node() { Stop(); }

	bool Start(const local_config& config, const net::crypto::identity_key& identity, std::string& error);
	// The clients leave together, then the proxy and the server stop. The clients' status stays readable.
	void Stop();

	host Host;
	proxy Proxy;
	// In the order of their names.
	std::vector<std::unique_ptr<joiner>> Joins;

private:
	nv::log_sink& m_Log;
};

} // namespace app
