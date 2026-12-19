#pragma once

// Everything in one process: a server, the impairment proxy in front of it, and a client joining through the proxy (UDP)
// or straight (TCP), the client trusting the server's identity as it is known here. Others may join the server too.

#include <string>

#include "app_host.h"
#include "app_join.h"
#include "app_proxy.h"

namespace app {

struct local_config {
	host_config Host;
	impairment ToServer;
	impairment ToClient;
	net::transport_type Transport = net::transport_type::UDP;
	std::string Name = "local";
	traffic_config Traffic;
};

class local_node {
public:
	explicit local_node(nv::log_sink& log) : Host(log), Join(log) {}
	~local_node() { Stop(); }

	bool Start(const local_config& config, const net::crypto::identity_key& identity, std::string& error);
	void Stop();

	host Host;
	proxy Proxy;
	joiner Join;
};

} // namespace app
