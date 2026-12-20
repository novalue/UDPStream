#pragma once

// Everything in one process: a server, the impairment proxy in front of it, and clients joining through the proxy, the
// clients trusting the server's identity as it is known here. Others may join the server too. Each client comes by an
// entrance of the proxy of its own, Proxy's entrance i being Joins[i]'s: its impairment may be its own.
//
// The proxy also goes in front of a server alone, taking its address, or of a client alone, on this machine.

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "app_host.h"
#include "app_join.h"
#include "app_proxy.h"

namespace app {

inline constexpr uint32_t MaxLocalClients = 64;
static_assert(MaxLocalClients <= MaxProxyEntrances);

struct client_impairment {
	impairment ToServer;
	impairment ToClient;
};

struct local_config {
	host_config Host;
	// Shared by the clients without their own: one network, its bottleneck too.
	impairment ToServer;
	impairment ToClient;
	net::transport_type Transport = net::transport_type::UDP;
	// One client takes the name; several are Name-1, Name-2...
	std::string Name = "local";
	traffic_config Traffic;
	// When not empty, client i sends ClientTraffic[i % size] instead of Traffic.
	std::vector<traffic_config> ClientTraffic;
	// When not empty, client i has ClientImpairment[i % size] of its own instead of ToServer and ToClient.
	std::vector<client_impairment> ClientImpairment;
	// The clients report what they measure to the server.
	bool IsReporting = false;
	// 1 to MaxLocalClients, alike but for ClientTraffic and ClientImpairment.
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

// The server behind the impairment proxy: the proxy takes the address config asks for, for the transports the server
// takes, and the server runs on the loopback, on ports the system chooses, seeing the clients' own addresses. The proxy
// must outlive the server.
bool StartBehindProxy(host& server, proxy& front, host_config config, const impairment& toServer, const impairment& toClient,
	const net::crypto::identity_key& identity, std::string& error);
// The server stops, then the proxy once what it holds for the clients has left (the server's goodbyes), a second at most.
void StopBehindProxy(host& server, proxy& front);
// A client through the impairment proxy, run on this machine's loopback; the server keeps its name, for known_hosts. The
// server's address is resolved here, waiting for it.
bool JoinThroughProxy(joiner& join, proxy& front, join_config config, const impairment& toServer, const impairment& toClient,
	std::string& error);
// The client leaves, then the proxy stops once its goodbye has left, a second at most.
void LeaveThroughProxy(joiner& join, proxy& front);

} // namespace app
