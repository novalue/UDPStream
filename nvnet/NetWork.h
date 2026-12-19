#pragma once
#pragma comment(lib, "ws2_32.lib")
#include <Windows.h>
#include <WinSock2.h>
#include <WS2tcpip.h>

#include <cstdint>
#include <memory>
#include <span>
#include <string>

#include "Tools/type_string.h"
#include "Tools/type_log.h"

#include "network_client.h"
#include "network_server.h"

#define MAXWAIT 256
#define MAXSLOT 10240

enum class IPModelEnum : uint8_t {
	TCPUDP = 0,
	TCP = 1,
	UDP = 2,
};

enum class IPVersionEnum : uint8_t {
	IPv4v6 = 0,
	IPv4 = 1,
	IPv6 = 2
};

enum class WMClientEnum : DWORD {
	TCPv4 = 2001,
	UDPv4 = 2002,
	TCPv6 = 2003,
	UDPv6 = 2004,

};

struct socket_info {
	// Window handler where message is supposed to arrive
	HWND HWindow_TCPv4;
	HWND HWindow_UDPv4;

	HWND HWindow_TCPv6;
	HWND HWindow_UDPv6;

	// Message code to be identified in HWND
	uint32_t WMSocket_TCPv4 = 0;
	uint32_t WMSocket_UDPv4 = 0;

	uint32_t WMSocket_TCPv6 = 0;
	uint32_t WMSocket_UDPv6 = 0;

	socket_info(HWND _HWS, uint32_t _WMS_TCPv4, uint32_t _WMS_UDPv4, uint32_t _WMS_TCPv6, uint32_t _WMS_UDPv6) {
		HWindow_TCPv4 = _HWS;
		HWindow_UDPv4 = _HWS;
		HWindow_TCPv6 = _HWS;
		HWindow_UDPv6 = _HWS;

		WMSocket_TCPv4 = _WMS_TCPv4;
		WMSocket_UDPv4 = _WMS_UDPv4;
		WMSocket_TCPv6 = _WMS_TCPv6;
		WMSocket_UDPv6 = _WMS_UDPv6;
	}
};

// The front of net::server and net::client for the application: each is set up from a transport, an IP version and a
// port, and what happens to it is written to the log sink. Server() and Client() give their whole API: Accept, Send,
// Poll... A Network may run a server and a client at once.
//
//   Network network;
//   network.SetLogSink(&logFile);
//   network.CreateServer(serverHandler, identity, IPModelEnum::TCPUDP, IPVersionEnum::IPv4v6, 19030);
//   network.JoinServer(clientHandler, serverKey, IPModelEnum::UDP, IPVersionEnum::IPv4v6, "::1", 19030, credentials);
//   while (running) network.Client()->Poll();
class Network {
	struct server_relay;
	struct client_relay;

	nv::logger m_Log;
	// Each relay outlives what calls it.
	std::unique_ptr<server_relay> m_ServerRelay;
	std::unique_ptr<net::server> m_Server;
	std::unique_ptr<client_relay> m_ClientRelay;
	std::unique_ptr<net::client> m_Client;

public:
	Network();
	// Leaves the server joined and stops the server created.
	~Network();

	Network(const Network&) = delete;
	Network& operator=(const Network&) = delete;

	// iLogSink receives the network messages and must outlive the network or be replaced first.
	// Without a sink nothing is written; only the status is kept (Log()).
	void SetLogSink(nv::log_sink* iLogSink) { m_Log.SetSink(iLogSink); }
	nv::logger const& Log() const { return m_Log; }

	// Listens on every local address of iVersion at iPort, over TCP, UDP or both; port 0 lets the system choose (see
	// Server()->UdpAddress()). IPv6 and IPv4v6 both listen on "::", which takes IPv4 clients too. iConfig gives the other
	// settings; its addresses are replaced. iHandler must outlive the server; the identity is copied. False when a server
	// runs already or could not start (logged).
	bool CreateServer(net::server_handler& iHandler, net::crypto::identity_key const& iIdentity, IPModelEnum const iProtocol,
		IPVersionEnum const iVersion, uint16_t const iPort, net::server_config const& iConfig = {});
	// Tells every client, makes the last handler calls, and destroys the server. Not from a handler call.
	void StopServer();

	// Looks iHost up within iVersion (a name or an address; blocks while the system asks DNS) and starts the handshake over
	// iProtocol, TCP or UDP. iServerIdentity: the server's IdentityKey(), which must sign its answer. The outcome comes
	// through Client()->Poll. iConfig gives the other settings; its server address, identity and transport are replaced.
	// iHandler must outlive the client. False when a client exists already (even disconnected: LeaveServer first), for
	// TCPUDP, or when the lookup or Connect failed (logged).
	bool JoinServer(net::client_handler& iHandler, net::crypto::public_key const& iServerIdentity, IPModelEnum const iProtocol,
		IPVersionEnum const iVersion, std::string const& iHost, uint16_t const iPort, std::span<const uint8_t> iCredentials,
		net::client_config const& iConfig = {});
	// Tells the server the client leaves, without calling the handler, and destroys the client. Not from a handler call.
	void LeaveServer();

	// Null when not created, or stopped.
	net::server* Server() noexcept { return m_Server.get(); }
	// Null when not joined, or left.
	net::client* Client() noexcept { return m_Client.get(); }
};