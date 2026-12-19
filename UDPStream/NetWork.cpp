#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS

#include "NetWork.h"
#include "Tools/type_string.h"

#include "ClockDrift.h"

/////////////////////////////////////////////////////////////////////////////

// Logs what the server reports, on its workers, then hands it to the application's handler.
struct Network::server_relay final : net::server_handler {
	nv::logger& Log;
	net::server_handler& Target;

	server_relay(nv::logger& iLog, net::server_handler& iTarget) : Log(iLog), Target(iTarget) {}

	void OnAuthenticate(net::server& iOwner, uint32_t const iClientId, net::auth_request const& iRequest) override {
		Log.Debug<"Server: client %^ authenticating from %^ over %^">(iClientId, iRequest.Address.ToString(),
			iRequest.Transport == net::transport_type::TCP ? "TCP" : "UDP");
		Target.OnAuthenticate(iOwner, iClientId, iRequest);
	}
	void OnConnected(net::server& iOwner, uint32_t const iClientId) override {
		Log.Info<"Server: client %^ connected">(iClientId);
		Target.OnConnected(iOwner, iClientId);
	}
	void OnMessage(net::server& iOwner, uint32_t const iClientId, net::message& iReceived) override {
		Target.OnMessage(iOwner, iClientId, iReceived);
	}
	void OnDisconnected(net::server& iOwner, uint32_t const iClientId, net::close_reason const iReason) override {
		Log.Info<"Server: client %^ disconnected (%^)">(iClientId, net::NameOf(iReason));
		Target.OnDisconnected(iOwner, iClientId, iReason);
	}
};

// Logs what the client reports, on the thread calling Poll, then hands it to the application's handler.
struct Network::client_relay final : net::client_handler {
	nv::logger& Log;
	net::client_handler& Target;

	client_relay(nv::logger& iLog, net::client_handler& iTarget) : Log(iLog), Target(iTarget) {}

	void OnConnected(net::client& iOwner, uint32_t const iClientId) override {
		Log.Info<"Client: connected as %^">(iClientId);
		Target.OnConnected(iOwner, iClientId);
	}
	void OnMessage(net::client& iOwner, net::message& iReceived) override {
		Target.OnMessage(iOwner, iReceived);
	}
	void OnDisconnected(net::client& iOwner, net::close_reason const iReason, bool const iIsReconnecting) override {
		if (iIsReconnecting)
			Log.Warning<"Client: session lost (%^), reconnecting">(net::NameOf(iReason));
		else
			Log.Info<"Client: disconnected (%^)">(net::NameOf(iReason));
		Target.OnDisconnected(iOwner, iReason, iIsReconnecting);
	}
};

Network::Network() : m_Log("Network") {}

Network::~Network() {
	LeaveServer();
	StopServer();
}

bool Network::CreateServer(net::server_handler& iHandler, net::crypto::identity_key const& iIdentity, IPModelEnum const iProtocol,
	IPVersionEnum const iVersion, uint16_t const iPort, net::server_config const& iConfig) {
	if (m_Server) {
		m_Log.Warning<"Server: already created">();
		return false;
	}

	// "::" with V6ONLY off takes both families.
	net::endpoint address;
	if (iVersion == IPVersionEnum::IPv4)
		address = net::endpoint::Ipv4(0, 0, 0, 0, iPort);
	else {
		address.Family = net::ip_family::IPV6;
		address.Port = iPort;
	}

	net::server_config config = iConfig;
	config.UdpAddress = iProtocol == IPModelEnum::TCP ? net::endpoint{} : address;
	config.TcpAddress = iProtocol == IPModelEnum::UDP ? net::endpoint{} : address;

	m_ServerRelay = std::make_unique<server_relay>(m_Log, iHandler);
	m_Server = std::make_unique<net::server>(*m_ServerRelay, iIdentity, config);
	if (!m_Server->Start()) {
		m_Log.Issue<"Server: can't start on port %^ (configuration invalid or socket error %^)">(iPort, m_Server->LastError());
		m_Server.reset();
		m_ServerRelay.reset();
		return false;
	}

	if (m_Server->UdpAddress().IsValid())
		m_Log.Info<"Server: listening on UDP %^">(m_Server->UdpAddress().ToString());
	if (m_Server->TcpAddress().IsValid())
		m_Log.Info<"Server: listening on TCP %^">(m_Server->TcpAddress().ToString());
	return true;
}

void Network::StopServer() {
	if (!m_Server)
		return;
	m_Server->Stop();
	m_Server.reset();
	m_ServerRelay.reset();
	m_Log.Info<"Server: stopped">();
}

bool Network::JoinServer(net::client_handler& iHandler, net::crypto::public_key const& iServerIdentity, IPModelEnum const iProtocol,
	IPVersionEnum const iVersion, std::string const& iHost, uint16_t const iPort, std::span<const uint8_t> iCredentials,
	net::client_config const& iConfig) {
	if (m_Client) {
		m_Log.Warning<"Client: already joined, leave first">();
		return false;
	}
	if (iProtocol == IPModelEnum::TCPUDP) {
		m_Log.Issue<"Client: choose TCP or UDP">();
		return false;
	}

	net::ip_family const family = iVersion == IPVersionEnum::IPv4 ? net::ip_family::IPV4
		: iVersion == IPVersionEnum::IPv6 ? net::ip_family::IPV6 : net::ip_family::NONE;
	int error = 0;
	net::endpoint const address = net::Resolve(iHost, iPort, family, error);
	if (!address.IsValid()) {
		m_Log.Issue<"Client: can't find %^ (error %^)">(iHost, error);
		return false;
	}

	net::client_config config = iConfig;
	config.ServerAddress = address;
	config.ServerIdentity = iServerIdentity;
	config.Transport = iProtocol == IPModelEnum::TCP ? net::transport_type::TCP : net::transport_type::UDP;

	m_ClientRelay = std::make_unique<client_relay>(m_Log, iHandler);
	m_Client = std::make_unique<net::client>(*m_ClientRelay, config);
	if (!m_Client->Connect(iCredentials)) {
		m_Log.Issue<"Client: can't connect to %^ (configuration or credentials invalid)">(address.ToString());
		m_Client.reset();
		m_ClientRelay.reset();
		return false;
	}

	m_Log.Info<"Client: joining %^ over %^">(address.ToString(), iProtocol == IPModelEnum::TCP ? "TCP" : "UDP");
	return true;
}

void Network::LeaveServer() {
	if (!m_Client)
		return;
	m_Client.reset();
	m_ClientRelay.reset();
	m_Log.Info<"Client: left">();
}

