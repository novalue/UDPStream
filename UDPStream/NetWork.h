#pragma comment(lib, "ws2_32.lib")
#include <Windows.h>
#include <WinSock2.h>
#include <WS2tcpip.h>

#include "Tools/type_string.h"
#include "Tools/type_log.h"

#include "Tools/Core/fsm.h"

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
/*
struct network {

	bool SError;

	// Listen socket
	SOCKET ServerSock_TCPv4;
	SOCKET ServerSock_UDPv4;

	SOCKET ServerSock_TCPv6;
	SOCKET ServerSock_UDPv6;

	///////////////////////////////////////////////////////////////////////
	bool Listening;

	nv_list<SOCKET> Clients;
	nv_map<SOCKET, nv_string> RecvMessagesQueue;

	network();
	~network();
	/////////////////////////
	void SetupProtocols();
	void SetupAddresses(u16);
	/////////////////////////
	void BindAndListenTCP_IPv4();
	void BindAndListenTCP_IPv6();
	
	void BindAndListenUDP_IPv4();
	void BindAndListenUDP_IPv6();


	void Create(IPModelEnum const iProtocol, IPVersionEnum const iVersion, u16 const iPort);
	void Connect(IPModelEnum const iProtocol, IPVersionEnum const iVersion, std::string const& iHost, u16 const iPort);
	void Accept();
};
*/

class Network {
	struct network_context {
		// Network protocol and version (2 bytes)
		IPModelEnum Protocol;
		IPVersionEnum Version;
		// Network port (2 bytes)
		uint16_t Port;

		// Network addresses (16 bytes for IPv4 + 28 bytes for IPv6)
		SOCKADDR_IN SrvAddr;
		SOCKADDR_IN6 SrvAddr6;
	};

	struct event_info {
		// Event type (1 byte)
		uint8_t Type;
		// Event data (variable length)
		nv::string Data;
	};

	enum class STATES_E : uint8_t {
		INIT = 0,
		LISTENING = 1,
		CONNECTED = 2,
		DISCONNECTED = 3,
	};

	enum class EVENTS_E : uint8_t {
		CONNECT = 0,
		DISCONNECT = 1,
		RECEIVE = 2,
		SEND = 3,
	};

	enum class TIMERS_E : uint8_t {
		TIMER_NONE = 0,
		TIMER_CONNECT = 1,
		TIMER_DISCONNECT = 2,
		TIMER_RECEIVE = 3,
		TIMER_SEND = 4,
	};

	enum class TRANSITIONS_E : uint8_t {
		TRANSITION_NONE = 0,
		TRANSITION_CONNECT = 1,
		TRANSITION_DISCONNECT = 2,
		TRANSITION_RECEIVE = 3,
		TRANSITION_SEND = 4,
	};

	enum class GUARDS_E : uint8_t {
		GUARD_NONE = 0,
		GUARD_CONNECT = 1,
		GUARD_DISCONNECT = 2,
		GUARD_RECEIVE = 3,
		GUARD_SEND = 4,
	};

	enum class ACTIONS_E : uint8_t {
		ACTION_NONE = 0,
		ACTION_LISTEN = 1,
		ACTION_CONNECT = 2,
		ACTION_DISCONNECT = 3,
		ACTION_RECEIVE = 4,
		ACTION_SEND = 5,
	};

	//core::fsm<network_context, event_info, STATES_E, EVENTS_E, TIMERS_E, TRANSITIONS_E, GUARDS_E, ACTIONS_E> m_FSM;
	bool m_IsWinsockStarted;

	// Starts Winsock on first use rather than in the constructor, so its messages reach the sink set by SetLogSink.
	bool StartWinsock();
protected:
	nv::logger m_Log;

public:
	Network();
	~Network();

	// iLogSink receives the network messages and must outlive the network or be replaced first.
	// Without a sink nothing is written; only the status is kept (Log()).
	void SetLogSink(nv::log_sink* iLogSink) { m_Log.SetSink(iLogSink); }
	nv::logger const& Log() const { return m_Log; }

	bool CreateServer(IPModelEnum const iProtocol, IPVersionEnum const iVersion, uint16_t const iPort);

	bool JoinServer(IPModelEnum const iProtocol, IPVersionEnum const iVersion, std::string const& iHost, uint16_t const iPort);
};