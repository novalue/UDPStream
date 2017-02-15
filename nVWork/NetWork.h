#pragma comment(lib, "ws2_32.lib")
#include <Windows.h>
#include <WinSock2.h>
#include <WS2tcpip.h>
#include <iostream>
#define DLLEXPORT __declspec(dllexport)
#define DLLIMPORT __declspec(dllimport)

#define MAXWAIT 256
#define MAXSLOT 1024

enum {
	TCPUDP = 0,
	TCP = 1,
	UDP = 2,
};

enum {
	IPv4v6 = 0,
	IPv4 = 1,
	IPv6 = 2
};

struct sockInfo {
	// Window handler where message is supposed to arrive
	HWND _HWindow_TCPv4;
	HWND _HWindow_UDPv4;

	HWND _HWindow_TCPv6;
	HWND _HWindow_UDPv6;

	// Message code to be identified in HWND
	UINT _WMSocket_TCPv4;
	UINT _WMSocket_UDPv4;

	UINT _WMSocket_TCPv6;
	UINT _WMSocket_UDPv6;

	DLLEXPORT sockInfo() {}
	DLLEXPORT sockInfo(HWND _HWS_TCPv4, HWND _HWS_UDPv4, HWND _HWS_TCPv6, HWND _HWS_UDPv6,
				UINT _WMS_TCPv4, UINT _WMS_UDPv4, UINT _WMS_TCPv6, UINT _WMS_UDPv6) {

		_HWindow_TCPv4 = _HWS_TCPv4;
		_HWindow_UDPv4 = _HWS_UDPv4;
		_HWindow_TCPv6 = _HWS_TCPv6;
		_HWindow_UDPv6 = _HWS_UDPv6;

		_WMSocket_TCPv4 = _WMS_TCPv4;
		_WMSocket_UDPv4 = _WMS_UDPv4;
		_WMSocket_TCPv6 = _WMS_TCPv6;
		_WMSocket_UDPv6 = _WMS_UDPv6;
	}
};

class gNetWork {
public:
	DLLEXPORT gNetWork();
	DLLEXPORT ~gNetWork();
};

class  tNetWork {
	bool _SError;
	int _CType;
	int _IPv;
	sockInfo _SInfo;

	// Listen socket
	SOCKADDR_IN srvAddr;
	SOCKADDR_IN6 srvAddr6;
	
	SOCKET serverSock_TCPv4;
	SOCKET serverSock_UDPv4;

	SOCKET serverSock_TCPv6;
	SOCKET serverSock_UDPv6;

	///////////////////////////////////////////////////////////////////////
	// Connect socket
	SOCKADDR_IN cliAddr;
	SOCKADDR_IN6 cliAddr6;

	SOCKET clientSockTCP;
	SOCKET clientSockUDP;

	// Private functions
	void setUpTCP();
	void setUpUDP();
	void setUpCheck();

	/////////////////////////
	void setSrvAddr(int);
	void setTCP();
	void setTCP_IPv4();
	void setTCP_IPv6();
	
	void setUDP();
	void setUDP_IPv4();
	void setUDP_IPv6();
public:
	DLLEXPORT tNetWork();
	DLLEXPORT ~tNetWork();

	void DLLEXPORT SetUp(sockInfo _sInfo, int, int);
	void DLLEXPORT Create(int port);
	void DLLEXPORT Connect(char* host, int port);
	void DLLEXPORT Accept();
};