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

enum {
	WM_SERVER_TCPv4 = 1001,
	WM_SERVER_UDPv4 = 1002,
	WM_SERVER_TCPv6 = 1003,
	WM_SERVER_UDPv6 = 1004,
};

enum {
	WM_CLIENT_TCPv4 = 2001,
	WM_CLIENT_UDPv4 = 2002,
	WM_CLIENT_TCPv6 = 2003,
	WM_CLIENT_UDPv6 = 2004,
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

	sockInfo() {}
	sockInfo(HWND _HWS_TCPv4, HWND _HWS_UDPv4, HWND _HWS_TCPv6, HWND _HWS_UDPv6,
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
	gNetWork();
	~gNetWork();
};

class  tNetWork {
public:
	tNetWork();
	~tNetWork();

	void SetUp(sockInfo _sInfo, int conType, int IPv);
	void Create(int port);
	void Connect(char* host, int port);
};