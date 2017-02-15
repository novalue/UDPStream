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
	sockInfo(HWND _HWS, UINT _WMS_TCPv4, UINT _WMS_UDPv4, UINT _WMS_TCPv6, UINT _WMS_UDPv6);
};

class  tNetWork {
public:
	tNetWork();
	~tNetWork();

	void SetUp(sockInfo* _sInfo, int conType, int IPv);
	void Create(int port);
	void Connect(char* host, int port);
};