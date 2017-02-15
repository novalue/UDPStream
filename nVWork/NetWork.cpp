#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS

#include "NetWork.h"

gNetWork::gNetWork() {
	WSADATA WsaData;

	if(WSAStartup(MAKEWORD(2, 2), &WsaData) != NO_ERROR) {
		MessageBox(NULL, "WsaStartup can't be initialized !", "ERROR", MB_OK);
		WSACleanup();
	}
}
gNetWork::~gNetWork() {
	WSACleanup();
}

tNetWork::tNetWork() {}

/////////////////////////////////////////////////////////////////////////////

void tNetWork::setUpTCP() {
	if(_CType == TCPUDP || _CType == TCP) {
		if(_IPv == IPv4v6 || _IPv == IPv4) {
			if((serverSock_TCPv4 = socket(AF_INET, SOCK_STREAM, 0)) == INVALID_SOCKET)
				MessageBox(NULL, "serverSock_TCPv4 can't be initialized !", "ERROR", MB_OK);
		}

		if(_IPv == IPv4v6 || _IPv == IPv6) {
			if((serverSock_TCPv6 = socket(AF_INET6, SOCK_STREAM, 0)) == INVALID_SOCKET)
				MessageBox(NULL, "serverSock_TCPv6 can't be initialized !", "ERROR", MB_OK);
		}
	}
}

void tNetWork::setUpUDP() {
	if(_CType == TCPUDP || _CType == UDP) {
		if(_IPv == IPv4v6 || _IPv == IPv4) {
			if((serverSock_UDPv4 = socket(AF_INET, SOCK_DGRAM, 0)) == INVALID_SOCKET)
				MessageBox(NULL, "serverSock_UDPv4 can't be initialized !", "ERROR", MB_OK);
		}

		if(_IPv == IPv4v6 || _IPv == IPv6) {
			if((serverSock_UDPv6 = socket(AF_INET6, SOCK_DGRAM, 0)) == INVALID_SOCKET)
				MessageBox(NULL, "serverSock_UDPv6 can't be initialized !", "ERROR", MB_OK);
		}
	}
}

void tNetWork::setUpCheck() {
	if(serverSock_TCPv4 == INVALID_SOCKET && serverSock_UDPv4 == INVALID_SOCKET &&
		serverSock_TCPv6 == INVALID_SOCKET && serverSock_UDPv6 == INVALID_SOCKET)  {
		MessageBox(NULL, "Server Sockets can't be initialized !", "ERROR", MB_OK);
		WSACleanup();
		_SError = true;
	}
}

void tNetWork::SetUp(sockInfo _sInfo, int conType, int IPv) {
	_IPv = IPv;
	_CType = conType;
	_SInfo = _sInfo;

	setUpTCP();
	setUpUDP();
	setUpCheck();
}

/////////////////////////////////////////////////////////////////////////////
tNetWork::~tNetWork() {}

/////////////////////////////////////////////////////////////////////////////
void tNetWork::setSrvAddr(int port) {
	if(_IPv == IPv4v6 || _IPv == IPv4) {
		srvAddr.sin_family = AF_INET;
		srvAddr.sin_addr.s_addr = INADDR_ANY;
		srvAddr.sin_port = htons(port);
	}

	if(_IPv == IPv4v6 || _IPv == IPv6) {
		srvAddr6.sin6_family = AF_INET6;
		srvAddr6.sin6_addr = in6addr_any;
		srvAddr6.sin6_port = htons(port);
	}
}

void tNetWork::setTCP() {
	if(_CType == TCPUDP || _CType == TCP) {
		if((_IPv == IPv4v6 || _IPv == IPv4) && serverSock_TCPv4 != INVALID_SOCKET)
			setTCP_IPv4();

		if((_IPv == IPv4v6 || _IPv == IPv6) && serverSock_TCPv6 != INVALID_SOCKET)
			setTCP_IPv6();
	}
}

void tNetWork::setTCP_IPv4() {
	int flag = 1;
	char asas[64];
	
	sprintf_s(asas, 64, "%d | %d", _SInfo._HWindow_TCPv4, _SInfo._WMSocket_TCPv4);
	MessageBox(NULL, asas, NULL, MB_OK);
	if(bind(serverSock_TCPv4, (struct sockaddr*) &srvAddr, sizeof(srvAddr)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_TCPv4 failed to bind !", "ERROR", MB_OK);
			
	if(WSAAsyncSelect(serverSock_TCPv4, _SInfo._HWindow_TCPv4, _SInfo._WMSocket_TCPv4, (FD_CLOSE | FD_READ | FD_ACCEPT)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_TCPv4 failed to Select WSAASync !", "ERROR", MB_OK);

	if(setsockopt(serverSock_TCPv4, SOL_SOCKET, SO_REUSEADDR, (char *) &flag, sizeof(flag)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_TCPv4 reuse address failed !", "ERROR", MB_OK);

	if(setsockopt(serverSock_TCPv4, IPPROTO_TCP, TCP_NODELAY, (char *) &flag, sizeof(flag)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_TCPv4 no delay message failed !", "ERROR", MB_OK);

	if(listen(serverSock_TCPv4, MAXWAIT) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_TCPv4 can't listen !", "ERROR", MB_OK);
}

void tNetWork::setTCP_IPv6() {
	int flag = 1;

	if(bind(serverSock_TCPv6, (struct sockaddr*) &srvAddr6, sizeof(srvAddr6)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_TCPv6 failed to bind !", "ERROR", MB_OK);
			
	if(WSAAsyncSelect(serverSock_TCPv6, _SInfo._HWindow_TCPv6, _SInfo._WMSocket_TCPv6, (FD_CLOSE | FD_READ | FD_ACCEPT)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_TCPv6 failed to Select WSAASync !", "ERROR", MB_OK);

	if(setsockopt(serverSock_TCPv6, SOL_SOCKET, SO_REUSEADDR, (char *) &flag, sizeof(flag)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_TCPv6 reuse address failed !", "ERROR", MB_OK);

	if(listen(serverSock_TCPv6, MAXWAIT) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_TCPv6 can't listen !", "ERROR", MB_OK);
}

void tNetWork::setUDP() {
	if(_CType == TCPUDP || _CType == UDP) {
		if((_IPv == IPv4v6 || _IPv == IPv4) && serverSock_UDPv4 != INVALID_SOCKET)
			setUDP_IPv4();

		if((_IPv == IPv4v6 || _IPv == IPv6) && serverSock_UDPv6 != INVALID_SOCKET)
			setUDP_IPv6();
	}
}

void tNetWork::setUDP_IPv4() {
	int flag = 1;

	if(bind(serverSock_UDPv4, (struct sockaddr*) &srvAddr, sizeof(srvAddr)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_UDPv4 failed to bind !", "ERROR", MB_OK);

	if(WSAAsyncSelect(serverSock_UDPv4, _SInfo._HWindow_UDPv4, _SInfo._WMSocket_UDPv4, (FD_CLOSE | FD_READ | FD_ACCEPT)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_UDPv4 failed to Select WSAASync !", "ERROR", MB_OK);

	if(setsockopt(serverSock_UDPv4, SOL_SOCKET, SO_REUSEADDR, (char *) &flag, sizeof(flag)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_UDPv4 reuse address failed !", "ERROR", MB_OK);
}

void tNetWork::setUDP_IPv6() {
	int flag = 1;

	if(bind(serverSock_UDPv6, (struct sockaddr*) &srvAddr6, sizeof(srvAddr6)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_UDPv6 failed to bind !", "ERROR", MB_OK);

	if(WSAAsyncSelect(serverSock_UDPv6, _SInfo._HWindow_UDPv6, _SInfo._WMSocket_UDPv6, (FD_CLOSE | FD_READ | FD_ACCEPT)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_UDPv6 failed to Select WSAASync !", "ERROR", MB_OK);

	if(setsockopt(serverSock_UDPv6, SOL_SOCKET, SO_REUSEADDR, (char *) &flag, sizeof(flag)) == SOCKET_ERROR)
		MessageBox(NULL, "serverSock_UDPv6 reuse address failed !", "ERROR", MB_OK);
}

void tNetWork::Create(int port) {
	if(_SError) return;

	setSrvAddr(port);

	setTCP();
	setUDP();
}

/////////////////////////////////////////////////////////////////////////////
void tNetWork::Connect(char* host, int port) {
	MessageBox(NULL, "Server----------- !", "ERROR", MB_OK);
}