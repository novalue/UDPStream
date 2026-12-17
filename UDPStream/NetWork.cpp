#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS

#include "NetWork.h"
#include "Packets/network_packet_header.h"
#include "Tools/type_string.h"

#include "ClockDrift.h"

/////////////////////////////////////////////////////////////////////////////

Network::Network() : m_WorkingNetwork(true) {
	WSADATA WsaData;

	LogIssue(std::string("Initializing WSAStartup ... %^ %^ %^"), 2, 2, "WSAStartup");

	if (WSAStartup(MAKEWORD(2, 2), &WsaData) != NO_ERROR) {
		m_WorkingNetwork = false;
		LogIssue("WSAStartup can't be initialized !");
		WSACleanup();
	}
}

Network::~Network() {
	WSACleanup();
}

bool Network::CreateServer(IPModelEnum const iProtocol, IPVersionEnum const iVersion, u16 const iPort) {
	if (m_WorkingNetwork == false) {
		LogIssue("Network is not working !");
		return false;
	}	

	return true;
}

bool Network::JoinServer(IPModelEnum const iProtocol, IPVersionEnum const iVersion, std::string const& iHost, u16 const iPort) {
	if (m_WorkingNetwork == false) {
		LogIssue("Network is not working !");
		return false;
	}

	return true;
}

/////////////////////////////////////////////////////////////////////////////

template <typename... VArgs>
void Network::LogIssue(std::string const& iMessageFormat, VArgs&& ... iArgs) {
	ClockDrift clockDrift;
	clockDrift.Monitor();
	for (size_t i = 0; i < 100000000; i++) {
		std::string message = std::vformat(iMessageFormat, std::make_format_args(iArgs...));
	}
	clockDrift.Compute();
	OutputDebugString(std::format("Elapsed Time: {} seconds, Reference Time: {} seconds\n", clockDrift.GetSteadyClockElapsedTime(), clockDrift.GetReferenceClockElapsedTime()).c_str());

	clockDrift.Monitor();
	for (size_t i = 0; i < 100000000; i++) {
		nv::string message = nv::string::Format(iMessageFormat, iArgs...);
	}
	clockDrift.Compute();
	OutputDebugString(std::format("Elapsed Time: {} seconds, Reference Time: {} seconds\n", clockDrift.GetSteadyClockElapsedTime(), clockDrift.GetReferenceClockElapsedTime()).c_str());

	clockDrift.Monitor();
	for (size_t i = 0; i < 100000000; i++) {
		std::string message = std::vformat(iMessageFormat, std::make_format_args(iArgs...));
	}
	clockDrift.Compute();
	OutputDebugString(std::format("Elapsed Time: {} seconds, Reference Time: {} seconds\n", clockDrift.GetSteadyClockElapsedTime(), clockDrift.GetReferenceClockElapsedTime()).c_str());

	clockDrift.Monitor();
	for (size_t i = 0; i < 100000000; i++) {
		nv::string message = nv::string::Format(iMessageFormat, iArgs...);
	}
	clockDrift.Compute();
	OutputDebugString(std::format("Elapsed Time: {} seconds, Reference Time: {} seconds\n", clockDrift.GetSteadyClockElapsedTime(), clockDrift.GetReferenceClockElapsedTime()).c_str());
}


/*

volatile u32 ConnectionsTCP = 0;
nv_map<SOCKET, sockaddr_in> ClientsTCP;
mutex ClientsTCPMutex;


DWORD listen_to_connection_tcp_v4(vptr ptr) {
	network * NW = (network*)ptr;

	while(NW->Listening) {
		sockaddr_in socket_addr;
		i32 addr_size = sizeof sockaddr_in;
		SOCKET new_fd = accept(NW->ServerSock_TCPv4, (sockaddr*)&socket_addr, &addr_size);

		if(new_fd == SOCKET_ERROR) {
			OutputDebugString("\nlisten_to_connection_tcp_v4 denies connection \n");
			Sleep(1000);
			continue;
		} else {
			u32 flag = 1;
			ioctlsocket(new_fd, FIONBIO, (u_long*)&flag);

			ClientsTCPMutex.Lock();
			ClientsTCP.Insert(new_fd, socket_addr);
			ClientsTCPMutex.Unlock();

			ConnectionsTCP++;
		}
	}

	return 0;
}

void listen_to_messages_tcp_v4(vptr ptr) {
	network * NW = (network*)ptr;

	OutputDebugString("[Thread]: Listen to TCP v4 Messages\n\n");

	volatile bool Running = true;
	while(1) {
		/-*for(auto s = ClientsTCP.Root; s; s = s->Next) {
			ClientsTCPMutex.Lock();
			char Data[1025];
			int recSize = recv(s->Key, Data, 1024, 0);
			if(recSize > 0) {
				if(recSize < 1024)
					Data[recSize] = 0;

				nv_string message(Data);
				if(message.SubStr(0, 5) == "/info")
					OutputDebugString(SPrint("Connections: %D\n", ConnectionsTCP).Source);
				if(message.SubStr(0, 5) == "/quit") {
					Running = false;
				}
			}
			ClientsTCPMutex.Unlock();
		}
		if(!Running) {
			ClientsTCPMutex.Lock();
			for(auto s = ClientsTCP.Root; s; s = s->Next) {
				closesocket(s->Key);
			}
			ClientsTCP.Clean();
			ClientsTCPMutex.Unlock();
			Running = true;
		}*-/
		Sleep(1);
	}


}

void listen_to_connection_tcp_v6(void *ptr) {
	network * NW = (network*)ptr;

	OutputDebugString("[Thread]: Listen to TCP v6 Connections\n\n");

	while(1) {

		sockaddr_in6 their_addr;
		i32 sin_size = sizeof sockaddr_in6;
		SOCKET new_fd = accept(NW->ServerSock_TCPv6, (sockaddr*)&their_addr, &sin_size);

		if(new_fd == SOCKET_ERROR) {
			OutputDebugString("\nlisten_to_connection_tcp_v6 denies connection \n");
			Sleep(1000);
			continue;
		}
		send(new_fd, "TCP v6 rocks", 13, 0);
		char s[INET6_ADDRSTRLEN];
		inet_ntop(their_addr.sin6_family, &their_addr, s, sizeof s);
		OutputDebugString(s);
		OutputDebugString(" -> tcp_v6\n");
	}
}

void listen_to_connection_udp_v4(void *ptr) {
	network * NW = (network*)ptr;

	OutputDebugString("[Thread]: Listen to UDP v4 Connections\n\n");

	while(1) {

		sockaddr_in their_addr;
		i32 sin_size = sizeof sockaddr_in;
		char xpp[1024];
		int rBytes = recvfrom(NW->ServerSock_UDPv4, xpp, (sizeof xpp) - 1, 0, (sockaddr*)&their_addr, &sin_size);
		if(rBytes > 0) {
			xpp[rBytes] = 0;

			nv_string message(xpp);
			if(message == "/info")
				OutputDebugString(SFormat("Connections: %^\n", ConnectionsTCP).Source);
		} else if(rBytes == -1) break;
	}
}

void listen_to_connection_udp_v6(void *ptr) {
	network * NW = (network*)ptr;

	OutputDebugString("[Thread]: Listen to UDP v6 Connections\n\n");

	while(1) {

		sockaddr_in6 their_addr;
		i32 sin_size = sizeof sockaddr_in6;
		char xpp[1024] = {};
		int rBytes = recvfrom(NW->ServerSock_UDPv6, xpp, (sizeof xpp) - 1, 0, (sockaddr*)&their_addr, &sin_size);

		if(rBytes > 0) {
			network_packet_header* packet = (network_packet_header*)xpp;
			u32 xpp_len = sizeof(network_packet_header) + packet->DataSize;
			if (rBytes == xpp_len) {
				if (packet->DataType == network_data_type::NETWORK_DATA_TYPE_COMMAND) {
					nv_string message(xpp + sizeof(network_packet_header), packet->DataSize);
					if (message == "/info")
						OutputDebugString(SFormat("Connections: %^\n", ConnectionsTCP).Source);
				}
			}
			xpp[rBytes] = 0;
			OutputDebugString(xpp);
			OutputDebugString("\n");
			char s[INET6_ADDRSTRLEN];
			inet_ntop(their_addr.sin6_family, &their_addr, s, sizeof s);

			OutputDebugString(s);
			OutputDebugString("\n");
			char MSG[] = "Welcome back !";
			sendto(NW->ServerSock_UDPv6, MSG, sizeof(MSG), 0, (sockaddr*)&their_addr, sin_size);
		} else if(rBytes == -1) break;
	}
}

/////////////////////////////////////////////////////////////////////////////



#include <process.h>

network::network() {
	MemZero(this, sizeof(*this));
	WSADATA WsaData;

	if(WSAStartup(MAKEWORD(2, 2), &WsaData) != NO_ERROR) {
		MessageBox(NULL, "WsaStartup can't be initialized !", "ERROR", MB_OK);
		WSACleanup();
	}

	Listening = false;
}

network::~network() { WSACleanup(); }

void network::Create(IPModelEnum const iProtocol, IPVersionEnum const iVersion, u16 const iPort) :
	m_Por	{

	Protocol = iProtocol;
	Version = iVersion;

	OutputDebugString(nv_string("Create servers on port " + ToStr(port) + ".\n").Source);
	OutputDebugString("Setup listening addresses...\n");
	SetupAddresses(port);

	OutputDebugString("Setup protocols...\n");
	SetupProtocols();
	if(SError) return;
	OutputDebugString("\n");
}

void network::SetupAddresses(u16 port) {
	if(Version == IPv4 || Version == IPv4v6) {
		SrvAddr.sin_family = AF_INET;
		SrvAddr.sin_addr.s_addr = INADDR_ANY;
		SrvAddr.sin_port = htons(port);
	}

	if(Version == IPv6 || Version == IPv4v6) {
		SrvAddr6.sin6_family = AF_INET6;
		SrvAddr6.sin6_addr = in6addr_any;
		SrvAddr6.sin6_port = htons(port);
	}
}

void network::SetupProtocols() {
	if(Protocol == TCP || Protocol == TCPUDP) {
		if(Version == IPv4 || Version == IPv4v6) {
			ServerSock_TCPv4 = socket(AF_INET, SOCK_STREAM, 0);
			if(ServerSock_TCPv4 == INVALID_SOCKET) OutputDebugString("Cannot setup TCP-IpV4\n");
			else BindAndListenTCP_IPv4();
		}

		if(Version == IPv6 || Version == IPv4v6) {
			ServerSock_TCPv6 = socket(AF_INET6, SOCK_STREAM, 0);
			if(ServerSock_TCPv6 == INVALID_SOCKET) OutputDebugString("Cannot setup TCP-IpV6\n");
			else BindAndListenTCP_IPv6();
		}
	}

	if(Protocol == UDP || Protocol == TCPUDP) {
		if(Version == IPv4 || Version == IPv4v6) {
			ServerSock_UDPv4 = socket(AF_INET, SOCK_DGRAM, 0);
			if(ServerSock_UDPv4 == INVALID_SOCKET) OutputDebugString("Cannot setup UDP-Ipv4\n");
			else BindAndListenUDP_IPv4();
		}

		if(Version == IPv6 || Version == IPv4v6) {
			ServerSock_UDPv6 = socket(AF_INET6, SOCK_DGRAM, 0);
			if(ServerSock_UDPv6 == INVALID_SOCKET) OutputDebugString("Cannot setup UDP-Ipv6\n");
			else BindAndListenUDP_IPv6();
		}
	}

	if(ServerSock_TCPv4 == INVALID_SOCKET && ServerSock_UDPv4 == INVALID_SOCKET &&
	   ServerSock_TCPv6 == INVALID_SOCKET && ServerSock_UDPv6 == INVALID_SOCKET) {
		MessageBox(NULL, "Server Sockets cannot be initialized !", "ERROR", MB_OK);
		WSACleanup();
		SError = true;
	}
}

u64 GetTheFuckOut(str A, str B) {
	u32 i = 0;
	u64 r1 = __rdtsc();
	i32 x = 0;
	while(i++ < 100000) {
		//SFormat(Result, "% %^\n", &SrvAddr, i);
		//SFormat(Result, "% % % %^\n", 357672, nv_string("rofl21"), &nv_string("rofl43"), i);
		//SFormat(Result, "% % % % %^\n", &SrvAddr, i, 67.43, 0.32f, "534");
		//sprintf_s(A, 512, "%I64x\n", (u64)&SrvAddr);
		//sprintf_s(A, 512, "%I64x %d %llf %f %s\n", &SrvAddr, i, 67.43, 0.32f, "534");
		x = MemCmp_SSE_4_2(A, B, i % 2 ? 18 : 19);
		//x = memcmp(A, B, i % 2 ? 16:17);
	}
	if(x > 100) return 0;
	return __rdtsc() - r1;
}


#include <iostream>
void network::BindAndListenTCP_IPv4() {
	OutputDebugString("Socket TCP-IpV4 initialized\n");

	if(bind(ServerSock_TCPv4, (struct sockaddr*) &SrvAddr, sizeof(SrvAddr)) == SOCKET_ERROR) {
		OutputDebugString("[Error]: TCP_IPv4 failed to bind ! \n");
	} else {
		OutputDebugString(SFormat("TCP_IPv4 -> Socket \\% % % %^\n", "12356", ServerSock_TCPv4, "123").Source);
	}

	int flag = 1;
	if(setsockopt(ServerSock_TCPv4, SOL_SOCKET, SO_REUSEADDR, (char *)&flag, sizeof(flag)) == SOCKET_ERROR) {
		OutputDebugString("[Error]: TCP_IPv4 reuse address failed ! \n");
	} else {
		OutputDebugString("TCP_IPv4 -> SET OPTION REUSEADDR \n");
	}
	if(setsockopt(ServerSock_TCPv4, IPPROTO_TCP, TCP_NODELAY, (char *)&flag, sizeof(flag)) == SOCKET_ERROR) {
		OutputDebugString("[Error]: TCP_IPv4 no delay message failed ! \n");
	} else {
		OutputDebugString("TCP_IPv4 -> SET OPTION NODELAY \n");
	}

	if(listen(ServerSock_TCPv4, MAXWAIT) == SOCKET_ERROR) {
		OutputDebugString("[Error]: TCP_IPv4 can't listen ! \n");
	} else {
		OutputDebugString("TCP_IPv4 -> LISTENING \n");
		Listening = true;

		OutputDebugString("[Thread]: Listen to TCP v4 Connections\n\n");
		CreateThread(0, 0, listen_to_connection_tcp_v4, this, 0, 0);
	}

}

void network::BindAndListenTCP_IPv6() {
	OutputDebugString("Socket TCP-IpV6 initialized\n");

	if(bind(ServerSock_TCPv6, (struct sockaddr*) &SrvAddr6, sizeof(SrvAddr6)) == SOCKET_ERROR) {
		OutputDebugString("[Error]: TCP_IPv6 failed to bind ! \n");
	} else {
		OutputDebugString(SFormat("TCP_IPv6 -> Socket % \n", ServerSock_TCPv6).Source);
	}

	int flag = 1;
	if(setsockopt(ServerSock_TCPv6, SOL_SOCKET, SO_REUSEADDR, (char *)&flag, sizeof(flag)) == SOCKET_ERROR)
		OutputDebugString("[Error]: TCP_IPv6 reuse address failed ! \n");
	else {
		OutputDebugString("TCP_IPv6 -> SET OPTION REUSEADDR \n");
	}

	if(setsockopt(ServerSock_TCPv6, IPPROTO_TCP, TCP_NODELAY, (char *)&flag, sizeof(flag)) == SOCKET_ERROR) {
		OutputDebugString("[Error]: TCP_IPv6 no delay message failed ! \n");
	} else {
		OutputDebugString("TCP_IPv6 -> SET OPTION NODELAY \n");
	}

	if(listen(ServerSock_TCPv6, MAXWAIT) == SOCKET_ERROR) {
		OutputDebugString("[Error]: TCP_IPv6 can't listen ! \n");
	} else {
		OutputDebugString("TCP_IPv6 -> LISTENING \n");
	}

	_beginthread(listen_to_connection_tcp_v6, 0, this);
}

void network::BindAndListenUDP_IPv4() {
	OutputDebugString("Socket UDP-IpV4 initialized\n");

	if(bind(ServerSock_UDPv4, (struct sockaddr*) &SrvAddr, sizeof(SrvAddr)) == SOCKET_ERROR) {
		OutputDebugString("[Error]: UDP_IPv4 failed to bind ! \n");
	} else {
		OutputDebugString(SFormat("UDP_IPv4 -> Socket % \n", ServerSock_UDPv4).Source);
	}

	int flag = 1;
	if(setsockopt(ServerSock_UDPv4, SOL_SOCKET, SO_REUSEADDR, (char *)&flag, sizeof(flag)) == SOCKET_ERROR)
		OutputDebugString("[Error]: UDP_IPv4 reuse address failed ! \n");
	else {
		OutputDebugString("UDP_IPv4 -> SET OPTION REUSEADDR \n");
	}

	_beginthread(listen_to_connection_udp_v4, 0, this);
}

void network::BindAndListenUDP_IPv6() {
	OutputDebugString("Socket UDP-IpV6 initialized\n");

	if(bind(ServerSock_UDPv6, (struct sockaddr*) &SrvAddr6, sizeof(SrvAddr6)) == SOCKET_ERROR) {
		OutputDebugString("[Error]: UDP_IPv6 failed to bind ! \n");
	} else {
		OutputDebugString(SFormat("UDP_IPv6 -> Socket % \n", ServerSock_UDPv6).Source);
	}

	int flag = 1;
	if(setsockopt(ServerSock_UDPv6, SOL_SOCKET, SO_REUSEADDR, (char *)&flag, sizeof(flag)) == SOCKET_ERROR)
		OutputDebugString("[Error]: UDP_IPv6 reuse address failed ! \n");
	else {
		OutputDebugString("UDP_IPv6 -> SET OPTION REUSEADDR \n");
	}

	_beginthread(listen_to_connection_udp_v6, 0, this);
}



/////////////////////////////////////////////////////////////////////////////
void network::Connect(u32 protocol, u32 version, str host, u16 portNo) {
	if(SError) {
		OutputDebugString("Connection couldn't be established.");
		return;
	}

	Assert(!SError);

	if(protocol == TCP || protocol == TCPUDP) {
		if(version == IPv4 && ServerSock_TCPv4 != INVALID_SOCKET) {

			addrinfo hints = {}, *servinfo, *p;
			hints.ai_family = AF_INET;
			hints.ai_socktype = SOCK_STREAM;

			int rv;
			if((rv = getaddrinfo(host, ToStr(portNo).Source, &hints, &servinfo)) != 0) {
				OutputDebugString(SFormat("[Error]: TCP_IPv4 getaddrinfo -> %^\n", gai_strerror(rv)).Source);
				return;
			}

			for(p = servinfo; p; p = p->ai_next) {
				OutputDebugString(SFormat("Family: % | SockType: % | Protocol: %^\n", p->ai_family, p->ai_socktype, p->ai_protocol).Source);
			}

			SOCKET ServerSocket = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);
			u64 rd = __rdtsc();
			OutputDebugString(SFormat("Connecting to (%^:%^)\n", host, portNo).Source);

			u64 rde = __rdtsc() - rd;
			OutputDebugString("\n");
			OutputDebugString(ToStr(rde).Source);
			if(connect(ServerSocket, servinfo->ai_addr, sizeof(sockaddr_in)) == SOCKET_ERROR) {
				OutputDebugString(SFormat("Connection failed on (%s:%d) with error: %d\n", host, portNo, WSAGetLastError()).Source);
			} else {
				OutputDebugString("TCP_IPv4: Connection established\n");
				char lolo[1024] = {};

				int xxxx = recv(ServerSocket, lolo, 1024, 0);
				OutputDebugString(lolo);
			}
		}

		if(version == IPv6 && ServerSock_TCPv6 != INVALID_SOCKET) {
			addrinfo hints = {}, *servinfo, *p;
			hints.ai_family = AF_INET6;
			hints.ai_socktype = SOCK_STREAM;

			int rv;
			if((rv = getaddrinfo(host, ToStr(portNo).Source, &hints, &servinfo)) != 0) {
				OutputDebugString(SFormat("[Error]: TCP_IPv6 getaddrinfo -> %^\n", gai_strerror(rv)).Source);
				return;
			}

			for(p = servinfo; p != NULL; p = p->ai_next) {
				OutputDebugString(SFormat("Family: % | SockType: % | Protocol: %^\n", p->ai_family, p->ai_socktype, p->ai_protocol).Source);
			}

			SOCKET ServerSocket = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);

			if(connect(ServerSocket, servinfo->ai_addr, sizeof(sockaddr_in6)) == SOCKET_ERROR) {
				OutputDebugString(SFormat("Connection failed on (%^:%^) with error: %^\n", host, portNo, WSAGetLastError()).Source);
			} else {
				OutputDebugString("TCP_IPv6: Connection established\n");
				char lolo[1024] = {};

				int xxxx = recv(ServerSocket, lolo, 1024, 0);
				OutputDebugString(lolo);
			}
		}
	}
	if(protocol == UDP || protocol == TCPUDP) {
		if(version == IPv4 && ServerSock_UDPv4 != INVALID_SOCKET) {
			addrinfo hints = {}, *servinfo, *p;
			hints.ai_family = AF_INET;
			hints.ai_socktype = SOCK_DGRAM;

			if(portNo <= 0 || portNo >= 65355)
				return;

			int rv;
			if((rv = getaddrinfo(host, ToStr(portNo).Source, &hints, &servinfo)) != 0) {
				OutputDebugString(SFormat("[Error]: UDP_IPv4 getaddrinfo -> %^\n", gai_strerror(rv)).Source);
				return;
			}

			for(p = servinfo; p != NULL; p = p->ai_next) {
				OutputDebugString(SFormat("Family: %^ | SockType: %^ | Protocol: %^\n", p->ai_family, p->ai_socktype, p->ai_protocol).Source);
			}

			SOCKET ServerSocket = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);

			nv_string message = "[UDP-IPv4] You can do it.";
			sendto(ServerSocket, message.Source, (u32)message.Size, 0, servinfo->ai_addr, sizeof(sockaddr_in));
		}

		if(version == IPv6 && ServerSock_UDPv6 != INVALID_SOCKET) {
			addrinfo hints = {}, *servinfo, *p;
			hints.ai_family = AF_INET6;
			hints.ai_socktype = SOCK_DGRAM;

			int rv;
			if((rv = getaddrinfo(host, ToStr(portNo).Source, &hints, &servinfo)) != 0) {
				OutputDebugString(SFormat("[Error]: UDP_IPv6 getaddrinfo -> %^\n", gai_strerror(rv)).Source);
				return;
			}

			for(p = servinfo; p != NULL; p = p->ai_next) {
				OutputDebugString(SFormat("Family: %^ | SockType: %^ | Protocol: %^\n", p->ai_family, p->ai_socktype, p->ai_protocol).Source);
			}

			SOCKET ServerSocket = socket(servinfo->ai_family, servinfo->ai_socktype, servinfo->ai_protocol);

			__time64_t long_time; 
			i32 sin_size = sizeof sockaddr_in6;
			char xpp[1024] = {};

			network_packet_header* packet = (network_packet_header*)xpp;
			vptr buffer_it = xpp + sizeof(network_packet_header);
			
			packet->Signature = *(u32*) "ACD0";
			_time64(&long_time);
			packet->Timestamp = long_time;
			packet->DataSize = StrLen("AUTH");
			MemCopy(buffer_it, (vptr) "AUTH", packet->DataSize);

			Sleep(1);
			u32 xpp_len = sizeof(network_packet_header) + packet->DataSize;
			sendto(ServerSocket, xpp, xpp_len, 0, servinfo->ai_addr, servinfo->ai_addrlen);

			int rBytes = recvfrom(ServerSocket, xpp, (sizeof xpp) - 1, 0, servinfo->ai_addr, &sin_size);
			xpp[rBytes] = 0;

			u32 xx = 0;
			while(xx < 12) {
				packet->Signature = *(u32*) "ACD2";
				_time64(&long_time);
				packet->Timestamp = long_time;
				packet->DataSize = StrLen("Sucks to be you!");
				MemCopy(buffer_it, (vptr) "Sucks to be you!", packet->DataSize);
				u32 xpp_len = sizeof(network_packet_header) + packet->DataSize;

				sendto(ServerSocket, xpp, xpp_len, 0, servinfo->ai_addr, servinfo->ai_addrlen);
				sockaddr_in6 their_addr;
				int rrBytes = recvfrom(ServerSocket, xpp, (sizeof xpp) - 1, 0, servinfo->ai_addr, &sin_size);
				xx++;
			}
			OutputDebugString(xpp + sizeof(network_packet_header) );
			closesocket(ServerSocket);
		}
	}
}
*/