#pragma once

// A proxy in front of a server that impairs the path as a bad network would: losses (in bursts), delay, jitter (which
// reorders), duplicates, and a bottleneck of limited bandwidth with a queue that drops what overflows. Each direction has
// its own settings, changed at any time. It opens one outer socket per client, as a NAT would, closed once the client is
// silent for UdpIdleMs, and can give them all new ones at once (Rebind) to test the sessions following their clients' moves.
//
// TCP passes through it packet by packet, on a connection of its own to the server per client, and the same settings
// apply as TCP would live them: packets stay in order (jitter holds back the ones after), a lost packet is resent one
// retransmission timeout later and holds back the ones after it, and the bottleneck makes the sender wait instead of
// dropping: while it holds more than QueueMs, the proxy stops reading the connection and the sender's own queue fills.
// Duplicates are UDP's only; Rebind resets the TCP connections, as a move breaks them.
//
// It may have several entrances, a port each, which tell clients apart whatever their addresses (a local client joining
// again over TCP comes from a new port): each counts what passes it, and may have impairment of its own instead of the
// shared one, its losses, delays and bottleneck apart from the others'.

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "network_session.h"
#include "network_socket.h"
#include "Tools/type_map.h"

namespace app {

struct impairment {
	// Packets lost, on average.
	float LossPercent = 0;
	// The average length of a run of losses: 1 loses each packet apart (Bernoulli), more in bursts (Gilbert-Elliott).
	float BurstLength = 1;
	uint32_t DelayMs = 0;
	// A delay up to this added to each packet, drawn apart: datagrams are reordered.
	uint32_t JitterMs = 0;
	float DuplicatePercent = 0;
	// Kilobits per second through the bottleneck, 0 for none; datagrams waiting in it longer than QueueMs are dropped.
	uint32_t BandwidthKbps = 0;
	uint32_t QueueMs = 100;

	bool operator==(const impairment&) const = default;
	bool IsValid() const noexcept {
		return LossPercent >= 0 && LossPercent <= 100 && BurstLength >= 1 && DuplicatePercent >= 0 && DuplicatePercent <= 100
			&& DelayMs <= 60'000 && JitterMs <= 60'000 && QueueMs > 0 && QueueMs <= 60'000;
	}
};

enum class proxy_direction : uint8_t { TO_SERVER = 0, TO_CLIENT = 1 };

inline constexpr uint32_t MaxProxyEntrances = 64;

struct path_counters {
	uint64_t Received = 0;
	uint64_t Forwarded = 0;
	uint64_t BytesForwarded = 0;
	// TCP: each loss of a packet, which is resent.
	uint64_t Lost = 0;
	// Dropped by the bottleneck's queue.
	uint64_t Overflowed = 0;
	uint64_t Duplicated = 0;
	// Waiting for their delay or the bottleneck.
	uint64_t InFlight = 0;
};

struct proxy_config {
	// Where clients send and connect, one port for both: 0 lets the system choose, see Address().
	net::endpoint Listen;
	// Either may be left invalid: that transport is not relayed.
	net::endpoint UdpServer;
	net::endpoint TcpServer;
	impairment ToServer;
	impairment ToClient;
	// Clients at once: each takes an outer socket while it sends, or a connection while it is open.
	uint32_t MaxClients = 256;
	// A UDP client silent this long is forgotten and its outer socket closed, as a NAT does. A session sends every second
	// (heartbeats, or its handshake while the server decides), and the server forgets it after 5 s of silence.
	uint32_t UdpIdleMs = 10'000;
	// 1 to MaxProxyEntrances: the first at Listen, the others on ports the system chooses, see Address.
	uint32_t Entrances = 1;
};

class proxy final : public net::io_handler {
public:
	proxy();
	~proxy();

	proxy(const proxy&) = delete;
	proxy& operator=(const proxy&) = delete;

	bool Start(const proxy_config& config, std::string& error);
	void Stop();
	bool IsRunning() const noexcept { return m_Thread.joinable(); }

	net::endpoint Address(uint32_t entrance = 0) const noexcept;
	uint32_t Entrances() const noexcept { return m_Config.Entrances; }
	// UDP's when both are relayed.
	const net::endpoint& Server() const noexcept { return m_Config.UdpServer.IsValid() ? m_Config.UdpServer : m_Config.TcpServer; }
	// The shared impairment, of the entrances without their own.
	void SetImpairment(proxy_direction direction, const impairment& value);
	impairment Impairment(proxy_direction direction) const;
	// That entrance's own, both ways.
	void SetImpairment(uint32_t entrance, const impairment& toServer, const impairment& toClient);
	// The entrance takes the shared impairment again.
	void ShareImpairment(uint32_t entrance);
	bool HasOwnImpairment(uint32_t entrance) const;
	// Its own, or the shared one.
	impairment Impairment(proxy_direction direction, uint32_t entrance) const;
	// Of every entrance, or of one.
	path_counters Counters(proxy_direction direction) const noexcept;
	path_counters Counters(proxy_direction direction, uint32_t entrance) const noexcept;
	uint32_t Clients() const noexcept { return m_ClientCount.load(std::memory_order_relaxed); }
	// Every UDP client gets a new outer address, what the server sends to the old ones being lost; every TCP connection is
	// reset at both ends.
	void Rebind() noexcept;
	// Any thread: the client the server sees coming from seen, one of the proxy's outer addresses on this machine; invalid
	// for an address that is not one.
	net::endpoint ClientOf(net::transport_type transport, const net::endpoint& seen) const;

private:
	struct state;
	// A TCP connection relayed: the client's, and the proxy's own to the server.
	struct stream;

	void OnDatagram(net::udp_socket& socket, const net::endpoint& from, net::message& datagram) override;
	void OnConnected(const std::shared_ptr<net::tcp_connection>& connection, net::tcp_listener* listener) override;
	void OnPacket(net::tcp_connection& connection, net::message& packet) override;
	void OnDisconnected(net::tcp_connection& connection, net::disconnect_reason reason) override;

	bool Open(const proxy_config& config, std::string& error);
	bool OpenEntrance(const proxy_config& config, net::endpoint listen, std::string& error);
	void Run();
	void ResumeStreams(uint64_t nowUs);
	void ExpireBindings(uint64_t nowUs);
	// Gives up an outer socket: closed now, or once the datagrams queued to leave by it have left.
	void RetireOuter(net::udp_socket* outer);
	// A datagram queued to leave by it has left.
	void ReleaseOuter(net::udp_socket* outer);
	void SetOrigin(net::transport_type transport, uint16_t outerPort, const net::endpoint& client);
	void ClearOrigin(net::transport_type transport, uint16_t outerPort);
	// relayed: the TCP stream it came by, null for a datagram, sent via to to.
	void Forward(proxy_direction direction, uint32_t entrance, net::message& packet, net::udp_socket* via, const net::endpoint& to,
		const std::shared_ptr<stream>& relayed);

	proxy_config m_Config;
	std::unique_ptr<state> m_State;
	std::thread m_Thread;
	std::atomic<bool> m_IsStopping{ false };
	std::atomic<uint32_t> m_RebindsRequested{ 0 };
	std::atomic<uint32_t> m_ClientCount{ 0 };

	struct own_impairment {
		bool IsOwn = false;
		impairment Settings[2];
	};

	mutable std::mutex m_SettingsLock;
	impairment m_Settings[2];
	own_impairment m_Own[MaxProxyEntrances];
	std::atomic<uint32_t> m_SettingsVersion{ 0 };

	// The clients by the transport and port of their outer socket or connection.
	mutable std::mutex m_OriginsLock;
	nv::map<uint32_t, net::endpoint, nv::MapKind::Unordered> m_Origins;

	struct atomic_counters {
		std::atomic<uint64_t> Received{ 0 };
		std::atomic<uint64_t> Forwarded{ 0 };
		std::atomic<uint64_t> BytesForwarded{ 0 };
		std::atomic<uint64_t> Lost{ 0 };
		std::atomic<uint64_t> Overflowed{ 0 };
		std::atomic<uint64_t> Duplicated{ 0 };
		std::atomic<uint64_t> InFlight{ 0 };
	};
	// Per entrance, per direction.
	atomic_counters m_Counters[MaxProxyEntrances][2];
};

} // namespace app
