#pragma once

// A UDP proxy in front of a server that impairs the path as a bad network would: losses (in bursts), delay, jitter (which
// reorders), duplicates, and a bottleneck of limited bandwidth with a queue that drops what overflows. Each direction has
// its own settings, changed at any time. It opens one outer socket per client, as a NAT would, and can give them all new
// ones at once (Rebind) to test the sessions following their clients' moves. TCP does not pass through it.

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "network_socket.h"

namespace app {

struct impairment {
	// Datagrams lost, on average.
	float LossPercent = 0;
	// The average length of a run of losses: 1 loses each datagram apart (Bernoulli), more in bursts (Gilbert-Elliott).
	float BurstLength = 1;
	uint32_t DelayMs = 0;
	// A delay up to this added to each datagram, drawn apart: datagrams are reordered.
	uint32_t JitterMs = 0;
	float DuplicatePercent = 0;
	// Kilobits per second through the bottleneck, 0 for none; datagrams waiting in it longer than QueueMs are dropped.
	uint32_t BandwidthKbps = 0;
	uint32_t QueueMs = 100;

	bool IsValid() const noexcept {
		return LossPercent >= 0 && LossPercent <= 100 && BurstLength >= 1 && DuplicatePercent >= 0 && DuplicatePercent <= 100
			&& DelayMs <= 60'000 && JitterMs <= 60'000 && QueueMs > 0 && QueueMs <= 60'000;
	}
};

enum class proxy_direction : uint8_t { TO_SERVER = 0, TO_CLIENT = 1 };

struct path_counters {
	uint64_t Received = 0;
	uint64_t Forwarded = 0;
	uint64_t BytesForwarded = 0;
	uint64_t Lost = 0;
	// Dropped by the bottleneck's queue.
	uint64_t Overflowed = 0;
	uint64_t Duplicated = 0;
	// Waiting for their delay or the bottleneck.
	uint64_t InFlight = 0;
};

struct proxy_config {
	// Where clients send: port 0 lets the system choose, see Address().
	net::endpoint Listen;
	net::endpoint Server;
	impairment ToServer;
	impairment ToClient;
	// Clients at once: each takes an outer socket, kept while the proxy runs.
	uint32_t MaxClients = 256;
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

	net::endpoint Address() const noexcept;
	const net::endpoint& Server() const noexcept { return m_Config.Server; }
	void SetImpairment(proxy_direction direction, const impairment& value);
	impairment Impairment(proxy_direction direction) const;
	path_counters Counters(proxy_direction direction) const noexcept;
	uint32_t Clients() const noexcept { return m_ClientCount.load(std::memory_order_relaxed); }
	// Every client gets a new outer address; what the server sends to the old ones is lost.
	void Rebind() noexcept;

private:
	struct state;

	void OnDatagram(net::udp_socket& socket, const net::endpoint& from, net::message& datagram) override;
	void OnConnected(const std::shared_ptr<net::tcp_connection>&, net::tcp_listener*) override {}
	void OnPacket(net::tcp_connection&, net::message&) override {}
	void OnDisconnected(net::tcp_connection&, net::disconnect_reason) override {}

	void Run();

	proxy_config m_Config;
	std::unique_ptr<state> m_State;
	std::thread m_Thread;
	std::atomic<bool> m_IsStopping{ false };
	std::atomic<uint32_t> m_RebindsRequested{ 0 };
	std::atomic<uint32_t> m_ClientCount{ 0 };

	mutable std::mutex m_SettingsLock;
	impairment m_Settings[2];
	std::atomic<uint32_t> m_SettingsVersion{ 0 };

	struct atomic_counters {
		std::atomic<uint64_t> Received{ 0 };
		std::atomic<uint64_t> Forwarded{ 0 };
		std::atomic<uint64_t> BytesForwarded{ 0 };
		std::atomic<uint64_t> Lost{ 0 };
		std::atomic<uint64_t> Overflowed{ 0 };
		std::atomic<uint64_t> Duplicated{ 0 };
		std::atomic<uint64_t> InFlight{ 0 };
	};
	atomic_counters m_Counters[2];
};

} // namespace app
