#pragma once

// The application's server: accepts clients (with a password when one is set), echoes what they send, stamping the
// traffic generator's messages, and samples every session. The reports of the clients are kept, not echoed.

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "app_stats.h"
#include "app_transfer.h"
#include "network_server.h"
#include "Tools/type_map.h"

namespace app {

inline constexpr uint16_t DefaultPort = 19030;
// Samples kept per client: a minute. The server's totals keep HistorySamples.
inline constexpr uint32_t PeerHistorySamples = 600;

struct host_config {
	// "0.0.0.0" for every IPv4 address, "::" for IPv6 and IPv4.
	std::string BindHost = "0.0.0.0";
	// 0 lets the system choose.
	uint16_t Port = DefaultPort;
	bool IsUdp = true;
	bool IsTcp = true;
	// Empty: anyone may join.
	std::string Password;
	uint32_t Workers = 2;
	uint32_t MaxClients = 256;
	// Behind a relay such as the impairment proxy: the client's own address from the one the server sees, invalid when not
	// known. Called from the server's threads while it runs.
	std::function<net::endpoint(net::transport_type transport, const net::endpoint& seen)> ClientAddress;
	// Files: the clients download and are pushed from UploadDir, and upload into DownloadDir; created when missing. Empty: not
	// that way. The same folder for both makes what is uploaded downloadable.
	std::filesystem::path UploadDir;
	std::filesystem::path DownloadDir;
	// Of an upload; 0 for no limit.
	uint64_t MaxFileSize = 0;
	// Files of UploadDir pushed to each client that joins.
	std::vector<std::string> PushOnJoin;
};

struct peer_info {
	uint32_t ClientId = 0;
	std::string Name;
	net::endpoint Address;
	net::transport_type Transport = net::transport_type::UDP;
	uint64_t ConnectedUs = 0;
	sample Last;
	// What the client measures, when it reports: its last client_report, received at ReportUs.
	bool HasReport = false;
	uint64_t ReportUs = 0;
	sample Report;
};

// Client name and password, as the joiner sends them and the host reads them.
std::string MakeCredentials(const std::string& name, const std::string& password);

class host final : public net::server_handler {
public:
	explicit host(nv::log_sink& log) : m_LogSink(log), m_Log("server", &log) {}
	~host();

	host(const host&) = delete;
	host& operator=(const host&) = delete;

	// The identity is copied. False with error when the address does not resolve or a socket cannot open.
	bool Start(const host_config& config, const net::crypto::identity_key& identity, std::string& error);
	// Tells the clients the server stops.
	void Stop();
	bool IsRunning() const noexcept { return m_Server != nullptr; }

	net::endpoint UdpAddress() const noexcept;
	net::endpoint TcpAddress() const noexcept;
	net::crypto::public_key IdentityKey() const noexcept;
	net::server_stats Stats() const noexcept;

	// The clients connected, with their last sample, and their report when one came within ReportStaleUs.
	void Peers(std::vector<peer_info>& output) const;
	bool PeerHistory(uint32_t clientId, std::vector<sample>& output) const;
	// The sums over the clients: rates add up, delays are averaged.
	void TotalHistory(std::vector<sample>& output) const;
	bool Kick(uint32_t clientId);

	// Pushes a file of the upload folder to the client. Its transfer id, 0 with error.
	uint32_t Push(uint32_t clientId, std::string_view name, std::string& error);
	bool CancelTransfer(uint32_t clientId, uint32_t id);
	// The transfers of the clients connected, then those of the clients gone, the last MaxFinishedTransfers.
	void Transfers(std::vector<transfer_status>& output) const;
	const transfer_folders& Folders() const noexcept { return m_Folders; }

private:
	struct peer {
		peer_info Info;
		bool IsConnected = false;
		link_sampler Sampler;
		history History{ PeerHistorySamples };
		std::shared_ptr<transfer_link> Transfers;
	};

	std::shared_ptr<transfer_link> FindTransfers(uint32_t clientId) const;

	void OnAuthenticate(net::server& owner, uint32_t clientId, const net::auth_request& request) override;
	void OnConnected(net::server& owner, uint32_t clientId) override;
	void OnMessage(net::server& owner, uint32_t clientId, net::message& received) override;
	void OnDisconnected(net::server& owner, uint32_t clientId, net::close_reason reason) override;
	void OnBulkReady(net::server& owner, uint32_t clientId) override;

	void RunSampler();

	nv::log_sink& m_LogSink;
	nv::logger m_Log;
	host_config m_Config;
	transfer_folders m_Folders;
	std::unique_ptr<net::server> m_Server;

	mutable std::mutex m_Lock;
	nv::map<uint32_t, peer, nv::MapKind::Unordered> m_Peers;
	history m_Total;
	std::deque<transfer_status> m_FinishedTransfers;

	std::thread m_Sampler;
	std::mutex m_StopLock;
	std::condition_variable m_StopSignal;
	bool m_IsStopping = false;
	uint64_t m_StartUs = 0;
};

} // namespace app
