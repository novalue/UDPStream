#pragma once

// The application's client: joins a server, runs the traffic generator, and samples the session. Its own thread resolves
// the address, connects, makes the handler calls and sends; the other functions are for any thread.
//
// The server's identity is checked as known_hosts tells: a server joined before must show the identity it showed then.
// One never joined is trusted at the first contact and remembered.

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "app_host.h"
#include "app_stats.h"
#include "app_store.h"
#include "app_traffic.h"
#include "app_transfer.h"
#include "network_client.h"

namespace app {

struct join_config {
	// "host" or an address; Port separately. Together they name the server in known_hosts.
	std::string Host;
	uint16_t Port = DefaultPort;
	// Reach the server here instead of resolving Host: the unified window passes its proxy.
	net::endpoint Address;
	net::transport_type Transport = net::transport_type::UDP;
	std::string Name;
	std::string Password;
	traffic_config Traffic;
	// Send the server a client_report every ReportIntervalUs, so that it shows what this client measures.
	bool IsReporting = false;
	// The identity to require, when known otherwise (the unified window knows its own server). Without it, Hosts decides.
	bool HasIdentity = false;
	net::crypto::public_key Identity{};
	// Null: every server is trusted at each first contact, and nothing is remembered.
	known_hosts* Hosts = nullptr;
	// Files: uploaded from UploadDir, downloaded and pushed into DownloadDir; created when missing. Empty: not that way.
	std::filesystem::path UploadDir;
	std::filesystem::path DownloadDir;
	// Started once joined: files of UploadDir to upload, and of the server's upload folder to download.
	std::vector<std::string> Uploads;
	std::vector<std::string> Downloads;
	// Ask for the server's files once joined.
	bool IsListing = false;
};

enum class join_state : uint8_t {
	IDLE,          // before Start
	RESOLVING,
	CONNECTING,
	CONNECTED,
	RECONNECTING,
	DISCONNECTED,  // given up, or left: see the status' Error and Reason
};

const char* NameOf(join_state state) noexcept;

struct join_status {
	join_state State = join_state::IDLE;
	uint32_t ClientId = 0;
	// "host:port" as in known_hosts, and the address reached.
	std::string Server;
	net::endpoint Address;
	// The identity pinned, and whether it was taken at this first contact.
	net::crypto::public_key Identity{};
	bool IsFirstContact = false;
	net::close_reason Reason = net::close_reason::NONE;
	std::string Error;
	uint32_t Reconnects = 0;
	uint64_t MessagesDropped = 0;
	traffic_config Traffic;
	traffic_totals Totals;
	sample Last;
};

struct join_histograms {
	delay_histogram RoundTrips;
	delay_histogram Up;
	delay_histogram Down;
};

class joiner final : public net::client_handler {
public:
	explicit joiner(nv::log_sink& log) : m_Log("client", &log) {}
	~joiner();

	joiner(const joiner&) = delete;
	joiner& operator=(const joiner&) = delete;

	// Starts the thread; what follows shows in Status and the log. False when the configuration is invalid or it runs.
	bool Start(const join_config& config, std::string& error);
	// Leaves the server and ends the thread.
	void Stop();
	// Tells the thread to leave without waiting for it, so that several joiners leave together; Stop then waits.
	void RequestStop() noexcept { m_IsStopping = true; }
	bool IsRunning() const noexcept { return m_Thread.joinable(); }

	// Takes effect at once, the generator's schedule starting over.
	void SetTraffic(const traffic_config& traffic);
	// Takes effect at the next report.
	void SetReporting(bool isReporting) noexcept { m_IsReporting = isReporting; }
	join_status Status() const;
	void History(std::vector<sample>& output) const;
	void Histograms(join_histograms& output) const;
	void ClearHistograms() noexcept { m_IsClearRequested = true; }

	// Files. They wait while not joined, and those interrupted start again, resuming, once joined again. Ids, 0 with error.
	uint32_t Upload(std::string_view name, std::string& error);
	uint32_t Download(std::string_view name, std::string& error);
	bool CancelTransfer(uint32_t id);
	void ClearFinishedTransfers();
	void Transfers(std::vector<transfer_status>& output) const;
	// True while a transfer is not finished.
	bool IsTransferring() const;
	// The server's upload folder, in RemoteFiles once it answers.
	void RequestFileList();
	remote_files RemoteFiles() const;
	transfer_folders Folders() const;

private:
	std::shared_ptr<transfer_link> Link() const;

	void OnConnected(net::client& owner, uint32_t clientId) override;
	void OnMessage(net::client& owner, net::message& received) override;
	void OnDisconnected(net::client& owner, net::close_reason reason, bool isReconnecting) override;
	void OnBulkReady(net::client& owner) override;

	void Run();
	void Generate(uint64_t nowUs);
	void TakeSample(uint64_t nowUs);
	void Report(const sample& value, uint64_t nowUs);
	void SetState(join_state state);

	nv::logger m_Log;
	join_config m_Config;
	std::string m_ServerName;
	// "name: " before the log lines of a named client, telling apart several in one log.
	nv::string m_LogPrefix;
	std::thread m_Thread;
	std::atomic<bool> m_IsStopping{ false };
	std::atomic<bool> m_IsClearRequested{ false };
	std::atomic<bool> m_IsReporting{ false };

	// The thread's.
	std::unique_ptr<net::client> m_Client;
	echo_tracker m_Tracker;
	link_sampler m_Sampler;
	std::vector<uint8_t> m_Buffer;
	traffic_config m_Traffic;
	uint64_t m_TrafficStartUs = 0;
	uint64_t m_TrafficSent = 0;
	uint64_t m_StartUs = 0;
	uint64_t m_LastSampleUs = 0;
	// The session's round trip at the last sample, for the transfers' window.
	uint64_t m_RttUs = 0;
	// The samples since the last report.
	std::vector<sample> m_Unreported;
	uint64_t m_LastReportUs = 0;
	bool m_HasOffset = false;
	bool m_HasJoined = false;
	int64_t m_OffsetUs = 0;

	// Shared, under m_Lock.
	mutable std::mutex m_Lock;
	join_status m_Status;
	traffic_config m_RequestedTraffic;
	uint64_t m_TrafficVersion = 0;
	uint64_t m_TrafficVersionSeen = 0;
	history m_History;
	join_histograms m_Histograms;
	// Made by Start, kept until the next.
	std::shared_ptr<transfer_link> m_Transfers;
};

} // namespace app
