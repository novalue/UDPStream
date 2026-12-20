#include "app_join.h"

#include <algorithm>

#include "app_timer.h"
#include "Tools/type_string.h"

namespace app {

const char* NameOf(join_state state) noexcept {
	switch (state) {
		case join_state::IDLE: return "idle";
		case join_state::RESOLVING: return "resolving";
		case join_state::CONNECTING: return "connecting";
		case join_state::CONNECTED: return "connected";
		case join_state::RECONNECTING: return "reconnecting";
		case join_state::DISCONNECTED: return "disconnected";
	}
	return "?";
}

joiner::~joiner() {
	Stop();
}

bool joiner::Start(const join_config& config, std::string& error) {
	error.clear();
	if (m_Thread.joinable()) {
		error = "already joining";
		return false;
	}
	if (config.Host.empty() && !config.Address.IsValid()) {
		error = "no server given";
		return false;
	}
	if (!config.Traffic.IsValid()) {
		error = nv::string::Format<"invalid traffic: size %^ to %^ bytes, rate 1 to %^ messages per second">(MinTrafficSize, MaxTrafficSize,
			MaxTrafficRate);
		return false;
	}
	if (MakeCredentials(config.Name, config.Password).size() > net::MaxCredentialsSize) {
		error = "the name and password are too long";
		return false;
	}
	for (const std::filesystem::path* folder : { &config.UploadDir, &config.DownloadDir }) {
		std::error_code folderError;
		if (!folder->empty() && !std::filesystem::is_directory(*folder, folderError) && !std::filesystem::create_directories(*folder, folderError)) {
			error = nv::string::Format<"cannot create the folder %^ (%^)">(PathText(*folder), folderError.message()).View();
			return false;
		}
	}
	m_LogPrefix = config.Name.empty() ? nv::string() : nv::string::Format<"%^: ">(config.Name);
	auto transfers = std::make_shared<transfer_link>(transfer_role::CLIENT, transfer_folders{ config.UploadDir, config.DownloadDir, 0 }, m_Log,
		std::string(m_LogPrefix.View()));
	for (const std::string& name : config.Uploads) {
		if (transfers->Send(name, error) == 0) return false;
	}
	for (const std::string& name : config.Downloads) {
		if (transfers->Receive(name, error) == 0) return false;
	}
	if (config.IsListing) transfers->RequestList();

	m_Config = config;
	m_Tracker.Reset();
	m_Sampler.Reset();
	m_Traffic = config.Traffic;
	m_TrafficSent = 0;
	m_HasJoined = false;
	m_HasOffset = false;
	m_OffsetUs = 0;
	m_IsReporting = config.IsReporting;
	m_Unreported.clear();
	{
		std::scoped_lock lock(m_Lock);
		m_Status = {};
		m_Status.Server = m_ServerName = config.Host.empty() ? config.Address.ToString() : HostName(config.Host, config.Port);
		m_Status.Traffic = config.Traffic;
		m_RequestedTraffic = config.Traffic;
		m_TrafficVersionSeen = m_TrafficVersion;
		m_History.Clear();
		m_Histograms = {};
		m_Transfers = std::move(transfers);
	}
	m_IsStopping = false;
	m_Thread = std::thread([this] { Run(); });
	return true;
}

void joiner::Stop() {
	if (!m_Thread.joinable()) return;
	m_IsStopping = true;
	m_Thread.join();
	m_IsStopping = false;
}

void joiner::SetTraffic(const traffic_config& traffic) {
	if (!traffic.IsValid()) return;
	std::scoped_lock lock(m_Lock);
	m_RequestedTraffic = traffic;
	m_Status.Traffic = traffic;
	++m_TrafficVersion;
}

join_status joiner::Status() const {
	std::scoped_lock lock(m_Lock);
	return m_Status;
}

void joiner::History(std::vector<sample>& output) const {
	std::scoped_lock lock(m_Lock);
	m_History.CopyTo(output);
}

void joiner::Histograms(join_histograms& output) const {
	std::scoped_lock lock(m_Lock);
	output = m_Histograms;
}

void joiner::SetState(join_state state) {
	std::scoped_lock lock(m_Lock);
	m_Status.State = state;
}

std::shared_ptr<transfer_link> joiner::Link() const {
	std::scoped_lock lock(m_Lock);
	return m_Transfers;
}

uint32_t joiner::Upload(std::string_view name, std::string& error) {
	const std::shared_ptr<transfer_link> link = Link();
	if (link == nullptr) {
		error = "not started";
		return 0;
	}
	return link->Send(name, error);
}

uint32_t joiner::Download(std::string_view name, std::string& error) {
	const std::shared_ptr<transfer_link> link = Link();
	if (link == nullptr) {
		error = "not started";
		return 0;
	}
	return link->Receive(name, error);
}

bool joiner::CancelTransfer(uint32_t id) {
	const std::shared_ptr<transfer_link> link = Link();
	return link != nullptr && link->Cancel(id);
}

void joiner::ClearFinishedTransfers() {
	if (const std::shared_ptr<transfer_link> link = Link()) link->ClearFinished();
}

void joiner::Transfers(std::vector<transfer_status>& output) const {
	output.clear();
	if (const std::shared_ptr<transfer_link> link = Link()) link->Transfers(output);
}

bool joiner::IsTransferring() const {
	const std::shared_ptr<transfer_link> link = Link();
	return link != nullptr && link->IsBusy();
}

void joiner::RequestFileList() {
	if (const std::shared_ptr<transfer_link> link = Link()) link->RequestList();
}

remote_files joiner::RemoteFiles() const {
	const std::shared_ptr<transfer_link> link = Link();
	return link != nullptr ? link->RemoteFiles() : remote_files{};
}

transfer_folders joiner::Folders() const {
	const std::shared_ptr<transfer_link> link = Link();
	return link != nullptr ? link->Folders() : transfer_folders{};
}

void joiner::Run() {
	[[maybe_unused]] const timer_resolution resolution;
	m_StartUs = m_LastSampleUs = net::NowUs();
	const std::string& server = m_ServerName;

	auto fail = [this](std::string_view error) {
		m_Log.Write<"%^%^">(nv::LogLevel::Issue, m_LogPrefix, error);
		std::scoped_lock lock(m_Lock);
		m_Status.State = join_state::DISCONNECTED;
		m_Status.Error = error;
	};

	net::endpoint address = m_Config.Address;
	if (!address.IsValid()) {
		SetState(join_state::RESOLVING);
		int resolveError = 0;
		address = net::Resolve(m_Config.Host, m_Config.Port, net::ip_family::NONE, resolveError);
		if (!address.IsValid()) return fail(nv::string::Format<"cannot resolve %^ (error %^)">(m_Config.Host, resolveError));
	}

	net::client_config clientConfig;
	clientConfig.ServerAddress = address;
	clientConfig.Transport = m_Config.Transport;
	bool isFirstContact = false;
	if (m_Config.HasIdentity) clientConfig.ServerIdentity = m_Config.Identity;
	else if (m_Config.Hosts == nullptr || !m_Config.Hosts->Find(server, clientConfig.ServerIdentity)) {
		clientConfig.TrustAnyIdentity = true;
		isFirstContact = true;
	}
	{
		std::scoped_lock lock(m_Lock);
		m_Status.Address = address;
		m_Status.IsFirstContact = isFirstContact;
		if (!isFirstContact) m_Status.Identity = clientConfig.ServerIdentity;
		m_Status.State = join_state::CONNECTING;
	}

	m_Client = std::make_unique<net::client>(*this, clientConfig);
	const std::string credentials = MakeCredentials(m_Config.Name, m_Config.Password);
	if (!m_Client->Connect({ reinterpret_cast<const uint8_t*>(credentials.data()), credentials.size() })) {
		m_Client.reset();
		return fail("cannot join " + server + ": invalid configuration");
	}
	const std::string via = address.ToString() == server ? std::string() : " at " + address.ToString();
	m_Log.Info<"%^joining %^%^ over %^%^">(m_LogPrefix, server, via, m_Config.Transport == net::transport_type::UDP ? "UDP" : "TCP",
		isFirstContact ? ", trusting the identity it shows" : "");

	const std::shared_ptr<transfer_link> transfers = Link();
	while (!m_IsStopping) {
		const bool isConnected = m_Client->State() == net::client_state::CONNECTED;
		const bool isSending = isConnected && (m_Traffic.IsEnabled || transfers->IsBusy());
		m_Client->Poll(UINT32_MAX, isSending ? 1 : 10);
		const uint64_t nowUs = net::NowUs();
		{
			std::scoped_lock lock(m_Lock);
			if (m_TrafficVersionSeen != m_TrafficVersion) {
				m_TrafficVersionSeen = m_TrafficVersion;
				m_Traffic = m_RequestedTraffic;
				m_TrafficStartUs = nowUs;
				m_TrafficSent = 0;
			}
		}
		Generate(nowUs);
		transfers->Pump(nowUs, m_RttUs);
		if (m_Client->State() == net::client_state::CONNECTED) m_Client->Flush();
		m_Tracker.Sweep(nowUs);
		if (nowUs - m_LastSampleUs >= SampleIntervalUs) TakeSample(nowUs);
	}

	const bool wasJoined = m_Client->State() != net::client_state::DISCONNECTED;
	transfers->Close(net::NowUs());
	m_Client.reset();
	if (wasJoined) m_Log.Info<"%^left %^">(m_LogPrefix, server);
	std::scoped_lock lock(m_Lock);
	if (m_Status.State != join_state::DISCONNECTED) {
		m_Status.State = join_state::DISCONNECTED;
		m_Status.Reason = net::close_reason::LEAVING;
	}
}

void joiner::Generate(uint64_t nowUs) {
	if (!m_Traffic.IsEnabled || m_Client->State() != net::client_state::CONNECTED) return;
	const uint64_t due = (nowUs - m_TrafficStartUs) * m_Traffic.Rate / 1'000'000;
	if (due <= m_TrafficSent) return;
	// After a stall, 50 ms of messages at most go at once: the others are skipped, not sent in a burst.
	const uint64_t catchUp = (std::max)(uint64_t(1), uint64_t(m_Traffic.Rate) / 20);
	const uint64_t count = (std::min)(due - m_TrafficSent, catchUp);
	m_TrafficSent = due;

	if (m_Buffer.size() != m_Traffic.Size) m_Buffer.assign(m_Traffic.Size, 0x5A);
	for (uint64_t index = 0; index < count; ++index) {
		m_Tracker.Prepare(m_Buffer, nowUs);
		if (m_Client->Send(m_Traffic.Type, m_Buffer, false)) m_Tracker.Sent();
		else m_Tracker.Refused();
	}
	m_Client->Flush();
}

void joiner::TakeSample(uint64_t nowUs) {
	const net::client_stats stats = m_Client->Stats();
	sample value;
	value.TimeUs = nowUs - m_StartUs;
	const bool isConnected = m_Client->State() == net::client_state::CONNECTED;
	m_RttUs = isConnected && stats.HasRtt ? stats.RttUs : 0;
	if (isConnected) {
		m_Sampler.Take(value, stats.Link, stats.RttUs, nowUs);
		m_HasOffset = stats.Link.PeerClock.HasOffset;
		m_OffsetUs = stats.Link.PeerClock.OffsetUs;
	}
	m_Tracker.Take(value, static_cast<double>(nowUs - m_LastSampleUs) / 1e6);
	m_LastSampleUs = nowUs;
	if (m_IsClearRequested.exchange(false)) m_Tracker.ClearHistograms();
	Report(value, nowUs);

	std::scoped_lock lock(m_Lock);
	m_History.Push(value);
	m_Status.Last = value;
	m_Status.Totals = m_Tracker.Totals();
	m_Status.Reconnects = stats.Reconnects;
	m_Status.MessagesDropped = stats.MessagesDropped;
	m_Histograms.RoundTrips = m_Tracker.RoundTrips();
	m_Histograms.Up = m_Tracker.UpDelays();
	m_Histograms.Down = m_Tracker.DownDelays();
}

void joiner::Report(const sample& value, uint64_t nowUs) {
	if (m_Client->State() != net::client_state::CONNECTED) {
		m_Unreported.clear();
		return;
	}
	m_Unreported.push_back(value);
	if (nowUs - m_LastReportUs < ReportIntervalUs) return;
	if (m_IsReporting) {
		const client_report report = MakeReport(Average(m_Unreported, m_Unreported.size()));
		m_Client->Send(net::data_type::RAW, { reinterpret_cast<const uint8_t*>(&report), sizeof(report) }, true);
	}
	m_Unreported.clear();
	m_LastReportUs = nowUs;
}

void joiner::OnConnected(net::client& owner, uint32_t clientId) {
	m_TrafficStartUs = net::NowUs();
	m_TrafficSent = 0;
	m_Sampler.Reset();
	m_Unreported.clear();
	m_LastReportUs = m_TrafficStartUs;
	const net::crypto::public_key identity = owner.ServerIdentity();
	const std::string& server = m_ServerName;

	bool isFirstContact = false;
	{
		std::scoped_lock lock(m_Lock);
		isFirstContact = m_Status.IsFirstContact && m_Status.Identity == net::crypto::public_key{};
		m_Status.State = join_state::CONNECTED;
		m_Status.ClientId = clientId;
		m_Status.Identity = identity;
		m_Status.Reason = net::close_reason::NONE;
		m_Status.Error.clear();
	}
	if (isFirstContact && !m_Config.Host.empty() && m_Config.Hosts != nullptr) {
		if (m_Config.Hosts->Remember(server, identity)) {
			m_Log.Info<"%^first contact with %^: its identity %^ is remembered">(m_LogPrefix, server, Fingerprint(identity));
		}
		else {
			m_Log.Warning<"%^first contact with %^: its identity %^ could not be saved to %^">(m_LogPrefix, server, Fingerprint(identity),
				m_Config.Hosts->File().string());
		}
	}
	m_Log.Info<"%^%^ %^ as client %^, server identity %^">(m_LogPrefix, m_HasJoined ? "joined again" : "joined", server, clientId, Fingerprint(identity));
	m_HasJoined = true;
	net::client* client = &owner;
	Link()->Open([client](std::span<const uint8_t> data, transfer_link::send_kind kind) {
		switch (kind) {
			case transfer_link::send_kind::DATA: return client->SendBulk(data, false);
			case transfer_link::send_kind::ACK: return client->Send(net::data_type::RAW, data, false);
			default: return client->Send(net::data_type::COMMAND, data, false);
		}
	}, m_Config.Transport == net::transport_type::TCP);
}

void joiner::OnMessage(net::client&, net::message& received) {
	if (IsTransferMessage(received.Data())) {
		Link()->OnMessage(received.Data(), net::NowUs());
		return;
	}
	m_Tracker.Echo(received.Data(), net::NowUs(), m_HasOffset, m_OffsetUs);
}

void joiner::OnBulkReady(net::client&) {
	Link()->Refill(net::NowUs());
}

void joiner::OnDisconnected(net::client& owner, net::close_reason reason, bool isReconnecting) {
	Link()->Close(net::NowUs());
	const std::string& server = m_ServerName;
	if (isReconnecting) {
		SetState(join_state::RECONNECTING);
		m_Log.Warning<"%^session with %^ lost (%^): joining again">(m_LogPrefix, server, net::NameOf(reason));
		return;
	}

	std::string error;
	if (owner.Stats().IdentityMismatches != 0) {
		error = server + " shows another identity than the one known for it: someone may pose as it. If its identity changed on purpose, remove its line from "
			+ (m_Config.Hosts != nullptr ? m_Config.Hosts->File().string() : std::string("known_hosts"));
	}
	else if (reason == net::close_reason::AUTH_REJECTED) error = server + " refused to let in: wrong password?";
	else if (reason == net::close_reason::UNREACHABLE) error = server + " does not answer";
	else if (reason != net::close_reason::LEAVING) error = "left " + server + ": " + std::string(net::NameOf(reason));
	if (!error.empty()) m_Log.Write<"%^%^">(nv::LogLevel::Issue, m_LogPrefix, error);

	std::scoped_lock lock(m_Lock);
	m_Status.State = join_state::DISCONNECTED;
	m_Status.ClientId = 0;
	m_Status.Reason = reason;
	m_Status.Error = std::move(error);
}

} // namespace app
