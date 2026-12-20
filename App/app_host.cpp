#include "app_host.h"

#include <algorithm>

#include "app_traffic.h"
#include "Tools/type_string.h"

namespace app {

std::string MakeCredentials(const std::string& name, const std::string& password) {
	return name + '\n' + password;
}

// Time taken does not depend on where they differ.
static bool SameText(std::string_view left, std::string_view right) noexcept {
	uint8_t difference = left.size() == right.size() ? 0 : 1;
	const size_t size = left.size() < right.size() ? left.size() : right.size();
	for (size_t index = 0; index < size; ++index) difference |= static_cast<uint8_t>(left[index] ^ right[index]);
	return difference == 0;
}

host::~host() {
	Stop();
}

bool host::Start(const host_config& config, const net::crypto::identity_key& identity, std::string& error) {
	error.clear();
	if (m_Server) {
		error = "the server runs already";
		return false;
	}
	if (!config.IsUdp && !config.IsTcp) {
		error = "neither UDP nor TCP is enabled";
		return false;
	}
	int resolveError = 0;
	const net::endpoint address = net::Resolve(config.BindHost, config.Port, net::ip_family::NONE, resolveError);
	if (!address.IsValid()) {
		error = nv::string::Format<"cannot resolve %^ (error %^)">(config.BindHost, resolveError);
		return false;
	}

	net::server_config serverConfig;
	if (config.IsUdp) serverConfig.UdpAddress = address;
	if (config.IsTcp) serverConfig.TcpAddress = address;
	serverConfig.Workers.Threads = config.Workers;
	serverConfig.MaxSessions = config.MaxClients;
	serverConfig.LogSink = &m_LogSink;
	m_Config = config;
	m_Server = std::make_unique<net::server>(*this, identity, serverConfig);
	if (!m_Server->Start()) {
		error = nv::string::Format<"cannot open the server's sockets on %^ (error %^)">(address.ToString(), m_Server->LastError());
		m_Server.reset();
		return false;
	}

	m_StartUs = net::NowUs();
	{
		std::scoped_lock lock(m_Lock);
		m_Total.Clear();
	}
	m_IsStopping = false;
	m_Sampler = std::thread([this] { RunSampler(); });

	m_Log.Info<"server started:%^%^">(config.IsUdp ? nv::string::Format<" UDP %^">(m_Server->UdpAddress().ToString()) : nv::string(),
		config.IsTcp ? nv::string::Format<" TCP %^">(m_Server->TcpAddress().ToString()) : nv::string());
	return true;
}

void host::Stop() {
	if (!m_Server) return;
	{
		std::scoped_lock lock(m_StopLock);
		m_IsStopping = true;
	}
	m_StopSignal.notify_all();
	if (m_Sampler.joinable()) m_Sampler.join();
	m_Server->Stop();
	m_Server.reset();
	{
		std::scoped_lock lock(m_Lock);
		m_Peers.Clear();
	}
	m_Log.Info<"server stopped">();
}

net::endpoint host::UdpAddress() const noexcept {
	return m_Server ? m_Server->UdpAddress() : net::endpoint{};
}

net::endpoint host::TcpAddress() const noexcept {
	return m_Server ? m_Server->TcpAddress() : net::endpoint{};
}

net::crypto::public_key host::IdentityKey() const noexcept {
	return m_Server ? m_Server->IdentityKey() : net::crypto::public_key{};
}

net::server_stats host::Stats() const noexcept {
	return m_Server ? m_Server->Stats() : net::server_stats{};
}

void host::Peers(std::vector<peer_info>& output) const {
	struct join_key {
		uint64_t ConnectedUs;
		uint32_t ClientId;
		const peer_info* Info;
	};
	output.clear();
	std::vector<join_key> order;
	std::scoped_lock lock(m_Lock);
	order.reserve(m_Peers.Size());
	for (const auto& [clientId, value] : m_Peers) {
		if (value.IsConnected) order.push_back({ value.Info.ConnectedUs, clientId, &value.Info });
	}
	// In the order they joined. Sorting the keys, not the copies: a peer_info is too large to move around.
	std::sort(order.begin(), order.end(), [](const join_key& left, const join_key& right) {
		return left.ConnectedUs != right.ConnectedUs ? left.ConnectedUs < right.ConnectedUs : left.ClientId < right.ClientId;
	});
	output.reserve(order.size());
	const uint64_t nowUs = net::NowUs();
	for (const join_key& key : order) {
		output.push_back(*key.Info);
		peer_info& info = output.back();
		if (info.HasReport && nowUs - info.ReportUs > ReportStaleUs) info.HasReport = false;
	}
}

bool host::PeerHistory(uint32_t clientId, std::vector<sample>& output) const {
	std::scoped_lock lock(m_Lock);
	const peer* found = m_Peers.Find(clientId);
	if (found == nullptr) return false;
	found->History.CopyTo(output);
	return true;
}

void host::TotalHistory(std::vector<sample>& output) const {
	std::scoped_lock lock(m_Lock);
	m_Total.CopyTo(output);
}

bool host::Kick(uint32_t clientId) {
	return m_Server && m_Server->Disconnect(clientId, net::close_reason::KICKED);
}

void host::OnAuthenticate(net::server& owner, uint32_t clientId, const net::auth_request& request) {
	const std::string_view credentials(reinterpret_cast<const char*>(request.Credentials.data()), request.Credentials.size());
	const size_t separator = credentials.find('\n');
	const std::string_view name = credentials.substr(0, separator);
	const std::string_view password = separator == std::string_view::npos ? std::string_view{} : credentials.substr(separator + 1);
	const std::string shownName = name.empty() ? std::string(nv::string::Format<"client %^">(clientId).View()) : std::string(name);
	const char* transport = request.Transport == net::transport_type::UDP ? "UDP" : "TCP";
	net::endpoint address = request.Address;
	if (m_Config.ClientAddress) {
		const net::endpoint client = m_Config.ClientAddress(request.Transport, request.Address);
		if (client.IsValid()) address = client;
	}

	if (!m_Config.Password.empty() && !SameText(password, m_Config.Password)) {
		m_Log.Warning<"%^ (%^, %^) refused: wrong password">(shownName, address.ToString(), transport);
		owner.Reject(clientId, net::close_reason::AUTH_REJECTED);
		return;
	}
	{
		std::scoped_lock lock(m_Lock);
		peer& entry = m_Peers.FindOrAdd(clientId);
		entry.Info.ClientId = clientId;
		entry.Info.Name = shownName;
		entry.Info.Address = address;
		entry.Info.Transport = request.Transport;
	}
	owner.Accept(clientId);
}

void host::OnConnected(net::server&, uint32_t clientId) {
	std::string name;
	net::endpoint address;
	net::transport_type transport = net::transport_type::UDP;
	{
		std::scoped_lock lock(m_Lock);
		peer* found = m_Peers.Find(clientId);
		if (found == nullptr) return;
		found->IsConnected = true;
		found->Info.ConnectedUs = net::NowUs();
		name = found->Info.Name;
		address = found->Info.Address;
		transport = found->Info.Transport;
	}
	m_Log.Info<"%^ joined from %^ over %^">(name, address.ToString(), transport == net::transport_type::UDP ? "UDP" : "TCP");
}

void host::OnMessage(net::server& owner, uint32_t clientId, net::message& received) {
	const uint64_t nowUs = net::NowUs();
	sample report;
	if (ReadReport(received.Data(), report)) {
		report.TimeUs = nowUs - m_StartUs;
		std::scoped_lock lock(m_Lock);
		if (peer* found = m_Peers.Find(clientId)) {
			found->Info.HasReport = true;
			found->Info.ReportUs = nowUs;
			found->Info.Report = report;
		}
		return;
	}
	StampEcho(received.Data(), nowUs);
	owner.Send(clientId, received.Info.Type, received.Data(), false);
}

void host::OnDisconnected(net::server&, uint32_t clientId, net::close_reason reason) {
	std::string name;
	bool wasConnected = false;
	{
		std::scoped_lock lock(m_Lock);
		peer* found = m_Peers.Find(clientId);
		if (found == nullptr) return;
		wasConnected = found->IsConnected;
		if (wasConnected) name = std::move(found->Info.Name);
		m_Peers.Remove(clientId);
	}
	if (wasConnected) m_Log.Info<"%^ left: %^">(name, net::NameOf(reason));
}

void host::RunSampler() {
	std::vector<uint32_t> clientIds;
	std::vector<net::session_stats> stats;
	uint64_t nextUs = net::NowUs() + SampleIntervalUs;
	for (;;) {
		{
			std::unique_lock lock(m_StopLock);
			const uint64_t nowUs = net::NowUs();
			const uint64_t waitUs = nextUs > nowUs ? nextUs - nowUs : 0;
			if (m_StopSignal.wait_for(lock, std::chrono::microseconds(waitUs), [this] { return m_IsStopping; })) return;
		}
		const uint64_t nowUs = net::NowUs();
		nextUs += SampleIntervalUs;
		if (nextUs <= nowUs) nextUs = nowUs + SampleIntervalUs;

		clientIds.clear();
		{
			std::scoped_lock lock(m_Lock);
			for (const auto& [clientId, value] : m_Peers) {
				if (value.IsConnected) clientIds.push_back(clientId);
			}
		}
		stats.assign(clientIds.size(), {});
		for (size_t index = 0; index < clientIds.size(); ++index) {
			if (!m_Server->SessionStats(clientIds[index], stats[index])) clientIds[index] = 0;
		}

		sample total;
		total.TimeUs = nowUs - m_StartUs;
		uint32_t counted = 0;
		uint32_t clocks = 0;
		std::scoped_lock lock(m_Lock);
		for (size_t index = 0; index < clientIds.size(); ++index) {
			peer* found = clientIds[index] != 0 ? m_Peers.Find(clientIds[index]) : nullptr;
			if (found == nullptr) continue;
			peer& entry = *found;
			sample value;
			value.TimeUs = total.TimeUs;
			entry.Sampler.Take(value, stats[index].Link, stats[index].RttUs, nowUs);
			entry.History.Push(value);
			entry.Info.Last = value;

			++counted;
			total.RttMs += value.RttMs;
			total.LossPercent += value.LossPercent;
			if (value.HasClock) {
				++clocks;
				total.OutboundDelayMs += value.OutboundDelayMs;
				total.InboundDelayMs += value.InboundDelayMs;
			}
			total.SendRate += value.SendRate;
			total.ReceiveRate += value.ReceiveRate;
			total.TargetRate += value.TargetRate;
			total.AckedRate += value.AckedRate;
			total.ResendRate += value.ResendRate;
			total.QueuedBytes += value.QueuedBytes;
			total.MessagesSentRate += value.MessagesSentRate;
			total.MessagesReceivedRate += value.MessagesReceivedRate;
		}
		if (counted != 0) {
			total.RttMs /= static_cast<float>(counted);
			total.LossPercent /= static_cast<float>(counted);
		}
		if (clocks != 0) {
			total.HasClock = true;
			total.OutboundDelayMs /= static_cast<float>(clocks);
			total.InboundDelayMs /= static_cast<float>(clocks);
		}
		m_Total.Push(total);
	}
}

} // namespace app
