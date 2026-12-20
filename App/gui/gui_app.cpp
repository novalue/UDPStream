#include "gui_app.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <fstream>
#include <limits>

namespace gui {

const char* NameOf(app_mode mode) noexcept {
	switch (mode) {
		case app_mode::START: return "Start";
		case app_mode::LOCAL: return "Local test";
		case app_mode::SERVER: return "Server";
		case app_mode::CLIENT: return "Client";
		case app_mode::PROXY: return "Proxy";
	}
	return "";
}

static std::string_view Trim(std::string_view text) noexcept {
	while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
	while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r')) text.remove_suffix(1);
	return text;
}

// Empty text leaves the port as it is.
static bool ParsePort(std::string_view text, uint16_t& port) {
	text = Trim(text);
	if (text.empty()) return true;
	uint32_t value = 0;
	const auto [end, result] = std::from_chars(text.data(), text.data() + text.size(), value);
	if (result != std::errc{} || end != text.data() + text.size() || value > 65535) return false;
	port = static_cast<uint16_t>(value);
	return true;
}

static bool ParseUnsigned(std::string_view text, uint32_t& value) {
	text = Trim(text);
	const auto [end, result] = std::from_chars(text.data(), text.data() + text.size(), value);
	return result == std::errc{} && end == text.data() + text.size() && !text.empty();
}

static std::filesystem::path Utf8Path(std::string_view text) {
	return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}

// The files shown that can be sent are read again this often.
static constexpr uint64_t LocalFilesIntervalUs = 2'000'000;

static constexpr std::string_view LayoutNames[] = { "dashboard", "tabs", "sidebar" };
static constexpr uint32_t RangeValues[] = { 30, 60, 300 };

application::application() {
	m_Forms[0].Name = "local";
	m_Forms[1].Port = nv::string::From(app::DefaultPort);
	m_Forms[2].Server = "127.0.0.1";
	m_Forms[3].Server = nv::string::Format<"127.0.0.1:%^">(app::DefaultPort);
	m_SteadyBaseUs = net::NowUs();
	m_WallBaseUs = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
	LoadSettings();
}

application::~application() {
	Stop();
}

float application::RangeSeconds() const noexcept {
	return static_cast<float>(RangeValues[std::clamp(m_Settings.Range, 0, 2)]);
}

// Settings.

void application::LoadSettings() {
	const std::filesystem::path directory = app::ConfigDirectory();
	if (directory.empty()) return;
	std::ifstream file(directory / "gui.ini");
	std::string line;
	while (std::getline(file, line)) {
		const size_t equal = line.find('=');
		if (equal == std::string::npos) continue;
		const std::string_view name = Trim(std::string_view(line).substr(0, equal));
		const std::string value(Trim(std::string_view(line).substr(equal + 1)));
		uint32_t number = 0;
		const bool isNumber = ParseUnsigned(value, number);
		if (name == "theme") m_Settings.IsDark = value != "light";
		else if (name == "layout") {
			for (int32_t index = 0; index < 3; ++index) {
				if (value == LayoutNames[index]) m_Settings.Layout = index;
			}
		}
		else if (name == "range" && isNumber) {
			for (int32_t index = 0; index < 3; ++index) {
				if (number == RangeValues[index]) m_Settings.Range = index;
			}
		}
		else if (name == "local.port") m_Forms[0].Port = value;
		else if (name == "local.transport") m_Forms[0].Transport = value == "tcp" ? 1 : 0;
		else if (name == "local.name") m_Forms[0].Name = value;
		else if (name == "local.clients") m_Forms[0].Clients = value;
		else if (name == "server.bind") m_Forms[1].Bind = value;
		else if (name == "server.port") m_Forms[1].Port = value;
		else if (name == "server.udp") m_Forms[1].IsUdp = value != "0";
		else if (name == "server.tcp") m_Forms[1].IsTcp = value != "0";
		else if (name == "server.impair") m_Forms[1].IsImpaired = value == "1";
		else if (name == "server.upload") m_Forms[1].UploadDir = value;
		else if (name == "server.download") m_Forms[1].DownloadDir = value;
		else if (name == "client.server") m_Forms[2].Server = value;
		else if (name == "client.transport") m_Forms[2].Transport = value == "tcp" ? 1 : 0;
		else if (name == "client.name") m_Forms[2].Name = value;
		else if (name == "client.impair") m_Forms[2].IsImpaired = value == "1";
		else if (name == "client.upload") m_Forms[2].UploadDir = value;
		else if (name == "client.download") m_Forms[2].DownloadDir = value;
		else if (name == "proxy.listen") m_Forms[3].Listen = value;
		else if (name == "proxy.server") m_Forms[3].Server = value;
		else if (name == "traffic.enabled") m_Traffic.IsEnabled = value != "0";
		else if (name == "traffic.type") app::ParseTrafficType(value, m_Traffic.Type);
		else if (name == "traffic.size" && isNumber) m_Traffic.Size = std::clamp(number, app::MinTrafficSize, app::MaxTrafficSize);
		else if (name == "traffic.rate" && isNumber) m_Traffic.Rate = std::clamp(number, 1u, app::MaxTrafficRate);
		else if (name == "traffic.report") m_IsReporting = value != "0";
	}
	if (!m_Forms[1].IsUdp && !m_Forms[1].IsTcp) m_Forms[1].IsUdp = m_Forms[1].IsTcp = true;
}

void application::SaveSettings() const {
	const std::filesystem::path directory = app::ConfigDirectory();
	if (directory.empty()) return;
	std::ofstream file(directory / "gui.ini", std::ios::trunc);
	if (!file) return;
	file << "theme=" << (m_Settings.IsDark ? "dark" : "light") << '\n';
	file << "layout=" << LayoutNames[std::clamp(m_Settings.Layout, 0, 2)] << '\n';
	file << "range=" << RangeValues[std::clamp(m_Settings.Range, 0, 2)] << '\n';
	file << "local.port=" << m_Forms[0].Port << '\n';
	file << "local.transport=" << (m_Forms[0].Transport == 1 ? "tcp" : "udp") << '\n';
	file << "local.name=" << m_Forms[0].Name << '\n';
	file << "local.clients=" << m_Forms[0].Clients << '\n';
	file << "server.bind=" << m_Forms[1].Bind << '\n';
	file << "server.port=" << m_Forms[1].Port << '\n';
	file << "server.udp=" << (m_Forms[1].IsUdp ? 1 : 0) << '\n';
	file << "server.tcp=" << (m_Forms[1].IsTcp ? 1 : 0) << '\n';
	file << "server.impair=" << (m_Forms[1].IsImpaired ? 1 : 0) << '\n';
	file << "server.upload=" << m_Forms[1].UploadDir << '\n';
	file << "server.download=" << m_Forms[1].DownloadDir << '\n';
	file << "client.server=" << m_Forms[2].Server << '\n';
	file << "client.transport=" << (m_Forms[2].Transport == 1 ? "tcp" : "udp") << '\n';
	file << "client.name=" << m_Forms[2].Name << '\n';
	file << "client.impair=" << (m_Forms[2].IsImpaired ? 1 : 0) << '\n';
	file << "client.upload=" << m_Forms[2].UploadDir << '\n';
	file << "client.download=" << m_Forms[2].DownloadDir << '\n';
	file << "proxy.listen=" << m_Forms[3].Listen << '\n';
	file << "proxy.server=" << m_Forms[3].Server << '\n';
	file << "traffic.enabled=" << (m_Traffic.IsEnabled ? 1 : 0) << '\n';
	file << "traffic.type=" << app::TrafficTypeName(m_Traffic.Type) << '\n';
	file << "traffic.size=" << m_Traffic.Size << '\n';
	file << "traffic.rate=" << m_Traffic.Rate << '\n';
	file << "traffic.report=" << (m_IsReporting ? 1 : 0) << '\n';
}

bool application::ParseArguments(int argc, char** argv, std::string& error) {
	int index = 1;
	if (argc >= 2 && argv[1][0] != '-') {
		const std::string_view mode = argv[1];
		if (mode == "local") m_Mode = app_mode::LOCAL;
		else if (mode == "server") m_Mode = app_mode::SERVER;
		else if (mode == "client") m_Mode = app_mode::CLIENT;
		else if (mode == "proxy") m_Mode = app_mode::PROXY;
		else {
			error = "unknown mode " + std::string(mode) + ": local, server, client or proxy";
			return false;
		}
		m_IsStartRequested = true;
		index = 2;
	}
	session_form& form = Form();
	std::vector<std::string_view> positional;
	for (; index < argc; ++index) {
		const std::string_view argument = argv[index];
		if (!argument.starts_with("--")) {
			positional.push_back(argument);
			continue;
		}
		const std::string_view name = argument.substr(2);
		if (name == "dark" || name == "light") m_Settings.IsDark = name == "dark";
		else if (name == "tcp") {
			form.Transport = 1;
			form.IsUdp = false;
			form.IsTcp = true;
		}
		else if (name == "udp") {
			form.Transport = 0;
			form.IsUdp = true;
			form.IsTcp = false;
		}
		else if (name == "no-traffic") m_Traffic.IsEnabled = false;
		else if (name == "no-report") m_IsReporting = false;
		else if (name == "impair") form.IsImpaired = true;
		else {
			if (index + 1 >= argc) {
				error = "--" + std::string(name) + " needs a value";
				return false;
			}
			const std::string_view value = argv[++index];
			uint32_t number = 0;
			const bool isNumber = ParseUnsigned(value, number);
			if (name == "port") form.Port = value;
			else if (name == "bind") form.Bind = value;
			else if (name == "name") form.Name = value;
			else if (name == "password") form.Password = value;
			// The command line's text, in the code page on Windows, made UTF-8 as the form holds it.
			else if (name == "upload-dir" && HasFiles()) form.UploadDir = app::PathText(std::filesystem::path(std::string(value)));
			else if (name == "download-dir" && HasFiles()) form.DownloadDir = app::PathText(std::filesystem::path(std::string(value)));
			else if (name == "clients" && m_Mode == app_mode::LOCAL && isNumber && number >= 1 && number <= app::MaxLocalClients) {
				form.Clients = value;
			}
			else if (name == "type" && app::ParseTrafficType(value, m_Traffic.Type)) {}
			else if (name == "size" && isNumber && number >= app::MinTrafficSize && number <= app::MaxTrafficSize) m_Traffic.Size = number;
			else if (name == "rate" && isNumber && number <= app::MaxTrafficRate) {
				m_Traffic.IsEnabled = number != 0;
				if (number != 0) m_Traffic.Rate = number;
			}
			else if (name == "layout" && value == "dashboard") m_Settings.Layout = 0;
			else if (name == "layout" && value == "tabs") m_Settings.Layout = 1;
			else if (name == "layout" && value == "sidebar") m_Settings.Layout = 2;
			else if (name == "capture") m_CaptureFile = value;
			else if (name == "capture-after" && isNumber) m_CaptureSeconds = number;
			else {
				error = "--" + std::string(name) + " " + std::string(value) + " is not understood";
				return false;
			}
		}
	}
	const size_t expected = m_Mode == app_mode::CLIENT ? 1 : m_Mode == app_mode::PROXY ? 2 : 0;
	if (positional.size() > expected) {
		error = "unexpected " + std::string(positional[expected]);
		return false;
	}
	if (m_Mode == app_mode::CLIENT && positional.size() == 1) form.Server = positional[0];
	if (m_Mode == app_mode::PROXY && positional.size() >= 1) form.Listen = positional[0];
	if (m_Mode == app_mode::PROXY && positional.size() == 2) form.Server = positional[1];
	if (!m_CaptureFile.empty() && m_CaptureSeconds == 0) m_CaptureSeconds = 3;
	return true;
}

// Sessions.

bool application::IsRunning() const noexcept {
	return m_Local != nullptr || m_Host != nullptr || m_Join != nullptr || m_Proxy != nullptr;
}

app::host* application::Host() noexcept {
	return m_Local != nullptr ? &m_Local->Host : m_Host.get();
}

app::joiner* application::Join() noexcept {
	if (m_Local == nullptr) return m_Join.get();
	if (m_Local->Joins.empty()) return nullptr;
	return m_Local->Joins[std::min(m_SelectedJoin, m_Local->Joins.size() - 1)].get();
}

nv::string application::JoinName(size_t index) const {
	if (m_Mode != app_mode::LOCAL) return {};
	if (m_JoinIds.size() <= 1) return m_LocalName;
	return nv::string::Format<"%^-%^">(m_LocalName, index + 1);
}

void application::SelectJoin(size_t index) {
	if (index == m_SelectedJoin) return;
	// A change still pending goes to the client it was made for.
	if (m_IsTrafficPending) ApplyTraffic();
	m_SelectedJoin = index;
	if (app::joiner* join = Join()) m_JoinTraffic = join->Status().Traffic;
	LoadJoinImpairment();
	m_Samples.clear();
	m_Histograms = {};
	m_LastFetchUs = 0;
}

void application::ApplyTraffic() {
	m_IsTrafficPending = false;
	if (IsTrafficPerClient()) {
		if (app::joiner* join = Join()) join->SetTraffic(m_JoinTraffic);
	}
	else if (m_Local != nullptr) {
		for (const std::unique_ptr<app::joiner>& join : m_Local->Joins) join->SetTraffic(m_Traffic);
	}
	else if (app::joiner* join = Join()) {
		join->SetTraffic(m_Traffic);
	}
}

uint32_t application::ShownEntrance() const noexcept {
	if (m_Local == nullptr || m_Local->Joins.empty()) return 0;
	return static_cast<uint32_t>(std::min(m_SelectedJoin, m_Local->Joins.size() - 1));
}

void application::LoadJoinImpairment() {
	if (m_Local == nullptr || !m_Local->Proxy.IsRunning()) return;
	m_JoinImpairments[0] = m_Local->Proxy.Impairment(app::proxy_direction::TO_SERVER, ShownEntrance());
	m_JoinImpairments[1] = m_Local->Proxy.Impairment(app::proxy_direction::TO_CLIENT, ShownEntrance());
}

app::proxy* application::Proxy() noexcept {
	if (m_Local != nullptr) return m_Local->Proxy.IsRunning() ? &m_Local->Proxy : nullptr;
	return m_Proxy.get();
}

bool application::HasImpairment() const noexcept {
	switch (m_Mode) {
		case app_mode::LOCAL:
		case app_mode::PROXY: return true;
		case app_mode::SERVER:
		case app_mode::CLIENT: return m_Forms[static_cast<size_t>(m_Mode) - 1].IsImpaired;
		case app_mode::START: break;
	}
	return false;
}

bool application::IsTcpOnly() const noexcept {
	switch (m_Mode) {
		case app_mode::LOCAL:
		case app_mode::CLIENT: return m_Forms[static_cast<size_t>(m_Mode) - 1].Transport == 1;
		case app_mode::SERVER: return !m_Forms[1].IsUdp;
		case app_mode::PROXY:
		case app_mode::START: break;
	}
	return false;
}

std::filesystem::path application::FolderOf(app_mode mode, bool isUpload, bool isDefault) const {
	if (mode != app_mode::SERVER && mode != app_mode::CLIENT) return {};
	const session_form& form = m_Forms[static_cast<size_t>(mode) - 1];
	const std::string_view given = Trim(isUpload ? form.UploadDir : form.DownloadDir);
	if (!isDefault && !given.empty()) return Utf8Path(given);
	const std::filesystem::path base = app::FilesDirectory();
	if (base.empty()) return {};
	const char* const name = isUpload ? "upload" : "download";
	return mode == app_mode::SERVER ? base / "server" / name : base / name;
}

void application::SetMode(app_mode mode) {
	Stop();
	m_Mode = mode;
	m_Tab = 0;
	m_Error.clear();
	ClearData();
	if (m_Window != nullptr) m_Window->SetTitle(mode == app_mode::START ? "nvnet" : std::string("nvnet - ") + NameOf(mode));
}

void application::Start() {
	Stop();
	ClearData();
	m_Error.clear();
	m_SessionStartUs = net::NowUs();
	std::string error;
	bool isStarted = false;
	switch (m_Mode) {
		case app_mode::LOCAL: isStarted = StartLocal(error); break;
		case app_mode::SERVER: isStarted = StartServer(error); break;
		case app_mode::CLIENT: isStarted = StartClient(error); break;
		case app_mode::PROXY: isStarted = StartProxy(error); break;
		case app_mode::START: return;
	}
	if (!isStarted) {
		m_Error = error;
		Note<"could not start: %^">(nv::LogLevel::Issue, error);
		Stop();
	}
	m_LastFetchUs = 0;
	SaveSettings();
}

// The server identity, a warning noted when it could not be saved.
static net::crypto::identity_key LoadServerIdentity(std::string& warning) {
	return app::LoadIdentity(warning);
}

bool application::StartLocal(std::string& error) {
	const session_form& form = m_Forms[0];
	app::local_config config;
	config.Host.BindHost = "127.0.0.1";
	config.Host.Port = 0;
	if (!ParsePort(form.Port, config.Host.Port)) {
		error = "the port is a number up to 65535";
		return false;
	}
	config.Host.IsUdp = config.Host.IsTcp = true;
	config.Host.Password = form.Password;
	config.ToServer = m_Impairments[0];
	config.ToClient = m_Impairments[1];
	config.Transport = form.Transport == 1 ? net::transport_type::TCP : net::transport_type::UDP;
	if (!Trim(form.Name).empty()) config.Name = Trim(form.Name);
	if (!Trim(form.Clients).empty() && (!ParseUnsigned(Trim(form.Clients), config.Clients) || config.Clients < 1 ||
										   config.Clients > app::MaxLocalClients)) {
		error = nv::string::Format<"the clients are 1 to %^">(app::MaxLocalClients);
		return false;
	}
	config.Traffic = m_Traffic;
	config.IsReporting = m_IsReporting;
	m_JoinTraffic = m_Traffic;
	m_JoinImpairments[0] = m_Impairments[0];
	m_JoinImpairments[1] = m_Impairments[1];
	m_LocalName = config.Name;
	m_JoinIds.assign(config.Clients, 0);
	std::string warning;
	const net::crypto::identity_key identity = LoadServerIdentity(warning);
	if (!warning.empty()) Note<"warning: %^">(nv::LogLevel::Warning, warning);
	m_Local = std::make_unique<app::local_node>(m_Log);
	if (!m_Local->Start(config, identity, error)) {
		m_Local.reset();
		return false;
	}
	return true;
}

bool application::StartServer(std::string& error) {
	const session_form& form = m_Forms[1];
	app::host_config config;
	config.BindHost = Trim(form.Bind).empty() ? "0.0.0.0" : std::string(Trim(form.Bind));
	if (!ParsePort(form.Port, config.Port)) {
		error = "the port is a number up to 65535";
		return false;
	}
	config.IsUdp = form.IsUdp;
	config.IsTcp = form.IsTcp;
	if (!config.IsUdp && !config.IsTcp) {
		error = "choose UDP, TCP or both";
		return false;
	}
	config.Password = form.Password;
	config.UploadDir = FolderOf(app_mode::SERVER, true);
	config.DownloadDir = FolderOf(app_mode::SERVER, false);
	std::string warning;
	const net::crypto::identity_key identity = LoadServerIdentity(warning);
	if (!warning.empty()) Note<"warning: %^">(nv::LogLevel::Warning, warning);
	m_Host = std::make_unique<app::host>(m_Log);
	if (form.IsImpaired) {
		m_Proxy = std::make_unique<app::proxy>();
		if (!app::StartBehindProxy(*m_Host, *m_Proxy, config, m_Impairments[0], m_Impairments[1], identity, error)) {
			m_Host.reset();
			m_Proxy.reset();
			return false;
		}
		Note<"impairment proxy on %^, in front of the server">(nv::LogLevel::Info, m_Proxy->Address().ToString());
	}
	else if (!m_Host->Start(config, identity, error)) {
		m_Host.reset();
		return false;
	}
	Note<"server identity %^">(nv::LogLevel::Info, app::Fingerprint(m_Host->IdentityKey()));
	return true;
}

bool application::StartClient(std::string& error) {
	const session_form& form = m_Forms[2];
	app::join_config config;
	if (!app::ParseHostPort(Trim(form.Server), config.Host, config.Port) || config.Host.empty()) {
		error = "the server is host[:port]";
		return false;
	}
	config.Transport = form.Transport == 1 ? net::transport_type::TCP : net::transport_type::UDP;
	config.Name = Trim(form.Name);
	config.Password = form.Password;
	config.Traffic = m_Traffic;
	config.IsReporting = m_IsReporting;
	config.Hosts = &m_KnownHosts;
	config.UploadDir = FolderOf(app_mode::CLIENT, true);
	config.DownloadDir = FolderOf(app_mode::CLIENT, false);
	config.IsListing = true;
	m_Join = std::make_unique<app::joiner>(m_Log);
	if (form.IsImpaired) {
		m_Proxy = std::make_unique<app::proxy>();
		if (!app::JoinThroughProxy(*m_Join, *m_Proxy, config, m_Impairments[0], m_Impairments[1], error)) {
			m_Join.reset();
			m_Proxy.reset();
			return false;
		}
		Note<"impairment proxy on %^, to %^">(nv::LogLevel::Info, m_Proxy->Address().ToString(), m_Proxy->Server().ToString());
	}
	else if (!m_Join->Start(config, error)) {
		m_Join.reset();
		return false;
	}
	return true;
}

bool application::StartProxy(std::string& error) {
	const session_form& form = m_Forms[3];
	uint16_t listenPort = 0;
	std::string host;
	uint16_t port = app::DefaultPort;
	if (!ParsePort(form.Listen, listenPort)) {
		error = "the listening port is a number up to 65535";
		return false;
	}
	if (!app::ParseHostPort(Trim(form.Server), host, port) || host.empty()) {
		error = "the server is host[:port]";
		return false;
	}
	int resolveError = 0;
	app::proxy_config config;
	const net::endpoint server = net::Resolve(host, port, net::ip_family::NONE, resolveError);
	if (!server.IsValid()) {
		error = nv::string::Format<"cannot resolve %^ (error %^)">(host, resolveError);
		return false;
	}
	config.UdpServer = config.TcpServer = server;
	config.Listen = {};
	config.Listen.Family = server.Family;
	config.Listen.Port = listenPort;
	config.ToServer = m_Impairments[0];
	config.ToClient = m_Impairments[1];
	m_Proxy = std::make_unique<app::proxy>();
	if (!m_Proxy->Start(config, error)) {
		m_Proxy.reset();
		return false;
	}
	Note<"proxy on %^ to %^ (UDP and TCP)">(nv::LogLevel::Info, m_Proxy->Address().ToString(), server.ToString());
	return true;
}

void application::Stop() {
	if (IsRunning()) Fetch();
	const bool wasProxy = m_Proxy != nullptr;
	if (m_Host != nullptr && m_Proxy != nullptr) app::StopBehindProxy(*m_Host, *m_Proxy);
	if (m_Join != nullptr && m_Proxy != nullptr) app::LeaveThroughProxy(*m_Join, *m_Proxy);
	m_Local.reset();
	m_Join.reset();
	m_Host.reset();
	m_Proxy.reset();
	if (wasProxy) Note<"proxy stopped">(nv::LogLevel::Info);
	m_IsTrafficPending = false;
	CopyEvents();
}

void application::CopyEvents() {
	std::vector<app::event_log::event> events;
	m_LastEvent = m_Log.CopySince(m_LastEvent, events);
	for (app::event_log::event& each : events) m_Lines.push_back({ each.TimeUs, each.Level, std::move(each.Text) });
	while (m_Lines.size() > 5000) m_Lines.pop_front();
}

// Data.

void application::ClearData() {
	m_Samples.clear();
	m_Peers.clear();
	m_Status = {};
	m_Histograms = {};
	m_SelectedPeer = 0;
	m_JoinIds.clear();
	m_JoinsConnected = 0;
	m_SelectedJoin = 0;
	m_ProxyPoints.clear();
	m_HasProxyCounters = false;
	m_ProxyCounters[0] = m_ProxyCounters[1] = {};
	m_ProxyClients = 0;
	m_Transfers.clear();
	m_Folders = {};
	m_LocalFiles.clear();
	m_LocalFilesUs = 0;
	m_RemoteFiles = {};
	BuildColumns();
}

void application::Fetch() {
	const uint64_t nowUs = net::NowUs();
	m_LastFetchUs = nowUs;
	if (m_Local != nullptr) {
		m_JoinIds.resize(m_Local->Joins.size());
		m_JoinsConnected = 0;
		for (size_t index = 0; index < m_Local->Joins.size(); ++index) {
			const app::join_status status = m_Local->Joins[index]->Status();
			m_JoinIds[index] = status.ClientId;
			if (status.State == app::join_state::CONNECTED) ++m_JoinsConnected;
		}
	}
	if (app::joiner* join = Join()) {
		m_Status = join->Status();
		if (IsClientView()) join->History(m_Samples);
		join->Histograms(m_Histograms);
	}
	if (app::host* server = Host()) {
		server->Peers(m_Peers);
		if (IsServerView()) {
			const bool isFound = std::any_of(m_Peers.begin(), m_Peers.end(), [&](const app::peer_info& peer) { return peer.ClientId == m_SelectedPeer; });
			if (!isFound) m_SelectedPeer = 0;
			if (m_SelectedPeer == 0 || !server->PeerHistory(m_SelectedPeer, m_Samples)) server->TotalHistory(m_Samples);
		}
	}
	SampleProxy(nowUs);
	if (HasFiles()) FetchFiles(nowUs);
	CopyEvents();
	BuildColumns();
}

void application::FetchFiles(uint64_t nowUs) {
	if (app::host* server = Host()) {
		m_Folders = server->Folders();
		server->Transfers(m_Transfers);
	}
	else if (app::joiner* join = Join()) {
		m_Folders = join->Folders();
		join->Transfers(m_Transfers);
		m_RemoteFiles = join->RemoteFiles();
	}
	else {
		return;
	}
	if (m_LocalFilesUs == 0 || nowUs - m_LocalFilesUs >= LocalFilesIntervalUs) {
		m_LocalFilesUs = nowUs;
		m_LocalFiles = m_Folders.Upload.empty() ? std::vector<app::file_entry>() : app::ListFiles(m_Folders.Upload);
	}
}

void application::SampleProxy(uint64_t nowUs) {
	app::proxy* relay = Proxy();
	if (relay == nullptr) return;
	app::path_counters now[2] = { relay->Counters(app::proxy_direction::TO_SERVER), relay->Counters(app::proxy_direction::TO_CLIENT) };
	m_ProxyClients = relay->Clients();
	if (m_HasProxyCounters && nowUs > m_ProxyCountersUs) {
		const float seconds = static_cast<float>(nowUs - m_ProxyCountersUs) / 1e6f;
		proxy_point point;
		point.TimeUs = nowUs;
		for (size_t index = 0; index < 2; ++index) {
			const app::path_counters& last = m_ProxyCounters[index];
			point.Rate[index] = static_cast<float>(now[index].BytesForwarded - last.BytesForwarded) / seconds;
			point.Lost[index] = static_cast<float>(now[index].Lost - last.Lost) / seconds;
			point.Overflowed[index] = static_cast<float>(now[index].Overflowed - last.Overflowed) / seconds;
			point.Duplicated[index] = static_cast<float>(now[index].Duplicated - last.Duplicated) / seconds;
			point.InFlight[index] = static_cast<float>(now[index].InFlight);
		}
		m_ProxyPoints.push_back(point);
		while (m_ProxyPoints.size() > app::HistorySamples) m_ProxyPoints.pop_front();
	}
	m_ProxyCounters[0] = now[0];
	m_ProxyCounters[1] = now[1];
	m_ProxyCountersUs = nowUs;
	m_HasProxyCounters = true;
}

void application::BuildColumns() {
	sample_columns& output = m_Columns;
	const float range = RangeSeconds() + 1;
	const float none = std::numeric_limits<float>::quiet_NaN();

	size_t first = m_Samples.size();
	const uint64_t newestUs = m_Samples.empty() ? 0 : m_Samples.back().TimeUs;
	while (first > 0 && static_cast<float>(newestUs - m_Samples[first - 1].TimeUs) / 1e6f <= range) --first;
	const size_t count = m_Samples.size() - first;
	std::vector<float>* const columns[] = { &output.Times, &output.Rtt, &output.EchoP50, &output.EchoP95, &output.EchoMax,
		&output.Outbound, &output.Inbound, &output.UpP50, &output.DownP50, &output.Send, &output.Receive, &output.Target,
		&output.Acked, &output.Loss, &output.MessageLoss, &output.MessagesSent, &output.MessagesReceived, &output.MessagesEchoed,
		&output.Resends, &output.Offset, &output.Drift, &output.Queued };
	for (std::vector<float>* column : columns) column->resize(count);
	for (size_t index = 0; index < count; ++index) {
		const app::sample& value = m_Samples[first + index];
		const bool hasEcho = value.Echoes != 0;
		output.Times[index] = -static_cast<float>(newestUs - value.TimeUs) / 1e6f;
		output.Rtt[index] = value.RttMs;
		output.EchoP50[index] = hasEcho ? value.EchoP50Ms : none;
		output.EchoP95[index] = hasEcho ? value.EchoP95Ms : none;
		output.EchoMax[index] = hasEcho ? value.EchoMaxMs : none;
		output.Outbound[index] = value.HasClock ? value.OutboundDelayMs : none;
		output.Inbound[index] = value.HasClock ? value.InboundDelayMs : none;
		output.UpP50[index] = hasEcho && value.HasClock ? value.UpP50Ms : none;
		output.DownP50[index] = hasEcho && value.HasClock ? value.DownP50Ms : none;
		output.Send[index] = value.SendRate;
		output.Receive[index] = value.ReceiveRate;
		output.Target[index] = value.TargetRate > 0 ? value.TargetRate : none;
		output.Acked[index] = value.TargetRate > 0 ? value.AckedRate : none;
		output.Loss[index] = value.LossPercent;
		output.MessageLoss[index] = value.MessageLossPercent;
		output.MessagesSent[index] = value.MessagesSentRate;
		output.MessagesReceived[index] = value.MessagesReceivedRate;
		output.MessagesEchoed[index] = value.MessagesEchoedRate;
		output.Resends[index] = value.ResendRate;
		output.Offset[index] = value.HasClock ? value.OffsetMs : none;
		output.Drift[index] = value.HasDrift ? value.DriftPpm : none;
		output.Queued[index] = value.QueuedBytes;
	}

	size_t firstPoint = m_ProxyPoints.size();
	const uint64_t newestPointUs = m_ProxyPoints.empty() ? 0 : m_ProxyPoints.back().TimeUs;
	while (firstPoint > 0 && static_cast<float>(newestPointUs - m_ProxyPoints[firstPoint - 1].TimeUs) / 1e6f <= range) --firstPoint;
	const size_t pointCount = m_ProxyPoints.size() - firstPoint;
	output.ProxyTimes.resize(pointCount);
	for (size_t direction = 0; direction < 2; ++direction) {
		output.ProxyRate[direction].resize(pointCount);
		output.ProxyLost[direction].resize(pointCount);
		output.ProxyOverflowed[direction].resize(pointCount);
		output.ProxyDuplicated[direction].resize(pointCount);
		output.ProxyInFlight[direction].resize(pointCount);
	}
	for (size_t index = 0; index < pointCount; ++index) {
		const proxy_point& point = m_ProxyPoints[firstPoint + index];
		output.ProxyTimes[index] = -static_cast<float>(newestPointUs - point.TimeUs) / 1e6f;
		for (size_t direction = 0; direction < 2; ++direction) {
			output.ProxyRate[direction][index] = point.Rate[direction];
			output.ProxyLost[direction][index] = point.Lost[direction];
			output.ProxyOverflowed[direction][index] = point.Overflowed[direction];
			output.ProxyDuplicated[direction][index] = point.Duplicated[direction];
			output.ProxyInFlight[direction][index] = point.InFlight[direction];
		}
	}
}

bool application::ApplyRequests() {
	bool isApplied = false;
	if (m_IsModeRequested) {
		m_IsModeRequested = false;
		SetMode(m_RequestedMode);
		isApplied = true;
	}
	if (m_IsStopRequested) {
		m_IsStopRequested = false;
		Stop();
		isApplied = true;
	}
	if (m_IsStartRequested) {
		m_IsStartRequested = false;
		Start();
		if (IsRunning()) Fetch();
		isApplied = true;
	}
	if (m_IsTrafficPending && !m_Input.IsMouseDown) ApplyTraffic();
	if (m_IsRedrawWanted) {
		m_IsRedrawWanted = false;
		isApplied = true;
	}
	return isApplied;
}

} // namespace gui
