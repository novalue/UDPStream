#pragma once
// The window's application: a start screen to choose what to run, then the mode chosen with its controls and its
// statistics, laid out as a dashboard, as tabs, or as a sidebar.

#include <cstdint>
#include <deque>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "app_host.h"
#include "app_join.h"
#include "app_local.h"
#include "app_proxy.h"
#include "app_store.h"
#include "app_transfer.h"
#include "gui_charts.h"
#include "gui_ui.h"
#include "gui_window.h"

namespace gui {

enum class app_mode : uint8_t { START, LOCAL, SERVER, CLIENT, PROXY };

const char* NameOf(app_mode mode) noexcept;

// Kept in gui.ini in the configuration directory.
struct settings {
	bool IsDark = true;
	// Dashboard, tabs, sidebar.
	int32_t Layout = 0;
	// 30 s, 1 min, 5 min of the graphs.
	int32_t Range = 1;
};

// What a mode's session panel asks, as typed.
struct session_form {
	std::string Bind = "0.0.0.0";
	std::string Port;
	// The client's server, or the proxy's: "host[:port]".
	std::string Server = "127.0.0.1";
	std::string Listen = "19031";
	std::string Name;
	std::string Password;
	// Local: how many clients, 1 when empty.
	std::string Clients;
	// UDP, TCP.
	int32_t Transport = 0;
	bool IsUdp = true;
	bool IsTcp = true;
	// Server and client: the impairment proxy in front, chosen before starting.
	bool IsImpaired = false;
	// Server and client: the folders of the files sent and received, in UTF-8; empty, the defaults.
	std::string UploadDir;
	std::string DownloadDir;
};

// The proxy's counters made rates, sampled here every SampleIntervalUs.
struct proxy_point {
	uint64_t TimeUs = 0;
	float Rate[2] = {};
	float Lost[2] = {};
	float Overflowed[2] = {};
	float Duplicated[2] = {};
	float InFlight[2] = {};
};

// The samples within the graphs' range, a vector a value, as the graphs take them.
struct sample_columns {
	std::vector<float> Times;
	std::vector<float> Rtt, EchoP50, EchoP95, EchoMax;
	std::vector<float> Outbound, Inbound, UpP50, DownP50;
	std::vector<float> Send, Receive, Target, Acked;
	std::vector<float> Loss, MessageLoss;
	std::vector<float> MessagesSent, MessagesReceived, MessagesEchoed, Resends;
	std::vector<float> Offset, Drift, Queued;
	std::vector<float> ProxyTimes;
	std::vector<float> ProxyRate[2], ProxyLost[2], ProxyOverflowed[2], ProxyDuplicated[2], ProxyInFlight[2];
};

class application {
public:
	application();
	~application();

	application(const application&) = delete;
	application& operator=(const application&) = delete;

	// "nvnet [local|server|client|proxy] [options]": the mode starts at once. False with error for what is not understood.
	bool ParseArguments(int argc, char** argv, std::string& error);
	// Until the window closes; the exit code, with error when it could not run.
	int Run(window& host, std::string& error);

private:
	enum class panel_kind : uint8_t { SESSION, TRAFFIC, TO_SERVER, TO_CLIENT, FILES };

	// Sessions.
	session_form& Form() noexcept { return m_Forms[m_Mode == app_mode::START ? 0 : static_cast<size_t>(m_Mode) - 1]; }
	void Start();
	bool StartLocal(std::string& error);
	bool StartServer(std::string& error);
	bool StartClient(std::string& error);
	bool StartProxy(std::string& error);
	void Stop();
	bool IsRunning() const noexcept;
	app::host* Host() noexcept;
	app::joiner* Join() noexcept;
	app::proxy* Proxy() noexcept;
	bool HasJoin() const noexcept { return m_Mode == app_mode::LOCAL || m_Mode == app_mode::CLIENT; }
	// The impairment panels show: the modes with a proxy, server and client when it is chosen.
	bool HasImpairment() const noexcept;
	// The proxy relays TCP only: duplicates do not apply.
	bool IsTcpOnly() const noexcept;
	// Server and client send and receive files.
	bool HasFiles() const noexcept { return m_Mode == app_mode::SERVER || m_Mode == app_mode::CLIENT; }
	// The form's folder, or the default one (always, isDefault); empty when there is none.
	std::filesystem::path FolderOf(app_mode mode, bool isUpload, bool isDefault = false) const;
	// What the statistics show: the server's view of its clients, or a client's own.
	bool IsServerView() const noexcept { return m_Mode == app_mode::SERVER || (m_Mode == app_mode::LOCAL && m_View == 1); }
	bool IsClientView() const noexcept { return HasJoin() && !IsServerView(); }
	nv::string JoinName(size_t index) const;
	void SelectJoin(size_t index);
	// Local with several clients, the traffic panel set to the client shown only.
	bool IsTrafficPerClient() const noexcept { return m_Local != nullptr && m_JoinIds.size() > 1 && !m_IsTrafficShared; }
	// What the traffic panel changed, to the clients it applies to.
	void ApplyTraffic();
	// Local with several clients, the impairment panels set to the client shown only, its proxy entrance.
	bool IsImpairmentPerClient() const noexcept { return m_Local != nullptr && m_JoinIds.size() > 1 && !m_IsImpairmentShared; }
	uint32_t ShownEntrance() const noexcept;
	// m_JoinImpairments from the proxy: the client's own, or the shared one.
	void LoadJoinImpairment();
	void SetMode(app_mode mode);
	void Fetch();
	void FetchFiles(uint64_t nowUs);
	void SampleProxy(uint64_t nowUs);
	void BuildColumns();
	void ClearData();
	void CopyEvents();
	// Writes to the log what the application itself did, and shows it at once.
	template <nv::FormatLiteral FormatText, class... Arguments>
	void Note(nv::LogLevel level, const Arguments&... arguments) {
		m_Notes.Write<FormatText>(level, arguments...);
		CopyEvents();
	}
	float RangeSeconds() const noexcept;
	// What the widgets asked during a frame, done once it is drawn: true when anything was.
	bool ApplyRequests();

	// Settings.
	void LoadSettings();
	void SaveSettings() const;

	// Frames.
	bool LoadFonts(float scale, std::string& error);
	void Frame();
	void Draw();
	void TopBar(rect area);
	void StartScreen(rect area);
	void Dashboard(rect area);
	void TabbedLayout(rect area);
	void SidebarLayout(rect area);

	// Blocks, each drawn from y at x over width w, returning its bottom.
	int32_t ControlPanels(int32_t x, int32_t y, int32_t w, int32_t columns);
	int32_t DrawPanel(panel_kind kind, int32_t x, int32_t y, int32_t w);
	int32_t SessionPanel(int32_t x, int32_t y, int32_t w);
	int32_t TrafficPanel(int32_t x, int32_t y, int32_t w);
	int32_t ImpairmentPanel(app::proxy_direction direction, int32_t x, int32_t y, int32_t w);
	int32_t FilesPanel(int32_t x, int32_t y, int32_t w);
	int32_t Statistics(int32_t x, int32_t y, int32_t w, bool hasGraphs, bool hasTables);
	int32_t ViewBar(int32_t x, int32_t y, int32_t w);
	int32_t Tiles(int32_t x, int32_t y, int32_t w);
	int32_t Graphs(int32_t x, int32_t y, int32_t w);
	int32_t Histograms(int32_t x, int32_t y, int32_t w);
	int32_t Tables(int32_t x, int32_t y, int32_t w);
	int32_t PeersTable(int32_t x, int32_t y, int32_t w);
	// What the clients that report measure, side by side.
	int32_t ReportsTable(int32_t x, int32_t y, int32_t w);
	int32_t TrafficTable(int32_t x, int32_t y, int32_t w);
	int32_t ProxyTable(int32_t x, int32_t y, int32_t w);
	int32_t TransfersTable(int32_t x, int32_t y, int32_t w);
	void LogView(const rect& area);

	// Rows of a panel.
	rect FieldRow(column& content, std::string_view label);
	void InfoRow(column& content, std::string_view label, std::string_view value, color valueColor);
	// power 0: logarithmic between minimum and maximum; otherwise minimum + (maximum - minimum) * position^power.
	bool SliderRow(column& content, std::string_view label, float& value, float minimum, float maximum, float power,
		std::string_view text, bool isEnabled = true);
	int32_t Paragraph(int32_t x, int32_t y, int32_t w, std::string_view text, color value, font& face);

	app::event_log m_Log;
	nv::logger m_Notes{ "app", &m_Log };
	settings m_Settings;
	app_mode m_Mode = app_mode::START;
	bool m_IsStartRequested = false;
	bool m_IsStopRequested = false;
	bool m_IsModeRequested = false;
	app_mode m_RequestedMode = app_mode::START;
	bool m_IsRedrawWanted = false;
	session_form m_Forms[4];
	app::traffic_config m_Traffic{ true };
	// Local with several clients: m_Traffic goes to all, or m_JoinTraffic to the one shown.
	bool m_IsTrafficShared = true;
	app::traffic_config m_JoinTraffic{ true };
	// The clients report what they measure to the server.
	bool m_IsReporting = true;
	app::impairment m_Impairments[2];
	// Local with several clients: m_Impairments shared by all, or m_JoinImpairments the one shown's own.
	bool m_IsImpairmentShared = true;
	app::impairment m_JoinImpairments[2];
	bool m_IsTrafficPending = false;
	app::known_hosts m_KnownHosts;

	std::unique_ptr<app::local_node> m_Local;
	std::unique_ptr<app::host> m_Host;
	std::unique_ptr<app::joiner> m_Join;
	std::unique_ptr<app::proxy> m_Proxy;
	uint64_t m_SessionStartUs = 0;
	std::string m_Error;

	// What was fetched last, every SampleIntervalUs while a session runs.
	uint64_t m_LastFetchUs = 0;
	app::join_status m_Status;
	app::join_histograms m_Histograms;
	std::vector<app::sample> m_Samples;
	std::vector<app::peer_info> m_Peers;
	uint32_t m_SelectedPeer = 0;
	// Local: the clients' ids at the server, 0 until they joined, and the one shown.
	std::vector<uint32_t> m_JoinIds;
	size_t m_JoinsConnected = 0;
	size_t m_SelectedJoin = 0;
	nv::string m_LocalName;
	// Local: 0 the clients, 1 the server.
	int32_t m_View = 0;
	std::deque<proxy_point> m_ProxyPoints;
	app::path_counters m_ProxyCounters[2];
	uint64_t m_ProxyCountersUs = 0;
	bool m_HasProxyCounters = false;
	uint32_t m_ProxyClients = 0;
	sample_columns m_Columns;
	// Files: the transfers, the files this side can send, read every LocalFilesIntervalUs, and the server's.
	std::vector<app::transfer_status> m_Transfers;
	app::transfer_folders m_Folders;
	std::vector<app::file_entry> m_LocalFiles;
	uint64_t m_LocalFilesUs = 0;
	app::remote_files m_RemoteFiles;

	struct log_line {
		uint64_t TimeUs = 0;
		nv::LogLevel Level = nv::LogLevel::Info;
		nv::string Text;
	};
	std::deque<log_line> m_Lines;
	uint64_t m_LastEvent = 0;
	bool m_IsLogPinned = true;
	// Steady NowUs and wall clock microseconds at the same moment, to show the log's times.
	uint64_t m_SteadyBaseUs = 0;
	int64_t m_WallBaseUs = 0;

	// The frame.
	window* m_Window = nullptr;
	canvas m_Canvas;
	input m_Input;
	ui m_Ui;
	font_set m_Fonts;
	float m_FontScale = 0;
	std::shared_ptr<const font_file> m_SansFile;
	std::shared_ptr<const font_file> m_MonoFile;
	int32_t m_Tab = 0;

	// --capture FILE [--capture-after SECONDS]: the window saved as a bitmap after that long, then closed.
	std::string m_CaptureFile;
	double m_CaptureSeconds = 0;
	uint64_t m_RunStartUs = 0;
};

} // namespace gui
