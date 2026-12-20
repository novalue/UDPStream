#include "gui_app.h"

#include <algorithm>
#include <cctype>
#include <fstream>

namespace gui {

// A 32 bits a pixel, top-down BMP of the canvas.
static bool SaveBitmap(const canvas& image, const std::string& path) {
	std::ofstream file(path, std::ios::binary | std::ios::trunc);
	if (!file) return false;
	const uint32_t width = static_cast<uint32_t>(image.Width()), height = static_cast<uint32_t>(image.Height());
	const uint32_t pixelBytes = width * height * 4;
	uint8_t header[54] = {};
	auto put = [&](size_t offset, uint32_t value, size_t size) {
		for (size_t index = 0; index < size; ++index) header[offset + index] = static_cast<uint8_t>(value >> (8 * index));
	};
	header[0] = 'B';
	header[1] = 'M';
	put(2, 54 + pixelBytes, 4);
	put(10, 54, 4);
	put(14, 40, 4);
	put(18, width, 4);
	put(22, static_cast<uint32_t>(-static_cast<int32_t>(height)), 4);
	put(26, 1, 2);
	put(28, 32, 2);
	put(34, pixelBytes, 4);
	file.write(reinterpret_cast<const char*>(header), sizeof(header));
	file.write(reinterpret_cast<const char*>(image.Pixels()), static_cast<std::streamsize>(pixelBytes));
	return static_cast<bool>(file);
}

bool application::LoadFonts(float scale, std::string& error) {
	if (m_SansFile == nullptr) {
		auto load = [&](bool isMonospace, std::shared_ptr<const font_file>& output) {
			const std::filesystem::path path = FindSystemFont(isMonospace);
			if (path.empty()) return false;
			auto file = std::make_shared<font_file>();
			std::string loadError;
			if (!file->Load(path, loadError)) {
				error = path.string() + ": " + loadError;
				return false;
			}
			output = std::move(file);
			return true;
		};
		if (!load(false, m_SansFile)) {
			if (error.empty()) error = "no font found";
			return false;
		}
		if (!load(true, m_MonoFile)) m_MonoFile = m_SansFile;
	}
	m_Fonts.Text = font(m_SansFile, 14 * scale);
	m_Fonts.Small = font(m_SansFile, 12 * scale);
	m_Fonts.Heading = font(m_SansFile, 15.5f * scale);
	m_Fonts.Title = font(m_SansFile, 22 * scale);
	m_Fonts.Mono = font(m_MonoFile, 12.5f * scale);
	m_FontScale = scale;
	return true;
}

int application::Run(window& host, std::string& error) {
	m_Window = &host;
	if (!LoadFonts(host.Scale(), error)) {
		m_Window = nullptr;
		return 1;
	}
	m_RunStartUs = net::NowUs();
	host.SetTitle(m_Mode == app_mode::START ? "nvnet" : std::string("nvnet - ") + NameOf(m_Mode));
	host.OnResize = [this] { Frame(); };
	ApplyRequests();
	Frame();
	while (host.Pump(m_Input, IsRunning() ? 20 : 250)) {
		bool isDue = m_Input.HasChanged;
		if (IsRunning() && net::NowUs() - m_LastFetchUs >= app::SampleIntervalUs) {
			Fetch();
			isDue = true;
		}
		if (!m_CaptureFile.empty() && static_cast<double>(net::NowUs() - m_RunStartUs) / 1e6 >= m_CaptureSeconds) {
			Frame();
			if (!SaveBitmap(m_Canvas, m_CaptureFile)) error = "cannot write " + m_CaptureFile;
			break;
		}
		if (isDue) Frame();
	}
	host.OnResize = nullptr;
	Stop();
	SaveSettings();
	m_Window = nullptr;
	return error.empty() ? 0 : 1;
}

void application::Frame() {
	if (m_Window == nullptr || m_Window->Width() <= 0 || m_Window->Height() <= 0) return;
	const float scale = m_Window->Scale();
	if (scale != m_FontScale) {
		std::string ignored;
		LoadFonts(scale, ignored);
	}
	m_Canvas.Resize(m_Window->Width(), m_Window->Height());
	input events = m_Input;
	// Again when a widget changed what the frame shows, without the events already handled.
	for (int32_t pass = 0; pass < 4; ++pass) {
		m_Ui.BeginFrame(*m_Window, m_Canvas, events, m_Settings.IsDark ? DarkTheme() : LightTheme(), m_Fonts, scale);
		Draw();
		m_Ui.EndFrame();
		const bool isApplied = ApplyRequests();
		if (!isApplied && !m_Ui.NeedsRedraw()) break;
		events.ClearEvents();
	}
	m_Input.ClearEvents();
	m_Window->Present(m_Canvas);
}

void application::Draw() {
	m_Canvas.Clear(m_Ui.Colors().Background);
	rect area{ 0, 0, m_Canvas.Width(), m_Canvas.Height() };
	if (m_Mode == app_mode::START) {
		StartScreen(area);
		return;
	}
	TopBar(area.TakeTop(m_Ui.Px(52)));
	switch (m_Settings.Layout) {
		case 1: TabbedLayout(area); break;
		case 2: SidebarLayout(area); break;
		default: Dashboard(area); break;
	}
}

void application::TopBar(rect area) {
	const theme& colors = m_Ui.Colors();
	const int32_t line = std::max(1, m_Ui.Px(1));
	m_Canvas.Fill(area, colors.Surface);
	m_Canvas.Fill({ area.X, area.Bottom() - line, area.W, line }, colors.Border);
	rect inner = area.Shrink(m_Ui.Px(12), m_Ui.Px(11));
	if (m_Ui.Button(inner.TakeLeft(m_Ui.Px(64), m_Ui.Px(14)), "Home")) {
		m_IsModeRequested = true;
		m_RequestedMode = app_mode::START;
	}
	const std::string_view title = NameOf(m_Mode);
	m_Ui.Label(inner.TakeLeft(static_cast<int32_t>(m_Fonts.Title.Measure(title)) + m_Ui.Px(2), m_Ui.Px(14)), title, colors.Text, align::LEFT,
		&m_Fonts.Title);

	std::string status;
	color statusColor = colors.TextDim;
	if (!IsRunning()) {
		status = m_Error.empty() ? "Stopped" : "Failed";
		if (!m_Error.empty()) statusColor = colors.Bad;
	}
	else if (m_Mode == app_mode::LOCAL && m_JoinIds.size() > 1) {
		status = nv::string::Format<"connected %^/%^">(m_JoinsConnected, m_JoinIds.size());
		statusColor = m_JoinsConnected == m_JoinIds.size() ? colors.Good : colors.Warning;
	}
	else if (HasJoin()) {
		status = app::NameOf(m_Status.State);
		switch (m_Status.State) {
			case app::join_state::CONNECTED: statusColor = colors.Good; break;
			case app::join_state::DISCONNECTED: statusColor = colors.Bad; break;
			case app::join_state::IDLE: break;
			default: statusColor = colors.Warning; break;
		}
	}
	else {
		const size_t clients = m_Mode == app_mode::SERVER ? m_Peers.size() : m_ProxyClients;
		status = nv::string::Format<"running, %^ %^">(clients, clients == 1 ? "client" : "clients");
		statusColor = colors.Good;
	}
	if (!status.empty()) status[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(status[0])));
	const int32_t chipHeight = m_Ui.Px(24);
	rect chip = inner.TakeLeft(static_cast<int32_t>(m_Fonts.Small.Measure(status)) + m_Ui.Px(32), m_Ui.Px(12));
	chip = { chip.X, chip.Y + (chip.H - chipHeight) / 2, chip.W, chipHeight };
	m_Canvas.FillRounded(chip, static_cast<float>(chipHeight) / 2, WithAlpha(statusColor, 0x30));
	m_Canvas.Circle(static_cast<float>(chip.X + m_Ui.Px(13)), static_cast<float>(chip.Y) + static_cast<float>(chipHeight) / 2,
		static_cast<float>(m_Ui.Px(4)), statusColor);
	m_Canvas.Text(m_Fonts.Small, { chip.X + m_Ui.Px(23), chip.Y, chip.W - m_Ui.Px(27), chip.H }, status, colors.Text);

	static constexpr std::string_view Themes[] = { "Dark", "Light" };
	static constexpr std::string_view Layouts[] = { "Dashboard", "Tabs", "Sidebar" };
	static constexpr std::string_view Ranges[] = { "30 s", "1 min", "5 min" };
	int32_t themeIndex = m_Settings.IsDark ? 0 : 1;
	if (m_Ui.Choice(inner.TakeRight(m_Ui.Px(118), m_Ui.Px(10)), "theme", Themes, themeIndex)) {
		m_Settings.IsDark = themeIndex == 0;
		m_IsRedrawWanted = true;
	}
	if (m_Ui.Choice(inner.TakeRight(m_Ui.Px(250), m_Ui.Px(10)), "layout", Layouts, m_Settings.Layout)) m_IsRedrawWanted = true;
	if (m_Ui.Choice(inner.TakeRight(m_Ui.Px(180), m_Ui.Px(10)), "range", Ranges, m_Settings.Range)) {
		BuildColumns();
		m_IsRedrawWanted = true;
	}
}

void application::StartScreen(rect area) {
	const theme& colors = m_Ui.Colors();
	const int32_t margin = m_Ui.Px(16);
	static constexpr std::string_view Themes[] = { "Dark", "Light" };
	int32_t themeIndex = m_Settings.IsDark ? 0 : 1;
	if (m_Ui.Choice({ area.Right() - margin - m_Ui.Px(118), area.Y + margin, m_Ui.Px(118), m_Ui.ControlHeight() }, "theme", Themes, themeIndex)) {
		m_Settings.IsDark = themeIndex == 0;
		m_IsRedrawWanted = true;
	}

	struct card {
		app_mode Mode;
		std::string_view Title;
		std::string_view Text;
		std::string_view Command;
	};
	static constexpr card Cards[] = {
		{ app_mode::LOCAL, "Local test",
			"A server, the impairment proxy and a client in this window: see what losses, delays and a bottleneck do to a session.",
			"nvnet local" },
		{ app_mode::SERVER, "Server", "Accept clients, echo their test traffic, and watch the link of each.", "nvnet server --port 19030" },
		{ app_mode::CLIENT, "Client", "Join a server, send test traffic, and measure round trips, one-way delays and losses.",
			"nvnet client HOST[:PORT]" },
		{ app_mode::PROXY, "Proxy", "Stand between clients and a server and impair the path: losses, delay, jitter, duplicates, a bottleneck.",
			"nvnet proxy PORT SERVER[:PORT]" },
	};
	const int32_t gap = m_Ui.Px(16);
	const int32_t columns = area.W >= m_Ui.Px(820) ? 2 : 1;
	const int32_t cardWidth = std::min(m_Ui.Px(380), area.W - 2 * margin);
	const int32_t cardHeight = m_Ui.Px(150);
	const int32_t rows = 4 / columns;
	const int32_t gridWidth = columns * cardWidth + (columns - 1) * gap;
	const int32_t headerHeight = m_Ui.Px(96);
	const int32_t totalHeight = headerHeight + rows * cardHeight + (rows - 1) * gap;
	const int32_t left = area.X + (area.W - gridWidth) / 2;
	int32_t y = std::max(m_Ui.Px(60), area.Y + (area.H - totalHeight) / 2);

	m_Canvas.Text(m_Fonts.Title, { left, y, gridWidth, m_Ui.Px(34) }, "nvnet", colors.Text, align::CENTER);
	m_Canvas.Text(m_Fonts.Text, { left, y + m_Ui.Px(38), gridWidth, m_Ui.Px(22) },
		"How a connection behaves: latency, losses, throughput and the peers' clocks, live.", colors.TextDim, align::CENTER);
	y += headerHeight;

	for (size_t index = 0; index < std::size(Cards); ++index) {
		const card& each = Cards[index];
		const int32_t column = static_cast<int32_t>(index) % columns, row = static_cast<int32_t>(index) / columns;
		const rect box{ left + column * (cardWidth + gap), y + row * (cardHeight + gap), cardWidth, cardHeight };
		const bool isClicked = m_Ui.IsClicked(box, m_Ui.Id(each.Title));
		const bool isOver = m_Ui.IsHovered(box);
		if (isOver) m_Ui.SetCursor(cursor_shape::HAND);
		const float radius = static_cast<float>(m_Ui.Px(10));
		m_Canvas.FillRounded(box, radius, isOver ? colors.SurfaceRaised : colors.Surface);
		m_Canvas.FrameRounded(box, radius, isOver ? colors.Accent : colors.Border, std::max(1.0f, m_Ui.Scale()));
		const rect inner = box.Shrink(m_Ui.Px(18), m_Ui.Px(16));
		m_Canvas.Circle(static_cast<float>(inner.X + m_Ui.Px(5)), static_cast<float>(inner.Y + m_Ui.Px(11)), static_cast<float>(m_Ui.Px(5)),
			colors.Series[index]);
		m_Canvas.Text(m_Fonts.Heading, { inner.X + m_Ui.Px(18), inner.Y, inner.W - m_Ui.Px(18), m_Ui.Px(22) }, each.Title, colors.Text);
		Paragraph(inner.X, inner.Y + m_Ui.Px(32), inner.W, each.Text, colors.TextDim, m_Fonts.Text);
		m_Canvas.Text(m_Fonts.Mono, { inner.X, inner.Bottom() - m_Ui.Px(16), inner.W, m_Ui.Px(16) }, each.Command, colors.TextDim);
		if (isClicked) {
			m_IsModeRequested = true;
			m_RequestedMode = each.Mode;
		}
	}

	static const std::string folder = "Settings and identities: " + app::ConfigDirectory().string();
	m_Canvas.Text(m_Fonts.Small, { area.X + margin, area.Bottom() - margin - m_Ui.Px(18), area.W - 2 * margin, m_Ui.Px(18) }, folder,
		colors.TextDim, align::CENTER);
}

int32_t application::Statistics(int32_t x, int32_t y, int32_t w, bool hasGraphs, bool hasTables) {
	const int32_t gap = m_Ui.Px(12);
	int32_t bottom = y;
	auto next = [&](int32_t end) {
		if (end > y) {
			bottom = end;
			y = end + gap;
		}
	};
	if (m_Mode == app_mode::LOCAL) next(ViewBar(x, y, w));
	next(Tiles(x, y, w));
	if (hasGraphs) {
		next(Graphs(x, y, w));
		if (IsClientView()) next(Histograms(x, y, w));
	}
	if (hasTables) next(Tables(x, y, w));
	return bottom;
}

int32_t application::ViewBar(int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	static constexpr std::string_view Views[] = { "Clients", "Server" };
	rect row{ x, y, w, m_Ui.ControlHeight() };
	if (m_Ui.Choice(row.TakeLeft(m_Ui.Px(190), m_Ui.Px(12)), "view", Views, m_View)) {
		m_Samples.clear();
		m_LastFetchUs = 0;
		m_IsRedrawWanted = true;
	}
	const size_t count = m_JoinIds.size();
	if (IsServerView()) {
		const auto selected = std::find_if(m_Peers.begin(), m_Peers.end(), [&](const app::peer_info& peer) { return peer.ClientId == m_SelectedPeer; });
		nv::string shown = "all clients, their sums";
		if (selected != m_Peers.end()) shown = selected->Name.empty() ? nv::string::Format<"client #%^">(selected->ClientId) : nv::string(selected->Name);
		m_Ui.Label(row, nv::string::Format<"The server's view of %^: choose a client in the table">(shown), colors.TextDim);
		return row.Bottom();
	}
	if (count > 1) {
		const size_t current = std::min(m_SelectedJoin, count - 1);
		if (m_Ui.Button(row.TakeLeft(m_Ui.Px(32), m_Ui.Px(4)), "<", button_style::NORMAL, current > 0)) SelectJoin(current - 1);
		if (m_Ui.Button(row.TakeLeft(m_Ui.Px(32), m_Ui.Px(12)), ">", button_style::NORMAL, current + 1 < count)) SelectJoin(current + 1);
		m_Ui.Label(row, nv::string::Format<"%^, %^ of %^: the traffic settings apply to %^">(JoinName(current), current + 1, count,
			m_IsTrafficShared ? "all" : "this one"), colors.Text);
	}
	else {
		m_Ui.Label(row, "The client's view of its link", colors.TextDim);
	}
	return row.Bottom();
}

void application::Dashboard(rect area) {
	const int32_t padding = m_Ui.Px(14), gap = m_Ui.Px(12);
	const int32_t top = m_Ui.BeginScroll(area, "dashboard");
	const int32_t x = area.X + padding, w = area.W - 2 * padding - m_Ui.Px(6);
	int32_t y = top + padding;
	y = ControlPanels(x, y, w, std::clamp(w / m_Ui.Px(310), 1, 4)) + gap;
	y = Statistics(x, y, w, true, true) + gap;
	const int32_t logHeight = m_Ui.Px(280);
	LogView({ x, y, w, logHeight });
	y += logHeight + padding;
	m_Ui.EndScroll(y - top);
}

void application::TabbedLayout(rect area) {
	std::vector<std::string_view> tabs = { "Overview", "Graphs" };
	if (HasJoin()) tabs.push_back("Histograms");
	tabs.push_back("Log");
	m_Tab = std::clamp(m_Tab, 0, static_cast<int32_t>(tabs.size()) - 1);
	const int32_t padding = m_Ui.Px(14), gap = m_Ui.Px(12);
	rect bar = area.TakeTop(m_Ui.Px(44));
	bar = { bar.X + padding, bar.Y + m_Ui.Px(6), bar.W - 2 * padding, bar.H - m_Ui.Px(6) };
	if (m_Ui.Tabs(bar, "tabs", tabs, m_Tab)) m_IsRedrawWanted = true;
	const std::string_view current = tabs[static_cast<size_t>(m_Tab)];
	if (current == "Log") {
		LogView(area.Shrink(padding));
		return;
	}
	const int32_t top = m_Ui.BeginScroll(area, current);
	const int32_t x = area.X + padding, w = area.W - 2 * padding - m_Ui.Px(6);
	int32_t y = top + padding;
	if (current == "Overview") {
		y = ControlPanels(x, y, w, std::clamp(w / m_Ui.Px(310), 1, 4)) + gap;
		y = Statistics(x, y, w, false, true);
	}
	else if (current == "Graphs") {
		y = Statistics(x, y, w, true, false);
	}
	else {
		y = Histograms(x, y, w);
	}
	m_Ui.EndScroll(y + padding - top);
}

void application::SidebarLayout(rect area) {
	const theme& colors = m_Ui.Colors();
	const int32_t padding = m_Ui.Px(14);
	const rect logArea = area.TakeBottom(m_Ui.Px(210));
	const rect side = area.TakeLeft(std::min(m_Ui.Px(360), area.W / 2));
	m_Canvas.Fill({ side.Right() - std::max(1, m_Ui.Px(1)), side.Y, std::max(1, m_Ui.Px(1)), side.H }, colors.Border);
	{
		const int32_t top = m_Ui.BeginScroll(side, "sidebar");
		const int32_t y = ControlPanels(side.X + padding, top + padding, side.W - 2 * padding - m_Ui.Px(6), 1);
		m_Ui.EndScroll(y + padding - top);
	}
	{
		const int32_t top = m_Ui.BeginScroll(area, "content");
		const int32_t y = Statistics(area.X + padding, top + padding, area.W - 2 * padding - m_Ui.Px(6), true, true);
		m_Ui.EndScroll(y + padding - top);
	}
	LogView({ logArea.X + padding, logArea.Y + m_Ui.Px(4), logArea.W - 2 * padding, logArea.H - m_Ui.Px(4) - padding });
}

} // namespace gui
