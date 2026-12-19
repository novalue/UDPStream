#include "gui_app.h"

#include <algorithm>
#include <cmath>
#include <cstdio>

namespace gui {

static std::string Printf(const char* format, double value) {
	char text[64];
	std::snprintf(text, sizeof(text), format, value);
	return text;
}

rect application::FieldRow(column& content, std::string_view label) {
	rect row = content.Row(m_Ui.ControlHeight());
	m_Ui.Label(row.TakeLeft(m_Ui.Px(78), m_Ui.Px(8)), label, m_Ui.Colors().TextDim);
	return row;
}

void application::InfoRow(column& content, std::string_view label, std::string_view value, color valueColor) {
	const int32_t gap = content.Gap;
	content.Gap = m_Ui.Px(2);
	rect row = content.Row(m_Ui.Px(20));
	content.Gap = gap;
	m_Canvas.Text(m_Fonts.Small, row.TakeLeft(m_Ui.Px(78), m_Ui.Px(8)), label, m_Ui.Colors().TextDim);
	m_Canvas.Text(m_Fonts.Small, row, value, valueColor);
}

bool application::SliderRow(column& content, std::string_view label, float& value, float minimum, float maximum, float power,
	std::string_view text, bool isEnabled) {
	const theme& colors = m_Ui.Colors();
	rect row = content.Row(m_Ui.Px(26));
	m_Ui.Label(row.TakeLeft(m_Ui.Px(78), m_Ui.Px(8)), label, isEnabled ? colors.TextDim : Mix(colors.TextDim, colors.Surface, 0.4f));
	m_Ui.Label(row.TakeRight(m_Ui.Px(82), m_Ui.Px(6)), text, isEnabled ? colors.Text : colors.TextDim, align::RIGHT);
	if (power == 0) return m_Ui.Slider(row, label, value, minimum, maximum, true, isEnabled);
	float position = std::pow(std::clamp((value - minimum) / (maximum - minimum), 0.0f, 1.0f), 1 / power);
	if (!m_Ui.Slider(row, label, position, 0, 1, false, isEnabled)) return false;
	value = minimum + (maximum - minimum) * std::pow(position, power);
	return true;
}

int32_t application::Paragraph(int32_t x, int32_t y, int32_t w, std::string_view text, color value, font& face) {
	const int32_t lineHeight = static_cast<int32_t>(face.LineHeight()) + m_Ui.Px(2);
	const float width = static_cast<float>(w);
	while (!text.empty()) {
		size_t cut = text.size();
		if (face.Measure(text) > width) {
			cut = 0;
			for (size_t space = text.find(' '); space != std::string_view::npos; space = text.find(' ', space + 1)) {
				if (face.Measure(text.substr(0, space)) > width) break;
				cut = space;
			}
			// A word longer than the line has it to itself.
			if (cut == 0) cut = std::min(text.find(' '), text.size());
		}
		m_Canvas.Text(face, static_cast<float>(x), static_cast<float>(y), text.substr(0, cut), value);
		y += lineHeight;
		text.remove_prefix(cut);
		while (!text.empty() && text.front() == ' ') text.remove_prefix(1);
	}
	return y;
}

int32_t application::ControlPanels(int32_t x, int32_t y, int32_t w, int32_t columns) {
	std::vector<panel_kind> kinds = { panel_kind::SESSION };
	if (HasJoin()) kinds.push_back(panel_kind::TRAFFIC);
	if (m_Mode == app_mode::LOCAL || m_Mode == app_mode::PROXY) {
		kinds.push_back(panel_kind::TO_SERVER);
		kinds.push_back(panel_kind::TO_CLIENT);
	}
	columns = std::clamp(columns, 1, static_cast<int32_t>(kinds.size()));
	const int32_t gap = m_Ui.Px(12);
	const int32_t width = (w - gap * (columns - 1)) / columns;
	std::vector<int32_t> bottoms(static_cast<size_t>(columns), y);
	for (panel_kind kind : kinds) {
		const size_t shortest = static_cast<size_t>(std::min_element(bottoms.begin(), bottoms.end()) - bottoms.begin());
		const int32_t left = x + static_cast<int32_t>(shortest) * (width + gap);
		bottoms[shortest] = DrawPanel(kind, left, bottoms[shortest], width) + gap;
	}
	return *std::max_element(bottoms.begin(), bottoms.end()) - gap;
}

int32_t application::DrawPanel(panel_kind kind, int32_t x, int32_t y, int32_t w) {
	switch (kind) {
		case panel_kind::SESSION: return SessionPanel(x, y, w);
		case panel_kind::TRAFFIC: return TrafficPanel(x, y, w);
		case panel_kind::TO_SERVER: return ImpairmentPanel(app::proxy_direction::TO_SERVER, x, y, w);
		case panel_kind::TO_CLIENT: return ImpairmentPanel(app::proxy_direction::TO_CLIENT, x, y, w);
	}
	return y;
}

int32_t application::SessionPanel(int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	const bool isRunning = IsRunning();
	const bool isEditable = !isRunning;
	session_form& form = Form();
	static constexpr std::string_view Transports[] = { "UDP", "TCP" };
	const char* const titles[] = { "", "Local test", "Server", "Connection", "Proxy" };
	column content = m_Ui.BeginPanel(x, y, w, "session", titles[static_cast<size_t>(m_Mode)]);
	bool isSubmitted = false;
	auto field = [&](std::string_view label, std::string& text, std::string_view hint, bool isPassword = false) {
		m_Ui.TextField(FieldRow(content, label), label, text, hint, isPassword, isEditable);
		isSubmitted |= m_Ui.WasSubmitted();
	};

	switch (m_Mode) {
		case app_mode::LOCAL:
			field("Port", form.Port, "any");
			m_Ui.Choice(FieldRow(content, "Transport"), "transport", Transports, form.Transport, isEditable);
			field("Name", form.Name, "local");
			field("Password", form.Password, "none", true);
			break;
		case app_mode::SERVER: {
			field("Address", form.Bind, "0.0.0.0, or :: for IPv6");
			field("Port", form.Port, "19030");
			rect row = FieldRow(content, "Transport");
			const rect udp = row.TakeLeft(row.W / 2);
			m_Ui.Checkbox(udp, "UDP", form.IsUdp, isEditable);
			m_Ui.Checkbox(row, "TCP", form.IsTcp, isEditable);
			field("Password", form.Password, "none", true);
			break;
		}
		case app_mode::CLIENT:
			field("Server", form.Server, "host[:port]");
			m_Ui.Choice(FieldRow(content, "Transport"), "transport", Transports, form.Transport, isEditable);
			field("Name", form.Name, "this computer");
			field("Password", form.Password, "none", true);
			break;
		case app_mode::PROXY:
			field("Listen", form.Listen, "port, 0 for any");
			field("Server", form.Server, "host[:port]");
			break;
		case app_mode::START: break;
	}

	const rect buttons = content.Row(m_Ui.ControlHeight());
	if (!isRunning) {
		if (m_Ui.Button(buttons, m_Mode == app_mode::CLIENT ? "Connect" : "Start", button_style::PRIMARY) || isSubmitted) m_IsStartRequested = true;
	}
	else if (m_Ui.Button(buttons, m_Mode == app_mode::CLIENT ? "Disconnect" : "Stop", button_style::DANGER)) {
		m_IsStopRequested = true;
	}
	if (!m_Error.empty()) content.Y = Paragraph(content.X, content.Y, content.W, m_Error, colors.Bad, m_Fonts.Small) + content.Gap;

	const std::string uptime = FormatDuration(static_cast<double>(net::NowUs() - m_SessionStartUs) / 1e6);
	app::host* server = Host();
	app::proxy* relay = Proxy();
	if (isRunning && server != nullptr) {
		const net::endpoint udp = server->UdpAddress(), tcp = server->TcpAddress();
		if (udp.IsValid()) InfoRow(content, "UDP", udp.ToString(), colors.Text);
		if (tcp.IsValid()) InfoRow(content, "TCP", tcp.ToString(), colors.Text);
		InfoRow(content, "Identity", app::Fingerprint(server->IdentityKey()), colors.Text);
	}
	if (isRunning && relay != nullptr) InfoRow(content, "Proxy", relay->Address().ToString(), colors.Text);
	if (isRunning && m_Mode == app_mode::PROXY && relay != nullptr) InfoRow(content, "Server", relay->Server().ToString(), colors.Text);
	if (isRunning) InfoRow(content, "Uptime", uptime, colors.Text);
	if (isRunning && m_Mode == app_mode::SERVER) InfoRow(content, "Clients", std::to_string(m_Peers.size()), colors.Text);

	if (m_Mode == app_mode::CLIENT) {
		std::string host;
		uint16_t port = app::DefaultPort;
		net::crypto::public_key known{};
		const bool isParsed = app::ParseHostPort(form.Server, host, port) && !host.empty();
		const std::string name = isParsed ? app::HostName(host, port) : std::string();
		const bool isKnown = isParsed && m_KnownHosts.Find(name, known);
		if (isRunning) {
			if (m_Status.Address.IsValid()) InfoRow(content, "Address", m_Status.Address.ToString(), colors.Text);
			if (m_Status.ClientId != 0) {
				InfoRow(content, "Identity",
					app::Fingerprint(m_Status.Identity) + (m_Status.IsFirstContact ? "  (new, remembered)" : "  (known)"),
					m_Status.IsFirstContact ? colors.Warning : colors.Good);
			}
			if (m_Status.Reconnects != 0) InfoRow(content, "Reconnects", std::to_string(m_Status.Reconnects), colors.Text);
			InfoRow(content, "Connected", uptime, colors.Text);
			if (!m_Status.Error.empty()) {
				content.Y = Paragraph(content.X, content.Y, content.W, m_Status.Error, colors.Bad, m_Fonts.Small) + content.Gap;
			}
		}
		else if (isKnown) {
			InfoRow(content, "Identity", app::Fingerprint(known) + "  (known)", colors.Text);
		}
		if (isKnown) {
			if (m_Ui.Button(content.Row(m_Ui.ControlHeight()), "Forget this server's identity", button_style::NORMAL)) {
				m_KnownHosts.Forget(name);
				Note("forgot the identity of " + name);
			}
			if (m_Ui.IsHovered({ content.X, content.Y - m_Ui.ControlHeight() - content.Gap, content.W, m_Ui.ControlHeight() })) {
				m_Ui.Tooltip("The server's identity is taken at the first contact and required from then on.\n"
							 "Forget it when the server was given a new one.");
			}
		}
	}

	if (isRunning && relay != nullptr) {
		if (m_Ui.Button(content.Row(m_Ui.ControlHeight()), "Move the clients (rebind)")) relay->Rebind();
		if (m_Ui.IsHovered({ content.X, content.Y - m_Ui.ControlHeight() - content.Gap, content.W, m_Ui.ControlHeight() })) {
			m_Ui.Tooltip("Each client gets a new address at the proxy, as behind a NAT:\nthe sessions must follow it.");
		}
	}
	if (m_Mode == app_mode::LOCAL && form.Transport == 1) {
		content.Y = Paragraph(content.X, content.Y, content.W, "TCP goes straight to the server: the impairment applies to UDP only.",
						colors.TextDim, m_Fonts.Small) + content.Gap;
	}
	return m_Ui.EndPanel(content);
}

int32_t application::TrafficPanel(int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	column content = m_Ui.BeginPanel(x, y, w, "traffic", "Test traffic");
	bool isChanged = m_Ui.Checkbox(content.Row(m_Ui.ControlHeight()), "Send messages for the server to echo", m_Traffic.IsEnabled);
	const bool isEnabled = m_Traffic.IsEnabled;

	static constexpr std::string_view Types[] = { "Raw", "Audio", "Video", "Command" };
	static constexpr net::data_type TypeValues[] = { net::data_type::RAW, net::data_type::AUDIO, net::data_type::VIDEO, net::data_type::COMMAND };
	int32_t typeIndex = 0;
	for (int32_t index = 0; index < 4; ++index) {
		if (TypeValues[index] == m_Traffic.Type) typeIndex = index;
	}
	if (m_Ui.Choice(FieldRow(content, "Type"), "type", Types, typeIndex, isEnabled)) {
		m_Traffic.Type = TypeValues[typeIndex];
		isChanged = true;
	}
	float size = static_cast<float>(m_Traffic.Size);
	if (SliderRow(content, "Size", size, static_cast<float>(app::MinTrafficSize), static_cast<float>(app::MaxTrafficSize), 0,
			FormatBytes(m_Traffic.Size), isEnabled)) {
		m_Traffic.Size = std::clamp(static_cast<uint32_t>(std::lround(size)), app::MinTrafficSize, app::MaxTrafficSize);
		isChanged = true;
	}
	float rate = static_cast<float>(m_Traffic.Rate);
	if (SliderRow(content, "Rate", rate, 1, static_cast<float>(app::MaxTrafficRate), 0, std::to_string(m_Traffic.Rate) + " /s", isEnabled)) {
		m_Traffic.Rate = std::clamp(static_cast<uint32_t>(std::lround(rate)), 1u, app::MaxTrafficRate);
		isChanged = true;
	}
	InfoRow(content, "Load", isEnabled ? FormatRate(static_cast<double>(m_Traffic.Size) * m_Traffic.Rate) : "none", colors.Text);
	content.Y = Paragraph(content.X, content.Y, content.W, "Raw, Audio and Video are unreliable; Command is reliable and ordered.",
					colors.TextDim, m_Fonts.Small) + content.Gap;
	if (isChanged) m_IsTrafficPending = true;
	return m_Ui.EndPanel(content);
}

int32_t application::ImpairmentPanel(app::proxy_direction direction, int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	const size_t index = static_cast<size_t>(direction);
	app::impairment& value = m_Impairments[index];
	const bool isToServer = direction == app::proxy_direction::TO_SERVER;
	column content = m_Ui.BeginPanel(x, y, w, isToServer ? "to_server" : "to_client", isToServer ? "Impairment to the server" : "Impairment to the client");
	bool isChanged = false;

	static constexpr std::string_view PresetNames[] = { "None", "Wi-Fi", "Mobile", "Bad" };
	static const app::impairment Presets[] = {
		{},
		{ 0.5f, 2, 3, 4, 0, 0, 100 },
		{ 1, 3, 35, 15, 0, 8000, 150 },
		{ 5, 4, 80, 40, 1, 1500, 300 },
	};
	const rect row = content.Row(m_Ui.ControlHeight());
	for (int32_t preset = 0; preset < 4; ++preset) {
		const int32_t left = row.X + row.W * preset / 4, right = row.X + row.W * (preset + 1) / 4;
		const rect cell{ left + (preset > 0 ? m_Ui.Px(3) : 0), row.Y, right - left - (preset > 0 ? m_Ui.Px(3) : 0), row.H };
		if (m_Ui.Button(cell, PresetNames[preset])) {
			value = Presets[preset];
			isChanged = true;
		}
	}

	float loss = value.LossPercent;
	if (SliderRow(content, "Loss", loss, 0, 100, 3, Printf("%.1f %%", value.LossPercent))) {
		value.LossPercent = std::round(loss * 10) / 10;
		isChanged = true;
	}
	float burst = value.BurstLength;
	if (SliderRow(content, "Burst", burst, 1, 20, 2, Printf("%.1f", value.BurstLength), value.LossPercent > 0)) {
		value.BurstLength = std::max(1.0f, std::round(burst * 10) / 10);
		isChanged = true;
	}
	float delay = static_cast<float>(value.DelayMs);
	if (SliderRow(content, "Delay", delay, 0, 2000, 3, std::to_string(value.DelayMs) + " ms")) {
		value.DelayMs = static_cast<uint32_t>(std::lround(delay));
		isChanged = true;
	}
	float jitter = static_cast<float>(value.JitterMs);
	if (SliderRow(content, "Jitter", jitter, 0, 1000, 3, std::to_string(value.JitterMs) + " ms")) {
		value.JitterMs = static_cast<uint32_t>(std::lround(jitter));
		isChanged = true;
	}
	float duplicate = value.DuplicatePercent;
	if (SliderRow(content, "Duplicate", duplicate, 0, 50, 3, Printf("%.1f %%", value.DuplicatePercent))) {
		value.DuplicatePercent = std::round(duplicate * 10) / 10;
		isChanged = true;
	}
	float bandwidth = static_cast<float>(value.BandwidthKbps);
	if (SliderRow(content, "Bandwidth", bandwidth, 0, 100000, 4, value.BandwidthKbps == 0 ? "unlimited" : FormatRate(value.BandwidthKbps * 125.0))) {
		const float rounded = bandwidth < 100 ? std::round(bandwidth) : bandwidth < 10000 ? std::round(bandwidth / 10) * 10 : std::round(bandwidth / 100) * 100;
		value.BandwidthKbps = static_cast<uint32_t>(rounded);
		isChanged = true;
	}
	float queue = static_cast<float>(value.QueueMs);
	if (SliderRow(content, "Queue", queue, 5, 2000, 2, std::to_string(value.QueueMs) + " ms", value.BandwidthKbps > 0)) {
		value.QueueMs = std::max(5u, static_cast<uint32_t>(std::lround(queue)));
		isChanged = true;
	}
	if (m_Mode == app_mode::LOCAL && Form().Transport == 1) {
		content.Y = Paragraph(content.X, content.Y, content.W, "Not used: TCP does not pass through the proxy.", colors.Warning, m_Fonts.Small) + content.Gap;
	}
	if (isChanged) {
		if (app::proxy* relay = Proxy()) relay->SetImpairment(direction, value);
	}
	return m_Ui.EndPanel(content);
}

} // namespace gui
