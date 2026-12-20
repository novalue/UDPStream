#include "gui_app.h"

#include <algorithm>
#include <cmath>

namespace gui {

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
	if (HasFiles()) kinds.push_back(panel_kind::FILES);
	if (HasImpairment()) {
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
		case panel_kind::FILES: return FilesPanel(x, y, w);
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
	auto impairCheckbox = [&](std::string_view label, std::string_view tooltip) {
		const rect row = content.Row(m_Ui.ControlHeight());
		m_Ui.Checkbox(row, label, form.IsImpaired, isEditable);
		if (m_Ui.IsHovered(row)) m_Ui.Tooltip(tooltip);
	};

	switch (m_Mode) {
		case app_mode::LOCAL:
			field("Port", form.Port, "any");
			m_Ui.Choice(FieldRow(content, "Transport"), "transport", Transports, form.Transport, isEditable);
			field("Name", form.Name, "local");
			field("Clients", form.Clients, "1");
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
			impairCheckbox("Impair the network to every client",
				"The impairment proxy takes the address and port, the server runs behind it on the loopback:\n"
				"every client gets the same losses, delays and bottleneck, changed while it runs.");
			break;
		}
		case app_mode::CLIENT:
			field("Server", form.Server, "host[:port]");
			m_Ui.Choice(FieldRow(content, "Transport"), "transport", Transports, form.Transport, isEditable);
			field("Name", form.Name, "this computer");
			field("Password", form.Password, "none", true);
			impairCheckbox("Impair the network to the server",
				"The impairment proxy runs on this computer, between the client and the server:\n"
				"its losses, delays and bottleneck can be changed while it runs.");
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

	const nv::string uptime = FormatDuration(static_cast<double>(net::NowUs() - m_SessionStartUs) / 1e6);
	app::host* server = Host();
	app::proxy* relay = Proxy();
	if (isRunning && server != nullptr) {
		const net::endpoint udp = server->UdpAddress(), tcp = server->TcpAddress();
		if (udp.IsValid()) InfoRow(content, "UDP", udp.ToString(), colors.Text);
		if (tcp.IsValid()) InfoRow(content, "TCP", tcp.ToString(), colors.Text);
		InfoRow(content, "Identity", app::Fingerprint(server->IdentityKey()), colors.Text);
	}
	if (isRunning && relay != nullptr) InfoRow(content, "Proxy", relay->Address().ToString(), colors.Text);
	if (isRunning && (m_Mode == app_mode::PROXY || m_Mode == app_mode::CLIENT) && relay != nullptr) {
		InfoRow(content, "Server", relay->Server().ToString(), colors.Text);
	}
	if (isRunning) InfoRow(content, "Uptime", uptime, colors.Text);
	if (isRunning && m_Mode == app_mode::SERVER) InfoRow(content, "Clients", nv::string::From(m_Peers.size()), colors.Text);

	if (m_Mode == app_mode::CLIENT) {
		std::string host;
		uint16_t port = app::DefaultPort;
		net::crypto::public_key known{};
		const bool isParsed = app::ParseHostPort(form.Server, host, port) && !host.empty();
		const std::string name = isParsed ? app::HostName(host, port) : std::string();
		const bool isKnown = isParsed && m_KnownHosts.Find(name, known);
		if (isRunning) {
			if (m_Status.Address.IsValid() && relay == nullptr) InfoRow(content, "Address", m_Status.Address.ToString(), colors.Text);
			if (m_Status.ClientId != 0) {
				InfoRow(content, "Identity",
					app::Fingerprint(m_Status.Identity) + (m_Status.IsFirstContact ? "  (new, remembered)" : "  (known)"),
					m_Status.IsFirstContact ? colors.Warning : colors.Good);
			}
			if (m_Status.Reconnects != 0) InfoRow(content, "Reconnects", nv::string::From(m_Status.Reconnects), colors.Text);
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
				Note<"forgot the identity of %^">(nv::LogLevel::Info, name);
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
			m_Ui.Tooltip("Each UDP client gets a new address at the proxy, as behind a NAT:\nthe sessions must follow it.\n"
				"TCP connections are reset, as a move breaks them:\nthe clients join again.");
		}
	}
	return m_Ui.EndPanel(content);
}

int32_t application::TrafficPanel(int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	const bool isSeveral = m_Local != nullptr && m_JoinIds.size() > 1;
	const size_t shown = m_JoinIds.empty() ? 0 : std::min(m_SelectedJoin, m_JoinIds.size() - 1);
	column content = m_Ui.BeginPanel(x, y, w, "traffic",
		IsTrafficPerClient() ? nv::string::Format<"Test traffic of %^">(JoinName(shown)) : nv::string("Test traffic"));
	if (isSeveral) {
		bool isShared = m_IsTrafficShared;
		if (m_Ui.Checkbox(content.Row(m_Ui.ControlHeight()), "Same traffic for every client", isShared)) {
			// What is pending goes where it was meant first.
			if (m_IsTrafficPending) ApplyTraffic();
			m_IsTrafficShared = isShared;
			if (isShared) m_IsTrafficPending = true;
			else if (app::joiner* join = Join()) m_JoinTraffic = join->Status().Traffic;
		}
		if (m_Ui.IsHovered({ content.X, content.Y - m_Ui.ControlHeight() - content.Gap, content.W, m_Ui.ControlHeight() })) {
			m_Ui.Tooltip("Off, the settings below apply to the client shown only:\nchoose it with < and > above the statistics.\n"
				"On again, every client takes them.");
		}
	}
	app::traffic_config& traffic = IsTrafficPerClient() ? m_JoinTraffic : m_Traffic;
	bool isChanged = m_Ui.Checkbox(content.Row(m_Ui.ControlHeight()), "Send messages for the server to echo", traffic.IsEnabled);
	const bool isEnabled = traffic.IsEnabled;

	static constexpr std::string_view Types[] = { "Raw", "Audio", "Video", "Command" };
	static constexpr net::data_type TypeValues[] = { net::data_type::RAW, net::data_type::AUDIO, net::data_type::VIDEO, net::data_type::COMMAND };
	int32_t typeIndex = 0;
	for (int32_t index = 0; index < 4; ++index) {
		if (TypeValues[index] == traffic.Type) typeIndex = index;
	}
	if (m_Ui.Choice(FieldRow(content, "Type"), "type", Types, typeIndex, isEnabled)) {
		traffic.Type = TypeValues[typeIndex];
		isChanged = true;
	}
	float size = static_cast<float>(traffic.Size);
	if (SliderRow(content, "Size", size, static_cast<float>(app::MinTrafficSize), static_cast<float>(app::MaxTrafficSize), 0,
			FormatBytes(traffic.Size), isEnabled)) {
		traffic.Size = std::clamp(static_cast<uint32_t>(std::lround(size)), app::MinTrafficSize, app::MaxTrafficSize);
		isChanged = true;
	}
	float rate = static_cast<float>(traffic.Rate);
	if (SliderRow(content, "Rate", rate, 1, static_cast<float>(app::MaxTrafficRate), 0, nv::string::Format<"%^ /s">(traffic.Rate), isEnabled)) {
		traffic.Rate = std::clamp(static_cast<uint32_t>(std::lround(rate)), 1u, app::MaxTrafficRate);
		isChanged = true;
	}
	InfoRow(content, "Load", isEnabled ? FormatRate(static_cast<double>(traffic.Size) * traffic.Rate) : "none", colors.Text);
	content.Y = Paragraph(content.X, content.Y, content.W, "Raw, Audio and Video are unreliable; Command is reliable and ordered.",
					colors.TextDim, m_Fonts.Small) + content.Gap;
	if (isChanged) m_IsTrafficPending = true;

	if (m_Ui.Checkbox(content.Row(m_Ui.ControlHeight()), "Report what the client measures to the server", m_IsReporting)) {
		if (m_Local != nullptr) {
			for (const std::unique_ptr<app::joiner>& join : m_Local->Joins) join->SetReporting(m_IsReporting);
		}
		else if (app::joiner* join = Join()) {
			join->SetReporting(m_IsReporting);
		}
	}
	if (m_Ui.IsHovered({ content.X, content.Y - m_Ui.ControlHeight() - content.Gap, content.W, m_Ui.ControlHeight() })) {
		m_Ui.Tooltip("Once a second: the echo delays, message and packet losses and clock drift\nthe client sees, "
			"shown by the server for each client.");
	}
	return m_Ui.EndPanel(content);
}

int32_t application::FilesPanel(int32_t x, int32_t y, int32_t w) {
	static constexpr size_t MaxFileRows = 8;
	const theme& colors = m_Ui.Colors();
	const bool isRunning = IsRunning();
	const bool isServer = m_Mode == app_mode::SERVER;
	session_form& form = Form();
	column content = m_Ui.BeginPanel(x, y, w, "files", "Files");

	auto folderField = [&](std::string_view label, std::string_view name, std::string& text, bool isUpload, std::string_view tooltip) {
		const std::string hint = app::PathText(FolderOf(m_Mode, isUpload, true));
		rect row = FieldRow(content, label);
		m_Ui.PushId(name);
		const bool isBrowsing = m_Ui.Button(row.TakeRight(m_Ui.Px(76), m_Ui.Px(6)), "Browse", button_style::NORMAL, !isRunning);
		m_Ui.PopId();
		m_Ui.TextField(row, name, text, hint.empty() ? std::string_view("none") : std::string_view(hint), false, !isRunning);
		if (m_Ui.IsHovered(row)) m_Ui.Tooltip(tooltip);
		if (!isBrowsing) return;
		// The dialog opens at the folder used, or the nearest one above it that exists yet.
		std::filesystem::path start = FolderOf(m_Mode, isUpload);
		std::error_code error;
		while (!start.empty() && !std::filesystem::is_directory(start, error) && start.has_relative_path()) start = start.parent_path();
		std::string picked = m_Ui.Host().PickFolder(isUpload ? "Folder to send from" : "Folder to receive into", app::PathText(start));
		if (!picked.empty()) text = std::move(picked);
	};
	folderField("Send from", "upload_dir", form.UploadDir, true,
		isServer ? "The clients download the files of this folder, and the server pushes them.\nCreated when missing; empty, the default."
				 : "The files this client uploads to the server.\nCreated when missing; empty, the default.");
	folderField("Receive into", "download_dir", form.DownloadDir, false,
		isServer ? "What the clients upload lands here. The same folder as above\nmakes what is uploaded downloadable."
				 : "What this client downloads, and what the server pushes, lands here.\nA file cut off resumes where it stopped once joined again.");
	if (!isRunning) {
		content.Y = Paragraph(content.X, content.Y, content.W,
						isServer ? "Start the server to push files and take uploads." : "Connect to upload, download, and be pushed files.",
						colors.TextDim, m_Fonts.Small) + content.Gap;
		return m_Ui.EndPanel(content);
	}

	const int32_t rowHeight = m_Ui.Px(26);
	auto heading = [&](std::string_view text, std::string_view button, bool isEnabled) {
		rect row = content.Row(rowHeight);
		const bool isClicked = !button.empty() && m_Ui.Button(row.TakeRight(m_Ui.Px(84)), button, button_style::NORMAL, isEnabled);
		m_Ui.Label(row, text, colors.TextDim, align::LEFT, &m_Fonts.Small);
		return isClicked;
	};
	auto note = [&](std::string_view text) {
		content.Y = Paragraph(content.X, content.Y, content.W, text, colors.TextDim, m_Fonts.Small) + content.Gap;
	};
	// The files, each with a button: the one clicked, or none.
	auto fileList = [&](std::string_view name, const std::vector<app::file_entry>& files, std::string_view action, bool isEnabled) {
		const app::file_entry* clicked = nullptr;
		const rect area = content.Row(static_cast<int32_t>(std::min(files.size(), MaxFileRows)) * rowHeight);
		const int32_t top = m_Ui.BeginScroll(area, name);
		m_Ui.PushId(name);
		const int32_t scrollBar = files.size() > MaxFileRows ? m_Ui.Px(12) : 0;
		for (size_t index = 0; index < files.size(); ++index) {
			rect row{ area.X, top + static_cast<int32_t>(index) * rowHeight, area.W - scrollBar, rowHeight };
			if (row.Bottom() <= area.Y || row.Y >= area.Bottom()) continue;
			const app::file_entry& file = files[index];
			m_Ui.PushId(file.Name);
			if (m_Ui.Button(row.TakeRight(m_Ui.Px(84)).Shrink(0, m_Ui.Px(2)), action, button_style::FLAT, isEnabled)) clicked = &file;
			m_Canvas.Text(m_Fonts.Small, row.TakeRight(m_Ui.Px(68), m_Ui.Px(6)), FormatBytes(static_cast<double>(file.Size)), colors.TextDim,
				align::RIGHT);
			m_Canvas.Text(m_Fonts.Text, row, file.Name, colors.Text);
			m_Ui.PopId();
		}
		m_Ui.PopId();
		m_Ui.EndScroll(static_cast<int32_t>(files.size()) * rowHeight);
		return clicked;
	};
	auto report = [&](uint32_t id, std::string_view what, std::string_view name, const std::string& error) {
		if (id == 0) Note<"cannot %^ %^: %^">(nv::LogLevel::Warning, what, name, error);
		m_LastFetchUs = 0;
	};

	if (m_Folders.Upload.empty()) {
		note("No folder to send from.");
	}
	else if (isServer) {
		const auto target = std::find_if(m_Peers.begin(), m_Peers.end(), [&](const app::peer_info& peer) { return peer.ClientId == m_SelectedPeer; });
		const nv::string to = target == m_Peers.end() ? nv::string("every client")
			: target->Name.empty() ? nv::string::Format<"client #%^">(target->ClientId) : nv::string(target->Name);
		heading(nv::string::Format<"%^ to push, to %^">(m_LocalFiles.size(), to), {}, false);
		if (m_Ui.IsHovered({ content.X, content.Y - rowHeight - content.Gap, content.W, rowHeight })) {
			m_Ui.Tooltip("To the client chosen in the clients table, or to every client when none is.");
		}
		if (m_LocalFiles.empty()) note("The folder has no file.");
		else if (const app::file_entry* file = fileList("local_files", m_LocalFiles, "Push", !m_Peers.empty())) {
			std::string error;
			for (const app::peer_info& peer : m_Peers) {
				if (target != m_Peers.end() && peer.ClientId != target->ClientId) continue;
				report(Host()->Push(peer.ClientId, file->Name, error), "push", file->Name, error);
			}
		}
	}
	else {
		heading(nv::string::Format<"%^ to upload">(m_LocalFiles.size()), {}, false);
		if (m_LocalFiles.empty()) note("The folder has no file.");
		else if (const app::file_entry* file = fileList("local_files", m_LocalFiles, "Upload", true)) {
			std::string error;
			report(Join()->Upload(file->Name, error), "upload", file->Name, error);
		}
	}

	if (!isServer) {
		const bool isConnected = m_Status.State == app::join_state::CONNECTED;
		const nv::string text = m_RemoteFiles.IsKnown && m_RemoteFiles.Error == app::transfer_error::NONE
			? nv::string::Format<"%^ on the server">(m_RemoteFiles.Files.size()) : nv::string("On the server");
		if (heading(text, "Refresh", isConnected)) {
			if (app::joiner* join = Join()) join->RequestFileList();
			m_LastFetchUs = 0;
		}
		if (!m_RemoteFiles.IsKnown) note(isConnected ? "Asked..." : "Known once connected.");
		else if (m_RemoteFiles.Error != app::transfer_error::NONE) note(nv::string::Format<"Not told: %^.">(app::NameOf(m_RemoteFiles.Error)));
		else if (m_RemoteFiles.Files.empty()) note("The server has no file to download.");
		else if (const app::file_entry* file = fileList("remote_files", m_RemoteFiles.Files, "Download", !m_Folders.Download.empty())) {
			std::string error;
			report(Join()->Download(file->Name, error), "download", file->Name, error);
		}
	}
	InfoRow(content, "Received in", m_Folders.Download.empty() ? std::string("(none)") : app::PathText(m_Folders.Download), colors.Text);
	return m_Ui.EndPanel(content);
}

int32_t application::ImpairmentPanel(app::proxy_direction direction, int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	const size_t index = static_cast<size_t>(direction);
	const bool isSeveral = m_Local != nullptr && m_JoinIds.size() > 1;
	const bool isToServer = direction == app::proxy_direction::TO_SERVER;
	const std::string_view title = isToServer ? "Impairment to the server" : "Impairment to the client";
	column content = m_Ui.BeginPanel(x, y, w, isToServer ? "to_server" : "to_client",
		IsImpairmentPerClient() ? nv::string::Format<"%^, %^">(title, JoinName(ShownEntrance())) : nv::string(title));
	if (isSeveral) {
		bool isShared = m_IsImpairmentShared;
		if (m_Ui.Checkbox(content.Row(m_Ui.ControlHeight()), "Same network for every client", isShared)) {
			m_IsImpairmentShared = isShared;
			if (!isShared) LoadJoinImpairment();
			else if (app::proxy* relay = Proxy()) {
				for (uint32_t entrance = 0; entrance < relay->Entrances(); ++entrance) relay->ShareImpairment(entrance);
			}
		}
		if (m_Ui.IsHovered({ content.X, content.Y - m_Ui.ControlHeight() - content.Gap, content.W, m_Ui.ControlHeight() })) {
			m_Ui.Tooltip("Off, the settings below apply to the client shown only, a network of its own, bottleneck included:\n"
				"choose it with < and > above the statistics.\nOn again, every client shares one network.");
		}
	}
	app::impairment& value = IsImpairmentPerClient() ? m_JoinImpairments[index] : m_Impairments[index];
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
	if (SliderRow(content, "Loss", loss, 0, 100, 3, nv::string::Format<"%.1^ \\%">(value.LossPercent))) {
		value.LossPercent = std::round(loss * 10) / 10;
		isChanged = true;
	}
	float burst = value.BurstLength;
	if (SliderRow(content, "Burst", burst, 1, 20, 2, nv::string::Format<"%.1^">(value.BurstLength), value.LossPercent > 0)) {
		value.BurstLength = std::max(1.0f, std::round(burst * 10) / 10);
		isChanged = true;
	}
	float delay = static_cast<float>(value.DelayMs);
	if (SliderRow(content, "Delay", delay, 0, 2000, 3, nv::string::Format<"%^ ms">(value.DelayMs))) {
		value.DelayMs = static_cast<uint32_t>(std::lround(delay));
		isChanged = true;
	}
	float jitter = static_cast<float>(value.JitterMs);
	if (SliderRow(content, "Jitter", jitter, 0, 1000, 3, nv::string::Format<"%^ ms">(value.JitterMs))) {
		value.JitterMs = static_cast<uint32_t>(std::lround(jitter));
		isChanged = true;
	}
	const bool isTcpOnly = IsTcpOnly();
	float duplicate = value.DuplicatePercent;
	if (SliderRow(content, "Duplicate", duplicate, 0, 50, 3, isTcpOnly ? nv::string("UDP only") : nv::string::Format<"%.1^ \\%">(value.DuplicatePercent),
			!isTcpOnly)) {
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
	if (SliderRow(content, "Queue", queue, 5, 2000, 2, nv::string::Format<"%^ ms">(value.QueueMs), value.BandwidthKbps > 0)) {
		value.QueueMs = std::max(5u, static_cast<uint32_t>(std::lround(queue)));
		isChanged = true;
	}
	if (isTcpOnly) {
		content.Y = Paragraph(content.X, content.Y, content.W,
						"TCP: packets stay in order, a lost one is resent and holds back the next, a full bottleneck makes the sender wait.",
						colors.TextDim, m_Fonts.Small) + content.Gap;
	}
	else if (m_Mode == app_mode::PROXY || (m_Mode == app_mode::SERVER && Form().IsTcp)) {
		content.Y = Paragraph(content.X, content.Y, content.W,
						"Over TCP: packets stay in order, a lost one is resent and holds back the next, a full bottleneck makes the sender "
						"wait, and none is duplicated.",
						colors.TextDim, m_Fonts.Small) + content.Gap;
	}
	app::proxy* relay = Proxy();
	if (IsImpairmentPerClient() && relay != nullptr && !relay->HasOwnImpairment(ShownEntrance())) {
		content.Y = Paragraph(content.X, content.Y, content.W, "Shares the network of the other clients until changed here.", colors.TextDim,
						m_Fonts.Small) + content.Gap;
	}
	if (isChanged && relay != nullptr) {
		if (IsImpairmentPerClient()) relay->SetImpairment(ShownEntrance(), m_JoinImpairments[0], m_JoinImpairments[1]);
		else relay->SetImpairment(direction, value);
	}
	return m_Ui.EndPanel(content);
}

} // namespace gui
