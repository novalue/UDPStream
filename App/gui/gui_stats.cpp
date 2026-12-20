#include "gui_app.h"

#include <algorithm>
#include <cmath>
#include <ctime>

namespace gui {

// What printf's '+' flag adds: -0 keeps its own sign.
static const char* PlusSign(double value) {
	return std::signbit(value) ? "" : "+";
}

static nv::string Milliseconds(double value) {
	return FormatDelay(value * 1000);
}

// Cells side by side, as wide as their weights: the first aligned left, the others right.
static void Cells(ui& context, const rect& row, std::span<const nv::string> cells, std::span<const float> weights, color value, font& face) {
	float total = 0;
	for (float weight : weights) total += weight;
	float at = 0;
	for (size_t index = 0; index < cells.size() && index < weights.size(); ++index) {
		const int32_t left = row.X + static_cast<int32_t>(static_cast<float>(row.W) * at / total);
		at += weights[index];
		const int32_t right = row.X + static_cast<int32_t>(static_cast<float>(row.W) * at / total);
		const rect cell = rect{ left, row.Y, right - left, row.H }.Shrink(context.Px(6), 0);
		context.Canvas().Text(face, cell, cells[index], value, index == 0 ? align::LEFT : align::RIGHT);
	}
}

int32_t application::Tiles(int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	struct tile {
		nv::string Label;
		nv::string Value;
		nv::string Detail;
		color Color = 0;
	};
	std::vector<tile> tiles;
	const nv::string none = "\xE2\x80\x94";
	const bool hasSamples = !m_Samples.empty();
	const app::sample last = hasSamples ? app::Average(m_Samples, 10) : app::sample{};
	auto value = [&](bool isKnown, nv::string text) { return isKnown ? std::move(text) : none; };

	if (IsClientView()) {
		const bool hasEcho = last.Echoes != 0;
		tiles.push_back({ "Round trip", value(hasSamples, Milliseconds(last.RttMs)), hasEcho ? "echo p50 " + Milliseconds(last.EchoP50Ms) : "", colors.Series[0] });
		tiles.push_back({ "Echo p95", value(hasEcho, Milliseconds(last.EchoP95Ms)), hasEcho ? "max " + Milliseconds(last.EchoMaxMs) : "", colors.Series[3] });
		tiles.push_back({ "One way up", value(last.HasClock, Milliseconds(last.OutboundDelayMs)), "to the server", colors.Series[2] });
		tiles.push_back({ "One way down", value(last.HasClock, Milliseconds(last.InboundDelayMs)), "to the client", colors.Series[5] });
		tiles.push_back({ "Sending", value(hasSamples, FormatRate(last.SendRate)), last.TargetRate > 0 ? "allowed " + FormatRate(last.TargetRate) : "",
			colors.Series[1] });
		tiles.push_back({ "Receiving", value(hasSamples, FormatRate(last.ReceiveRate)), "", colors.Series[4] });
		tiles.push_back({ "Loss", value(hasSamples, nv::string::Format<"%.1^ \\%">(last.LossPercent)),
			m_Status.Traffic.IsEnabled ? nv::string::Format<"messages %.1^ \\%">(last.MessageLossPercent) : "", colors.Series[6] });
		tiles.push_back({ "Clock offset", value(last.HasClock, nv::string::Format<"%^%.2^ ms">(PlusSign(last.OffsetMs), last.OffsetMs)),
			last.HasDrift ? nv::string::Format<"drift %^%.1^ ppm">(PlusSign(last.DriftPpm), last.DriftPpm) : "", colors.Series[7] });
	}
	else if (IsServerView()) {
		tiles.push_back({ "Clients", nv::string::From(m_Peers.size()), m_SelectedPeer != 0 ? "one selected" : "all shown", colors.Series[0] });
		tiles.push_back({ "Receiving", value(hasSamples, FormatRate(last.ReceiveRate)), "", colors.Series[4] });
		tiles.push_back({ "Sending", value(hasSamples, FormatRate(last.SendRate)), "", colors.Series[1] });
		tiles.push_back({ "Messages in", value(hasSamples, FormatNumber(last.MessagesReceivedRate, 0) + " /s"), "", colors.Series[2] });
		tiles.push_back({ "Messages out", value(hasSamples, FormatNumber(last.MessagesSentRate, 0) + " /s"), "", colors.Series[5] });
		tiles.push_back({ "Round trip", value(hasSamples && !m_Peers.empty(), Milliseconds(last.RttMs)), "", colors.Series[3] });
		tiles.push_back({ "Loss", value(hasSamples, nv::string::Format<"%.1^ \\%">(last.LossPercent)), "", colors.Series[6] });
	}
	else if (m_Mode == app_mode::PROXY) {
		const bool hasPoints = !m_ProxyPoints.empty();
		proxy_point point;
		const size_t count = std::min<size_t>(m_ProxyPoints.size(), 10);
		for (size_t index = m_ProxyPoints.size() - count; index < m_ProxyPoints.size(); ++index) {
			for (size_t direction = 0; direction < 2; ++direction) {
				point.Rate[direction] += m_ProxyPoints[index].Rate[direction] / static_cast<float>(count);
				point.Lost[direction] += m_ProxyPoints[index].Lost[direction] / static_cast<float>(count);
				point.Overflowed[direction] += m_ProxyPoints[index].Overflowed[direction] / static_cast<float>(count);
			}
		}
		tiles.push_back({ "Clients", nv::string::From(m_ProxyClients), "", colors.Series[0] });
		tiles.push_back({ "To the server", value(hasPoints, FormatRate(point.Rate[0])), "", colors.Series[1] });
		tiles.push_back({ "To the client", value(hasPoints, FormatRate(point.Rate[1])), "", colors.Series[2] });
		tiles.push_back({ "Lost", value(hasPoints, FormatNumber(point.Lost[0] + point.Lost[1], 1) + " /s"), "", colors.Series[6] });
		tiles.push_back({ "Overflowed", value(hasPoints, FormatNumber(point.Overflowed[0] + point.Overflowed[1], 1) + " /s"), "", colors.Series[4] });
		tiles.push_back({ "In flight", nv::string::From(m_ProxyCounters[0].InFlight + m_ProxyCounters[1].InFlight), "datagrams", colors.Series[5] });
	}
	if (tiles.empty()) return y;

	const int32_t count = static_cast<int32_t>(tiles.size());
	const int32_t gap = m_Ui.Px(10);
	const int32_t columns = std::clamp(w / m_Ui.Px(165), 1, count);
	const int32_t rows = (count + columns - 1) / columns;
	const int32_t height = m_Ui.Px(78);
	const float radius = static_cast<float>(m_Ui.Px(8));
	for (int32_t index = 0; index < count; ++index) {
		const tile& each = tiles[static_cast<size_t>(index)];
		const int32_t column = index % columns, row = index / columns;
		const int32_t left = x + (w + gap) * column / columns, right = x + (w + gap) * (column + 1) / columns - gap;
		const rect box{ left, y + row * (height + gap), right - left, height };
		m_Canvas.FillRounded(box, radius, colors.Surface);
		m_Canvas.FrameRounded(box, radius, colors.Border, std::max(1.0f, m_Ui.Scale()));
		m_Canvas.FillRounded({ box.X + m_Ui.Px(1), box.Y + m_Ui.Px(12), m_Ui.Px(3), box.H - m_Ui.Px(24) }, static_cast<float>(m_Ui.Px(1.5f)), each.Color);
		const rect inner = box.Shrink(m_Ui.Px(14), m_Ui.Px(9));
		m_Canvas.Text(m_Fonts.Small, { inner.X, inner.Y, inner.W, m_Ui.Px(16) }, each.Label, colors.TextDim);
		m_Canvas.Text(m_Fonts.Title, { inner.X, inner.Y + m_Ui.Px(17), inner.W, m_Ui.Px(28) }, each.Value, colors.Text);
		if (!each.Detail.IsEmpty()) m_Canvas.Text(m_Fonts.Small, { inner.X, inner.Bottom() - m_Ui.Px(15), inner.W, m_Ui.Px(15) }, each.Detail, colors.TextDim);
	}
	return y + rows * (height + gap) - gap;
}

int32_t application::Graphs(int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	const auto& tint = colors.Series;
	const sample_columns& data = m_Columns;
	struct graph {
		std::string_view Title;
		const std::vector<float>* Times;
		std::vector<series> Lines;
		graph_options Options;
	};
	std::vector<graph> graphs;
	const float window = RangeSeconds();
	auto options = [&](std::string_view unit, value_kind kind, int32_t decimals, bool isZeroBased = true) {
		graph_options result;
		result.Unit = unit;
		result.Kind = kind;
		result.WindowSeconds = window;
		result.IsZeroBased = isZeroBased;
		result.Decimals = decimals;
		return result;
	};
	if (m_Mode != app_mode::PROXY) {
		const bool isJoin = IsClientView();
		graph roundTrip{ "Round trip", &data.Times, { { "Link", tint[0], &data.Rtt } }, options("ms", value_kind::NUMBER, 1) };
		graph oneWay{ "One-way delay", &data.Times, { { "Up", tint[2], &data.Outbound }, { "Down", tint[5], &data.Inbound } },
			options("ms", value_kind::NUMBER, 1) };
		graph loss{ "Loss", &data.Times, { { "Packets", tint[6], &data.Loss } }, options("%", value_kind::NUMBER, 1) };
		graph messages{ "Messages", &data.Times, { { "Sent", tint[0], &data.MessagesSent }, { "Received", tint[1], &data.MessagesReceived } },
			options("/s", value_kind::NUMBER, 0) };
		if (isJoin) {
			roundTrip.Lines.push_back({ "Echo p50", tint[1], &data.EchoP50 });
			roundTrip.Lines.push_back({ "Echo p95", tint[3], &data.EchoP95 });
			roundTrip.Lines.push_back({ "Echo max", tint[6], &data.EchoMax });
			oneWay.Lines.push_back({ "Echo up p50", tint[4], &data.UpP50 });
			oneWay.Lines.push_back({ "Echo down p50", tint[7], &data.DownP50 });
			loss.Lines.push_back({ "Messages", tint[1], &data.MessageLoss });
			messages.Lines.push_back({ "Echoed", tint[2], &data.MessagesEchoed });
		}
		messages.Lines.push_back({ "Resent", tint[6], &data.Resends });
		graphs.push_back(std::move(roundTrip));
		graphs.push_back(std::move(oneWay));
		graphs.push_back({ "Throughput", &data.Times,
			{ { "Sent", tint[1], &data.Send }, { "Received", tint[4], &data.Receive }, { "Allowed", tint[0], &data.Target },
				{ "Acknowledged", tint[2], &data.Acked } },
			options("", value_kind::RATE, 1) });
		graphs.push_back(std::move(loss));
		graphs.push_back(std::move(messages));
		graphs.push_back({ "Send queue", &data.Times, { { "Queued", tint[4], &data.Queued } }, options("", value_kind::BYTES, 0) });
		graphs.push_back({ "Clock offset", &data.Times, { { "Peer minus local", tint[7], &data.Offset } }, options("ms", value_kind::NUMBER, 3, false) });
		graphs.push_back({ "Clock drift", &data.Times, { { "Drift", tint[3], &data.Drift } }, options("ppm", value_kind::NUMBER, 1, false) });
	}
	if (m_Mode == app_mode::PROXY || !data.ProxyTimes.empty()) {
		graphs.push_back({ "Proxy throughput", &data.ProxyTimes,
			{ { "To the server", tint[1], &data.ProxyRate[0] }, { "To the client", tint[2], &data.ProxyRate[1] } },
			options("", value_kind::RATE, 1) });
		graphs.push_back({ "Proxy drops", &data.ProxyTimes,
			{ { "Lost up", tint[6], &data.ProxyLost[0] }, { "Lost down", tint[3], &data.ProxyLost[1] },
				{ "Overflow up", tint[4], &data.ProxyOverflowed[0] }, { "Overflow down", tint[1], &data.ProxyOverflowed[1] },
				{ "Duplicated up", tint[5], &data.ProxyDuplicated[0] }, { "Duplicated down", tint[7], &data.ProxyDuplicated[1] } },
			options("/s", value_kind::NUMBER, 1) });
		graphs.push_back({ "Proxy in flight", &data.ProxyTimes,
			{ { "To the server", tint[1], &data.ProxyInFlight[0] }, { "To the client", tint[2], &data.ProxyInFlight[1] } },
			options("", value_kind::NUMBER, 0) });
	}
	if (graphs.empty()) return y;

	const int32_t count = static_cast<int32_t>(graphs.size());
	const int32_t gap = m_Ui.Px(12);
	const int32_t columns = std::clamp(w / m_Ui.Px(440), 1, 3);
	const int32_t height = m_Ui.Px(230);
	const int32_t rows = (count + columns - 1) / columns;
	for (int32_t index = 0; index < count; ++index) {
		const graph& each = graphs[static_cast<size_t>(index)];
		const int32_t column = index % columns, row = index / columns;
		const int32_t left = x + (w + gap) * column / columns, right = x + (w + gap) * (column + 1) / columns - gap;
		const rect box{ left, y + row * (height + gap), right - left, height };
		if (box.Bottom() < m_Canvas.Clip().Y || box.Y > m_Canvas.Clip().Bottom()) continue;
		LineGraph(m_Ui, box, each.Title, each.Title, *each.Times, each.Lines, each.Options);
	}
	return y + rows * (height + gap) - gap;
}

int32_t application::Histograms(int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	const rect header{ x, y, w, m_Ui.ControlHeight() };
	const nv::string title = m_JoinIds.size() > 1
		? nv::string::Format<"Delay distributions of %^, since the start">(JoinName(std::min(m_SelectedJoin, m_JoinIds.size() - 1)))
		: nv::string("Delay distributions, since the start");
	m_Canvas.Text(m_Fonts.Heading, header, title, colors.Text);
	if (m_Ui.Button({ header.Right() - m_Ui.Px(90), header.Y, m_Ui.Px(90), header.H }, "Clear")) {
		if (app::joiner* join = Join()) join->ClearHistograms();
		m_Histograms = {};
	}
	y += header.H + m_Ui.Px(8);
	const distribution roundTrips[] = { { "Round trip", colors.Series[0], &m_Histograms.RoundTrips } };
	const distribution oneWay[] = { { "Up", colors.Series[2], &m_Histograms.Up }, { "Down", colors.Series[5], &m_Histograms.Down } };
	const int32_t height = m_Ui.Px(250), gap = m_Ui.Px(12);
	if (w >= m_Ui.Px(760)) {
		const int32_t half = (w - gap) / 2;
		DelayHistogram(m_Ui, { x, y, half, height }, "round_trips", "Echo round trip", roundTrips);
		DelayHistogram(m_Ui, { x + half + gap, y, w - half - gap, height }, "one_way", "Echo one-way delay", oneWay);
		return y + height;
	}
	DelayHistogram(m_Ui, { x, y, w, height }, "round_trips", "Echo round trip", roundTrips);
	DelayHistogram(m_Ui, { x, y + height + gap, w, height }, "one_way", "Echo one-way delay", oneWay);
	return y + 2 * height + gap;
}

int32_t application::Tables(int32_t x, int32_t y, int32_t w) {
	const int32_t gap = m_Ui.Px(12);
	int32_t bottom = y;
	auto next = [&](int32_t end) {
		bottom = end;
		y = end + gap;
	};
	if (IsClientView()) next(TrafficTable(x, y, w));
	if (HasFiles() && !m_Transfers.empty()) next(TransfersTable(x, y, w));
	if (m_Mode == app_mode::PROXY || Proxy() != nullptr) next(ProxyTable(x, y, w));
	if (m_Mode == app_mode::SERVER || m_Mode == app_mode::LOCAL) next(PeersTable(x, y, w));
	if ((m_Mode == app_mode::SERVER || m_Mode == app_mode::LOCAL)
		&& std::any_of(m_Peers.begin(), m_Peers.end(), [](const app::peer_info& peer) { return peer.HasReport; })) {
		next(ReportsTable(x, y, w));
	}
	return bottom;
}

int32_t application::TrafficTable(int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	const int32_t rowHeight = m_Ui.Px(26);
	const rect area{ x, y, w, m_Ui.Px(24) + m_Ui.Px(26) + 2 * rowHeight };
	rect content = m_Ui.Panel(area, "Test traffic totals");
	const app::traffic_totals& totals = m_Status.Totals;
	const nv::string header[] = { "Sent", "Echoed", "Lost", "Late", "Reordered", "Duplicates", "Refused", "Dropped", "Reconnects" };
	const nv::string values[] = { nv::string::From(totals.Sent), nv::string::From(totals.Echoed), nv::string::From(totals.Lost),
		nv::string::From(totals.Late), nv::string::From(totals.Reordered), nv::string::From(totals.Duplicates), nv::string::From(totals.Refused),
		nv::string::From(m_Status.MessagesDropped), nv::string::From(m_Status.Reconnects) };
	const int32_t count = static_cast<int32_t>(std::size(header));
	const rect headerRow = content.TakeTop(rowHeight);
	const rect valueRow = content.TakeTop(rowHeight);
	for (int32_t index = 0; index < count; ++index) {
		const int32_t left = headerRow.X + headerRow.W * index / count;
		const int32_t right = headerRow.X + headerRow.W * (index + 1) / count;
		const size_t at = static_cast<size_t>(index);
		m_Canvas.Text(m_Fonts.Small, rect{ left, headerRow.Y, right - left, headerRow.H }.Shrink(m_Ui.Px(6), 0), header[at], colors.TextDim, align::RIGHT);
		m_Canvas.Text(m_Fonts.Text, rect{ left, valueRow.Y, right - left, valueRow.H }.Shrink(m_Ui.Px(6), 0), values[at], colors.Text, align::RIGHT);
	}
	return area.Bottom();
}

int32_t application::ProxyTable(int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	const int32_t rowHeight = m_Ui.Px(26);
	const rect area{ x, y, w, m_Ui.Px(24) + m_Ui.Px(26) + 3 * rowHeight };
	rect content = m_Ui.Panel(area, nv::string::Format<"Proxy, %^ %^">(m_ProxyClients, m_ProxyClients == 1 ? "client" : "clients"));
	static constexpr float Weights[] = { 1.4f, 1, 1, 1.2f, 1, 1, 1, 1 };
	const nv::string header[] = { "", "Received", "Forwarded", "Data", "Lost", "Overflowed", "Duplicated", "In flight" };
	Cells(m_Ui, content.TakeTop(rowHeight), header, Weights, colors.TextDim, m_Fonts.Small);
	const char* const names[] = { "To the server", "To the client" };
	for (size_t direction = 0; direction < 2; ++direction) {
		const app::path_counters& counters = m_ProxyCounters[direction];
		const nv::string row[] = { names[direction], nv::string::From(counters.Received), nv::string::From(counters.Forwarded),
			FormatBytes(static_cast<double>(counters.BytesForwarded)), nv::string::From(counters.Lost), nv::string::From(counters.Overflowed),
			nv::string::From(counters.Duplicated), nv::string::From(counters.InFlight) };
		Cells(m_Ui, content.TakeTop(rowHeight), row, Weights, colors.Text, m_Fonts.Text);
	}
	return area.Bottom();
}

int32_t application::TransfersTable(int32_t x, int32_t y, int32_t w) {
	static constexpr size_t MaxRows = 12;
	const theme& colors = m_Ui.Colors();
	const bool isServer = m_Mode == app_mode::SERVER;
	auto isFinished = [](const app::transfer_status& status) {
		return status.State == app::transfer_state::DONE || status.State == app::transfer_state::FAILED;
	};
	// What still runs first, in order, then what ended, the last first.
	std::vector<const app::transfer_status*> shown;
	for (const app::transfer_status& status : m_Transfers) {
		if (!isFinished(status)) shown.push_back(&status);
	}
	const size_t running = shown.size();
	for (const app::transfer_status& status : m_Transfers) {
		if (isFinished(status)) shown.push_back(&status);
	}
	std::stable_sort(shown.begin() + static_cast<ptrdiff_t>(running), shown.end(),
		[](const app::transfer_status* a, const app::transfer_status* b) { return a->EndUs > b->EndUs; });
	const size_t total = shown.size();
	if (shown.size() > MaxRows) shown.resize(MaxRows);

	const int32_t rowHeight = m_Ui.Px(28);
	const int32_t rows = static_cast<int32_t>(shown.size()) + (total > shown.size() ? 1 : 0);
	const rect area{ x, y, w, m_Ui.Px(24) + m_Ui.Px(26) + (rows + 1) * rowHeight };
	rect content = m_Ui.Panel(area, nv::string::Format<"Transfers, %^ running, %^ ended">(running, total - running));
	app::joiner* join = isServer ? nullptr : Join();
	app::host* server = isServer ? Host() : nullptr;
	if (join != nullptr && total > running) {
		const rect clear{ area.Right() - m_Ui.Px(12) - m_Ui.Px(120), area.Y + m_Ui.Px(8), m_Ui.Px(120), m_Ui.Px(26) };
		if (m_Ui.Button(clear, "Clear ended", button_style::FLAT)) {
			join->ClearFinishedTransfers();
			m_LastFetchUs = 0;
		}
	}

	static constexpr float ClientWeights[] = { 2.4f, 1, 2, 1.1f, 1.3f, 1.8f, 0.9f };
	static constexpr float ServerWeights[] = { 2.2f, 1.3f, 1, 1.8f, 1.1f, 1.3f, 1.8f, 0.9f };
	const std::span<const float> weights = isServer ? std::span<const float>(ServerWeights) : std::span<const float>(ClientWeights);
	const size_t progressCell = isServer ? 3 : 2;
	float weightSum = 0;
	for (float weight : weights) weightSum += weight;
	auto cellOf = [&](const rect& row, size_t index) {
		float before = 0;
		for (size_t at = 0; at < index; ++at) before += weights[at];
		const int32_t left = row.X + static_cast<int32_t>(static_cast<float>(row.W) * before / weightSum);
		const int32_t right = row.X + static_cast<int32_t>(static_cast<float>(row.W) * (before + weights[index]) / weightSum);
		return rect{ left, row.Y, right - left, row.H };
	};

	if (isServer) {
		const nv::string header[] = { "File", "Client", "Way", "Progress", "Size", "Rate", "State", "" };
		Cells(m_Ui, content.TakeTop(rowHeight), header, weights, colors.TextDim, m_Fonts.Small);
	}
	else {
		const nv::string header[] = { "File", "Way", "Progress", "Size", "Rate", "State", "" };
		Cells(m_Ui, content.TakeTop(rowHeight), header, weights, colors.TextDim, m_Fonts.Small);
	}
	const nv::string none = "\xE2\x80\x94";
	for (const app::transfer_status* each : shown) {
		const app::transfer_status& status = *each;
		const rect row = content.TakeTop(rowHeight);
		const bool isSend = status.Direction == app::transfer_direction::SEND;
		const char* way = isServer ? (isSend ? (status.IsPeerStarted ? "download" : "push") : "upload")
								   : (isSend ? "upload" : status.IsPeerStarted ? "pushed" : "download");
		const double fraction = status.Size != 0 ? static_cast<double>(status.Done) / static_cast<double>(status.Size)
			: status.State == app::transfer_state::DONE ? 1.0 : 0.0;
		nv::string state;
		color stateColor = colors.Text;
		switch (status.State) {
			case app::transfer_state::QUEUED:
				state = status.Error == app::transfer_error::BUSY ? "busy, tried again"
					: status.Error == app::transfer_error::INTERRUPTED ? "waits to join again" : "queued";
				stateColor = colors.TextDim;
				break;
			case app::transfer_state::STARTING: state = "starting"; break;
			case app::transfer_state::ACTIVE:
				state = status.ResumedAt != 0 ? nv::string::Format<"%.0^ \\%, resumed">(fraction * 100) : nv::string::Format<"%.0^ \\%">(fraction * 100);
				break;
			case app::transfer_state::DONE:
				state = status.Attempts > 1 ? nv::string::Format<"done, %^ tries">(status.Attempts) : nv::string("done");
				stateColor = colors.Good;
				break;
			case app::transfer_state::FAILED:
				state = app::NameOf(status.Error);
				stateColor = status.Error == app::transfer_error::CANCELLED ? colors.TextDim : colors.Bad;
				break;
		}
		const nv::string size = status.Size != 0 || status.State >= app::transfer_state::ACTIVE ? FormatBytes(static_cast<double>(status.Size)) : none;
		const nv::string rate = status.State == app::transfer_state::ACTIVE ? FormatRate(status.Rate) : none;
		if (isServer) {
			const nv::string cells[] = { nv::string(status.Name),
				status.Peer.empty() ? nv::string::Format<"#%^">(status.ClientId) : nv::string(status.Peer), way, "", size, rate };
			Cells(m_Ui, row, cells, weights, colors.Text, m_Fonts.Text);
		}
		else {
			const nv::string cells[] = { nv::string(status.Name), way, "", size, rate };
			Cells(m_Ui, row, cells, weights, colors.Text, m_Fonts.Text);
		}
		m_Canvas.Text(m_Fonts.Text, cellOf(row, weights.size() - 2).Shrink(m_Ui.Px(6), 0), state, stateColor, align::RIGHT);

		const rect bar = cellOf(row, progressCell).Shrink(m_Ui.Px(6), m_Ui.Px(10));
		const float radius = static_cast<float>(bar.H) / 2;
		m_Canvas.FillRounded(bar, radius, colors.Field);
		const color fill = status.State == app::transfer_state::DONE ? colors.Good
			: status.State == app::transfer_state::FAILED ? colors.Bad
			: status.State == app::transfer_state::QUEUED ? colors.TextDim : colors.Accent;
		const int32_t filled = static_cast<int32_t>(static_cast<double>(bar.W) * std::clamp(fraction, 0.0, 1.0));
		if (filled > 0) m_Canvas.FillRounded({ bar.X, bar.Y, std::max(filled, bar.H), bar.H }, radius, fill);

		if (!isFinished(status) && (join != nullptr || server != nullptr)) {
			m_Ui.PushId((static_cast<uint64_t>(status.ClientId) << 32) | status.Id);
			if (m_Ui.Button(cellOf(row, weights.size() - 1).Shrink(m_Ui.Px(3)), "Cancel", button_style::FLAT)) {
				if (join != nullptr) join->CancelTransfer(status.Id);
				else server->CancelTransfer(status.ClientId, status.Id);
				m_LastFetchUs = 0;
			}
			m_Ui.PopId();
		}
	}
	if (total > shown.size()) {
		m_Canvas.Text(m_Fonts.Small, content.TakeTop(rowHeight).Shrink(m_Ui.Px(6), 0),
			nv::string::Format<"and %^ more ended">(total - shown.size()), colors.TextDim);
	}
	return area.Bottom();
}

int32_t application::PeersTable(int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	const bool isSelectable = IsServerView();
	// Local, the clients' view: a row of a local client shows that client.
	const bool isJoinSelectable = m_Mode == app_mode::LOCAL && !isSelectable && m_JoinIds.size() > 1;
	const uint32_t shownJoinId = m_JoinIds.empty() ? 0 : m_JoinIds[std::min(m_SelectedJoin, m_JoinIds.size() - 1)];
	const int32_t rowHeight = m_Ui.Px(28);
	const int32_t rows = static_cast<int32_t>(m_Peers.size()) + (isSelectable ? 1 : 0) + (m_Peers.empty() ? 1 : 0);
	const rect area{ x, y, w, m_Ui.Px(24) + m_Ui.Px(26) + (rows + 1) * rowHeight };
	const size_t count = m_Peers.size();
	rect content = m_Ui.Panel(area, nv::string::Format<"Clients, %^ connected">(count));
	static constexpr float Weights[] = { 1.6f, 2.2f, 0.7f, 1.1f, 1.1f, 1.4f, 1.4f, 0.9f, 0.9f };
	const nv::string header[] = { "Name", "Address", "Via", "Connected", "Round trip", "Receiving", "Sending", "Loss", "" };
	Cells(m_Ui, content.TakeTop(rowHeight), header, Weights, colors.TextDim, m_Fonts.Small);
	const float radius = static_cast<float>(m_Ui.Px(5));
	float weightSum = 0;
	for (float weight : Weights) weightSum += weight;
	const int32_t kickWidth = static_cast<int32_t>(static_cast<float>(content.W) * Weights[8] / weightSum);

	if (isSelectable) {
		const rect row = content.TakeTop(rowHeight);
		const bool isSelected = m_SelectedPeer == 0;
		if (isSelected) m_Canvas.FillRounded(row, radius, colors.Selection);
		else if (m_Ui.IsHovered(row)) m_Canvas.FillRounded(row, radius, colors.ControlHover);
		if (m_Ui.IsClicked(row, m_Ui.Id("all_clients")) && !isSelected) {
			m_SelectedPeer = 0;
			m_LastFetchUs = 0;
		}
		const nv::string cells[] = { "All clients: their sums" };
		static constexpr float Whole[] = { 1 };
		Cells(m_Ui, row, cells, Whole, colors.Text, m_Fonts.Text);
	}
	if (m_Peers.empty()) {
		m_Canvas.Text(m_Fonts.Text, content.TakeTop(rowHeight).Shrink(m_Ui.Px(6), 0), IsRunning() ? "No client yet" : "Not running", colors.TextDim);
	}
	const uint64_t nowUs = net::NowUs();
	for (const app::peer_info& peer : m_Peers) {
		const rect row = content.TakeTop(rowHeight);
		rect selectable = row;
		const rect kick = selectable.TakeRight(kickWidth).Shrink(m_Ui.Px(3));
		const size_t joinIndex = static_cast<size_t>(std::find(m_JoinIds.begin(), m_JoinIds.end(), peer.ClientId) - m_JoinIds.begin());
		const bool isRowSelectable = isSelectable || (isJoinSelectable && joinIndex < m_JoinIds.size());
		const bool isSelected = isSelectable ? m_SelectedPeer == peer.ClientId : isJoinSelectable && shownJoinId != 0 && shownJoinId == peer.ClientId;
		m_Ui.PushId(static_cast<uint64_t>(peer.ClientId));
		if (isSelected) m_Canvas.FillRounded(row, radius, colors.Selection);
		else if (isRowSelectable && m_Ui.IsHovered(selectable)) m_Canvas.FillRounded(row, radius, colors.ControlHover);
		if (isRowSelectable && m_Ui.IsClicked(selectable, m_Ui.Id("row")) && !isSelected) {
			if (isSelectable) {
				m_SelectedPeer = peer.ClientId;
				m_LastFetchUs = 0;
			}
			else {
				SelectJoin(joinIndex);
			}
		}
		const nv::string cells[] = { peer.Name.empty() ? nv::string::Format<"#%^">(peer.ClientId) : nv::string(peer.Name), nv::string(peer.Address.ToString()),
			peer.Transport == net::transport_type::UDP ? "UDP" : "TCP",
			FormatDuration(nowUs > peer.ConnectedUs ? static_cast<double>(nowUs - peer.ConnectedUs) / 1e6 : 0.0), Milliseconds(peer.Last.RttMs),
			FormatRate(peer.Last.ReceiveRate), FormatRate(peer.Last.SendRate), nv::string::Format<"%.1^ \\%">(peer.Last.LossPercent) };
		Cells(m_Ui, row, cells, Weights, colors.Text, m_Fonts.Text);
		if (m_Ui.Button(kick, "Kick", button_style::FLAT)) Host()->Kick(peer.ClientId);
		m_Ui.PopId();
	}
	return area.Bottom();
}

int32_t application::ReportsTable(int32_t x, int32_t y, int32_t w) {
	const theme& colors = m_Ui.Colors();
	const int32_t rowHeight = m_Ui.Px(28);
	const int32_t rows = static_cast<int32_t>(m_Peers.size());
	const rect area{ x, y, w, m_Ui.Px(24) + m_Ui.Px(26) + (rows + 1) * rowHeight };
	rect content = m_Ui.Panel(area, "What the clients measure");
	static constexpr float Weights[] = { 1.6f, 1.1f, 1.1f, 1.1f, 1.1f, 1.1f, 1, 1.2f, 1.1f };
	const nv::string header[] = { "Name", "Round trip", "Echo p50", "Echo p95", "One way up", "One way down", "Loss up", "Messages lost",
		"Drift" };
	Cells(m_Ui, content.TakeTop(rowHeight), header, Weights, colors.TextDim, m_Fonts.Small);
	float weightSum = 0;
	for (float weight : Weights) weightSum += weight;
	const nv::string none = "\xE2\x80\x94";
	for (const app::peer_info& peer : m_Peers) {
		const rect row = content.TakeTop(rowHeight);
		const nv::string name = peer.Name.empty() ? nv::string::Format<"#%^">(peer.ClientId) : nv::string(peer.Name);
		if (!peer.HasReport) {
			rect rest = row;
			const rect first = rest.TakeLeft(static_cast<int32_t>(static_cast<float>(row.W) * Weights[0] / weightSum));
			m_Canvas.Text(m_Fonts.Text, first.Shrink(m_Ui.Px(6), 0), name, colors.Text);
			m_Canvas.Text(m_Fonts.Text, rest.Shrink(m_Ui.Px(6), 0), "not reported", colors.TextDim);
			continue;
		}
		const app::sample& report = peer.Report;
		const bool hasEcho = report.Echoes != 0;
		const nv::string cells[] = { name, Milliseconds(report.RttMs), hasEcho ? Milliseconds(report.EchoP50Ms) : none,
			hasEcho ? Milliseconds(report.EchoP95Ms) : none, report.HasClock ? Milliseconds(report.OutboundDelayMs) : none,
			report.HasClock ? Milliseconds(report.InboundDelayMs) : none, nv::string::Format<"%.1^ \\%">(report.LossPercent),
			hasEcho || report.MessageLossPercent != 0 ? nv::string::Format<"%.1^ \\%">(report.MessageLossPercent) : none,
			report.HasDrift ? nv::string::Format<"%^%.1^ ppm">(PlusSign(report.DriftPpm), report.DriftPpm) : none };
		Cells(m_Ui, row, cells, Weights, colors.Text, m_Fonts.Text);
	}
	return area.Bottom();
}

static nv::string FormatClock(int64_t wallUs) {
	const std::time_t seconds = static_cast<std::time_t>(wallUs / 1'000'000);
	std::tm local{};
#ifdef _WIN32
	localtime_s(&local, &seconds);
#else
	localtime_r(&seconds, &local);
#endif
	return nv::string::Format<"%>_02^:%>_02^:%>_02^.%>_03^">(local.tm_hour, local.tm_min, local.tm_sec, wallUs / 1000 % 1000);
}

void application::LogView(const rect& area) {
	const theme& colors = m_Ui.Colors();
	const rect content = m_Ui.Panel(area, "Log");
	const auto wallOf = [&](uint64_t timeUs) { return m_WallBaseUs + (static_cast<int64_t>(timeUs) - static_cast<int64_t>(m_SteadyBaseUs)); };
	if (m_Ui.Button({ area.Right() - m_Ui.Px(12) - m_Ui.Px(70), area.Y + m_Ui.Px(9), m_Ui.Px(70), m_Ui.Px(24) }, "Copy", button_style::FLAT)) {
		std::string text;
		for (const log_line& line : m_Lines) {
			text += FormatClock(wallOf(line.TimeUs));
			text += "  ";
			text += line.Text;
			text += '\n';
		}
		m_Ui.Host().SetClipboard(text);
	}
	if (content.IsEmpty()) return;
	font& face = m_Fonts.Mono;
	const int32_t lineHeight = static_cast<int32_t>(face.LineHeight()) + m_Ui.Px(3);
	const int32_t total = static_cast<int32_t>(m_Lines.size()) * lineHeight;
	const float maximum = static_cast<float>(std::max(0, total - content.H));
	const widget_id id = m_Ui.Id("log");
	if (m_IsLogPinned) m_Ui.State(id) = maximum;
	const int32_t top = m_Ui.BeginScroll(content, "log");
	if (m_Lines.empty()) m_Canvas.Text(m_Fonts.Text, { content.X, content.Y, content.W, lineHeight }, "Nothing yet", colors.TextDim);
	const float timeWidth = face.Measure("00:00:00.000") + static_cast<float>(m_Ui.Px(12));
	const int32_t first = std::max(0, (content.Y - top) / lineHeight);
	const int32_t last = std::min(static_cast<int32_t>(m_Lines.size()), (content.Bottom() - top) / lineHeight + 1);
	for (int32_t index = first; index < last; ++index) {
		const log_line& line = m_Lines[static_cast<size_t>(index)];
		const float lineY = static_cast<float>(top + index * lineHeight);
		m_Canvas.Text(face, static_cast<float>(content.X), lineY, FormatClock(wallOf(line.TimeUs)), colors.TextDim);
		const color textColor = line.Level == nv::LogLevel::Issue ? colors.Bad : line.Level == nv::LogLevel::Warning ? colors.Warning : colors.Text;
		m_Canvas.Text(face, static_cast<float>(content.X) + timeWidth, lineY, line.Text, textColor);
	}
	m_Ui.EndScroll(total);
	m_IsLogPinned = m_Ui.State(id) >= maximum - 1;
}

} // namespace gui
