#include "app_traffic.h"

#include <cstddef>
#include <cstring>

namespace app {

bool ParseTrafficType(std::string_view name, net::data_type& type) {
	if (name == "AUDIO" || name == "audio") type = net::data_type::AUDIO;
	else if (name == "VIDEO" || name == "video") type = net::data_type::VIDEO;
	else if (name == "RAW" || name == "raw") type = net::data_type::RAW;
	else if (name == "COMMAND" || name == "command") type = net::data_type::COMMAND;
	else return false;
	return true;
}

const char* TrafficTypeName(net::data_type type) {
	switch (type) {
		case net::data_type::AUDIO: return "AUDIO";
		case net::data_type::VIDEO: return "VIDEO";
		case net::data_type::RAW: return "RAW";
		case net::data_type::COMMAND: return "COMMAND";
		default: return "?";
	}
}

bool StampEcho(std::span<uint8_t> data, uint64_t nowUs) noexcept {
	if (data.size() < sizeof(traffic_header)) return false;
	uint32_t magic;
	std::memcpy(&magic, data.data(), sizeof(magic));
	if (magic != traffic_header::MagicValue) return false;
	std::memcpy(data.data() + offsetof(traffic_header, EchoArrivalUs), &nowUs, sizeof(nowUs));
	return true;
}

echo_tracker::echo_tracker() : m_Ring(RingSize) {}

void echo_tracker::Reset() noexcept {
	for (slot& entry : m_Ring) entry = {};
	m_Oldest = m_Next = m_HighestEchoed = 0;
	m_HasEchoed = false;
	m_Totals = {};
	m_IntervalRoundTrips.clear();
	m_IntervalUp.clear();
	m_IntervalDown.clear();
	m_IntervalEchoed = m_IntervalLost = 0;
	ClearHistograms();
}

void echo_tracker::Prepare(std::span<uint8_t> data, uint64_t nowUs) noexcept {
	traffic_header header;
	header.Number = m_Next;
	header.SentUs = nowUs;
	std::memcpy(data.data(), &header, sizeof(header));
	m_PreparedUs = nowUs;
}

void echo_tracker::Sent() noexcept {
	// The oldest gives way, lost already in all likelihood.
	if (m_Next - m_Oldest >= RingSize) Expire(m_Ring[m_Oldest++ % RingSize]);
	slot& entry = m_Ring[m_Next % RingSize];
	entry.Number = m_Next;
	entry.SentUs = m_PreparedUs;
	entry.IsEchoed = false;
	++m_Next;
	++m_Totals.Sent;
}

void echo_tracker::Refused() noexcept {
	++m_Totals.Refused;
}

void echo_tracker::Echo(std::span<const uint8_t> data, uint64_t nowUs, bool hasOffset, int64_t offsetUs) noexcept {
	if (data.size() < sizeof(traffic_header)) return;
	traffic_header header;
	std::memcpy(&header, data.data(), sizeof(header));
	if (header.Magic != traffic_header::MagicValue || header.Number >= m_Next) return;

	slot& entry = m_Ring[header.Number % RingSize];
	if (entry.Number != header.Number) {
		++m_Totals.Late;
		return;
	}
	if (entry.IsEchoed) {
		++m_Totals.Duplicates;
		return;
	}
	entry.IsEchoed = true;
	if (header.Number < m_Oldest) {
		++m_Totals.Late;
		return;
	}

	if (m_HasEchoed && header.Number < m_HighestEchoed) ++m_Totals.Reordered;
	else m_HighestEchoed = header.Number;
	m_HasEchoed = true;
	++m_Totals.Echoed;
	++m_IntervalEchoed;

	const uint64_t roundTripUs = nowUs >= entry.SentUs ? nowUs - entry.SentUs : 0;
	m_IntervalRoundTrips.push_back(roundTripUs);
	m_RoundTrips.Add(roundTripUs);
	if (hasOffset && header.EchoArrivalUs != 0) {
		// The server's arrival time read on our clock.
		const int64_t arrivalUs = static_cast<int64_t>(header.EchoArrivalUs) - offsetUs;
		const int64_t upUs = arrivalUs - static_cast<int64_t>(entry.SentUs);
		const int64_t downUs = static_cast<int64_t>(nowUs) - arrivalUs;
		const uint64_t up = upUs > 0 ? static_cast<uint64_t>(upUs) : 0;
		const uint64_t down = downUs > 0 ? static_cast<uint64_t>(downUs) : 0;
		m_IntervalUp.push_back(up);
		m_IntervalDown.push_back(down);
		m_UpDelays.Add(up);
		m_DownDelays.Add(down);
	}
}

void echo_tracker::Expire(slot& entry) noexcept {
	if (entry.IsEchoed) return;
	++m_Totals.Lost;
	++m_IntervalLost;
}

void echo_tracker::Sweep(uint64_t nowUs) noexcept {
	while (m_Oldest < m_Next) {
		slot& entry = m_Ring[m_Oldest % RingSize];
		if (!entry.IsEchoed && nowUs - entry.SentUs < EchoTimeoutUs) break;
		Expire(entry);
		++m_Oldest;
	}
}

void echo_tracker::Take(sample& output, double seconds) {
	output.Echoes = static_cast<uint32_t>(m_IntervalRoundTrips.size());
	output.MessagesEchoedRate = seconds > 0 ? static_cast<float>(static_cast<double>(m_IntervalEchoed) / seconds) : 0.0f;
	const uint64_t resolved = m_IntervalEchoed + m_IntervalLost;
	output.MessageLossPercent = resolved != 0 ? static_cast<float>(100.0 * static_cast<double>(m_IntervalLost) / static_cast<double>(resolved)) : 0.0f;
	output.EchoP50Ms = static_cast<float>(Percentile(m_IntervalRoundTrips, 0.5) / 1000.0);
	output.EchoP95Ms = static_cast<float>(Percentile(m_IntervalRoundTrips, 0.95) / 1000.0);
	output.EchoMaxMs = static_cast<float>(Percentile(m_IntervalRoundTrips, 1.0) / 1000.0);
	output.UpP50Ms = static_cast<float>(Percentile(m_IntervalUp, 0.5) / 1000.0);
	output.DownP50Ms = static_cast<float>(Percentile(m_IntervalDown, 0.5) / 1000.0);
	m_IntervalRoundTrips.clear();
	m_IntervalUp.clear();
	m_IntervalDown.clear();
	m_IntervalEchoed = m_IntervalLost = 0;
}

void echo_tracker::ClearHistograms() noexcept {
	m_RoundTrips.Clear();
	m_UpDelays.Clear();
	m_DownDelays.Clear();
}

} // namespace app
