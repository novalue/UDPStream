#include "app_stats.h"

#include <algorithm>
#include <cmath>

namespace app {

static float Rate(uint64_t current, uint64_t previous, double seconds) noexcept {
	return current >= previous ? static_cast<float>(static_cast<double>(current - previous) / seconds) : 0.0f;
}

void link_sampler::Take(sample& output, const net::link_stats& stats, uint64_t rttUs, uint64_t nowUs) noexcept {
	output.RttMs = static_cast<float>(rttUs / 1000.0);
	const net::clock_estimate& clock = stats.PeerClock;
	output.HasClock = clock.HasOffset;
	output.HasDrift = clock.HasDrift;
	output.OutboundDelayMs = static_cast<float>(clock.OutboundDelayUs / 1000.0);
	output.InboundDelayMs = static_cast<float>(clock.InboundDelayUs / 1000.0);
	output.OffsetMs = static_cast<float>(clock.OffsetUs / 1000.0);
	output.DriftPpm = static_cast<float>(clock.DriftPpm);
	output.TargetRate = static_cast<float>(stats.TargetRate);
	output.AckedRate = static_cast<float>(stats.AckedRate);
	output.QueuedBytes = static_cast<float>(stats.QueuedBytes);

	// A new session starts its counters again.
	if (m_HasLast && nowUs > m_LastUs && stats.DatagramsSent >= m_Last.DatagramsSent && stats.DatagramsReceived >= m_Last.DatagramsReceived) {
		const double seconds = static_cast<double>(nowUs - m_LastUs) / 1e6;
		output.SendRate = Rate(stats.BytesSent, m_Last.BytesSent, seconds);
		output.ReceiveRate = Rate(stats.BytesReceived, m_Last.BytesReceived, seconds);
		output.ResendRate = Rate(stats.Resends, m_Last.Resends, seconds);
		output.MessagesSentRate = Rate(stats.MessagesSent, m_Last.MessagesSent, seconds);
		output.MessagesReceivedRate = Rate(stats.MessagesDelivered, m_Last.MessagesDelivered, seconds);
		const uint64_t acked = stats.PacketsAcked >= m_Last.PacketsAcked ? stats.PacketsAcked - m_Last.PacketsAcked : 0;
		const uint64_t lost = stats.PacketsLost >= m_Last.PacketsLost ? stats.PacketsLost - m_Last.PacketsLost : 0;
		output.LossPercent = acked + lost != 0 ? static_cast<float>(100.0 * static_cast<double>(lost) / static_cast<double>(acked + lost)) : 0.0f;
	}
	m_Last = stats;
	m_LastUs = nowUs;
	m_HasLast = true;
}

void delay_histogram::Add(uint64_t delayUs) noexcept {
	const double position = delayUs > MinDelayUs ? std::log10(static_cast<double>(delayUs) / MinDelayUs) * BucketsPerDecade : 0.0;
	const uint32_t index = position >= BucketCount - 1 ? BucketCount - 1 : static_cast<uint32_t>(position);
	++m_Buckets[index];
	++m_Count;
}

void delay_histogram::Merge(const delay_histogram& other) noexcept {
	for (uint32_t index = 0; index < BucketCount; ++index) m_Buckets[index] += other.m_Buckets[index];
	m_Count += other.m_Count;
}

void delay_histogram::Clear() noexcept {
	m_Buckets.fill(0);
	m_Count = 0;
}

double delay_histogram::BucketStartUs(uint32_t index) noexcept {
	return MinDelayUs * std::pow(10.0, static_cast<double>(index) / BucketsPerDecade);
}

double delay_histogram::PercentileUs(double fraction) const noexcept {
	if (m_Count == 0) return 0;
	const double target = std::clamp(fraction, 0.0, 1.0) * static_cast<double>(m_Count);
	double below = 0;
	for (uint32_t index = 0; index < BucketCount; ++index) {
		const double count = static_cast<double>(m_Buckets[index]);
		if (count != 0 && below + count >= target) {
			const double within = (target - below) / count;
			const double start = BucketStartUs(index);
			return start * std::pow(BucketStartUs(index + 1) / start, within);
		}
		below += count;
	}
	return BucketStartUs(BucketCount);
}

double Percentile(std::vector<uint64_t>& values, double fraction) {
	if (values.empty()) return 0;
	const size_t index = (std::min)(values.size() - 1, static_cast<size_t>(std::clamp(fraction, 0.0, 1.0) * static_cast<double>(values.size())));
	std::nth_element(values.begin(), values.begin() + static_cast<std::ptrdiff_t>(index), values.end());
	return static_cast<double>(values[index]);
}

sample Average(const std::vector<sample>& samples, size_t count) {
	count = (std::min)(count, samples.size());
	if (count == 0) return {};
	const size_t first = samples.size() - count;
	sample result = samples.back();
	static constexpr float sample::* Averaged[] = { &sample::RttMs, &sample::SendRate, &sample::ReceiveRate, &sample::TargetRate,
		&sample::AckedRate, &sample::LossPercent, &sample::ResendRate, &sample::QueuedBytes, &sample::MessagesSentRate,
		&sample::MessagesReceivedRate, &sample::MessagesEchoedRate, &sample::MessageLossPercent };
	for (float sample::* field : Averaged) {
		double sum = 0;
		for (size_t index = first; index < samples.size(); ++index) sum += samples[index].*field;
		result.*field = static_cast<float>(sum / static_cast<double>(count));
	}

	// The delays of intervals with echoes only, weighed by their echoes.
	double echoes = 0, p50 = 0, p95 = 0, up = 0, down = 0;
	result.EchoMaxMs = 0;
	result.Echoes = 0;
	for (size_t index = first; index < samples.size(); ++index) {
		const sample& value = samples[index];
		if (value.Echoes == 0) continue;
		const double weight = value.Echoes;
		echoes += weight;
		p50 += value.EchoP50Ms * weight;
		p95 += value.EchoP95Ms * weight;
		up += value.UpP50Ms * weight;
		down += value.DownP50Ms * weight;
		result.EchoMaxMs = (std::max)(result.EchoMaxMs, value.EchoMaxMs);
		result.Echoes += value.Echoes;
	}
	if (echoes > 0) {
		result.EchoP50Ms = static_cast<float>(p50 / echoes);
		result.EchoP95Ms = static_cast<float>(p95 / echoes);
		result.UpP50Ms = static_cast<float>(up / echoes);
		result.DownP50Ms = static_cast<float>(down / echoes);
	}
	return result;
}

void event_log::Write(const nv::log_entry& entry) {
	std::scoped_lock lock(m_Lock);
	m_Events.push_back({ m_Next++, net::NowUs(), entry.Level, nv::string(entry.Text) });
	if (m_Events.size() > MaxEvents) m_Events.pop_front();
}

uint64_t event_log::CopySince(uint64_t after, std::vector<event>& output) const {
	std::scoped_lock lock(m_Lock);
	for (const event& value : m_Events) {
		if (value.Number > after) {
			output.push_back(value);
			after = value.Number;
		}
	}
	return after;
}

} // namespace app
