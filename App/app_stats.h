#pragma once

// The statistics the application shows: a sample of a session every SampleIntervalUs, HistorySamples of them kept, and
// distributions of the delays the traffic generator measures.

#include <array>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

#include "network_session.h"
#include "Tools/type_log.h"
#include "Tools/type_string.h"

namespace app {

inline constexpr uint64_t SampleIntervalUs = 100'000;
// Five minutes.
inline constexpr uint32_t HistorySamples = 3000;

struct sample {
	// Since the node started.
	uint64_t TimeUs = 0;

	// The session.
	float RttMs = 0;
	// One way, from the peer clock: towards the peer, and back.
	float OutboundDelayMs = 0;
	float InboundDelayMs = 0;
	// The peer's clock minus ours, and how fast it runs ahead.
	float OffsetMs = 0;
	float DriftPpm = 0;
	bool HasClock = false;
	bool HasDrift = false;
	// Bytes per second of datagrams over the interval.
	float SendRate = 0;
	float ReceiveRate = 0;
	// UDP: the rate congestion control allows, and what the peer reports receiving.
	float TargetRate = 0;
	float AckedRate = 0;
	// UDP: packets the peer reported missing, of those it reported, over the interval.
	float LossPercent = 0;
	// COMMANDs sent again, per second.
	float ResendRate = 0;
	float QueuedBytes = 0;
	// Messages per second, all types.
	float MessagesSentRate = 0;
	float MessagesReceivedRate = 0;

	// The traffic generator: messages per second echoed back, those not echoed within EchoTimeoutUs, and the round trips
	// and one-way delays of the echoes over the interval.
	float MessagesEchoedRate = 0;
	float MessageLossPercent = 0;
	float EchoP50Ms = 0;
	float EchoP95Ms = 0;
	float EchoMaxMs = 0;
	float UpP50Ms = 0;
	float DownP50Ms = 0;
	uint32_t Echoes = 0;
};

// The last samples, up to a capacity. Not thread-safe.
class history {
public:
	explicit history(uint32_t capacity = HistorySamples) : m_Capacity(capacity > 0 ? capacity : 1) { m_Samples.resize(m_Capacity); }

	void Push(const sample& value) noexcept {
		m_Samples[m_Next] = value;
		m_Next = (m_Next + 1) % m_Capacity;
		if (m_Count < m_Capacity) ++m_Count;
	}
	void Clear() noexcept { m_Next = m_Count = 0; }
	size_t Size() const noexcept { return m_Count; }
	bool IsEmpty() const noexcept { return m_Count == 0; }
	// 0 is the oldest.
	const sample& At(size_t index) const noexcept { return m_Samples[(m_Next + m_Capacity - m_Count + index) % m_Capacity]; }
	const sample& Last() const noexcept { return At(m_Count - 1); }
	void CopyTo(std::vector<sample>& output) const {
		output.resize(m_Count);
		for (size_t index = 0; index < m_Count; ++index) output[index] = At(index);
	}

private:
	std::vector<sample> m_Samples;
	size_t m_Capacity;
	size_t m_Next = 0;
	size_t m_Count = 0;
};

// Turns the session's counters into the rates of a sample, from one call to the next.
class link_sampler {
public:
	void Take(sample& output, const net::link_stats& stats, uint64_t rttUs, uint64_t nowUs) noexcept;
	void Reset() noexcept { m_HasLast = false; }

private:
	net::link_stats m_Last;
	uint64_t m_LastUs = 0;
	bool m_HasLast = false;
};

// Counts of delays in buckets spaced evenly on a log scale, BucketsPerDecade from MinDelayUs over Decades decades; the
// first and last buckets also take what falls outside.
class delay_histogram {
public:
	static constexpr uint32_t BucketsPerDecade = 20;
	static constexpr uint32_t Decades = 6;
	static constexpr uint32_t BucketCount = BucketsPerDecade * Decades;
	static constexpr double MinDelayUs = 10;

	void Add(uint64_t delayUs) noexcept;
	// Adds the other's counts, as if its delays were added here.
	void Merge(const delay_histogram& other) noexcept;
	void Clear() noexcept;
	uint64_t Count() const noexcept { return m_Count; }
	uint64_t Bucket(uint32_t index) const noexcept { return m_Buckets[index]; }
	// The lower bound of a bucket; BucketCount gives the upper bound of the last.
	static double BucketStartUs(uint32_t index) noexcept;
	// The delay below which this fraction (0 to 1) falls, read within its bucket.
	double PercentileUs(double fraction) const noexcept;

private:
	std::array<uint64_t, BucketCount> m_Buckets{};
	uint64_t m_Count = 0;
};

// The value below which this fraction falls: values is reordered.
double Percentile(std::vector<uint64_t>& values, double fraction);

// The last `count` samples of a history in one: rates and delays averaged, EchoMaxMs the largest, Echoes summed, the
// clock as last known.
sample Average(const std::vector<sample>& samples, size_t count);

// What happened, for a person to read: the last MaxEvents entries of the loggers writing to it. Thread-safe.
class event_log final : public nv::log_sink {
public:
	static constexpr size_t MaxEvents = 1000;

	struct event {
		// Counted from 1, never reused: a reader asks for those after the last it saw.
		uint64_t Number = 0;
		// net::NowUs when written.
		uint64_t TimeUs = 0;
		nv::LogLevel Level = nv::LogLevel::Info;
		nv::string Text;
	};

	void Write(const nv::log_entry& entry) override;
	// Appends the events numbered after `after`; returns the last number given, or `after` when none.
	uint64_t CopySince(uint64_t after, std::vector<event>& output) const;

private:
	mutable std::mutex m_Lock;
	std::deque<event> m_Events;
	uint64_t m_Next = 1;
};

} // namespace app
