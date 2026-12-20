#pragma once

// net::clock_estimator: how the peer's steady clock relates to ours, from the times a session already exchanges.
//
// A packet received tells when the peer sent it (its Timestamp, the peer's clock) and when it arrived (ours): its inbound
// sample, arrival - sent, is the inbound delay minus the offset (the peer's clock minus ours). A packet the peer reports
// arrived (FEEDBACK, or the best one since the last heartbeat) gives the outbound sample, the outbound delay plus the offset. Queueing only
// ever adds to a sample, so each direction keeps its lowest sample per ClockBucketUs over the last ClockBucketCount of
// them, and fits under them the line closest to them all (the edge of their lower convex hull below their mean time, after
// Moon, Skelly and Towsley): the direction's baseline and its slope, which is the drift (with opposite signs in the two
// directions). The two baselines add up to the smallest round trip, split evenly between the directions as NTP does: the
// offset is off by half the difference on a path faster one way. The delays now are the baseline plus how far the recent
// samples are above the line.

#include <array>
#include <cstdint>

namespace net {

inline constexpr uint64_t ClockBucketUs = 1'000'000;
inline constexpr uint32_t ClockBucketCount = 64;
// Below this span of buckets, a direction's line is flat at its lowest sample: a slope over a few seconds is mostly noise.
inline constexpr uint64_t MinDriftSpanUs = 10'000'000;

struct clock_estimate {
	// The peer's clock minus ours, now.
	int64_t OffsetUs = 0;
	// How much faster the peer's clock runs than ours, in parts per million.
	double DriftPpm = 0;
	// One-way delays now: the baseline (half the smallest round trip) plus the recent queueing of each direction.
	uint64_t OutboundDelayUs = 0;
	uint64_t InboundDelayUs = 0;
	// Both directions were sampled; both spanned MinDriftSpanUs.
	bool HasOffset = false;
	bool HasDrift = false;
};

class clock_estimator {
public:
	void Reset() noexcept;
	// A packet sent at sentUs (our clock) arrived at peerArrivalUs (the peer's).
	void AddOutbound(uint64_t sentUs, uint64_t peerArrivalUs) noexcept;
	// The same, for the packet that took the least of many: it places the line, but tells nothing of the queueing now.
	void AddOutboundLowest(uint64_t sentUs, uint64_t peerArrivalUs) noexcept;
	// A packet the peer sent at peerSentUs (its clock) arrived at arrivalUs (ours).
	void AddInbound(uint64_t peerSentUs, uint64_t arrivalUs) noexcept;
	const clock_estimate& Estimate() const noexcept { return m_Estimate; }

private:
	// One direction's samples, each arrival - sent, at the time on our clock it was sent (outbound) or arrived (inbound).
	class direction {
	public:
		void Reset() noexcept;
		// isCurrent: a sample as any packet gets, which ExcessUs follows.
		void Add(uint64_t timeUs, int64_t sampleUs, bool isCurrent = true) noexcept;
		bool HasLine() const noexcept { return m_HasLine; }
		bool HasSlope() const noexcept { return m_HasSlope; }
		double Slope() const noexcept { return m_Slope; }
		int64_t LineAt(uint64_t timeUs) const noexcept;
		// How far the recent samples are above the line, smoothed; never below 0.
		uint64_t ExcessUs() const noexcept { return m_ExcessUs > 0 ? static_cast<uint64_t>(m_ExcessUs) : 0; }

	private:
		struct bucket {
			uint64_t Index = UINT64_MAX;  // UINT64_MAX: empty
			uint64_t TimeUs = 0;
			int64_t SampleUs = 0;
		};

		void Fit() noexcept;

		// Bucket i holds the lowest sample of the times [i x ClockBucketUs, (i + 1) x ClockBucketUs), in slot i % count.
		std::array<bucket, ClockBucketCount> m_Buckets;
		uint64_t m_NewestIndex = 0;
		uint64_t m_NewestStartUs = 0;
		bool m_HasSample = false;
		// sample = m_LineSampleUs + m_Slope x (time - m_LineTimeUs).
		uint64_t m_LineTimeUs = 0;
		int64_t m_LineSampleUs = 0;
		double m_Slope = 0;
		bool m_HasLine = false;
		bool m_HasSlope = false;
		double m_ExcessUs = 0;
	};

	// At the newest time sampled (our clock).
	void Update(uint64_t timeUs) noexcept;

	direction m_Outbound;
	direction m_Inbound;
	clock_estimate m_Estimate;
	uint64_t m_NowUs = 0;
};

}  // namespace net
