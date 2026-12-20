#include "network_clock.h"

#include <algorithm>

namespace net {

void clock_estimator::Reset() noexcept {
	m_Outbound.Reset();
	m_Inbound.Reset();
	m_Estimate = {};
	m_NowUs = 0;
}

void clock_estimator::AddOutbound(uint64_t sentUs, uint64_t peerArrivalUs) noexcept {
	m_Outbound.Add(sentUs, static_cast<int64_t>(peerArrivalUs - sentUs));
	Update(sentUs);
}

void clock_estimator::AddOutboundLowest(uint64_t sentUs, uint64_t peerArrivalUs) noexcept {
	m_Outbound.Add(sentUs, static_cast<int64_t>(peerArrivalUs - sentUs), false);
	Update(sentUs);
}

void clock_estimator::AddInbound(uint64_t peerSentUs, uint64_t arrivalUs) noexcept {
	m_Inbound.Add(arrivalUs, static_cast<int64_t>(arrivalUs - peerSentUs));
	Update(arrivalUs);
}

void clock_estimator::Update(uint64_t timeUs) noexcept {
	m_NowUs = (std::max)(m_NowUs, timeUs);
	if (!m_Outbound.HasLine() || !m_Inbound.HasLine()) return;
	// Outbound: outbound delay + offset. Inbound: inbound delay - offset.
	const int64_t outbound = m_Outbound.LineAt(m_NowUs);
	const int64_t inbound = m_Inbound.LineAt(m_NowUs);
	const uint64_t baseUs = static_cast<uint64_t>((std::max)((outbound + inbound) / 2, int64_t{ 0 }));
	m_Estimate.OffsetUs = (outbound - inbound) / 2;
	m_Estimate.OutboundDelayUs = baseUs + m_Outbound.ExcessUs();
	m_Estimate.InboundDelayUs = baseUs + m_Inbound.ExcessUs();
	m_Estimate.HasOffset = true;
	m_Estimate.HasDrift = m_Outbound.HasSlope() && m_Inbound.HasSlope();
	m_Estimate.DriftPpm = m_Estimate.HasDrift ? (m_Outbound.Slope() - m_Inbound.Slope()) * 0.5e6 : 0;
}

// ====================================================================================================================

void clock_estimator::direction::Reset() noexcept {
	*this = direction{};
}

void clock_estimator::direction::Add(uint64_t timeUs, int64_t sampleUs, bool isCurrent) noexcept {
	uint64_t index = m_NewestIndex;
	bool isNewBucket = false;
	if (!m_HasSample || timeUs < m_NewestStartUs || timeUs - m_NewestStartUs >= ClockBucketUs) {
		index = timeUs / ClockBucketUs;
		if (!m_HasSample || index > m_NewestIndex) {
			m_NewestIndex = index;
			m_NewestStartUs = index * ClockBucketUs;
			m_HasSample = true;
			isNewBucket = true;
		}
		else if (m_NewestIndex - index >= ClockBucketCount) {
			return;
		}
	}
	bucket& slot = m_Buckets[index % ClockBucketCount];
	if (slot.Index != index) {
		slot = { index, timeUs, sampleUs };
	}
	else if (sampleUs < slot.SampleUs) {
		slot.TimeUs = timeUs;
		slot.SampleUs = sampleUs;
	}
	if (isNewBucket || !m_HasLine) Fit();
	if (!isCurrent) return;

	const double excess = static_cast<double>((std::max)(sampleUs - LineAt(timeUs), int64_t{ 0 }));
	m_ExcessUs += (excess - m_ExcessUs) / 8;
}

int64_t clock_estimator::direction::LineAt(uint64_t timeUs) const noexcept {
	const double elapsedUs = static_cast<double>(static_cast<int64_t>(timeUs - m_LineTimeUs));
	return m_LineSampleUs + static_cast<int64_t>(m_Slope * elapsedUs);
}

void clock_estimator::direction::Fit() noexcept {
	// The buckets kept, oldest first: their times grow.
	std::array<const bucket*, ClockBucketCount> points;
	uint32_t count = 0;
	const uint64_t oldest = m_NewestIndex >= ClockBucketCount - 1 ? m_NewestIndex - (ClockBucketCount - 1) : 0;
	for (uint64_t index = oldest; index <= m_NewestIndex; ++index) {
		const bucket& slot = m_Buckets[index % ClockBucketCount];
		if (slot.Index == index) points[count++] = &slot;
	}
	if (count == 0) return;
	m_HasLine = true;

	const bucket& first = *points[0];
	if (points[count - 1]->TimeUs - first.TimeUs < MinDriftSpanUs) {
		const bucket* lowest = *std::min_element(points.begin(), points.begin() + count,
			[](const bucket* left, const bucket* right) { return left->SampleUs < right->SampleUs; });
		m_LineTimeUs = lowest->TimeUs;
		m_LineSampleUs = lowest->SampleUs;
		m_Slope = 0;
		m_HasSlope = false;
		return;
	}

	// Lower convex hull (monotone chain), relative to the first point: exact in doubles.
	struct point {
		double X;
		double Y;
	};
	const auto cross = [](const point& origin, const point& a, const point& b) {
		return (a.X - origin.X) * (b.Y - origin.Y) - (a.Y - origin.Y) * (b.X - origin.X);
	};
	std::array<point, ClockBucketCount> hull;
	uint32_t size = 0;
	double sumX = 0;
	for (uint32_t index = 0; index < count; ++index) {
		const point next{ static_cast<double>(points[index]->TimeUs - first.TimeUs),
			static_cast<double>(points[index]->SampleUs - first.SampleUs) };
		sumX += next.X;
		while (size >= 2 && cross(hull[size - 2], hull[size - 1], next) <= 0) --size;
		hull[size++] = next;
	}
	// The line under every point with the least sum of distances to them is the hull's edge below their mean time.
	const double meanX = sumX / count;
	uint32_t edge = 0;
	while (edge + 2 < size && hull[edge + 1].X <= meanX) ++edge;
	const point& from = hull[edge];
	const point& to = hull[edge + 1];
	m_Slope = (to.Y - from.Y) / (to.X - from.X);
	m_LineTimeUs = first.TimeUs + static_cast<uint64_t>(from.X);
	m_LineSampleUs = first.SampleUs + static_cast<int64_t>(from.Y);
	m_HasSlope = true;
}

}  // namespace net
