#include "network_congestion.h"

#include <algorithm>
#include <cmath>

namespace net {

// Packets sent within this span form one group: the delay is compared between groups, smoothing the sender's bursts.
static constexpr uint64_t GroupSpanUs = 5'000;
// A packet arriving this soon after its group's last, though sent later, was queued with it: same group.
static constexpr int64_t BurstSpanUs = 5'000;
static constexpr uint64_t MaxBurstUs = 100'000;
// Groups further apart than the send spacing by this much: a clock jump or a stall, the trend starts again.
static constexpr double MaxDelayJumpMs = 3000;

static constexpr double SmoothingCoefficient = 0.9;
static constexpr double TrendGain = 4.0;
static constexpr uint32_t MaxTrendDeltas = 60;
static constexpr double OverusingTimeMs = 10;
static constexpr double ThresholdUpRate = 0.0125;
static constexpr double ThresholdDownRate = 0.039;
static constexpr double MaxThresholdOffsetMs = 15;
static constexpr double MinThresholdMs = 6;
static constexpr double MaxThresholdMs = 600;

static constexpr double DecreaseFactor = 0.85;
// The rate does not rise above 1.5 x the throughput (plus this): a session sending less than allowed keeps its target.
static constexpr double IncreaseHeadroom = 1250;
static constexpr uint64_t ResponseDelayUs = 100'000;
static constexpr double MultiplicativeIncrease = 1.08;
// Near the capacity: of the rate per second, at least a packet per response time.
static constexpr double AdditiveIncrease = 0.04;

static constexpr uint32_t MinLossPackets = 20;
static constexpr uint64_t MinLossIntervalUs = 100'000;
static constexpr double HighLoss = 0.10;
static constexpr double LowLoss = 0.02;
static constexpr uint64_t LossDecreaseIntervalUs = 300'000;
static constexpr uint64_t LossIncreaseIntervalUs = 1'000'000;

// A probe: this many times the target, for this long and at least this many packets. A cluster received at under
// ProbeDeliveredRatio of its send rate found the capacity: the target goes a little below what got through.
static constexpr double ProbeGain = 3.0;
static constexpr uint64_t ProbeDurationUs = 15'000;
static constexpr uint32_t MinProbePackets = 5;
// A cluster with fewer received than this, of its packets or bytes, is lossy.
static constexpr double MinProbeReceived = 0.8;
// A cluster sent below this share of its rate was app-limited: its timing is the application's, not the path's.
static constexpr double MinProbeSendRatio = 0.8;
static constexpr double AppLimitedHeadroom = 1.5;
static constexpr double ProbeDeliveredRatio = 0.9;
static constexpr double ProbeBackoff = 0.9;
// Reports later than this after the cluster's last packet are not waited for: the probe is abandoned.
static constexpr uint64_t ProbeReportWaitUs = 200'000;

static double ToMs(int64_t microseconds) noexcept { return static_cast<double>(microseconds) / 1000.0; }
static int64_t Difference(uint64_t from, uint64_t to) noexcept { return static_cast<int64_t>(to - from); }

// ====================================================================================================================
// delay_detector

bool delay_detector::BelongsToGroup(uint64_t sentUs, uint64_t arrivalUs) const noexcept {
	const int64_t sendDelta = Difference(m_Current.LastSentUs, sentUs);
	if (sendDelta == 0) return true;
	const int64_t arrivalDelta = Difference(m_Current.LastArrivalUs, arrivalUs);
	const bool isBurst = arrivalDelta - sendDelta < 0 && arrivalDelta <= BurstSpanUs
		&& Difference(m_Current.FirstArrivalUs, arrivalUs) < static_cast<int64_t>(MaxBurstUs);
	return isBurst || sentUs - m_Current.FirstSentUs <= GroupSpanUs;
}

void delay_detector::Add(uint64_t sentUs, uint64_t arrivalUs) noexcept {
	if (!m_Current.IsValid) {
		m_Current = { sentUs, sentUs, arrivalUs, arrivalUs, true };
		m_FirstArrivalUs = arrivalUs;
		return;
	}
	if (sentUs < m_Current.FirstSentUs) return;
	if (BelongsToGroup(sentUs, arrivalUs)) {
		m_Current.LastSentUs = (std::max)(m_Current.LastSentUs, sentUs);
		if (Difference(m_Current.LastArrivalUs, arrivalUs) > 0) m_Current.LastArrivalUs = arrivalUs;
		return;
	}

	if (m_Previous.IsValid) {
		const double sendDeltaMs = ToMs(Difference(m_Previous.LastSentUs, m_Current.LastSentUs));
		const double arrivalDeltaMs = ToMs(Difference(m_Previous.LastArrivalUs, m_Current.LastArrivalUs));
		if (arrivalDeltaMs - sendDeltaMs >= MaxDelayJumpMs) {
			*this = {};
			Add(sentUs, arrivalUs);
			return;
		}
		// A group arriving before the previous one says nothing of the queue.
		if (arrivalDeltaMs >= 0) AddDelta(sendDeltaMs, arrivalDeltaMs, ToMs(Difference(m_FirstArrivalUs, m_Current.LastArrivalUs)));
	}
	m_Previous = m_Current;
	m_Current = { sentUs, sentUs, arrivalUs, arrivalUs, true };
}

void delay_detector::AddDelta(double sendDeltaMs, double arrivalDeltaMs, double arrivalMs) noexcept {
	m_DeltaCount = (std::min)(m_DeltaCount + 1, 1000u);
	m_AccumulatedDelayMs += arrivalDeltaMs - sendDeltaMs;
	m_SmoothedDelayMs = SmoothingCoefficient * m_SmoothedDelayMs + (1 - SmoothingCoefficient) * m_AccumulatedDelayMs;
	m_Points[m_NextPoint] = { arrivalMs, m_SmoothedDelayMs };
	m_NextPoint = (m_NextPoint + 1) % TrendWindow;
	m_PointCount = (std::min)(m_PointCount + 1, TrendWindow);

	double trend = m_Trend;
	if (m_PointCount == TrendWindow) {
		// Least squares slope of the smoothed delay over the arrival time.
		double meanX = 0;
		double meanY = 0;
		for (const delay_point& point : m_Points) {
			meanX += point.ArrivalMs;
			meanY += point.SmoothedDelayMs;
		}
		meanX /= TrendWindow;
		meanY /= TrendWindow;
		double numerator = 0;
		double denominator = 0;
		for (const delay_point& point : m_Points) {
			const double x = point.ArrivalMs - meanX;
			numerator += x * (point.SmoothedDelayMs - meanY);
			denominator += x * x;
		}
		if (denominator != 0) trend = numerator / denominator;
	}
	Detect(trend, sendDeltaMs, arrivalMs);
}

void delay_detector::Detect(double trend, double sendDeltaMs, double nowMs) noexcept {
	if (m_DeltaCount < 2) {
		m_Usage = bandwidth_usage::NORMAL;
		m_Trend = trend;
		return;
	}
	const double modifiedTrend = (std::min)(m_DeltaCount, MaxTrendDeltas) * trend * TrendGain;
	m_ModifiedTrend = modifiedTrend;
	if (modifiedTrend > m_Threshold) {
		m_TimeOverusingMs = m_TimeOverusingMs < 0 ? sendDeltaMs / 2 : m_TimeOverusingMs + sendDeltaMs;
		++m_OveruseCount;
		if (m_TimeOverusingMs > OverusingTimeMs && m_OveruseCount > 1 && trend >= m_Trend) {
			m_TimeOverusingMs = 0;
			m_OveruseCount = 0;
			m_Usage = bandwidth_usage::OVERUSING;
		}
	}
	else {
		m_TimeOverusingMs = -1;
		m_OveruseCount = 0;
		m_Usage = modifiedTrend < -m_Threshold ? bandwidth_usage::UNDERUSING : bandwidth_usage::NORMAL;
	}
	m_Trend = trend;
	UpdateThreshold(modifiedTrend, nowMs);
}

void delay_detector::UpdateThreshold(double modifiedTrend, double nowMs) noexcept {
	if (m_LastThresholdUpdateMs < 0) m_LastThresholdUpdateMs = nowMs;
	const double magnitude = std::fabs(modifiedTrend);
	// A spike far above the threshold (a route change) does not move it.
	if (magnitude > m_Threshold + MaxThresholdOffsetMs) {
		m_LastThresholdUpdateMs = nowMs;
		return;
	}
	const double rate = magnitude < m_Threshold ? ThresholdDownRate : ThresholdUpRate;
	const double elapsedMs = std::clamp(nowMs - m_LastThresholdUpdateMs, 0.0, 100.0);
	m_Threshold = std::clamp(m_Threshold + rate * (magnitude - m_Threshold) * elapsedMs, MinThresholdMs, MaxThresholdMs);
	m_LastThresholdUpdateMs = nowMs;
}

// ====================================================================================================================
// throughput_estimator

void throughput_estimator::Add(uint64_t arrivalUs, uint32_t size) noexcept {
	if (!m_HasWindow) {
		m_WindowStartUs = arrivalUs;
		m_WindowBytes = size;
		m_HasWindow = true;
		return;
	}
	const int64_t span = Difference(m_WindowStartUs, arrivalUs);
	if (span < static_cast<int64_t>(m_WindowUs)) {
		m_WindowBytes += size;
		return;
	}
	// The bytes before this packet, over the time until it arrived.
	const uint64_t sample = m_WindowBytes * 1'000'000 / static_cast<uint64_t>(span);
	m_Rate = m_Rate == 0 ? sample : (m_Rate + sample) / 2;
	m_WindowStartUs = arrivalUs;
	m_WindowBytes = size;
}

void throughput_estimator::SetRoundTrip(uint64_t rttUs) noexcept {
	m_WindowUs = std::clamp(2 * rttUs, MinWindowUs, MaxWindowUs);
}

// ====================================================================================================================
// congestion_controller

double congestion_controller::link_capacity::UpperBound() const noexcept {
	return HasEstimate() ? EstimateKbps + 3 * std::sqrt(Deviation * EstimateKbps) : HUGE_VAL;
}

double congestion_controller::link_capacity::LowerBound() const noexcept {
	return HasEstimate() ? (std::max)(0.0, EstimateKbps - 3 * std::sqrt(Deviation * EstimateKbps)) : 0.0;
}

void congestion_controller::link_capacity::OnOveruse(double ackedKbps) noexcept {
	constexpr double Alpha = 0.05;
	EstimateKbps = HasEstimate() ? (1 - Alpha) * EstimateKbps + Alpha * ackedKbps : ackedKbps;
	const double error = EstimateKbps - ackedKbps;
	Deviation = std::clamp((1 - Alpha) * Deviation + Alpha * error * error / (std::max)(EstimateKbps, 1.0), 0.4, 2.5);
}

static double ToKbps(uint64_t bytesPerSecond) noexcept { return static_cast<double>(bytesPerSecond) * 8 / 1000; }

congestion_controller::congestion_controller(uint64_t initialRate, uint64_t minRate, uint64_t maxRate) noexcept
	: m_MinRate(minRate), m_MaxRate((std::max)(minRate, maxRate)), m_DelayRate(Clamp(static_cast<double>(initialRate))),
	  m_LossRate(m_MaxRate), m_TargetRate(m_DelayRate) {}

uint64_t congestion_controller::Clamp(double rate) const noexcept {
	return static_cast<uint64_t>(std::clamp(rate, static_cast<double>(m_MinRate), static_cast<double>(m_MaxRate)));
}

void congestion_controller::OnPacketReceived(uint64_t sentUs, uint64_t arrivalUs, uint32_t size, uint16_t cluster) noexcept {
	m_Delay.Add(sentUs, arrivalUs);
	m_Throughput.Add(arrivalUs, size);
	++m_IntervalReceived;
	if (cluster == 0 || m_ProbeState == probe_state::IDLE || cluster != m_Probe.Id) return;
	if (m_Probe.Received == 0 || Difference(arrivalUs, m_Probe.FirstArrivalUs) > 0) {
		m_Probe.FirstArrivalUs = arrivalUs;
		m_Probe.FirstArrivalSize = size;
	}
	if (m_Probe.Received == 0 || Difference(m_Probe.LastArrivalUs, arrivalUs) > 0) m_Probe.LastArrivalUs = arrivalUs;
	++m_Probe.Received;
	m_Probe.ReceivedBytes += size;
}

void congestion_controller::OnPacketLost(uint16_t cluster) noexcept {
	++m_IntervalLost;
	if (cluster != 0 && m_ProbeState != probe_state::IDLE && cluster == m_Probe.Id) ++m_Probe.Lost;
}

void congestion_controller::OnLossUndone(uint16_t cluster) noexcept {
	if (m_IntervalLost != 0) --m_IntervalLost;
	++m_IntervalReceived;
	if (cluster != 0 && m_ProbeState != probe_state::IDLE && cluster == m_Probe.Id && m_Probe.Lost != 0) --m_Probe.Lost;
}

uint16_t congestion_controller::OnPacketSent(uint64_t sentUs, uint32_t size, bool isBacklogged) noexcept {
	if (m_ProbeState == probe_state::IDLE) {
		// From the next packet: this one left at the target rate.
		const uint64_t rate = Clamp(ProbeGain * static_cast<double>(m_TargetRate));
		if (!m_IsStarting || !isBacklogged || rate <= m_TargetRate) return 0;
		if (++m_LastProbeId == 0) ++m_LastProbeId;
		m_Probe = {};
		m_Probe.Id = m_LastProbeId;
		m_Probe.Rate = rate;
		m_ProbeState = probe_state::SENDING;
		return 0;
	}
	if (m_ProbeState != probe_state::SENDING) return 0;
	if (m_Probe.Sent == 0) m_Probe.FirstSentUs = sentUs;
	++m_Probe.Sent;
	m_Probe.SentBytes += size;
	m_Probe.LastSentSize = size;
	m_Probe.LastSentUs = sentUs;
	if (m_Probe.Sent >= MinProbePackets && sentUs - m_Probe.FirstSentUs >= ProbeDurationUs) m_ProbeState = probe_state::WAITING;
	return m_Probe.Id;
}

void congestion_controller::Update(uint64_t rttUs, uint64_t nowUs) noexcept {
	if (!m_HasUpdated) {
		m_HasUpdated = true;
		m_LastChangeUs = nowUs;
		m_IntervalStartUs = nowUs;
		m_LastLossIncreaseUs = nowUs;
	}
	m_Throughput.SetRoundTrip(rttUs);
	UpdateProbe(rttUs, nowUs);
	UpdateDelayRate(m_Throughput.Rate(), rttUs, nowUs);
	UpdateLossRate(rttUs, nowUs);
	m_TargetRate = Clamp(static_cast<double>((std::min)(m_DelayRate, m_LossRate)));
}

void congestion_controller::UpdateProbe(uint64_t rttUs, uint64_t nowUs) noexcept {
	if (m_ProbeState == probe_state::SENDING) {
		// The queue ran dry, or the pacer stalled: the cluster ends with what was sent.
		if (m_Probe.Sent == 0 || nowUs - m_Probe.FirstSentUs < 2 * ProbeDurationUs) return;
		m_ProbeState = probe_state::WAITING;
	}
	if (m_ProbeState != probe_state::WAITING) return;
	if (m_Probe.Received + m_Probe.Lost < m_Probe.Sent) {
		if (nowUs - m_Probe.LastSentUs > 2 * rttUs + ProbeReportWaitUs) m_ProbeState = probe_state::IDLE;
		return;
	}
	m_ProbeState = probe_state::IDLE;
	if (m_Probe.Received < MinProbePackets || !m_IsStarting) return;
	const uint64_t sendSpanUs = m_Probe.LastSentUs - m_Probe.FirstSentUs;
	const int64_t arrivalSpanUs = Difference(m_Probe.FirstArrivalUs, m_Probe.LastArrivalUs);
	if (sendSpanUs == 0 || arrivalSpanUs <= 0) return;
	// Each span is the time between the first packet and the last: it sends all but the last, receives all but the first.
	const double sendRate = static_cast<double>(m_Probe.SentBytes - m_Probe.LastSentSize) * 1e6 / static_cast<double>(sendSpanUs);
	const double receiveRate = static_cast<double>(m_Probe.ReceivedBytes - m_Probe.FirstArrivalSize) * 1e6
		/ static_cast<double>(arrivalSpanUs);
	// Many lost: a full queue, or a lossy link, where what got through is not the capacity. It may only lower the rate.
	const bool isLossy = m_Probe.Received < MinProbeReceived * m_Probe.Sent
		|| static_cast<double>(m_Probe.ReceivedBytes) < MinProbeReceived * static_cast<double>(m_Probe.SentBytes);
	const double rate = static_cast<double>(m_DelayRate);
	const bool isAppLimited = sendRate < MinProbeSendRatio * static_cast<double>(m_Probe.Rate);
	// Only a cluster sent at its rate, above the target, tells of a capacity below it; one the application kept slower, of nothing.
	if (!isAppLimited && sendRate > rate && receiveRate < ProbeDeliveredRatio * sendRate) {
		const double found = ProbeBackoff * receiveRate;
		if (!isLossy || found < rate) {
			m_DelayRate = Clamp(found);
			m_Capacity.OnOveruse(ToKbps(static_cast<uint64_t>(receiveRate)));
		}
		m_State = rate_state::HOLD;
		m_IsStarting = false;
	}
	else if (!isLossy) {
		// Sent slower than probed, the application had no more: the rate keeps ahead of it, as the throughput's limit does.
		const double delivered = (std::min)(sendRate, receiveRate);
		const double raised = (std::min)(static_cast<double>(m_Probe.Rate), AppLimitedHeadroom * delivered);
		if (raised > rate) m_DelayRate = Clamp(raised);
	}
	m_LastChangeUs = nowUs;
}

void congestion_controller::UpdateDelayRate(uint64_t ackedRate, uint64_t rttUs, uint64_t nowUs) noexcept {
	const double rate = static_cast<double>(m_DelayRate);
	const bandwidth_usage usage = m_Delay.Usage();
	if (usage == bandwidth_usage::OVERUSING) {
		// One decrease per round trip, unless the throughput fell far below the rate.
		const uint64_t intervalUs = std::clamp<uint64_t>(rttUs, 10'000, 200'000);
		const bool isTime = nowUs - m_LastChangeUs >= intervalUs || (ackedRate != 0 && static_cast<double>(ackedRate) < rate / 2);
		if (!isTime) return;
		if (ackedRate == 0) {
			m_DelayRate = Clamp(rate / 2);
		}
		else {
			// Below what got through, so the queue built drains.
			double decreased = DecreaseFactor * static_cast<double>(ackedRate);
			if (decreased > rate && m_Capacity.HasEstimate()) decreased = DecreaseFactor * m_Capacity.EstimateKbps * 1000 / 8;
			if (decreased < rate) m_DelayRate = Clamp(decreased);
			const double ackedKbps = ToKbps(ackedRate);
			if (ackedKbps < m_Capacity.LowerBound()) m_Capacity.Reset();
			m_Capacity.OnOveruse(ackedKbps);
		}
		m_State = rate_state::HOLD;
		m_IsStarting = false;
		m_LastChangeUs = nowUs;
		m_LastDecreaseUs = nowUs;
		return;
	}

	if (usage == bandwidth_usage::UNDERUSING) {
		m_State = rate_state::HOLD;
	}
	else if (m_State == rate_state::HOLD) {
		m_State = rate_state::INCREASE;
		m_LastChangeUs = nowUs;
	}
	if (m_State != rate_state::INCREASE) return;
	// The probe's result moves the rate sooner, from what the path delivered.
	if (m_IsStarting && IsProbing()) {
		m_LastChangeUs = nowUs;
		return;
	}

	if (ToKbps(ackedRate) > m_Capacity.UpperBound()) m_Capacity.Reset();
	const double limit = ackedRate != 0 ? 1.5 * static_cast<double>(ackedRate) + IncreaseHeadroom : HUGE_VAL;
	if (rate < limit) {
		const double seconds = static_cast<double>((std::min)(nowUs - m_LastChangeUs, uint64_t{ 1'000'000 })) / 1e6;
		const double responseSeconds = static_cast<double>(rttUs + ResponseDelayUs) / 1e6;
		double increased;
		if (m_IsStarting) {
			// Doubling each time a report can tell of a queue built: gentler than TCP's slow start, doubling per round trip.
			const double feedbackSeconds = static_cast<double>(rttUs + FeedbackDelayUs) / 1e6;
			increased = rate * std::exp2(seconds / feedbackSeconds);
		}
		else if (m_Capacity.HasEstimate()) {
			increased = rate + (std::max)(AdditiveIncrease * rate, MaxDatagramSize / responseSeconds) * seconds;
		}
		else {
			increased = rate + (std::max)(rate * (std::pow(MultiplicativeIncrease, seconds) - 1), IncreaseHeadroom * seconds);
		}
		m_DelayRate = Clamp((std::min)(increased, limit));
	}
	m_LastChangeUs = nowUs;
}

void congestion_controller::UpdateLossRate(uint64_t rttUs, uint64_t nowUs) noexcept {
	const uint32_t total = m_IntervalReceived + m_IntervalLost;
	if (total < MinLossPackets || nowUs - m_IntervalStartUs < MinLossIntervalUs) return;
	m_LossFraction = static_cast<double>(m_IntervalLost) / total;
	m_IntervalReceived = 0;
	m_IntervalLost = 0;
	m_IntervalStartUs = nowUs;

	if (m_LossFraction > HighLoss) {
		if (nowUs - m_LastLossDecreaseUs >= LossDecreaseIntervalUs + rttUs) {
			const double rate = static_cast<double>((std::min)(m_LossRate, m_TargetRate));
			m_LossRate = Clamp(rate * (1 - m_LossFraction / 2));
			m_LastLossDecreaseUs = nowUs;
			m_IsStarting = false;
		}
	}
	else if (m_LossFraction < LowLoss && m_LossRate < m_MaxRate && nowUs - m_LastLossIncreaseUs >= LossIncreaseIntervalUs) {
		m_LossRate = Clamp(static_cast<double>(m_LossRate) * MultiplicativeIncrease + IncreaseHeadroom);
		m_LastLossIncreaseUs = nowUs;
	}
}

// ====================================================================================================================
// arrival_recorder

void arrival_recorder::Reset() noexcept {
	m_Received.fill(0);
	m_Base = 1;
	m_Highest = 0;
	m_HighestArrivalUs = 0;
	m_LateCount = 0;
	m_ElicitingCount = 0;
	m_FirstElicitingUs = 0;
}

bool arrival_recorder::IsReceived(uint64_t packetNumber) const noexcept {
	const uint64_t bit = packetNumber % PacketWindow;
	return ((m_Received[bit / 64] >> (bit % 64)) & 1) != 0;
}

void arrival_recorder::Record(uint64_t packetNumber, uint64_t arrivalUs) {
	if (m_Arrivals.empty()) m_Arrivals.assign(PacketWindow, 0);
	// Packets before the first recorded (a handshake answer, read before the session) are never reported.
	if (m_Highest == 0) m_Base = packetNumber;
	if (packetNumber < m_Base) {
		// Reported missing already: told again on its own.
		if (m_LateCount < MaxLate) m_Late[m_LateCount++] = { packetNumber, arrivalUs };
		return;
	}
	if (packetNumber > m_Highest) {
		// The numbers skipped are not received yet; their bits still hold numbers a window older.
		if (packetNumber - m_Highest >= PacketWindow) {
			m_Received.fill(0);
		}
		else {
			for (uint64_t skipped = m_Highest + 1; skipped < packetNumber; ++skipped) {
				const uint64_t bit = skipped % PacketWindow;
				m_Received[bit / 64] &= ~(uint64_t{ 1 } << (bit % 64));
			}
		}
		m_Highest = packetNumber;
		m_HighestArrivalUs = arrivalUs;
		// The oldest not reported fall out of the window: never reported, the sender forgets them.
		if (packetNumber - m_Base >= PacketWindow) m_Base = packetNumber - PacketWindow + 1;
	}
	const uint64_t bit = packetNumber % PacketWindow;
	m_Received[bit / 64] |= uint64_t{ 1 } << (bit % 64);
	m_Arrivals[bit] = static_cast<uint32_t>(arrivalUs);
}

void arrival_recorder::Elicit(uint64_t nowUs) noexcept {
	if (m_ElicitingCount++ == 0) m_FirstElicitingUs = nowUs;
}

bool arrival_recorder::IsDue(uint64_t nowUs) const noexcept {
	if (m_ElicitingCount == 0 || !HasReport()) return false;
	return m_ElicitingCount >= FeedbackPacketCount || nowUs >= m_FirstElicitingUs + FeedbackDelayUs;
}

static size_t WriteVarint(std::span<uint8_t> bytes, size_t offset, uint64_t value) noexcept {
	while (value >= 0x80) {
		bytes[offset++] = static_cast<uint8_t>(value | 0x80);
		value >>= 7;
	}
	bytes[offset++] = static_cast<uint8_t>(value);
	return offset;
}

uint32_t arrival_recorder::WriteReport(std::span<uint8_t, MaxFeedbackSize> buffer) noexcept {
	feedback_payload header;
	size_t offset = sizeof(header);
	if (m_LateCount != 0) {
		const auto [packetNumber, arrivalUs] = m_Late[--m_LateCount];
		header.FirstNumber = packetNumber;
		header.BaseArrivalUs = arrivalUs;
		header.Count = 1;
		buffer[offset++] = 1;
	}
	else {
		// A value takes at most 5 bytes: 1 + a zigzag of 32 bits.
		constexpr size_t MaxValueSize = 5;
		header.FirstNumber = m_Base;
		uint32_t count = 0;
		bool hasBase = false;
		uint32_t previous = 0;
		for (uint64_t packetNumber = m_Base; packetNumber <= m_Highest && offset + MaxValueSize <= buffer.size(); ++packetNumber, ++count) {
			if (!IsReceived(packetNumber)) {
				buffer[offset++] = 0;
				continue;
			}
			const uint32_t arrival = m_Arrivals[packetNumber % PacketWindow];
			if (!hasBase) {
				// Within 35 minutes of the newest arrival either way.
				header.BaseArrivalUs = m_HighestArrivalUs + static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(arrival - static_cast<uint32_t>(m_HighestArrivalUs))));
				previous = arrival;
				hasBase = true;
			}
			const int32_t delta = static_cast<int32_t>(arrival - previous);
			previous = arrival;
			const uint32_t zigzag = (static_cast<uint32_t>(delta) << 1) ^ static_cast<uint32_t>(delta >> 31);
			offset = WriteVarint(buffer, offset, uint64_t{ zigzag } + 1);
		}
		static_assert(arrival_recorder::PacketWindow <= UINT16_MAX);
		header.Count = static_cast<uint16_t>(count);
		m_Base += count;
		if (m_Base > m_Highest) m_ElicitingCount = 0;
	}
	std::memcpy(buffer.data(), &header, sizeof(header));
	return static_cast<uint32_t>(offset);
}

// ====================================================================================================================
// packet_history

void packet_history::Reset() noexcept {
	m_Oldest = 0;
	m_Next = 0;
	for (entry& value : m_Entries) value = {};
}

bool packet_history::IsPending(uint64_t packetNumber) noexcept {
	const entry& value = At(packetNumber);
	return value.Number == packetNumber && value.State == packet_state::PENDING;
}

void packet_history::Add(uint64_t packetNumber, uint64_t sentUs, uint32_t size, uint16_t cluster) {
	if (m_Entries.empty()) m_Entries.resize(256);
	if (m_Next == 0 || packetNumber != m_Next) m_Oldest = packetNumber;
	while (m_Oldest < packetNumber && !IsPending(m_Oldest)) ++m_Oldest;
	if (packetNumber - m_Oldest >= m_Entries.size()) {
		if (m_Entries.size() < MaxPackets) {
			std::vector<entry> entries(m_Entries.size() * 2);
			for (uint64_t number = m_Oldest; number < packetNumber; ++number) entries[number & (entries.size() - 1)] = At(number);
			m_Entries = std::move(entries);
		}
		else {
			m_Oldest = packetNumber - m_Entries.size() + 1;
		}
	}
	At(packetNumber) = { packetNumber, sentUs, size, cluster, packet_state::PENDING };
	m_Next = packetNumber + 1;
}

packet_history::entry* packet_history::Find(uint64_t packetNumber) noexcept {
	if (m_Entries.empty() || packetNumber >= m_Next) return nullptr;
	entry& value = At(packetNumber);
	return value.Number == packetNumber ? &value : nullptr;
}

void packet_history::Expire(uint64_t beforeUs) noexcept {
	if (m_Entries.empty()) return;
	while (m_Oldest < m_Next) {
		const entry& value = At(m_Oldest);
		if (value.Number == m_Oldest && value.State == packet_state::PENDING && value.SentUs >= beforeUs) return;
		++m_Oldest;
	}
}

} // namespace net
