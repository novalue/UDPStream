#pragma once

// Congestion control of a UDP session, after WebRTC's Google Congestion Control: the receiver reports when each packet
// arrived (control_type::FEEDBACK), and the sender estimates from the reports how fast it may send.
//
// - delay_detector groups the packets by send time and fits a trend line to the growth of their one-way delay: a growing
//   delay means a queue is building on the path, before any packet is lost. The threshold it compares against adapts,
//   so a competing TCP flow does not starve the session.
// - throughput_estimator: the bytes the peer received per second, over windows of its arrival times.
// - congestion_controller: AIMD on the delay verdicts (down to 0.85 x the throughput on overuse, up by 8 %/s, or
//   additively near the capacity found by the last overuses; doubling per round trip of the reports until the first
//   decrease), capped by a loss-based rate (down when over 10 % is lost, up 8 % per second under 2 %). Until the first
//   decrease, probe clusters find the capacity sooner: ~15 ms of the queued data paced at 3 x the target; the target
//   jumps to the rate the peer received them at, and the next probe goes higher, until the path delivers less than sent.
//   A cluster the application could not fill only raises the target; a lossy one only lowers it.
// - arrival_recorder: the receiver's side, which writes the reports.
//
// Everything here is plain logic with time passed in, for tests with a simulated clock.

#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <utility>
#include <vector>

#include "network_protocol.h"

namespace net {

enum class bandwidth_usage : uint8_t {
	NORMAL,
	UNDERUSING,  // the queue on the path drains
	OVERUSING,   // a queue builds on the path
};

class delay_detector {
public:
	// A packet the peer received, in the order sent (packet number order): sentUs on this side's clock, arrivalUs on the
	// peer's. Packets sent before the current group are ignored.
	void Add(uint64_t sentUs, uint64_t arrivalUs) noexcept;

	bandwidth_usage Usage() const noexcept { return m_Usage; }
	// The delay trend, scaled as the threshold it is compared against (milliseconds).
	double Trend() const noexcept { return m_ModifiedTrend; }
	double Threshold() const noexcept { return m_Threshold; }

private:
	static constexpr uint32_t TrendWindow = 20;

	struct packet_group {
		uint64_t FirstSentUs = 0;
		uint64_t LastSentUs = 0;
		uint64_t FirstArrivalUs = 0;
		uint64_t LastArrivalUs = 0;
		bool IsValid = false;
	};

	struct delay_point {
		double ArrivalMs = 0;
		double SmoothedDelayMs = 0;
	};

	bool BelongsToGroup(uint64_t sentUs, uint64_t arrivalUs) const noexcept;
	void AddDelta(double sendDeltaMs, double arrivalDeltaMs, double arrivalMs) noexcept;
	void Detect(double trend, double sendDeltaMs, double nowMs) noexcept;
	void UpdateThreshold(double modifiedTrend, double nowMs) noexcept;

	packet_group m_Current;
	packet_group m_Previous;

	std::array<delay_point, TrendWindow> m_Points{};
	uint32_t m_PointCount = 0;
	uint32_t m_NextPoint = 0;
	uint32_t m_DeltaCount = 0;
	uint64_t m_FirstArrivalUs = 0;
	double m_AccumulatedDelayMs = 0;
	double m_SmoothedDelayMs = 0;
	double m_Trend = 0;
	double m_ModifiedTrend = 0;

	double m_Threshold = 12.5;
	double m_LastThresholdUpdateMs = -1;
	double m_TimeOverusingMs = -1;
	uint32_t m_OveruseCount = 0;
	bandwidth_usage m_Usage = bandwidth_usage::NORMAL;
};

class throughput_estimator {
public:
	static constexpr uint64_t MinWindowUs = 10'000;
	static constexpr uint64_t MaxWindowUs = 150'000;

	void Add(uint64_t arrivalUs, uint32_t size) noexcept;
	// Windows of two round trips, within [MinWindowUs, MaxWindowUs]: a rate limited by the throughput follows it as fast
	// as the path answers.
	void SetRoundTrip(uint64_t rttUs) noexcept;
	// Bytes per second; 0 until the first window closes.
	uint64_t Rate() const noexcept { return m_Rate; }

private:
	uint64_t m_WindowUs = MaxWindowUs;
	uint64_t m_WindowStartUs = 0;
	uint64_t m_WindowBytes = 0;
	bool m_HasWindow = false;
	uint64_t m_Rate = 0;
};

// Rates in bytes per second.
class congestion_controller {
public:
	congestion_controller(uint64_t initialRate, uint64_t minRate, uint64_t maxRate) noexcept;

	// Each packet sent, isBacklogged when more waits for the pacer (a probe starts only then): returns the probe cluster
	// it belongs to, 0 for none.
	uint16_t OnPacketSent(uint64_t sentUs, uint32_t size, bool isBacklogged) noexcept;
	// What one report told, packet by packet in send order, with the cluster OnPacketSent returned.
	void OnPacketReceived(uint64_t sentUs, uint64_t arrivalUs, uint32_t size, uint16_t cluster = 0) noexcept;
	void OnPacketLost(uint16_t cluster = 0) noexcept;
	// A packet reported missing arrived after all: reordered, not lost.
	void OnLossUndone(uint16_t cluster = 0) noexcept;
	// After the packets of a report: moves the target rate.
	void Update(uint64_t rttUs, uint64_t nowUs) noexcept;

	uint64_t TargetRate() const noexcept { return m_TargetRate; }
	// The rate to pace at: the probe's while a cluster is sent, else the target.
	uint64_t PacingRate() const noexcept { return m_ProbeState == probe_state::SENDING ? m_Probe.Rate : m_TargetRate; }
	bool IsProbing() const noexcept { return m_ProbeState != probe_state::IDLE; }
	uint64_t AckedRate() const noexcept { return m_Throughput.Rate(); }
	// Of the last loss interval, in [0, 1].
	double LossFraction() const noexcept { return m_LossFraction; }
	const delay_detector& Delay() const noexcept { return m_Delay; }

private:
	enum class rate_state : uint8_t { HOLD, INCREASE, DECREASE };
	enum class probe_state : uint8_t { IDLE, SENDING, WAITING };

	struct probe_cluster {
		uint16_t Id = 0;
		uint64_t Rate = 0;
		uint32_t Sent = 0;
		uint64_t SentBytes = 0;
		uint32_t LastSentSize = 0;
		uint64_t FirstSentUs = 0;
		uint64_t LastSentUs = 0;
		uint32_t Received = 0;
		uint32_t Lost = 0;
		uint64_t ReceivedBytes = 0;
		uint32_t FirstArrivalSize = 0;
		uint64_t FirstArrivalUs = 0;
		uint64_t LastArrivalUs = 0;
	};

	// The throughput at which the last overuses happened (WebRTC's LinkCapacityEstimator), in kbit/s.
	struct link_capacity {
		double EstimateKbps = -1;
		double Deviation = 0.4;

		bool HasEstimate() const noexcept { return EstimateKbps >= 0; }
		double UpperBound() const noexcept;
		double LowerBound() const noexcept;
		void OnOveruse(double ackedKbps) noexcept;
		void Reset() noexcept { EstimateKbps = -1; }
	};

	void UpdateDelayRate(uint64_t ackedRate, uint64_t rttUs, uint64_t nowUs) noexcept;
	void UpdateLossRate(uint64_t rttUs, uint64_t nowUs) noexcept;
	void UpdateProbe(uint64_t rttUs, uint64_t nowUs) noexcept;
	uint64_t Clamp(double rate) const noexcept;

	uint64_t m_MinRate;
	uint64_t m_MaxRate;
	delay_detector m_Delay;
	throughput_estimator m_Throughput;
	link_capacity m_Capacity;

	uint64_t m_DelayRate;
	uint64_t m_LossRate;
	uint64_t m_TargetRate;
	rate_state m_State = rate_state::HOLD;
	// Until the first decrease the rate doubles every round trip of the reports, to find the capacity soon.
	bool m_IsStarting = true;
	bool m_HasUpdated = false;
	uint64_t m_LastChangeUs = 0;
	uint64_t m_LastDecreaseUs = 0;

	// One cluster at a time: the next starts after the result of the last.
	probe_cluster m_Probe;
	probe_state m_ProbeState = probe_state::IDLE;
	uint16_t m_LastProbeId = 0;

	uint32_t m_IntervalReceived = 0;
	uint32_t m_IntervalLost = 0;
	uint64_t m_IntervalStartUs = 0;
	uint64_t m_LastLossDecreaseUs = 0;
	uint64_t m_LastLossIncreaseUs = 0;
	double m_LossFraction = 0;
};

// FEEDBACK reports of up to this many bytes (payload): a few hundred packets each.
inline constexpr uint32_t MaxFeedbackSize = 512;
// A report is due when this many packets asking for one arrived, or the first of them did this long ago.
inline constexpr uint32_t FeedbackPacketCount = 32;
inline constexpr uint64_t FeedbackDelayUs = 20'000;

// The receiver's side: when each packet arrived, until reported. Reports cover the packet numbers from the first not
// reported yet (at first, the first recorded) to the newest received, at most PacketWindow of them; a packet arriving
// after its number was reported missing is reported again on its own.
class arrival_recorder {
public:
	static constexpr uint32_t PacketWindow = 1024;

	// A packet never recorded before, opened.
	void Record(uint64_t packetNumber, uint64_t arrivalUs);
	// The packet recorded holds more than FEEDBACK frames: it asks for a report. Reports alone never do, or both sides
	// would answer each other forever.
	void Elicit(uint64_t nowUs) noexcept;
	bool IsDue(uint64_t nowUs) const noexcept;
	bool HasReport() const noexcept { return m_LateCount != 0 || m_Base <= m_Highest; }
	// Writes the next report (a whole FEEDBACK control payload) and forgets what it covers. Returns its size.
	uint32_t WriteReport(std::span<uint8_t, MaxFeedbackSize> buffer) noexcept;
	void Reset() noexcept;

private:
	static constexpr uint32_t MaxLate = 8;

	bool IsReceived(uint64_t packetNumber) const noexcept;

	// Low 32 bits of each arrival time, by packet number modulo PacketWindow: deltas between them are exact.
	std::vector<uint32_t> m_Arrivals;
	std::array<uint64_t, PacketWindow / 64> m_Received{};
	// First number not reported yet, and the newest received with its full arrival time.
	uint64_t m_Base = 1;
	uint64_t m_Highest = 0;
	uint64_t m_HighestArrivalUs = 0;
	std::array<std::pair<uint64_t, uint64_t>, MaxLate> m_Late{};
	uint32_t m_LateCount = 0;
	uint32_t m_ElicitingCount = 0;
	uint64_t m_FirstElicitingUs = 0;
};

// The sender's side: each packet sent, until a report tells whether it arrived. Packet numbers are consecutive. The ring
// grows up to MaxPackets packets waiting for their report; beyond, or once expired, the oldest are forgotten, neither
// received nor lost.
class packet_history {
public:
	static constexpr uint32_t MaxPackets = 1u << 16;

	enum class packet_state : uint8_t { PENDING, RECEIVED, LOST };

	struct entry {
		uint64_t Number = 0;
		uint64_t SentUs = 0;
		uint32_t Size = 0;
		uint16_t Cluster = 0;
		packet_state State = packet_state::PENDING;
	};

	void Add(uint64_t packetNumber, uint64_t sentUs, uint32_t size, uint16_t cluster = 0);
	// Null when never sent or forgotten.
	entry* Find(uint64_t packetNumber) noexcept;
	// Stops waiting for the reports of the packets sent before this time.
	void Expire(uint64_t beforeUs) noexcept;
	void Reset() noexcept;
	uint32_t Capacity() const noexcept { return static_cast<uint32_t>(m_Entries.size()); }

private:
	entry& At(uint64_t packetNumber) noexcept { return m_Entries[packetNumber & (m_Entries.size() - 1)]; }
	bool IsPending(uint64_t packetNumber) noexcept;

	std::vector<entry> m_Entries;
	// Oldest packet maybe still waiting for its report, and the next number.
	uint64_t m_Oldest = 0;
	uint64_t m_Next = 0;
};

// Reads a FEEDBACK payload: calls onPacket(packetNumber, isReceived, arrivalUs) for each packet it covers, in order. False
// when malformed (the packets before the error were reported).
template <typename ON_PACKET_T>
bool ReadFeedback(std::span<const uint8_t> payload, ON_PACKET_T&& onPacket);

// ====================================================================================================================

namespace detail {
	// Unsigned LEB128.
	inline bool ReadVarint(std::span<const uint8_t> bytes, size_t& offset, uint64_t& value) noexcept {
		value = 0;
		for (uint32_t shift = 0; shift < 64 && offset < bytes.size(); shift += 7) {
			const uint8_t byte = bytes[offset++];
			value |= static_cast<uint64_t>(byte & 0x7F) << shift;
			if ((byte & 0x80) == 0) return true;
		}
		return false;
	}
}

template <typename ON_PACKET_T>
bool ReadFeedback(std::span<const uint8_t> payload, ON_PACKET_T&& onPacket) {
	feedback_payload header;
	if (payload.size() < sizeof(header)) return false;
	std::memcpy(&header, payload.data(), sizeof(header));
	const uint64_t firstNumber = header.FirstNumber;
	const uint16_t count = header.Count;
	uint64_t arrivalUs = header.BaseArrivalUs;
	size_t offset = sizeof(header);
	for (uint32_t index = 0; index < count; ++index) {
		uint64_t value;
		if (!detail::ReadVarint(payload, offset, value) || value > (uint64_t{ 1 } << 32)) return false;
		if (value == 0) {
			onPacket(firstNumber + index, false, uint64_t{ 0 });
			continue;
		}
		// Zigzag: the delta from the previous arrival reported, negative when reordered.
		const uint64_t zigzag = value - 1;
		const int64_t delta = static_cast<int64_t>(zigzag >> 1) ^ -static_cast<int64_t>(zigzag & 1);
		arrivalUs += static_cast<uint64_t>(delta);
		onPacket(firstNumber + index, true, arrivalUs);
	}
	return offset == payload.size();
}

} // namespace net
