#pragma once

// The traffic generator's messages: a traffic_header, then filler up to the size chosen. The server stamps EchoArrivalUs
// with its own clock and sends the message back as it came; the client then knows the round trip, and with the peer
// clock's offset, each way's delay. A client may also send a client_report, which the server keeps instead of echoing.

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "app_stats.h"
#include "network_protocol.h"

namespace app {

struct traffic_header {
	static constexpr uint32_t MagicValue = 0x6774766E;  // "nvtg"

	uint32_t Magic = MagicValue;
	uint32_t Reserved = 0;
	// Counted from 0 per generator start.
	uint64_t Number = 0;
	// The client's NowUs when sent.
	uint64_t SentUs = 0;
	// The server's NowUs when it arrived there; 0 until then.
	uint64_t EchoArrivalUs = 0;
};
static_assert(sizeof(traffic_header) == 32);

inline constexpr uint32_t MinTrafficSize = sizeof(traffic_header);
inline constexpr uint32_t MaxTrafficSize = 64 << 10;
inline constexpr uint32_t MaxTrafficRate = 20'000;
// A message not echoed within this time is counted lost; arriving later, it is counted late.
inline constexpr uint64_t EchoTimeoutUs = 2'000'000;

struct traffic_config {
	bool IsEnabled = false;
	// AUDIO, VIDEO, RAW (unreliable) or COMMAND (reliable).
	net::data_type Type = net::data_type::RAW;
	// Bytes per message, MinTrafficSize to MaxTrafficSize.
	uint32_t Size = 200;
	// Messages per second, 1 to MaxTrafficRate.
	uint32_t Rate = 100;

	bool IsValid() const noexcept {
		const bool isTypeValid = Type == net::data_type::AUDIO || Type == net::data_type::VIDEO || Type == net::data_type::RAW
			|| Type == net::data_type::COMMAND;
		return isTypeValid && Size >= MinTrafficSize && Size <= MaxTrafficSize && Rate >= 1 && Rate <= MaxTrafficRate;
	}
	bool operator==(const traffic_config&) const = default;
};

// "AUDIO", "VIDEO", "RAW", "COMMAND"; false for another name.
bool ParseTrafficType(std::string_view name, net::data_type& type);
const char* TrafficTypeName(net::data_type type);

// The server side: stamps a traffic message in place. False when it is not one.
bool StampEcho(std::span<uint8_t> data, uint64_t nowUs) noexcept;

// What a client measures, sent to the server when it reports: the server cannot see the echoes, nor the loss on the way
// up. Fields are only appended in later versions, so a longer report reads as this one.
struct client_report {
	static constexpr uint32_t MagicValue = 0x7072766E;  // "nvrp"
	static constexpr uint16_t CurrentVersion = 1;
	static constexpr uint16_t HasClockFlag = 1;
	static constexpr uint16_t HasDriftFlag = 2;

	uint32_t Magic = MagicValue;
	uint16_t Version = CurrentVersion;
	uint16_t Flags = 0;
	float RttMs = 0;
	float OutboundDelayMs = 0;
	float InboundDelayMs = 0;
	float OffsetMs = 0;
	float DriftPpm = 0;
	float SendRate = 0;
	float ReceiveRate = 0;
	float TargetRate = 0;
	float AckedRate = 0;
	float LossPercent = 0;
	float ResendRate = 0;
	float QueuedBytes = 0;
	float MessagesSentRate = 0;
	float MessagesReceivedRate = 0;
	float MessagesEchoedRate = 0;
	float MessageLossPercent = 0;
	float EchoP50Ms = 0;
	float EchoP95Ms = 0;
	float EchoMaxMs = 0;
	float UpP50Ms = 0;
	float DownP50Ms = 0;
	uint32_t Echoes = 0;
};
static_assert(sizeof(client_report) == 96);

// A report covers this long; one not followed by another within ReportStaleUs is no longer shown.
inline constexpr uint64_t ReportIntervalUs = 1'000'000;
inline constexpr uint64_t ReportStaleUs = 3'000'000;

client_report MakeReport(const sample& value) noexcept;
// False when the data is not a report. TimeUs is left as it was.
bool ReadReport(std::span<const uint8_t> data, sample& output) noexcept;

struct traffic_totals {
	uint64_t Sent = 0;
	// Send refused: the queue or the COMMAND window is full.
	uint64_t Refused = 0;
	uint64_t Echoed = 0;
	uint64_t Lost = 0;
	// Echoed after being counted lost.
	uint64_t Late = 0;
	// Echoed before one sent earlier.
	uint64_t Reordered = 0;
	uint64_t Duplicates = 0;

	traffic_totals& operator+=(const traffic_totals& other) noexcept {
		Sent += other.Sent;
		Refused += other.Refused;
		Echoed += other.Echoed;
		Lost += other.Lost;
		Late += other.Late;
		Reordered += other.Reordered;
		Duplicates += other.Duplicates;
		return *this;
	}
};

// The client side: what was sent, matched with the echoes. Not thread-safe.
class echo_tracker {
public:
	echo_tracker();

	// Starts over: numbers from 0, nothing pending.
	void Reset() noexcept;
	// Fills the header of a message to send now; Sent or Refused says what became of it.
	void Prepare(std::span<uint8_t> data, uint64_t nowUs) noexcept;
	void Sent() noexcept;
	void Refused() noexcept;
	// An echo arrived. offsetUs: the server's clock minus ours, when known.
	void Echo(std::span<const uint8_t> data, uint64_t nowUs, bool hasOffset, int64_t offsetUs) noexcept;
	// Counts as lost what waited past EchoTimeoutUs.
	void Sweep(uint64_t nowUs) noexcept;
	// The generator's part of a sample, from what happened since the last call.
	void Take(sample& output, double seconds);

	const traffic_totals& Totals() const noexcept { return m_Totals; }
	// Since Reset or ClearHistograms.
	const delay_histogram& RoundTrips() const noexcept { return m_RoundTrips; }
	const delay_histogram& UpDelays() const noexcept { return m_UpDelays; }
	const delay_histogram& DownDelays() const noexcept { return m_DownDelays; }
	void ClearHistograms() noexcept;

private:
	// Messages pending at once: MaxTrafficRate for EchoTimeoutUs fits.
	static constexpr uint32_t RingSize = 1u << 16;

	struct slot {
		uint64_t Number = UINT64_MAX;
		uint64_t SentUs = 0;
		bool IsEchoed = false;
	};

	void Expire(slot& entry) noexcept;

	std::vector<slot> m_Ring;
	// Numbers [m_Oldest, m_Next) are in the ring, those before m_Oldest resolved.
	uint64_t m_Oldest = 0;
	uint64_t m_Next = 0;
	uint64_t m_HighestEchoed = 0;
	uint64_t m_PreparedUs = 0;
	bool m_HasEchoed = false;
	traffic_totals m_Totals;

	// Of the current interval.
	std::vector<uint64_t> m_IntervalRoundTrips;
	std::vector<uint64_t> m_IntervalUp;
	std::vector<uint64_t> m_IntervalDown;
	uint64_t m_IntervalEchoed = 0;
	uint64_t m_IntervalLost = 0;

	delay_histogram m_RoundTrips;
	delay_histogram m_UpDelays;
	delay_histogram m_DownDelays;
};

} // namespace app
