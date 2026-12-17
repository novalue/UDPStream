#pragma once

#include <chrono>

class ClockDrift {
	double m_LocalElapsedTime;
	double m_ReferenceElapsedTime;
	double m_OffsetLocalTime;
	double m_DriftPartsPerMillion;

	std::chrono::steady_clock::time_point m_LocalStartTime;
	std::chrono::steady_clock::time_point m_LocalEndTime;
	std::chrono::system_clock::time_point m_ReferenceStartTime;
	std::chrono::system_clock::time_point m_ReferenceEndTime;

	bool m_MonitorCalled;
public:
	ClockDrift();
	~ClockDrift() = default;

	void Monitor();

	void Compute();

	double GetDriftPartsPerMillion() const;
	double GetSteadyClockElapsedTime() const;
	double GetReferenceClockElapsedTime() const;
};