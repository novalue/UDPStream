#include "ClockDrift.h"

ClockDrift::ClockDrift() : m_LocalElapsedTime(0.0), m_ReferenceElapsedTime(0.0), m_OffsetLocalTime(0.0), m_DriftPartsPerMillion(0.0), m_MonitorCalled(false) {
}

void ClockDrift::Monitor() {
	m_LocalStartTime = std::chrono::steady_clock::now();
	m_ReferenceStartTime = std::chrono::system_clock::now();
	m_MonitorCalled = true;
}

void ClockDrift::Compute() {
	if (m_MonitorCalled == false) {
		throw std::logic_error("Monitor() has to be called before Compute()");
	}
	m_LocalEndTime = std::chrono::steady_clock::now();
	m_ReferenceEndTime = std::chrono::system_clock::now();
	m_LocalElapsedTime = std::chrono::duration<double>(m_LocalEndTime - m_LocalStartTime).count();
	m_ReferenceElapsedTime = std::chrono::duration<double>(m_ReferenceEndTime - m_ReferenceStartTime).count();
	m_OffsetLocalTime = m_ReferenceElapsedTime - m_LocalElapsedTime;
	m_DriftPartsPerMillion = (m_OffsetLocalTime / m_LocalElapsedTime) * 1e6;
	m_MonitorCalled = false;
}

double ClockDrift::GetDriftPartsPerMillion() const {
	return m_DriftPartsPerMillion;
}

double ClockDrift::GetSteadyClockElapsedTime() const {
	return m_LocalElapsedTime;
}

double ClockDrift::GetReferenceClockElapsedTime() const {
	return m_ReferenceElapsedTime;
}