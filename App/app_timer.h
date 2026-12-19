#pragma once

// Windows wakes waiting threads every 15.6 ms unless asked for better: the application's threads wait a millisecond at a
// time. A scope asks for it, and gives it back.

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <timeapi.h>
#endif

namespace app {

struct timer_resolution {
#ifdef _WIN32
	timer_resolution() noexcept { timeBeginPeriod(1); }
	~timer_resolution() { timeEndPeriod(1); }
#else
	timer_resolution() noexcept = default;
#endif
	timer_resolution(const timer_resolution&) = delete;
	timer_resolution& operator=(const timer_resolution&) = delete;
};

} // namespace app
