#pragma once

// nv::mutex: a lock whose waiters are served in arrival order, like tickets at a counter.
//
// A strictly ordered lock is slow: every hand-over must wait for the next thread to be scheduled. So nv::mutex lets a
// thread that is running take the lock when it is free, and serves the threads that had to wait in ticket order:
//   - a thread that finds the lock taken spins briefly, then takes a ticket and waits in the queue; while nobody
//     queues, it checks less and less often, so the thread that holds the lock can keep it on its core;
//   - only the first ticket (the head) competes for the lock; the others sleep and cost nothing;
//   - when the head has waited FairnessTimeout, the next Unlock hands the lock to it directly, so no thread waits
//     behind newcomers for long;
//   - a sleeping thread is woken alone, and never by a thread that holds the lock.
//
//   nv::mutex clientsMutex;
//   {
//       std::scoped_lock lock(clientsMutex);          // or clientsMutex.Lock(); ... clientsMutex.Unlock();
//       clients.Add(client);
//   }
//
// Uncontended, Lock and Unlock are one atomic operation each and are inlined. The object is 12 bytes (std::mutex: 80).
// Like std::mutex it is not recursive, and it must be unlocked by the thread that locked it.

#include <atomic>
#include <chrono>
#include <cstdint>

#if defined(_M_X64) || defined(_M_IX86) || defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#elif defined(_M_ARM64)
#include <intrin.h>
#endif

#ifdef Assert
#define NV_MUTEX_ASSERT(Expression) do { Assert(Expression); } while (0)
#else
#include <cassert>
#define NV_MUTEX_ASSERT(Expression) assert(Expression)
#endif

#ifdef _MSC_VER
#define NV_MUTEX_NOINLINE __declspec(noinline)
#else
#define NV_MUTEX_NOINLINE __attribute__((noinline))
#endif

namespace nv {

class mutex {
public:
	// A newcomer checks this many times for a free lock before it takes a ticket.
	static constexpr uint32_t NewcomerSpins = 16;
	// While nobody queues, a newcomer doubles its pauses between checks up to this many. The thread that just unlocked
	// usually locks again at once, and keeping the lock on its core is much faster than moving it to another core at
	// every lock: with 2 threads, checking at every pause made the lock change cores 17 times more often than std::mutex.
	// When threads queue, the lock is busy and a newcomer checks at every pause.
	static constexpr uint32_t NewcomerMaxPauses = 64;
	// The head, and the ticket right behind it, spin this long before sleeping: a little longer than a sleep and
	// wake-up costs, so a lock about to be freed is not missed. Spinning longer only burns CPU when sections are long.
	// A time rather than a spin count, because one CPU pause lasts from about 10 to 140 cycles depending on the processor.
	static constexpr std::chrono::microseconds QueueSpinTime{ 10 };
	// After waiting this long, the head gets the lock at the next Unlock, before any newcomer.
	static constexpr std::chrono::microseconds FairnessTimeout{ 100 };

	mutex() noexcept = default;
	~mutex() { NV_MUTEX_ASSERT(State.load(std::memory_order_relaxed) == 0); }

	mutex(const mutex&) = delete;
	mutex& operator=(const mutex&) = delete;

	void Lock() {
		uint32_t expected = 0;
		if (!State.compare_exchange_strong(expected, Locked, std::memory_order_acquire)) LockSlow();
	}

	bool TryLock() noexcept {
		uint32_t expected = 0;
		return State.compare_exchange_strong(expected, Locked, std::memory_order_acquire);
	}

	void Unlock() {
		uint32_t expected = Locked;
		if (!State.compare_exchange_strong(expected, 0, std::memory_order_release)) UnlockSlow(expected);
	}

	// The names std::scoped_lock, std::unique_lock and std::condition_variable_any expect.
	void lock() { Lock(); }
	bool try_lock() noexcept { return TryLock(); }
	void unlock() { Unlock(); }

private:
	static constexpr uint32_t Locked           = 1;
	static constexpr uint32_t HandOffRequested = 2;  // the head waited too long: Unlock gives it the lock
	static constexpr uint32_t HandedOff        = 4;  // Unlock gave the lock to the head
	static constexpr uint32_t WakeHead         = 8;  // the head sleeps: Unlock wakes it

	// Sleeping threads wait on these slots, shared by every mutex: a mutex stays 12 bytes, and Unlock can wake a
	// thread without touching the mutex again, so the mutex may be destroyed as soon as it is unlocked.
	// Bit 0 of a slot: a thread sleeps on it; the other bits change at every wake. Two tickets may share a slot,
	// which only wakes one of them for nothing.
	static constexpr uint32_t SlotCount = 256;
	static inline std::atomic<uint32_t> Slots[SlotCount];

	std::atomic<uint32_t>& Slot(uint32_t ticket) const noexcept {
		const uint32_t mutexOffset = uint32_t((uint64_t(reinterpret_cast<uintptr_t>(this)) * 0x9E3779B97F4A7C15ull) >> 56);
		return Slots[(mutexOffset + ticket) % SlotCount];
	}

	static void CpuRelax() noexcept {
#if defined(_M_X64) || defined(_M_IX86) || defined(__x86_64__) || defined(__i386__)
		_mm_pause();
#elif defined(_M_ARM64)
		__yield();
#elif defined(__aarch64__)
		asm volatile("yield");
#endif
	}

	// Spins for QueueSpinTime, reading the clock every 64 pauses only.
	class spin_timer {
	public:
		bool Spin() noexcept {
			if (Spins % 64 == 0) {
				const auto now = std::chrono::steady_clock::now();
				if (Spins == 0) Deadline = now + QueueSpinTime;
				else if (now >= Deadline) return false;
			}
			++Spins;
			CpuRelax();
			return true;
		}
		void Restart() noexcept { Spins = 0; }

	private:
		uint32_t Spins = 0;
		std::chrono::steady_clock::time_point Deadline;
	};

	static bool IsSleeping(std::atomic<uint32_t>& slot) noexcept { return (slot.load(std::memory_order_seq_cst) & 1) != 0; }

	static void Wake(std::atomic<uint32_t>& slot) noexcept {
		uint32_t value = slot.load(std::memory_order_seq_cst);
		if ((value & 1) != 0 && slot.compare_exchange_strong(value, value + 1, std::memory_order_seq_cst)) slot.notify_all();
	}

	// Sleeps on 'slot' unless 'isDone' is already true. Whoever makes 'isDone' true wakes the slot afterwards.
	template <class IsDone>
	static void SleepOn(std::atomic<uint32_t>& slot, IsDone&& isDone) {
		const uint32_t seen = slot.fetch_or(1, std::memory_order_seq_cst) | 1;
		if (!isDone()) slot.wait(seen, std::memory_order_relaxed);
	}

	NV_MUTEX_NOINLINE void LockSlow() {
		const bool isQueueEmpty = Tail.load(std::memory_order_relaxed) == Head.load(std::memory_order_relaxed);
		const uint32_t maxPauses = isQueueEmpty ? NewcomerMaxPauses : 1;
		uint32_t pauses = 1;
		for (uint32_t spin = 0; spin < NewcomerSpins; ++spin) {
			uint32_t expected = 0;
			if (State.load(std::memory_order_relaxed) == 0 && State.compare_exchange_strong(expected, Locked, std::memory_order_acquire)) return;
			for (uint32_t pause = 0; pause < pauses; ++pause) CpuRelax();
			pauses = pauses * 2 < maxPauses ? pauses * 2 : maxPauses;
		}

		// Wait in the queue until this ticket is the head.
		const uint32_t ticket = Tail.fetch_add(1, std::memory_order_seq_cst);
		std::atomic<uint32_t>& slot = Slot(ticket);
		const auto isHead = [&] { return Head.load(std::memory_order_seq_cst) == ticket; };
		spin_timer spinTimer;
		while (!isHead()) {
			if (ticket - Head.load(std::memory_order_relaxed) != 1 || !spinTimer.Spin()) SleepOn(slot, isHead);
		}

		// As the head, compete for the lock; ask for it once FairnessTimeout has passed.
		const auto deadline = std::chrono::steady_clock::now() + FairnessTimeout;
		spinTimer.Restart();
		for (uint32_t spin = 0;; ++spin) {
			uint32_t state = State.load(std::memory_order_acquire);
			if ((state & HandedOff) != 0) {
				State.store(Locked, std::memory_order_relaxed);
				break;
			}
			if (state == 0) {
				if (State.compare_exchange_strong(state, Locked, std::memory_order_acquire)) break;
				continue;
			}
			if ((state & HandOffRequested) == 0 && spin % 64 == 0 && std::chrono::steady_clock::now() >= deadline) {
				State.compare_exchange_strong(state, state | HandOffRequested, std::memory_order_relaxed);
				continue;
			}
			if (spinTimer.Spin()) continue;
			if ((state & WakeHead) == 0 && !State.compare_exchange_strong(state, state | WakeHead, std::memory_order_seq_cst)) continue;
			// Sleep while WakeHead is set: the Unlock that clears it wakes this slot. Checking for a free lock instead
			// would lose the wake when a newcomer takes the lock between that Unlock and this check.
			SleepOn(slot, [&] { return (State.load(std::memory_order_seq_cst) & WakeHead) == 0; });
			spinTimer.Restart();
		}

		// The next ticket becomes the head. If it sleeps, Unlock wakes it, so the wake does not lengthen the lock.
		Head.store(ticket + 1, std::memory_order_seq_cst);
		if (Tail.load(std::memory_order_seq_cst) != ticket + 1 && IsSleeping(Slot(ticket + 1)))
			State.fetch_or(WakeHead, std::memory_order_relaxed);
	}

	NV_MUTEX_NOINLINE void UnlockSlow(uint32_t state) {
		NV_MUTEX_ASSERT((state & Locked) != 0 && "nv::mutex::Unlock: the mutex is not locked");
		// Read while the lock is still held: the head cannot change until it gets the lock.
		const uint32_t head = Head.load(std::memory_order_relaxed);
		for (;;) {
			const uint32_t next = (state & HandOffRequested) != 0 ? (Locked | HandedOff) : 0;
			if (State.compare_exchange_weak(state, next, std::memory_order_seq_cst)) break;
		}
		if ((state & WakeHead) != 0) Wake(Slot(head));
	}

	std::atomic<uint32_t> State{ 0 };
	std::atomic<uint32_t> Tail{ 0 };  // next ticket to give
	std::atomic<uint32_t> Head{ 0 };  // ticket allowed to compete for the lock
};

} // namespace nv
