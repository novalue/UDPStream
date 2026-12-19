#pragma once

// net::work_scheduler: runs work items (a session with messages waiting, a handshake to compute) on the threads the
// application chooses, with one rule: an item is run by one thread at a time, so a session handles its messages in
// order without locking against itself.
//
// Every thread runs work the same way, through RunWork; where the threads come from is the only choice:
//   - Threads > 0: the scheduler creates that many threads, which call RunWork until Stop;
//   - Executor: the scheduler posts tasks to the application's thread pool; a task runs up to ExecutorBatch items, then
//     gives its thread back, and at most ExecutorConcurrency tasks are posted at once;
//   - neither: the application calls RunWork from its own threads.
// The application may call RunWork from its own threads in the first two cases as well, to lend a thread.
//
//   struct my_session : net::work_item {
//       bool Run() override { /* handle up to 64 messages */ return hasMore; }
//   };
//   net::work_scheduler scheduler({ .Threads = 4 });
//   scheduler.Schedule(session);   // any thread, after giving the session a message

#include <atomic>
#include <cstdint>
#include <memory>

namespace net {

namespace detail {
struct work_scheduler_state;
}

class work_item {
public:
	work_item() noexcept = default;
	virtual ~work_item() = default;

	work_item(const work_item&) = delete;
	work_item& operator=(const work_item&) = delete;

protected:
	// Called by one thread at a time; must not throw. Returns true when work remains: the item runs again after the
	// items queued before it, so a busy session does not keep a thread while others wait.
	virtual bool Run() = 0;

private:
	friend struct detail::work_scheduler_state;
	std::atomic<uint8_t> m_State{ 0 };
};

class work_executor {
public:
	virtual ~work_executor() = default;
	// Runs task(context) once, soon, on any thread. Every task posted must run, even while the pool shuts down: the
	// scheduler waits for its tasks when it stops.
	virtual void Post(void (*task)(void* context), void* context) = 0;
};

struct worker_config {
	// Threads the scheduler creates and owns; 0 for none.
	uint32_t Threads = 0;
	// The application's thread pool, used when Threads is 0.
	work_executor* Executor = nullptr;
	// Tasks posted to the executor at once, at most: how many of its threads the work may occupy.
	uint32_t ExecutorConcurrency = 4;
	// Items a posted task runs before giving its thread back (posting a new task if work remains).
	uint32_t ExecutorBatch = 64;

	constexpr bool IsValid() const noexcept {
		return !(Threads > 0 && Executor != nullptr) && ExecutorConcurrency > 0 && ExecutorBatch > 0;
	}
};

class work_scheduler {
public:
	static constexpr uint32_t WaitForever = UINT32_MAX;

	explicit work_scheduler(const worker_config& config = {});
	~work_scheduler();

	work_scheduler(const work_scheduler&) = delete;
	work_scheduler& operator=(const work_scheduler&) = delete;

	// False when the configuration is invalid or the threads could not be created.
	bool IsValid() const noexcept;

	// Queues the item unless it is queued already; if it is running, it runs again afterwards. Any thread. An item
	// belongs to one scheduler. Does nothing after Stop.
	void Schedule(const std::shared_ptr<work_item>& item);

	// Runs ready items, up to maxItems, waiting up to maxWaitMs for the first one. Returns how many ran. Any thread,
	// several at once; returns 0 at once after Stop.
	uint32_t RunWork(uint32_t maxItems, uint32_t maxWaitMs);

	// No work runs after Stop returns: it wakes the threads waiting in RunWork, waits until every thread is out of
	// RunWork (its own threads, the executor's tasks and the application's threads), joins its threads and releases the
	// items still queued. Must not be called from a work item. The destructor calls it.
	void Stop();

	// Items queued and not running.
	uint32_t ReadyCount() const noexcept;

private:
	std::unique_ptr<detail::work_scheduler_state> m_State;
};

} // namespace net
