#include "network_worker.h"

#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <system_error>
#include <thread>
#include <vector>

#include "Tools/type_mutex.h"

namespace net {
namespace detail {

// work_item::m_State values.
static constexpr uint8_t ItemIdle     = 0;
static constexpr uint8_t ItemQueued   = 1;
static constexpr uint8_t ItemRunning  = 2;
static constexpr uint8_t ItemRunAgain = 3;  // scheduled while running: queued again when Run returns

// Items an owned thread runs per RunWork call; it only bounds how often the thread checks for Stop.
static constexpr uint32_t OwnedThreadBatch = 64;

struct work_scheduler_state {
	explicit work_scheduler_state(const worker_config& config) noexcept : Config(config) {}

	const worker_config Config;
	bool IsValid = false;

	nv::mutex QueueLock;
	std::deque<std::shared_ptr<work_item>> Ready;
	std::atomic<uint32_t> ReadySize{ 0 };

	// Threads with nothing to run sleep on WorkAvailable; Stop sleeps on Idle until no thread runs work. Every change
	// Stop waits for is made under SleepLock, so the last thread to leave cannot touch the state after Stop returns.
	std::mutex SleepLock;
	std::condition_variable WorkAvailable;
	std::condition_variable Idle;
	std::atomic<uint32_t> Sleepers{ 0 };
	std::atomic<bool> IsStopping{ false };
	uint32_t Active = 0;                 // threads in RunWork, under SleepLock
	std::atomic<uint32_t> Posted{ 0 };   // executor tasks posted and not finished; decreased under SleepLock

	std::vector<std::thread> Threads;

	void Schedule(const std::shared_ptr<work_item>& item) {
		if (IsStopping.load(std::memory_order_relaxed)) return;
		uint8_t state = item->m_State.load(std::memory_order_seq_cst);
		for (;;) {
			if (state == ItemQueued || state == ItemRunAgain) return;
			const uint8_t next = state == ItemIdle ? ItemQueued : ItemRunAgain;
			if (item->m_State.compare_exchange_weak(state, next, std::memory_order_seq_cst)) {
				if (next == ItemQueued) Push(item);
				return;
			}
		}
	}

	void Push(std::shared_ptr<work_item> item) {
		{
			std::scoped_lock lock(QueueLock);
			Ready.push_back(std::move(item));
			ReadySize.store(static_cast<uint32_t>(Ready.size()), std::memory_order_seq_cst);
		}
		// A thread about to sleep counts itself in Sleepers before checking ReadySize, under SleepLock: it either sees
		// the item or gets this notification.
		if (Sleepers.load(std::memory_order_seq_cst) > 0) {
			std::lock_guard lock(SleepLock);
			WorkAvailable.notify_one();
		}
		if (Config.Executor != nullptr) TryPost();
	}

	std::shared_ptr<work_item> Pop() {
		if (ReadySize.load(std::memory_order_relaxed) == 0) return nullptr;
		std::scoped_lock lock(QueueLock);
		if (Ready.empty()) return nullptr;
		std::shared_ptr<work_item> item = std::move(Ready.front());
		Ready.pop_front();
		ReadySize.store(static_cast<uint32_t>(Ready.size()), std::memory_order_relaxed);
		return item;
	}

	uint32_t RunWork(uint32_t maxItems, uint32_t maxWaitMs) {
		{
			std::lock_guard lock(SleepLock);
			if (IsStopping.load(std::memory_order_relaxed)) return 0;
			++Active;
		}
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(maxWaitMs);
		uint32_t ran = 0;
		while (ran < maxItems && !IsStopping.load(std::memory_order_relaxed)) {
			std::shared_ptr<work_item> item = Pop();
			if (!item) {
				// Only the first item is waited for.
				if (ran > 0 || maxWaitMs == 0 || !WaitForWork(maxWaitMs == work_scheduler::WaitForever, deadline)) break;
				continue;
			}
			item->m_State.store(ItemRunning, std::memory_order_seq_cst);
			const bool hasMore = item->Run();
			++ran;
			uint8_t expected = ItemRunning;
			if (hasMore || !item->m_State.compare_exchange_strong(expected, ItemIdle, std::memory_order_seq_cst)) {
				item->m_State.store(ItemQueued, std::memory_order_seq_cst);
				Push(std::move(item));
			}
		}
		std::lock_guard lock(SleepLock);
		if (--Active == 0 && IsStopping.load(std::memory_order_relaxed)) Idle.notify_all();
		return ran;
	}

	// False when the deadline passed or Stop was called.
	bool WaitForWork(bool isForever, std::chrono::steady_clock::time_point deadline) {
		std::unique_lock lock(SleepLock);
		Sleepers.fetch_add(1, std::memory_order_seq_cst);
		const auto isAwake = [&] {
			return ReadySize.load(std::memory_order_seq_cst) > 0 || IsStopping.load(std::memory_order_relaxed);
		};
		bool isReady = true;
		if (isForever) WorkAvailable.wait(lock, isAwake);
		else isReady = WorkAvailable.wait_until(lock, deadline, isAwake);
		Sleepers.fetch_sub(1, std::memory_order_relaxed);
		return isReady && !IsStopping.load(std::memory_order_relaxed);
	}

	// Executor: posts a task when fewer than ExecutorConcurrency are posted and fewer than the items waiting.
	void TryPost() {
		uint32_t posted = Posted.load(std::memory_order_relaxed);
		do {
			if (posted >= Config.ExecutorConcurrency || posted >= ReadySize.load(std::memory_order_relaxed)) return;
		} while (!Posted.compare_exchange_weak(posted, posted + 1, std::memory_order_seq_cst));
		// Stop sets IsStopping before reading Posted: either it waits for this task, or this sees it stopping.
		if (IsStopping.load(std::memory_order_seq_cst)) {
			ReleasePost();
			return;
		}
		PostTask();
	}

	void PostTask() {
		try {
			Config.Executor->Post(&ExecutorTask, this);
		} catch (...) {
			ReleasePost();
		}
	}

	void ReleasePost() {
		std::lock_guard lock(SleepLock);
		Posted.fetch_sub(1, std::memory_order_seq_cst);
		if (IsStopping.load(std::memory_order_relaxed)) Idle.notify_all();
	}

	static void ExecutorTask(void* context) {
		work_scheduler_state& state = *static_cast<work_scheduler_state*>(context);
		state.RunWork(state.Config.ExecutorBatch, 0);
		state.FinishTask();
	}

	// Gives the task's place back, then posts again if items wait: a Push that saw every place taken did not post, and
	// sees the place given back only after this reads ReadySize, so this must read it after.
	void FinishTask() {
		bool isReposting = false;
		{
			std::lock_guard lock(SleepLock);
			uint32_t posted = Posted.fetch_sub(1, std::memory_order_seq_cst) - 1;
			if (!IsStopping.load(std::memory_order_relaxed) && ReadySize.load(std::memory_order_seq_cst) > 0) {
				while (posted < Config.ExecutorConcurrency) {
					if (Posted.compare_exchange_weak(posted, posted + 1, std::memory_order_seq_cst)) {
						isReposting = true;
						break;
					}
				}
			}
			if (IsStopping.load(std::memory_order_relaxed)) Idle.notify_all();
		}
		// The place taken keeps Stop waiting, so the state is still alive here.
		if (isReposting) PostTask();
	}

	void ThreadMain() {
		while (!IsStopping.load(std::memory_order_relaxed)) RunWork(OwnedThreadBatch, work_scheduler::WaitForever);
	}

	void Stop() {
		{
			std::unique_lock lock(SleepLock);
			IsStopping.store(true, std::memory_order_seq_cst);
			WorkAvailable.notify_all();
			Idle.wait(lock, [&] { return Active == 0 && Posted.load(std::memory_order_seq_cst) == 0; });
		}
		for (std::thread& thread : Threads) thread.join();
		Threads.clear();
		std::deque<std::shared_ptr<work_item>> released;
		{
			std::scoped_lock lock(QueueLock);
			released.swap(Ready);
			ReadySize.store(0, std::memory_order_relaxed);
		}
		for (const std::shared_ptr<work_item>& item : released) item->m_State.store(ItemIdle, std::memory_order_relaxed);
	}
};

} // namespace detail

work_scheduler::work_scheduler(const worker_config& config)
	: m_State(std::make_unique<detail::work_scheduler_state>(config)) {
	detail::work_scheduler_state& state = *m_State;
	if (!config.IsValid()) {
		state.IsStopping.store(true, std::memory_order_relaxed);
		return;
	}
	try {
		state.Threads.reserve(config.Threads);
		for (uint32_t index = 0; index < config.Threads; ++index) state.Threads.emplace_back([&state] { state.ThreadMain(); });
	} catch (const std::system_error&) {
		state.Stop();
		return;
	}
	state.IsValid = true;
}

work_scheduler::~work_scheduler() { m_State->Stop(); }

bool work_scheduler::IsValid() const noexcept { return m_State->IsValid; }

void work_scheduler::Schedule(const std::shared_ptr<work_item>& item) { m_State->Schedule(item); }

uint32_t work_scheduler::RunWork(uint32_t maxItems, uint32_t maxWaitMs) { return m_State->RunWork(maxItems, maxWaitMs); }

void work_scheduler::Stop() { m_State->Stop(); }

uint32_t work_scheduler::ReadyCount() const noexcept { return m_State->ReadySize.load(std::memory_order_relaxed); }

} // namespace net
