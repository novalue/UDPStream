// Tests of net::work_scheduler: one thread per item, no lost work, the three thread sources, Stop.
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "network_worker.h"

using namespace net;
using steady = std::chrono::steady_clock;

static int g_Failures = 0;
#define CHECK(Expression) do { if (!(Expression)) { ++g_Failures; std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #Expression); } } while (0)

// Items running now, across all items, and the most seen at once.
static std::atomic<uint32_t> g_RunningNow{ 0 };
static std::atomic<uint32_t> g_MostRunning{ 0 };

// Counts units given to it; Run takes up to UnitsPerRun of them. Flags a second thread running it at once.
struct counter_item : work_item {
	explicit counter_item(uint32_t unitsPerRun = UINT32_MAX) : UnitsPerRun(unitsPerRun) {}

	bool Run() override {
		if (IsRunning.exchange(true)) Overlaps.fetch_add(1);
		const uint32_t runningNow = g_RunningNow.fetch_add(1) + 1;
		uint32_t most = g_MostRunning.load();
		while (runningNow > most && !g_MostRunning.compare_exchange_weak(most, runningNow)) {}
		Runs.fetch_add(1, std::memory_order_relaxed);
		uint64_t pending = Pending.load();
		uint64_t taken;
		do {
			taken = pending < UnitsPerRun ? pending : UnitsPerRun;
		} while (!Pending.compare_exchange_weak(pending, pending - taken));
		if (SleepUs > 0) std::this_thread::sleep_for(std::chrono::microseconds(SleepUs));
		Done.fetch_add(taken);
		g_RunningNow.fetch_sub(1);
		IsRunning.store(false);
		return pending > taken;
	}

	void Give(uint64_t units) { Pending.fetch_add(units); }

	const uint64_t UnitsPerRun;
	uint32_t SleepUs = 0;
	std::atomic<uint64_t> Pending{ 0 };
	std::atomic<uint64_t> Done{ 0 };
	std::atomic<uint32_t> Runs{ 0 };
	std::atomic<bool> IsRunning{ false };
	std::atomic<uint32_t> Overlaps{ 0 };
};

// A plain thread pool, counting how many tasks run at once.
class test_pool : public work_executor {
public:
	explicit test_pool(uint32_t threads) {
		for (uint32_t index = 0; index < threads; ++index) m_Threads.emplace_back([this] { Main(); });
	}
	~test_pool() override {
		{
			std::lock_guard lock(m_Lock);
			m_IsStopping = true;
		}
		m_Changed.notify_all();
		for (std::thread& thread : m_Threads) thread.join();
	}
	void Post(void (*task)(void*), void* context) override {
		{
			std::lock_guard lock(m_Lock);
			m_Tasks.push_back({ task, context });
			++PostCount;
		}
		m_Changed.notify_one();
	}
	std::atomic<uint32_t> Running{ 0 };
	std::atomic<uint32_t> MaxRunning{ 0 };
	uint32_t PostCount = 0;

private:
	void Main() {
		for (;;) {
			std::pair<void (*)(void*), void*> task;
			{
				std::unique_lock lock(m_Lock);
				m_Changed.wait(lock, [&] { return m_IsStopping || !m_Tasks.empty(); });
				if (m_Tasks.empty()) return;  // runs every task, even when stopping
				task = m_Tasks.front();
				m_Tasks.pop_front();
			}
			const uint32_t running = Running.fetch_add(1) + 1;
			uint32_t max = MaxRunning.load();
			while (running > max && !MaxRunning.compare_exchange_weak(max, running)) {}
			task.first(task.second);
			Running.fetch_sub(1);
		}
	}
	std::mutex m_Lock;
	std::condition_variable m_Changed;
	std::deque<std::pair<void (*)(void*), void*>> m_Tasks;
	std::vector<std::thread> m_Threads;
	bool m_IsStopping = false;
};

template <class Predicate>
static bool WaitUntil(Predicate&& predicate, uint32_t timeoutMs = 10000) {
	const auto deadline = steady::now() + std::chrono::milliseconds(timeoutMs);
	while (!predicate()) {
		if (steady::now() > deadline) return false;
		std::this_thread::sleep_for(std::chrono::microseconds(200));
	}
	return true;
}

// 4 producers give units to 64 items and schedule them; every unit must be done, by one thread at a time per item.
static void StressItems(work_scheduler& scheduler, const char* name) {
	constexpr uint32_t ItemCount = 64;
	constexpr uint32_t Producers = 4;
	constexpr uint32_t GivesPerProducer = 50000;
	std::vector<std::shared_ptr<counter_item>> items;
	for (uint32_t index = 0; index < ItemCount; ++index) items.push_back(std::make_shared<counter_item>(index % 2 == 0 ? 7 : UINT32_MAX));
	g_MostRunning.store(0);
	const auto start = steady::now();
	std::vector<std::thread> producers;
	for (uint32_t producer = 0; producer < Producers; ++producer) {
		producers.emplace_back([&, producer] {
			for (uint32_t give = 0; give < GivesPerProducer; ++give) {
				const std::shared_ptr<counter_item>& item = items[(give * 7 + producer * 13) % ItemCount];
				item->Give(3);
				scheduler.Schedule(item);
			}
		});
	}
	for (std::thread& producer : producers) producer.join();
	const uint64_t expected = uint64_t(Producers) * GivesPerProducer * 3;
	const bool isDone = WaitUntil([&] {
		uint64_t done = 0;
		for (const auto& item : items) done += item->Done.load();
		return done == expected;
	});
	CHECK(isDone);
	uint32_t overlaps = 0, runs = 0;
	for (const auto& item : items) {
		overlaps += item->Overlaps.load();
		runs += item->Runs.load();
		CHECK(item->Pending.load() == 0);
	}
	CHECK(overlaps == 0);
	// Quiet now: nothing queued, and every item idle again (a new Schedule runs it).
	CHECK(WaitUntil([&] { return scheduler.ReadyCount() == 0; }));
	items[0]->Give(1);
	scheduler.Schedule(items[0]);
	CHECK(WaitUntil([&] { return items[0]->Pending.load() == 0; }));
	std::printf("  %s: %llu units in %u runs, %lld ms\n", name, static_cast<unsigned long long>(expected), runs,
		static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - start).count()));
}

static void TestOwnThreads() {
	std::printf("TestOwnThreads\n");
	work_scheduler scheduler({ .Threads = 4 });
	CHECK(scheduler.IsValid());
	StressItems(scheduler, "4 own threads");
}

static void TestExecutor() {
	std::printf("TestExecutor\n");
	test_pool pool(6);
	{
		work_scheduler scheduler({ .Executor = &pool, .ExecutorConcurrency = 3, .ExecutorBatch = 16 });
		CHECK(scheduler.IsValid());
		StressItems(scheduler, "executor, 3 of 6 threads");
		// Items run by at most ExecutorConcurrency tasks at once. The pool may briefly see one more task: a task gives
		// its place back just before returning.
		CHECK(g_MostRunning.load() <= 3);
		std::printf("  tasks posted: %u, items running at once: %u (pool tasks at once: %u)\n", pool.PostCount,
			g_MostRunning.load(), pool.MaxRunning.load());
	}
	CHECK(pool.Running.load() == 0);
}

static void TestApplicationThreads() {
	std::printf("TestApplicationThreads\n");
	work_scheduler scheduler;
	CHECK(scheduler.IsValid());
	std::atomic<bool> isRunning{ true };
	std::vector<std::thread> threads;
	for (int index = 0; index < 3; ++index)
		threads.emplace_back([&] { while (isRunning.load()) scheduler.RunWork(32, 5); });
	StressItems(scheduler, "3 application threads");
	isRunning.store(false);
	for (std::thread& thread : threads) thread.join();
}

static void TestMixed() {
	std::printf("TestMixed\n");
	work_scheduler scheduler({ .Threads = 2 });
	std::atomic<bool> isRunning{ true };
	std::thread lent([&] { while (isRunning.load()) scheduler.RunWork(8, 5); });
	StressItems(scheduler, "2 own threads + 1 lent");
	isRunning.store(false);
	lent.join();
}

// An item with much work does not keep the only thread: another item runs between its runs.
static void TestFairness() {
	std::printf("TestFairness\n");
	work_scheduler scheduler;
	auto busy = std::make_shared<counter_item>(10);
	auto other = std::make_shared<counter_item>();
	busy->Give(1000);
	scheduler.Schedule(busy);
	scheduler.RunWork(1, 0);
	CHECK(busy->Done.load() == 10);
	other->Give(1);
	scheduler.Schedule(other);
	scheduler.RunWork(2, 0);  // busy was queued first, then other
	CHECK(other->Done.load() == 1);
	CHECK(busy->Done.load() == 20);
	while (scheduler.RunWork(100, 0) > 0) {}
	CHECK(busy->Done.load() == 1000);
	CHECK(busy->Runs.load() == 100);
	CHECK(scheduler.ReadyCount() == 0);
}

// Scheduling an item while it runs runs it again; scheduling a queued item does not queue it twice.
static void TestRunAgain() {
	std::printf("TestRunAgain\n");
	work_scheduler scheduler;
	auto item = std::make_shared<counter_item>();
	item->Give(1);
	scheduler.Schedule(item);
	scheduler.Schedule(item);
	scheduler.Schedule(item);
	CHECK(scheduler.ReadyCount() == 1);
	struct rescheduler : work_item {
		bool Run() override {
			if (++Runs == 1) Scheduler->Schedule(Self.lock());
			return false;
		}
		work_scheduler* Scheduler = nullptr;
		std::weak_ptr<rescheduler> Self;
		int Runs = 0;
	};
	auto again = std::make_shared<rescheduler>();
	again->Scheduler = &scheduler;
	again->Self = again;
	scheduler.Schedule(again);
	CHECK(scheduler.RunWork(10, 0) == 3);  // item, again, again
	CHECK(again->Runs == 2);
	CHECK(item->Runs.load() == 1);
}

static void TestWaitTimeout() {
	std::printf("TestWaitTimeout\n");
	work_scheduler scheduler;
	auto start = steady::now();
	CHECK(scheduler.RunWork(1, 30) == 0);
	const auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(steady::now() - start).count();
	CHECK(waited >= 29 && waited < 1000);
	// Work arriving during the wait wakes it.
	auto item = std::make_shared<counter_item>();
	std::thread later([&] {
		std::this_thread::sleep_for(std::chrono::milliseconds(20));
		item->Give(1);
		scheduler.Schedule(item);
	});
	start = steady::now();
	CHECK(scheduler.RunWork(1, 5000) == 1);
	CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(2));
	later.join();
}

static void TestStop() {
	std::printf("TestStop\n");
	{
		// Stop waits for a running item, wakes waiting threads and releases queued items.
		work_scheduler scheduler({ .Threads = 1 });
		auto slow = std::make_shared<counter_item>();
		slow->SleepUs = 100000;
		slow->Give(1);
		scheduler.Schedule(slow);
		CHECK(WaitUntil([&] { return slow->IsRunning.load(); }));
		auto queued = std::make_shared<counter_item>();
		queued->Give(1);
		scheduler.Schedule(queued);
		std::atomic<bool> isWaiterBack{ false };
		std::thread waiter([&] {
			scheduler.RunWork(1, work_scheduler::WaitForever);
			isWaiterBack.store(true);
		});
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
		scheduler.Stop();
		CHECK(slow->Done.load() == 1);
		CHECK(!slow->IsRunning.load());
		waiter.join();
		CHECK(isWaiterBack.load());
		// The waiter may have taken the queued item before Stop; otherwise Stop released it.
		CHECK(queued.use_count() == 1);
		CHECK(scheduler.ReadyCount() == 0);
		CHECK(scheduler.RunWork(10, 1000) == 0);
		queued->Give(1);
		scheduler.Schedule(queued);
		CHECK(scheduler.ReadyCount() == 0);
	}
	{
		// With an executor: Stop waits for posted tasks, then the pool can be destroyed.
		test_pool pool(2);
		auto items = std::vector<std::shared_ptr<counter_item>>();
		{
			work_scheduler scheduler({ .Executor = &pool, .ExecutorConcurrency = 2, .ExecutorBatch = 1 });
			for (int index = 0; index < 50; ++index) {
				items.push_back(std::make_shared<counter_item>());
				items.back()->SleepUs = 1000;
				items.back()->Give(1);
				scheduler.Schedule(items.back());
			}
		}
		CHECK(pool.Running.load() == 0);
		for (const auto& item : items) CHECK(!item->IsRunning.load() && item.use_count() == 1);
	}
}

static void TestConfig() {
	std::printf("TestConfig\n");
	test_pool pool(1);
	static_assert(worker_config{}.IsValid());
	static_assert(!worker_config{ .Threads = 2, .Executor = nullptr, .ExecutorConcurrency = 0 }.IsValid());
	work_scheduler both({ .Threads = 2, .Executor = &pool });
	CHECK(!both.IsValid());
	auto item = std::make_shared<counter_item>();
	item->Give(1);
	both.Schedule(item);
	CHECK(both.RunWork(1, 0) == 0);
	CHECK(item->Runs.load() == 0);
}

int main() {
	TestOwnThreads();
	TestExecutor();
	TestApplicationThreads();
	TestMixed();
	TestFairness();
	TestRunAgain();
	TestWaitTimeout();
	TestStop();
	TestConfig();
	if (g_Failures == 0) std::printf("ALL PASSED\n");
	else std::printf("%d FAILURES\n", g_Failures);
	return g_Failures == 0 ? 0 : 1;
}
