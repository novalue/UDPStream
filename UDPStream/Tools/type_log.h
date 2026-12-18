#pragma once

// nv::logger: what a component writes its messages to. nv::log_sink: where those messages go.
//
// A component owns a logger named after itself and receives a sink from whoever creates it, so it never knows whether
// its messages end up in a file, a window or nowhere. The logger also counts warnings and issues and keeps the last
// issue, so the component and its users can find out why something failed without reading the log.
//
//   nv::file_log_sink   file("UDPStream.log");
//   nv::memory_log_sink recent(256);                          // the last 256 entries, e.g. for a window
//   nv::fanout_log_sink everywhere = { &file, &recent };
//   Network network;
//   network.SetLogSink(&everywhere);
//
//   // inside Network, which holds nv::logger m_Log{ "Network" }:
//   m_Log.Info<"Listening on port %^">(port);                 // format checked at compile time, as nv::string::Format
//   m_Log.Issue<"bind failed with error %^">(WSAGetLastError());
//
//   if (network.Log().IssueCount() != 0) ShowError(network.Log().LastIssue());
//
// Entries below the logger's minimum level are dropped before they are formatted; warnings and issues are still
// counted. A logger without a sink formats nothing but issues: it only counts and keeps the last issue. Loggers and the
// sinks below can be used from several threads at once. Other destinations derive from nv::log_sink, or wrap a function
// in nv::function_log_sink. Sinks must outlive the loggers that write to them.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <functional>
#include <initializer_list>
#include <mutex>
#include <string_view>
#include <type_traits>
#include <utility>

#ifdef _MSC_VER
#include <share.h>
#endif

#include "type_list.h"
#include "type_string.h"

#ifdef Assert
#define NV_LOG_ASSERT(Expression) do { Assert(Expression); } while (0)
#else
#include <cassert>
#define NV_LOG_ASSERT(Expression) assert(Expression)
#endif

namespace nv {

enum class LogLevel : uint8_t { Debug, Info, Warning, Issue };

constexpr std::string_view LogLevelName(LogLevel level) noexcept {
	switch (level) {
	default:                return "Unknown";
	case LogLevel::Debug:   return "Debug";
	case LogLevel::Info:    return "Info";
	case LogLevel::Warning: return "Warning";
	case LogLevel::Issue:   return "Issue";
	}
}

using log_clock = std::chrono::system_clock;

// What a sink receives. The texts only live during log_sink::Write: a sink that keeps an entry copies them.
struct log_entry {
	LogLevel              Level;
	log_clock::time_point Time;
	std::string_view      Source;
	std::string_view      Text;
};

class log_sink {
public:
	virtual ~log_sink() = default;

	// Called by every thread that logs, possibly at the same time.
	virtual void Write(const log_entry& entry) = 0;
};

// Appends the entry as one line in local time: "2026-12-18 00:59:32.118 Warning Network: text\n".
inline void AppendLogLine(string& destination, const log_entry& entry) {
	const std::time_t seconds = log_clock::to_time_t(entry.Time);
	const int64_t milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(entry.Time.time_since_epoch()).count() % 1000;
	// Converting to local time is slow, and consecutive entries are usually in the same second.
	thread_local std::time_t cachedSeconds = -1;
	thread_local std::tm     localTime{};
	if (seconds != cachedSeconds) {
#ifdef _WIN32
		localtime_s(&localTime, &seconds);
#else
		localtime_r(&seconds, &localTime);
#endif
		cachedSeconds = seconds;
	}
	destination.AppendFormat<"%^-%>_02^-%>_02^ %>_02^:%>_02^:%>_02^.%>_03^ %7^ %^: %^\n">(
		localTime.tm_year + 1900, localTime.tm_mon + 1, localTime.tm_mday, localTime.tm_hour, localTime.tm_min, localTime.tm_sec,
		milliseconds, LogLevelName(entry.Level), entry.Source, entry.Text);
}

// ---------------------------------------------------------------------- logger
class logger {
public:
	explicit logger(std::string_view source, log_sink* sink = nullptr, LogLevel minimumLevel = LogLevel::Info)
		: SourceName(source), Sink(sink), MinimumLevel(minimumLevel) {}

	logger(const logger&) = delete;
	logger& operator=(const logger&) = delete;

	// ------------------------------------------------------------------ configuration
	void SetSink(log_sink* sink) noexcept { Sink.store(sink, std::memory_order_release); }
	void SetMinimumLevel(LogLevel level) noexcept { MinimumLevel.store(level, std::memory_order_relaxed); }
	LogLevel GetMinimumLevel() const noexcept { return MinimumLevel.load(std::memory_order_relaxed); }
	std::string_view Source() const noexcept { return SourceName; }

	// True when entries of 'level' are formatted: lets a caller skip preparing values that would not be logged.
	// Without a sink only issues are formatted, to keep LastIssue(); the counts are kept for every level.
	bool IsEnabled(LogLevel level) const noexcept {
		return level >= GetMinimumLevel() && (level == LogLevel::Issue || Sink.load(std::memory_order_relaxed) != nullptr);
	}

	// ------------------------------------------------------------------ writing
	// The format between <> is checked at compile time, as with nv::string::Format.
	template <FormatLiteral FormatText, class... Arguments>
	void Debug(const Arguments&... arguments) { Write<FormatText>(LogLevel::Debug, arguments...); }

	template <FormatLiteral FormatText, class... Arguments>
	void Info(const Arguments&... arguments) { Write<FormatText>(LogLevel::Info, arguments...); }

	template <FormatLiteral FormatText, class... Arguments>
	void Warning(const Arguments&... arguments) { Write<FormatText>(LogLevel::Warning, arguments...); }

	template <FormatLiteral FormatText, class... Arguments>
	void Issue(const Arguments&... arguments) { Write<FormatText>(LogLevel::Issue, arguments...); }

	template <FormatLiteral FormatText, class... Arguments>
	void Write(LogLevel level, const Arguments&... arguments) {
		CountEntry(level);
		if (!IsEnabled(level)) return;
		WriteFormatted(level, [&](string& text) { text.AppendFormat<FormatText>(arguments...); });
	}

	// For formats only known at run time; a literal format must go between <>.
	template <class... Arguments>
	void Write(LogLevel level, std::string_view formatText, const Arguments&... arguments) {
		CountEntry(level);
		if (!IsEnabled(level)) return;
		WriteFormatted(level, [&](string& text) { text.AppendFormat(formatText, arguments...); });
	}

	template <class CharacterArray, class... Arguments> requires std::is_array_v<std::remove_reference_t<CharacterArray>>
	void Write(LogLevel level, CharacterArray&& formatArray, const Arguments&... arguments) {
		static_assert(!std::is_const_v<std::remove_reference_t<CharacterArray>>, "nv::logger::Write: put a literal format between <>: Write<\"...\">(level, arguments...)");
		Write(level, std::string_view(formatArray), arguments...);
	}

	// Writes 'text' as it is: '%' and '\' have no meaning. For messages that come from elsewhere.
	void WriteText(LogLevel level, std::string_view text) {
		CountEntry(level);
		if (!IsEnabled(level)) return;
		Publish(level, text);
	}

	// ------------------------------------------------------------------ status
	uint64_t WarningCount() const noexcept { return Warnings.load(std::memory_order_relaxed); }
	uint64_t IssueCount() const noexcept { return Issues.load(std::memory_order_relaxed); }

	// The text of the last issue; empty when there was none.
	string LastIssue() const {
		std::lock_guard lock(LastIssueMutex);
		return LastIssueText;
	}

	// Forgets the counts and the last issue, e.g. once the component has recovered.
	void ResetStatus() {
		std::lock_guard lock(LastIssueMutex);
		Warnings.store(0, std::memory_order_relaxed);
		Issues.store(0, std::memory_order_relaxed);
		LastIssueText.Clear();
	}

private:
	struct thread_buffer {
		string Text;
		bool   IsInUse = false;
	};

	// One buffer per thread, kept between entries, so logging stops allocating once it is large enough.
	static thread_buffer& ThreadBuffer() noexcept {
		thread_local thread_buffer buffer;
		return buffer;
	}

	void CountEntry(LogLevel level) noexcept {
		if (level == LogLevel::Warning) Warnings.fetch_add(1, std::memory_order_relaxed);
		else if (level == LogLevel::Issue) Issues.fetch_add(1, std::memory_order_relaxed);
	}

	template <class AppendText>
	void WriteFormatted(LogLevel level, AppendText&& appendText) {
		thread_buffer& buffer = ThreadBuffer();
		// A sink that logs while it writes must not overwrite the text it is writing.
		if (buffer.IsInUse) {
			string nestedText;
			appendText(nestedText);
			Publish(level, nestedText);
			return;
		}
		struct buffer_release {
			thread_buffer& Buffer;
			~buffer_release() { Buffer.IsInUse = false; }
		} release{ buffer };
		buffer.IsInUse = true;
		buffer.Text.Clear();
		appendText(buffer.Text);
		Publish(level, buffer.Text);
	}

	void Publish(LogLevel level, std::string_view text) {
		if (level == LogLevel::Issue) {
			std::lock_guard lock(LastIssueMutex);
			LastIssueText = text;
		}
		if (log_sink* const sink = Sink.load(std::memory_order_acquire)) sink->Write({ level, log_clock::now(), SourceName, text });
	}

	const string           SourceName;
	std::atomic<log_sink*> Sink;
	std::atomic<LogLevel>  MinimumLevel;
	std::atomic<uint64_t>  Warnings{ 0 };
	std::atomic<uint64_t>  Issues{ 0 };
	mutable std::mutex     LastIssueMutex;
	string                 LastIssueText;
};

// ---------------------------------------------------------------------- sinks
// Appends lines to a file (see AppendLogLine). Other programs can read the file while it is open. Entries at or above
// 'flushLevel' reach the disk at once, so a crash does not lose them; the others are buffered.
class file_log_sink final : public log_sink {
public:
	explicit file_log_sink(const char* path, LogLevel flushLevel = LogLevel::Warning) : FlushLevel(flushLevel) {
#ifdef _MSC_VER
		File = _fsopen(path, "ab", _SH_DENYNO);
#else
		File = std::fopen(path, "ab");
#endif
	}

	~file_log_sink() override {
		if (File != nullptr) std::fclose(File);
	}

	file_log_sink(const file_log_sink&) = delete;
	file_log_sink& operator=(const file_log_sink&) = delete;

	bool IsOpen() const noexcept { return File != nullptr; }

	void Write(const log_entry& entry) override {
		if (File == nullptr) return;
		std::lock_guard lock(Mutex);
		Line.Clear();
		AppendLogLine(Line, entry);
		std::fwrite(Line.Data(), 1, Line.Size(), File);
		if (entry.Level >= FlushLevel) std::fflush(File);
	}

	// Writes the buffered lines to the disk.
	void Flush() {
		if (File == nullptr) return;
		std::lock_guard lock(Mutex);
		std::fflush(File);
	}

private:
	std::FILE*     File = nullptr;
	const LogLevel FlushLevel;
	std::mutex     Mutex;
	string         Line;
};

// Keeps the last 'capacity' entries in memory, replacing the oldest first: for showing recent messages in a window or
// attaching them to a report.
class memory_log_sink final : public log_sink {
public:
	struct stored_entry {
		LogLevel              Level;
		log_clock::time_point Time;
		string                Source;
		string                Text;
	};

	explicit memory_log_sink(uint64_t capacity) : Capacity(capacity) {
		NV_LOG_ASSERT(capacity != 0);
		Entries.Reserve(capacity);
	}

	void Write(const log_entry& entry) override {
		std::lock_guard lock(Mutex);
		if (Entries.Size() < Capacity) {
			Entries.Add(stored_entry{ entry.Level, entry.Time, string(entry.Source), string(entry.Text) });
			return;
		}
		// Reusing the oldest slot keeps the memory of its strings.
		stored_entry& oldest = Entries[OldestIndex];
		oldest.Level = entry.Level;
		oldest.Time = entry.Time;
		oldest.Source = entry.Source;
		oldest.Text = entry.Text;
		OldestIndex = OldestIndex + 1 == Capacity ? 0 : OldestIndex + 1;
	}

	// Calls 'visitor(const stored_entry&)' for every kept entry, oldest first. Writers wait until it returns, so the
	// visitor must not log to this sink.
	template <class Visitor>
	void ForEach(Visitor&& visitor) const {
		std::lock_guard lock(Mutex);
		const uint64_t count = Entries.Size();
		for (uint64_t offset = 0; offset < count; ++offset) {
			const uint64_t index = OldestIndex + offset < count ? OldestIndex + offset : OldestIndex + offset - count;
			visitor(Entries[index]);
		}
	}

	uint64_t Size() const {
		std::lock_guard lock(Mutex);
		return Entries.Size();
	}

	void Clear() {
		std::lock_guard lock(Mutex);
		Entries.Clear();
		OldestIndex = 0;
	}

private:
	const uint64_t      Capacity;
	mutable std::mutex  Mutex;
	list<stored_entry>  Entries;
	uint64_t            OldestIndex = 0;
};

// Sends every entry to several sinks, in the order given. The sinks are fixed at construction; null ones are skipped,
// so an optional sink can be passed as nullptr.
class fanout_log_sink final : public log_sink {
public:
	fanout_log_sink(std::initializer_list<log_sink*> sinks) {
		for (log_sink* sink : sinks) {
			if (sink != nullptr) Sinks.Add(sink);
		}
	}

	void Write(const log_entry& entry) override {
		for (log_sink* sink : Sinks) sink->Write(entry);
	}

private:
	list<log_sink*> Sinks;
};

// Calls a function for every entry, e.g. to forward it to OutputDebugString or a console. The function is called from
// every thread that logs.
class function_log_sink final : public log_sink {
public:
	explicit function_log_sink(std::function<void(const log_entry&)> function) : Function(std::move(function)) {}

	void Write(const log_entry& entry) override {
		if (Function) Function(entry);
	}

private:
	std::function<void(const log_entry&)> Function;
};

} // namespace nv
