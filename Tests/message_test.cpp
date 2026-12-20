#include "network_message.h"

#include <cstdio>
#include <thread>
#include <vector>

static int g_Failures = 0;
#define CHECK(Expression) do { if (!(Expression)) { std::printf("FAILED line %d: %s\n", __LINE__, #Expression); ++g_Failures; } } while (0)

using namespace net;

static std::vector<uint8_t> Unsealed(packet_header header, data_type type, std::span<const uint8_t> payload) {
	std::vector<uint8_t> datagram(MaxDatagramSize);
	datagram.resize(WriteUnsealed(datagram, header, type, payload));
	return datagram;
}

static std::vector<uint8_t> FrameBytes(const frame& value) {
	std::vector<uint8_t> bytes(FrameSize(value.Type, value.FragmentCount > 1, value.Data.size()));
	CHECK(WriteFrame(bytes, value) == bytes.size());
	return bytes;
}

static bool IsFrameValid(const std::vector<uint8_t>& bytes) {
	uint32_t offset = 0;
	frame value;
	return ReadFrame(bytes, offset, value);
}

static void HeaderTest() {
	packet_header header;
	header.ClientId = 0x01020304;
	header.PacketNumber = 99;
	heartbeat_payload heartbeat;
	heartbeat.NextSignature = 0xAABBCCDD;
	heartbeat.EchoTimestamp = 123456789012345ull;
	heartbeat.EchoHoldUs = 42;
	heartbeat.BestTimestamp = 223456789012345ull;
	heartbeat.BestArrivalUs = 323456789012345ull;

	const auto datagram = Unsealed(header, data_type::CONTROL, BytesOf(heartbeat));
	CHECK(datagram.size() == HeaderSize + FrameHeaderSize + sizeof(heartbeat));
	CHECK(datagram[0] == 'N' && datagram[1] == 'V');
	packet_header read;
	CHECK(ReadHeader(datagram, read) == header_status::VALID);
	CHECK(read.PayloadSize == FrameHeaderSize + sizeof(heartbeat) && read.ClientId == 0x01020304 && read.PacketNumber == 0);
	heartbeat_payload heartbeatRead;
	CHECK(ReadPayload(UnsealedPayloadOf(datagram, data_type::CONTROL), heartbeatRead));
	CHECK(heartbeatRead.Type == control_type::HEARTBEAT && heartbeatRead.NextSignature == 0xAABBCCDD);
	CHECK(heartbeatRead.EchoTimestamp == 123456789012345ull && heartbeatRead.EchoHoldUs == 42);
	CHECK(heartbeatRead.BestTimestamp == 223456789012345ull && heartbeatRead.BestArrivalUs == 323456789012345ull);
	CHECK(!ReadPayload(UnsealedPayloadOf(datagram, data_type::CONTROL).first(10), heartbeatRead));
	CHECK(UnsealedPayloadOf(datagram, data_type::AUTH).empty());

	CHECK(ReadHeader(std::span<const uint8_t>(datagram.data(), HeaderSize - 1), read) == header_status::FOREIGN);
	auto foreign = datagram; foreign[0] = 'X';
	CHECK(ReadHeader(foreign, read) == header_status::FOREIGN);
	auto version = datagram; version[2] = ProtocolVersion + 1;
	CHECK(ReadHeader(version, read) == header_status::VERSION_MISMATCH);
	auto truncated = datagram; truncated.pop_back();
	CHECK(ReadHeader(truncated, read) == header_status::MALFORMED);
	packet_header reserved = header; reserved.Reserved = 1;
	CHECK(ReadHeader(Unsealed(reserved, data_type::CONTROL, BytesOf(heartbeat)), read) == header_status::MALFORMED);

	// One frame exactly: a second frame or a trailing byte is not an unsealed packet.
	auto trailing = datagram; trailing.push_back(0);
	CHECK(UnsealedPayloadOf(trailing, data_type::CONTROL).empty());
	frame control;
	control.Type = data_type::CONTROL;
	control.Data = BytesOf(heartbeat);
	auto twoFrames = datagram;
	const auto second = FrameBytes(control);
	twoFrames.insert(twoFrames.end(), second.begin(), second.end());
	CHECK(UnsealedPayloadOf(twoFrames, data_type::CONTROL).empty());

	// A HELLO fills a datagram exactly; one byte more does not fit. Sequenced types are never unsealed.
	hello_payload hello;
	std::vector<uint8_t> buffer(MaxDatagramSize + 8);
	CHECK(WriteUnsealed(buffer, header, data_type::AUTH, BytesOf(hello)) == MaxDatagramSize);
	const std::vector<uint8_t> tooLarge(sizeof(hello) + 1);
	CHECK(WriteUnsealed(buffer, header, data_type::AUTH, tooLarge) == 0);
	CHECK(WriteUnsealed(buffer, header, data_type::COMMAND, BytesOf(heartbeat)) == 0);
	CHECK(WriteUnsealed(std::span<uint8_t>(buffer.data(), HeaderSize + 2), header, data_type::CONTROL, BytesOf(heartbeat)) == 0);

	CHECK(HasFlag(packet_flags::ECHO_REQUEST | packet_flags::ECHO_REPLY, packet_flags::ECHO_REPLY));
	CHECK(!HasFlag(packet_flags::ECHO_REQUEST, packet_flags::ECHO_REPLY));
	CHECK(IsReliable(data_type::COMMAND) && !IsReliable(data_type::VIDEO));
	CHECK(IsSequenced(data_type::RAW) && !IsSequenced(data_type::CONTROL) && !IsSequenced(data_type::AUTH));
}

static void FrameTest() {
	const uint8_t command[] = { 1, 2, 3, 4, 5 };
	const std::vector<uint8_t> video(10, 0x77);
	const uint8_t control[] = { 9, 8 };
	frame written[3];
	written[0].Type = data_type::COMMAND; written[0].Sequence = 7; written[0].OrderGap = 200; written[0].Data = command;
	written[1].Type = data_type::VIDEO; written[1].Sequence = 9; written[1].FragmentIndex = 1; written[1].FragmentCount = 3; written[1].Data = video;
	written[2].Type = data_type::CONTROL; written[2].Data = control;

	std::vector<uint8_t> frames(MaxFramesSize);
	uint32_t size = 0;
	for (const frame& value : written) size += WriteFrame(std::span<uint8_t>(frames).subspan(size), value);
	const uint32_t commandSize = SequencedFrameHeaderSize + OrderGapSize + 5;
	CHECK(FrameSize(data_type::COMMAND, false, 5) == commandSize);
	CHECK(size == commandSize + FragmentFrameHeaderSize + 10 + FrameHeaderSize + 2);
	frames.resize(size);
	CHECK(frames[commandSize] == (static_cast<uint8_t>(data_type::VIDEO) | FragmentedFrameBit));

	uint32_t offset = 0;
	frame read;
	CHECK(ReadFrame(frames, offset, read) && offset == commandSize);
	CHECK(read.Type == data_type::COMMAND && read.Sequence == 7 && read.FragmentCount == 1 && read.Data.size() == 5 && read.Data[4] == 5);
	CHECK(read.OrderGap == 200);
	CHECK(ReadFrame(frames, offset, read));
	CHECK(read.Type == data_type::VIDEO && read.Sequence == 9 && read.FragmentIndex == 1 && read.FragmentCount == 3);
	CHECK(read.Data.size() == 10 && read.Data[9] == 0x77 && read.OrderGap == 1);
	CHECK(ReadFrame(frames, offset, read) && offset == size);
	CHECK(read.Type == data_type::CONTROL && read.Sequence == 0 && read.Data.size() == 2 && read.Data[0] == 9);
	CHECK(!ReadFrame(frames, offset, read));
	offset = size + 1;
	CHECK(!ReadFrame(frames, offset, read));

	// Empty data is a frame: a COMMAND of no bytes.
	frame empty;
	empty.Type = data_type::COMMAND;
	empty.Sequence = 3;
	const auto emptyBytes = FrameBytes(empty);
	CHECK(emptyBytes.size() == SequencedFrameHeaderSize + OrderGapSize && IsFrameValid(emptyBytes));

	CHECK(WriteFrame(std::span<uint8_t>(frames.data(), commandSize - 1), written[0]) == 0);

	// OrderGap: 1 to MaxOrderGap, also in a fragment; 0 is malformed.
	frame gapped = written[0];
	gapped.OrderGap = 0;
	CHECK(WriteFrame(frames, gapped) == 0);
	gapped.OrderGap = MaxOrderGap;
	gapped.FragmentIndex = 2;
	gapped.FragmentCount = 4;
	const auto gappedBytes = FrameBytes(gapped);
	CHECK(gappedBytes.size() == FragmentFrameHeaderSize + OrderGapSize + 5);
	CHECK(gappedBytes[FragmentFrameHeaderSize] == 0xFF && gappedBytes[FragmentFrameHeaderSize + 1] == 0xFF);
	offset = 0;
	CHECK(ReadFrame(gappedBytes, offset, read) && read.OrderGap == MaxOrderGap && read.FragmentIndex == 2 && read.Data[0] == 1);
	auto zeroGap = FrameBytes(written[0]);
	zeroGap[SequencedFrameHeaderSize] = zeroGap[SequencedFrameHeaderSize + 1] = 0;
	offset = 0;
	CHECK(!ReadFrame(zeroGap, offset, read));

	// Malformed: unknown types, fragmented CONTROL or AUTH, fragment count and index, truncated header or data.
	const auto base = FrameBytes(written[0]);
	auto unknown = base; unknown[0] = static_cast<uint8_t>(data_type::UNKNOWN);
	CHECK(!IsFrameValid(unknown));
	auto beyond = base; beyond[0] = static_cast<uint8_t>(data_type::COUNT);
	CHECK(!IsFrameValid(beyond));
	auto fragmentedUnknown = base; fragmentedUnknown[0] = FragmentedFrameBit;
	CHECK(!IsFrameValid(fragmentedUnknown));
	auto fragmentedControl = FrameBytes(written[2]); fragmentedControl[0] |= FragmentedFrameBit;
	fragmentedControl.resize(FragmentFrameHeaderSize + 2);
	CHECK(!IsFrameValid(fragmentedControl));

	const auto fragment = FrameBytes(written[1]);
	CHECK(IsFrameValid(fragment));
	auto countOne = fragment; countOne[9] = 1; countOne[10] = 0;
	CHECK(!IsFrameValid(countOne));
	auto indexAtCount = fragment; indexAtCount[7] = 3; indexAtCount[8] = 0;
	CHECK(!IsFrameValid(indexAtCount));
	CHECK(!IsFrameValid(std::vector<uint8_t>(fragment.begin(), fragment.begin() + FragmentFrameHeaderSize - 1)));
	CHECK(!IsFrameValid(std::vector<uint8_t>(fragment.begin(), fragment.end() - 1)));
	CHECK(!IsFrameValid(std::vector<uint8_t>(base.begin(), base.begin() + FrameHeaderSize)));
	CHECK(!IsFrameValid({}));
}

static void SizeClassTest() {
	static_assert(message_pool::SizeClassOf(0) == 0 && message_pool::SizeClassOf(2048) == 0);
	static_assert(message_pool::SizeClassOf(2049) == 1 && message_pool::SizeClassOf(4096) == 1);
	static_assert(message_pool::SizeClassOf(4097) == 2 && message_pool::SizeClassOf(1u << 20) == 9);
	static_assert(message_pool::SizeClassOf(message_pool::LargestAllowedMessageSize) == 20);
}

static void PoolTest() {
	message_pool pool(64 * 1024, 1 << 20);
	CHECK(pool.MaxMessageSize() == (1u << 20));

	message first = pool.Acquire(1200);
	CHECK(first && first.Size() == 1200 && first.Capacity() == 2048 && pool.BuffersInUse() == 1);
	CHECK(reinterpret_cast<uintptr_t>(first.Data().data()) % 16 == 0);
	const uint8_t* firstBuffer = first.Buffer().data();

	CHECK(first.SetData(HeaderSize, 100) && first.Size() == 100 && first.Data().data() == firstBuffer + HeaderSize);
	CHECK(!first.SetData(2000, 100));
	first.Info.ClientId = 9;

	message moved = std::move(first);
	CHECK(!first && moved && moved.Size() == 100 && moved.Info.ClientId == 9 && pool.BuffersInUse() == 1);

	moved.Release();
	CHECK(!moved && moved.Info.ClientId == 0 && pool.BuffersInUse() == 0);
	message reused = pool.Acquire(10);
	CHECK(reused.Buffer().data() == firstBuffer);  // recycled, not reallocated
	reused.Release();

	CHECK(pool.Acquire((1 << 20) + 1).IsEmpty());

	// 64 KB limit: one 32 KB buffer (+ block header) fits, a second does not.
	message big = pool.Acquire(32 * 1024);
	CHECK(big && big.Capacity() == 32 * 1024);
	CHECK(pool.Acquire(32 * 1024).IsEmpty());
	CHECK(pool.ReservedBytes() <= pool.MemoryLimit());

	// The cached 2 KB buffer and the released 32 KB one are freed to make room for a 64 KB class... which still does
	// not fit the limit with its block header, so it fails, while a 16 KB one succeeds after freeing the cache.
	big.Release();
	CHECK(pool.Acquire(64 * 1024).IsEmpty());
	message medium = pool.Acquire(16 * 1024);
	CHECK(medium && pool.ReservedBytes() <= pool.MemoryLimit());

	message assigned;
	assigned = std::move(medium);
	CHECK(assigned && !medium);
	assigned = pool.Acquire(100);
	CHECK(assigned.Capacity() == 2048 && pool.BuffersInUse() == 1);
	assigned.Release();

	pool.Trim();
	CHECK(pool.ReservedBytes() == 0);
}

static void OutlivePoolTest() {
	message kept;
	{
		message_pool pool(1 << 20, 1 << 16);
		kept = pool.Acquire(5000);
		kept.Data()[0] = 77;
		message cached = pool.Acquire(100);
	}
	CHECK(kept && kept.Data()[0] == 77);
	kept.Release();  // frees the buffer and the pool's internals
}

static void ThreadTest() {
	constexpr int ReleasingThreads = 8;
	constexpr int MessagesPerThread = 20000;
	message_pool pool(32 << 20, 1 << 20);  // worst case in use: 8 threads x 18 x 128 KB

	std::vector<std::vector<message>> perThread(ReleasingThreads);
	std::vector<std::thread> threads;
	std::atomic<int> failures{ 0 };
	for (int threadIndex = 0; threadIndex < ReleasingThreads; ++threadIndex) {
		threads.emplace_back([&, threadIndex] {
			// Each thread acquires and releases concurrently with the others, with varied sizes.
			for (int index = 0; index < MessagesPerThread; ++index) {
				message item = pool.Acquire(static_cast<uint32_t>(100 + (index * 7919 + threadIndex * 131) % 70000));
				if (!item) { failures.fetch_add(1); continue; }
				item.Data()[0] = static_cast<uint8_t>(threadIndex);
				if (index % 3 == 0) perThread[threadIndex].push_back(std::move(item));
				else if (item.Data()[0] != threadIndex) failures.fetch_add(1);
				if (perThread[threadIndex].size() > 16) perThread[threadIndex].clear();
			}
		});
	}
	for (auto& thread : threads) thread.join();
	CHECK(failures.load() == 0);
	CHECK(pool.ReservedBytes() <= pool.MemoryLimit());
	for (auto& kept : perThread) kept.clear();
	CHECK(pool.BuffersInUse() == 0);
}

int main() {
	HeaderTest();
	FrameTest();
	SizeClassTest();
	PoolTest();
	OutlivePoolTest();
	ThreadTest();
	std::printf(g_Failures == 0 ? "ALL PASSED\n" : "%d FAILURES\n", g_Failures);
	return g_Failures == 0 ? 0 : 1;
}
