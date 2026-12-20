#include "network_session.h"

#include <chrono>
#include <cstddef>
#include <cstring>
#include <utility>

namespace net {

uint64_t NowUs() noexcept {
	using namespace std::chrono;
	return static_cast<uint64_t>(duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

static constexpr uint64_t MsToUs(uint32_t milliseconds) noexcept { return static_cast<uint64_t>(milliseconds) * 1000; }

// The pacer lets this much of the rate build up while idle: enough to cover the period between ticks, even where timers
// are coarse (15.6 ms on Windows by default).
static constexpr uint64_t PacerBurstUs = 20'000;
// Pacer credit units per byte: credit grows by the rate (bytes per second) per microsecond.
static constexpr int64_t CreditPerByte = 1'000'000;

// ====================================================================================================================
// fragment_assembly

namespace detail {
	fragment_assembly::result fragment_assembly::Begin(message_pool& pool, uint32_t sequence, uint16_t fragmentCount, uint32_t maxSize, uint64_t expiryUs) {
		// Every fragment but the last is full, and the last holds at least a byte.
		const uint64_t smallestSize = static_cast<uint64_t>(fragmentCount - 1) * MaxFragmentPayload + (fragmentCount > 1 ? 1 : 0);
		if (smallestSize > maxSize) return result::TOO_LARGE;

		const uint64_t largestSize = static_cast<uint64_t>(fragmentCount) * MaxFragmentPayload;
		Data = pool.Acquire(static_cast<uint32_t>((std::min)(largestSize, static_cast<uint64_t>(maxSize))));
		if (!Data) return result::NO_MEMORY;

		Bits = 0;
		ExtraBits.assign(fragmentCount > 64 ? static_cast<size_t>((fragmentCount - 64 + 63) / 64) : size_t{ 0 }, uint64_t{ 0 });
		ExpiryUs = expiryUs;
		Sequence = sequence;
		Size = 0;
		FragmentCount = fragmentCount;
		Received = 0;
		return result::ADDED;
	}

	fragment_assembly::result fragment_assembly::Add(uint16_t fragmentIndex, std::span<const uint8_t> payload) {
		if (fragmentIndex >= FragmentCount) return result::MALFORMED;
		const bool isLast = fragmentIndex + 1 == FragmentCount;
		const bool isSizeValid = isLast
			? payload.size() <= MaxFragmentPayload && (!payload.empty() || FragmentCount == 1)
			: payload.size() == MaxFragmentPayload;
		if (!isSizeValid) return result::MALFORMED;

		const uint64_t offset = static_cast<uint64_t>(fragmentIndex) * MaxFragmentPayload;
		if (offset + payload.size() > Data.Size()) return result::TOO_LARGE;

		uint64_t& bits = fragmentIndex < 64 ? Bits : ExtraBits[(fragmentIndex - 64) / 64];
		const uint64_t bit = uint64_t{ 1 } << (fragmentIndex % 64);
		if ((bits & bit) != 0) return result::DUPLICATE;
		bits |= bit;

		if (!payload.empty()) std::memcpy(Data.Data().data() + offset, payload.data(), payload.size());
		++Received;
		if (isLast) Size = static_cast<uint32_t>(offset + payload.size());
		if (Received < FragmentCount) return result::ADDED;

		Data.SetData(0, Size);
		return result::COMPLETE;
	}

	void fragment_assembly::Clear() noexcept {
		Data.Release();
		Bits = 0;
		ExtraBits.clear();
		ExpiryUs = 0;
		Sequence = 0;
		Size = 0;
		FragmentCount = 0;
		Received = 0;
	}
}

// ====================================================================================================================
// session_link: setup and sending

session_link::session_link(session_role role, transport_type transport, const session_config& config, message_pool& pool,
	link_host& host) noexcept
	: m_Role(role), m_Transport(transport), m_Config(config), m_Pool(pool), m_Host(host),
	  m_SmoothedRttUs(MsToUs(config.InitialRttMs)), m_RttVariationUs(MsToUs(config.InitialRttMs) / 2),
	  m_LatestRttUs(MsToUs(config.InitialRttMs)), m_Congestion(config.InitialSendRate, config.MinSendRate, config.MaxSendRate) {}

void session_link::Open(uint32_t clientId, uint32_t signature, const crypto::session_keys& keys, uint64_t nowUs) noexcept {
	m_ClientId = clientId;
	m_Signature = signature;
	m_PreviousSignature = 0;
	m_PreviousSignatureExpiryUs = 0;
	m_ProposedSignature = 0;
	const bool isServer = m_Role == session_role::SERVER;
	m_SendKey = isServer ? keys.ServerToClient : keys.ClientToServer;
	m_ReceiveKey = isServer ? keys.ClientToServer : keys.ServerToClient;
	m_NextPacketNumber = 1;
	m_HighestPacketNumber = 0;
	m_PacketWindow.fill(0);
	m_EchoPacketNumber = 0;
	m_Feedback.Reset();
	m_History.Reset();
	m_Congestion = congestion_controller(m_Config.InitialSendRate, m_Config.MinSendRate, m_Config.MaxSendRate);
	m_NotifiedRate = m_Congestion.TargetRate();
	m_Stats.TargetRate = TargetRate();
	m_PacerCredit = PacerDepth();
	m_PacerUpdatedUs = nowUs;
	for (detail::fifo<queued_message>& queue : m_Queues) queue.Clear();
	m_QueuedCount = 0;
	m_Stats.QueuedBytes = 0;
	m_Clock.Reset();
	m_Stats.PeerClock = {};
	m_BestTimestamp = 0;
	Restart(nowUs);
}

void session_link::Restart(uint64_t nowUs) noexcept {
	m_LastReceiveUs = nowUs;
	// The client's first heartbeat leaves at once: the server answers it, and the round-trip time is measured from the start.
	m_NextHeartbeatUs = m_Role == session_role::CLIENT ? nowUs : nowUs + MsToUs(m_Config.HeartbeatMs);
}

int session_link::ChannelOf(data_type type) noexcept {
	switch (type) {
		case data_type::AUDIO: return 0;
		case data_type::VIDEO: return 1;
		case data_type::RAW: return 2;
		default: return -1;
	}
}

// Stale media a TCP send queue may drop.
static bool IsDroppable(data_type type) noexcept { return type == data_type::AUDIO || type == data_type::VIDEO; }

// The header acknowledges the COMMANDs up to Ack + this: Ack, then AckBits for Ack + 2 on; RECEIVED those after.
static constexpr uint32_t AckBitsReach = 33;

uint64_t session_link::AppendFrame(const frame& value, uint64_t nowUs) {
	const uint32_t size = FrameSize(value.Type, value.FragmentCount > 1, value.Data.size());
	if (m_PendingSize + size > MaxFramesSize) SendPending(nowUs);
	WriteFrame({ m_Pending.data() + HeaderSize + m_PendingSize, MaxFramesSize - m_PendingSize }, value);
	if (m_PendingSize == 0) {
		m_PendingContents = IsDroppable(value.Type) ? packet_contents{ value.Type, value.Sequence } : packet_contents{};
	}
	else if (!IsDroppable(value.Type)) {
		m_PendingContents = {};
	}
	m_PendingSize += size;
	return m_NextPacketNumber;
}

uint64_t session_link::AppendControl(std::span<const uint8_t> payload, uint64_t nowUs) {
	frame value;
	value.Type = data_type::CONTROL;
	value.Data = payload;
	return AppendFrame(value, nowUs);
}

uint64_t session_link::SendPending(uint64_t nowUs, packet_flags flags, datagram_route route) {
	packet_header header;
	header.Flags = flags;
	header.PayloadSize = static_cast<uint16_t>(m_PendingSize + PacketTagSize);
	header.ClientId = m_ClientId;
	header.Signature = m_Signature;
	header.Timestamp = nowUs;
	header.Ack = m_Ack;
	header.AckBits = m_AckBits;
	header.PacketNumber = m_NextPacketNumber++;
	std::memcpy(m_Pending.data(), &header, HeaderSize);
	const std::span<uint8_t> text{ m_Pending.data() + HeaderSize, m_PendingSize };
	crypto::mac tag;
	crypto::SealPacket(text, tag, m_SendKey, header.PacketNumber, { m_Pending.data(), HeaderSize });
	std::memcpy(m_Pending.data() + HeaderSize + m_PendingSize, tag.data(), PacketTagSize);

	const size_t size = HeaderSize + header.PayloadSize;
	const packet_contents contents = m_PendingContents;
	m_PendingSize = 0;
	m_PendingContents = {};
	// Every packet to the peer carries the acknowledgements; one to a candidate address may never reach it.
	if (route == datagram_route::PEER) m_IsAckPending = false;
	++m_Stats.DatagramsSent;
	m_Stats.BytesSent += size;
	if (m_Transport == transport_type::UDP) {
		const uint32_t sentSize = static_cast<uint32_t>(size);
		const uint16_t cluster = m_Config.IsPaced ? m_Congestion.OnPacketSent(nowUs, sentSize, m_QueuedCount != 0) : 0;
		m_History.Add(header.PacketNumber, nowUs, sentSize, cluster);
		if (m_Config.IsPaced) m_PacerCredit -= static_cast<int64_t>(size) * CreditPerByte;
	}
	m_Host.SendDatagram(*this, { m_Pending.data(), size }, route, contents);
	return header.PacketNumber;
}

static uint32_t FragmentCountOf(size_t size) noexcept {
	return size <= MaxFragmentPayload ? 1 : static_cast<uint32_t>((size + MaxFragmentPayload - 1) / MaxFragmentPayload);
}

uint64_t session_link::SendFragments(data_type type, uint32_t sequence, uint16_t orderGap, std::span<const uint8_t> data, uint64_t nowUs) {
	uint64_t packetNumber = 0;
	AppendFragments(type, sequence, orderGap, FragmentCountOf(data.size()), data, 0, 0, false, nowUs, packetNumber);
	return packetNumber;
}

uint32_t session_link::AppendFragments(data_type type, uint32_t sequence, uint16_t orderGap, uint32_t fragmentCount,
	std::span<const uint8_t> data, uint32_t first, uint32_t next, bool isPaced, uint64_t nowUs, uint64_t& packetNumber) {
	frame value;
	value.Type = type;
	value.Sequence = sequence;
	value.OrderGap = orderGap;
	value.FragmentCount = static_cast<uint16_t>(fragmentCount);
	for (; next < fragmentCount; ++next) {
		const size_t offset = static_cast<size_t>(next - first) * MaxFragmentPayload;
		value.FragmentIndex = static_cast<uint16_t>(next);
		value.Data = data.subspan(offset, (std::min)(data.size() - offset, size_t{ MaxFragmentPayload }));
		if (isPaced) {
			// A packet started is filled; a new one waits for the pacer.
			if (m_PendingSize + FrameSize(type, fragmentCount > 1, value.Data.size()) > MaxFramesSize) SendPending(nowUs);
			if (m_PendingSize == 0 && !HasBudget()) break;
		}
		packetNumber = AppendFrame(value, nowUs);
	}
	return next;
}

void session_link::Flush(uint64_t nowUs) {
	if (m_PendingSize != 0) SendPending(nowUs);
}

bool session_link::Send(data_type type, std::span<const uint8_t> data, uint64_t nowUs, bool isFlushed) {
	const int channelIndex = ChannelOf(type);
	if (channelIndex < 0 || data.size() > m_Config.MaxMessageSize) return false;

	unreliable_channel& channel = m_Unreliable[static_cast<size_t>(channelIndex)];
	// Sequence 0 is never used: it marks an empty replay window.
	if (++channel.SendSequence == 0) ++channel.SendSequence;
	if (!IsPaced()) {
		SendFragments(type, channel.SendSequence, 1, data, nowUs);
	}
	else {
		const queue_index queue = QueueOf(type);
		const uint32_t fragmentCount = FragmentCountOf(data.size());
		uint32_t next = 0;
		if (IsAhead(queue)) {
			RefillPacer(nowUs);
			uint64_t packetNumber = 0;
			next = AppendFragments(type, channel.SendSequence, 1, fragmentCount, data, 0, 0, true, nowUs, packetNumber);
		}
		if (next < fragmentCount && !Enqueue(type, channel.SendSequence, fragmentCount, data, next, nowUs)) {
			++m_Stats.SendsRefused;
			return false;
		}
		Release(nowUs);
	}
	++m_Stats.MessagesSent;
	if (isFlushed) Flush(nowUs);
	return true;
}

bool session_link::SendReliable(std::span<const uint8_t> data, uint64_t nowUs, bool isFlushed, bool isBulk) {
	if (data.size() > m_Config.MaxReliableMessageSize) return false;
	if (m_Transport == transport_type::TCP) {
		// The connection delivers it: nothing to keep, acknowledge or resend.
		const uint32_t sequence = m_NextReliableSequence++;
		m_OldestUnacked = m_NextReliableSequence;
		SendFragments(data_type::COMMAND, sequence, NextOrderGap(sequence, isBulk), data, nowUs);
		++m_Stats.MessagesSent;
		if (isFlushed) Flush(nowUs);
		return true;
	}
	const bool isBulkLane = isBulk;
	isBulk = isBulk && IsPaced();
	if (ReliableInFlight() >= (isBulk ? BulkReliableWindow : ReliableWindow)) {
		++m_Stats.SendsRefused;
		return false;
	}

	message copy = m_Pool.Acquire(static_cast<uint32_t>(data.size()));
	if (!copy) {
		++m_Stats.SendsRefused;
		return false;
	}
	if (!data.empty()) std::memcpy(copy.Data().data(), data.data(), data.size());

	const uint32_t sequence = m_NextReliableSequence;
	m_Outgoing.Reserve(m_OldestUnacked, ReliableInFlight() + 1);
	reliable_outgoing& slot = m_Outgoing.At(sequence);
	slot.Data = std::move(copy);
	slot.FirstSentUs = nowUs;
	slot.LastSentUs = nowUs;
	slot.ResendDelayUs = ResendDelayUs();
	slot.Transmissions = 1;
	slot.OrderGap = NextOrderGap(sequence, isBulkLane);
	++m_NextReliableSequence;

	if (!IsPaced()) {
		slot.LastPacketNumber = SendFragments(data_type::COMMAND, sequence, slot.OrderGap, slot.Data.Data(), nowUs);
		slot.NextResendUs = nowUs + slot.ResendDelayUs;
		slot.IsQueued = false;
	}
	else {
		const queue_index queue = isBulk ? BULK_QUEUE : COMMAND_QUEUE;
		const uint32_t fragmentCount = FragmentCountOf(data.size());
		uint32_t next = 0;
		uint64_t packetNumber = 0;
		if (IsAhead(queue)) {
			RefillPacer(nowUs);
			next = AppendFragments(data_type::COMMAND, sequence, slot.OrderGap, fragmentCount, slot.Data.Data(), 0, 0, true, nowUs,
				packetNumber);
		}
		if (next == fragmentCount) {
			OnCommandSent(slot, packetNumber, false, nowUs);
		}
		else {
			slot.IsQueued = true;
			slot.LastPacketNumber = UINT64_MAX;
			slot.NextResendUs = UINT64_MAX;
			if (isBulk && next == 0) slot.FirstSentUs = UINT64_MAX;
			EnqueueCommand(queue, sequence, next, nowUs);
		}
		Release(nowUs);
	}
	++m_Stats.MessagesSent;
	if (isFlushed) Flush(nowUs);
	return true;
}

// ====================================================================================================================
// session_link: pacing

session_link::queue_index session_link::QueueOf(data_type type) noexcept {
	switch (type) {
		case data_type::AUDIO: return AUDIO_QUEUE;
		case data_type::VIDEO: return VIDEO_QUEUE;
		default: return RAW_QUEUE;
	}
}

data_type session_link::TypeOf(queue_index queue) noexcept {
	switch (queue) {
		case AUDIO_QUEUE: return data_type::AUDIO;
		case VIDEO_QUEUE: return data_type::VIDEO;
		case RAW_QUEUE: return data_type::RAW;
		default: return data_type::COMMAND;
	}
}

bool session_link::IsAhead(queue_index queue) const noexcept {
	for (uint32_t index = 0; index <= queue; ++index) {
		if (!m_Queues[index].IsEmpty()) return false;
	}
	return true;
}

// The bytes of an AUDIO, VIDEO or RAW still to send; 0 for COMMANDs, whose data is not queued.
static uint64_t QueuedSizeOf(uint32_t dataSize, uint32_t firstFragment, uint32_t nextFragment) noexcept {
	const uint64_t sent = static_cast<uint64_t>(nextFragment - firstFragment) * MaxFragmentPayload;
	return sent >= dataSize ? 0 : dataSize - sent;
}

int64_t session_link::PacerDepth() const noexcept {
	const int64_t burst = static_cast<int64_t>(m_Congestion.TargetRate() * PacerBurstUs);
	return (std::max)(burst, static_cast<int64_t>(2 * MaxDatagramSize) * CreditPerByte);
}

void session_link::RefillPacer(uint64_t nowUs) noexcept {
	if (nowUs <= m_PacerUpdatedUs) return;
	const uint64_t elapsedUs = (std::min)(nowUs - m_PacerUpdatedUs, PacerBurstUs);
	m_PacerUpdatedUs = nowUs;
	const int64_t depth = PacerDepth();
	if (m_PacerCredit >= depth) return;
	m_PacerCredit = (std::min)(m_PacerCredit + static_cast<int64_t>(m_Congestion.PacingRate() * elapsedUs), depth);
}

bool session_link::Enqueue(data_type type, uint32_t sequence, uint32_t fragmentCount, std::span<const uint8_t> data, uint32_t next,
	uint64_t nowUs) {
	const std::span<const uint8_t> rest = data.subspan(static_cast<size_t>(next) * MaxFragmentPayload);
	// Fragments were sent: the rest goes whatever the limit, or the peer would wait for it in vain.
	const bool isStarted = next > 0;
	if (!isStarted) {
		const auto isOver = [&] { return m_Stats.QueuedBytes + rest.size() > m_Config.MaxQueuedBytes; };
		if (type != data_type::RAW) {
			while (isOver() && DropOldestMedia()) {}
		}
		if (isOver()) return false;
	}
	message copy = m_Pool.Acquire(static_cast<uint32_t>(rest.size()));
	if (!copy) return false;
	if (!rest.empty()) std::memcpy(copy.Data().data(), rest.data(), rest.size());

	queued_message item;
	item.Data = std::move(copy);
	item.QueuedUs = nowUs;
	item.Sequence = sequence;
	item.FragmentCount = static_cast<uint16_t>(fragmentCount);
	item.FirstFragment = static_cast<uint16_t>(next);
	item.NextFragment = static_cast<uint16_t>(next);
	item.IsStarted = isStarted;
	m_Queues[QueueOf(type)].Push(std::move(item));
	++m_QueuedCount;
	m_Stats.QueuedBytes += rest.size();
	return true;
}

void session_link::EnqueueCommand(queue_index queue, uint32_t sequence, uint32_t next, uint64_t nowUs) {
	queued_message item;
	item.QueuedUs = nowUs;
	item.Sequence = sequence;
	item.NextFragment = static_cast<uint16_t>(next);
	item.IsStarted = next > 0;
	m_Queues[queue].Push(std::move(item));
	++m_QueuedCount;
}

void session_link::Release(uint64_t nowUs) {
	if (m_QueuedCount == 0) return;
	RefillPacer(nowUs);
	DropStale(AUDIO_QUEUE, nowUs);
	DropStale(VIDEO_QUEUE, nowUs);
	for (uint32_t queue = 0; queue < QUEUE_COUNT; ++queue) {
		while (!m_Queues[queue].IsEmpty()) {
			if (!ReleaseFront(static_cast<queue_index>(queue), nowUs)) return;
		}
	}
}

bool session_link::ReleaseFront(queue_index queue, uint64_t nowUs) {
	queued_message& item = m_Queues[queue].Front();
	uint64_t packetNumber = 0;
	if (queue == COMMAND_QUEUE || queue == RESEND_QUEUE || queue == BULK_QUEUE) {
		const bool isInWindow = Distance(m_OldestUnacked, item.Sequence) >= 0 && Distance(item.Sequence, m_NextReliableSequence) > 0;
		reliable_outgoing* slot = isInWindow ? &m_Outgoing.At(item.Sequence) : nullptr;
		// Acknowledged meanwhile.
		if (slot == nullptr || slot->Transmissions == 0 || !slot->IsQueued) {
			RemoveQueued(queue, 0);
			return true;
		}
		const std::span<const uint8_t> data = slot->Data.Data();
		const uint32_t fragmentCount = FragmentCountOf(data.size());
		const uint32_t next = AppendFragments(data_type::COMMAND, item.Sequence, slot->OrderGap, fragmentCount, data, 0, item.NextFragment,
			true, nowUs, packetNumber);
		if (next < fragmentCount) {
			item.NextFragment = static_cast<uint16_t>(next);
			item.IsStarted = next > 0;
			return false;
		}
		OnCommandSent(*slot, packetNumber, queue == RESEND_QUEUE, nowUs);
		RemoveQueued(queue, 0);
		return true;
	}

	const uint64_t sizeBefore = QueuedSizeOf(item.Data.Size(), item.FirstFragment, item.NextFragment);
	const uint32_t next = AppendFragments(TypeOf(queue), item.Sequence, 1, item.FragmentCount, item.Data.Data(), item.FirstFragment,
		item.NextFragment, true, nowUs, packetNumber);
	if (next < item.FragmentCount) {
		m_Stats.QueuedBytes -= sizeBefore - QueuedSizeOf(item.Data.Size(), item.FirstFragment, next);
		item.NextFragment = static_cast<uint16_t>(next);
		item.IsStarted = next > 0;
		return false;
	}
	RemoveQueued(queue, 0);
	return true;
}

void session_link::RemoveQueued(queue_index queue, uint32_t index) noexcept {
	detail::fifo<queued_message>& items = m_Queues[queue];
	const queued_message& item = items[index];
	m_Stats.QueuedBytes -= QueuedSizeOf(item.Data.Size(), item.FirstFragment, item.NextFragment);
	items.Remove(index);
	--m_QueuedCount;
}

void session_link::DropStale(queue_index queue, uint64_t nowUs) noexcept {
	detail::fifo<queued_message>& items = m_Queues[queue];
	// Oldest first; one started is at the front, and finishes.
	const uint32_t index = !items.IsEmpty() && items.Front().IsStarted ? 1 : 0;
	const uint64_t maxDelayUs = MsToUs(m_Config.MaxQueueDelayMs);
	while (index < items.Size() && nowUs >= items[index].QueuedUs + maxDelayUs) {
		RemoveQueued(queue, index);
		++m_Stats.MessagesExpired;
	}
}

bool session_link::DropOldestMedia() noexcept {
	for (const queue_index queue : { VIDEO_QUEUE, AUDIO_QUEUE }) {
		detail::fifo<queued_message>& items = m_Queues[queue];
		const uint32_t index = !items.IsEmpty() && items.Front().IsStarted ? 1 : 0;
		if (index < items.Size()) {
			RemoveQueued(queue, index);
			++m_Stats.MessagesExpired;
			return true;
		}
	}
	return false;
}

void session_link::ScheduleResend(uint32_t sequence, reliable_outgoing& slot, uint64_t nowUs) {
	slot.IsQueued = true;
	slot.NextResendUs = UINT64_MAX;
	EnqueueCommand(RESEND_QUEUE, sequence, 0, nowUs);
}

void session_link::OnCommandSent(reliable_outgoing& slot, uint64_t packetNumber, bool isResend, uint64_t nowUs) noexcept {
	slot.IsQueued = false;
	if (slot.FirstSentUs == UINT64_MAX) slot.FirstSentUs = nowUs;
	slot.LastPacketNumber = packetNumber;
	slot.LastSentUs = nowUs;
	slot.NextResendUs = nowUs + slot.ResendDelayUs;
	if (isResend) {
		if (slot.Transmissions < UINT16_MAX) ++slot.Transmissions;
		++m_Stats.Resends;
	}
}

// ====================================================================================================================
// session_link: congestion control

// A flush writes at most this many reports: the rest wait for the next.
static constexpr uint32_t MaxReportsPerFlush = 8;

void session_link::AppendFeedback(uint64_t nowUs) {
	if (m_Transport != transport_type::UDP || !m_Feedback.IsDue(nowUs)) return;
	std::array<uint8_t, MaxFeedbackSize> report;
	for (uint32_t count = 0; count < MaxReportsPerFlush && m_Feedback.HasReport(); ++count) {
		const uint32_t size = m_Feedback.WriteReport(report);
		if (size == 0) break;
		AppendControl({ report.data(), size }, nowUs);
	}
}

void session_link::OnPacketReport(uint64_t packetNumber, bool isReceived, uint64_t arrivalUs) {
	using packet_state = packet_history::packet_state;
	packet_history::entry* sent = m_History.Find(packetNumber);
	if (sent == nullptr || sent->State == packet_state::RECEIVED) return;
	if (isReceived) {
		if (sent->State == packet_state::LOST) {
			m_Congestion.OnLossUndone(sent->Cluster);
			--m_Stats.PacketsLost;
		}
		sent->State = packet_state::RECEIVED;
		m_Congestion.OnPacketReceived(sent->SentUs, arrivalUs, sent->Size, sent->Cluster);
		m_Clock.AddOutbound(sent->SentUs, arrivalUs);
		++m_Stats.PacketsAcked;
	}
	else if (sent->State == packet_state::PENDING) {
		sent->State = packet_state::LOST;
		m_Congestion.OnPacketLost(sent->Cluster);
		++m_Stats.PacketsLost;
	}
}

void session_link::OnRateUpdated() {
	const uint64_t rate = m_Congestion.TargetRate();
	m_Stats.TargetRate = rate;
	m_Stats.AckedRate = m_Congestion.AckedRate();
	if (8 * rate >= 9 * m_NotifiedRate || 8 * rate <= 7 * m_NotifiedRate) {
		m_NotifiedRate = rate;
		m_Host.OnRateChanged(*this, rate);
	}
}

void session_link::SendAuth(std::span<const uint8_t> payload, uint64_t nowUs) {
	// Alone: the client reads the answer before it has a session to take other frames.
	Flush(nowUs);
	frame value;
	value.Type = data_type::AUTH;
	value.Data = payload;
	AppendFrame(value, nowUs);
	SendPending(nowUs);
}

void session_link::SendDisconnect(close_reason reason, uint64_t nowUs) {
	disconnect_payload disconnect;
	disconnect.Reason = reason;
	AppendControl(BytesOf(disconnect), nowUs);
	SendPending(nowUs);
}

void session_link::SendProbe(uint64_t nonce, uint64_t nowUs) {
	Flush(nowUs);
	probe_payload probe;
	probe.Nonce = nonce;
	AppendControl(BytesOf(probe), nowUs);
	SendPending(nowUs, packet_flags::NONE, datagram_route::CANDIDATE);
}

void session_link::SendEchoRequest(uint64_t nowUs) {
	// Empty: the reply comes back whole.
	Flush(nowUs);
	m_EchoPacketNumber = SendPending(nowUs, packet_flags::ECHO_REQUEST);
}

void session_link::SendHeartbeat(uint64_t nowUs) {
	heartbeat_payload heartbeat;
	if (m_Role == session_role::SERVER) {
		// Proposed again in every heartbeat until the client uses it.
		if (m_ProposedSignature == 0) m_ProposedSignature = NewSignature();
		heartbeat.NextSignature = m_ProposedSignature;
	}
	if (m_EchoTimestamp != 0) {
		heartbeat.EchoTimestamp = m_EchoTimestamp;
		// A busy loop's time can be a little before the receive it handles after: held 0, not a wrapped 71 minutes.
		const uint64_t holdUs = nowUs > m_EchoReceivedUs ? nowUs - m_EchoReceivedUs : 0;
		heartbeat.EchoHoldUs = static_cast<uint32_t>((std::min)(holdUs, uint64_t{ UINT32_MAX }));
	}
	heartbeat.BestTimestamp = m_BestTimestamp;
	heartbeat.BestArrivalUs = m_BestArrivalUs;
	m_BestTimestamp = 0;
	AppendControl(BytesOf(heartbeat), nowUs);
	m_NextHeartbeatUs = nowUs + MsToUs(m_Config.HeartbeatMs);
}

// ====================================================================================================================
// session_link: signature and round-trip time

uint32_t session_link::NewSignature() {
	uint32_t signature;
	do {
		signature = m_Host.NextSignature();
	} while (signature == 0 || signature == m_Signature || signature == m_PreviousSignature);
	return signature;
}

void session_link::RollSignature(uint32_t signature, uint64_t nowUs) noexcept {
	m_PreviousSignature = m_Signature;
	// Client: the server signs with the old one until our first packet with the new one reaches it, which can wait
	// behind seconds of queued data. The grace starts once the server is seen using the new one.
	m_PreviousSignatureExpiryUs = m_Role == session_role::CLIENT ? UINT64_MAX : nowUs + 2 * MsToUs(m_Config.HeartbeatMs);
	m_Signature = signature;
}

bool session_link::IsKnownSignature(uint32_t signature, uint64_t nowUs) const noexcept {
	if (signature == m_Signature) return true;
	if (m_ProposedSignature != 0 && signature == m_ProposedSignature) return true;
	return m_PreviousSignature != 0 && signature == m_PreviousSignature && nowUs < m_PreviousSignatureExpiryUs;
}

void session_link::ResetPath(uint64_t rttSampleUs, uint64_t nowUs) noexcept {
	m_HasRttSample = false;
	AddRttSample(rttSampleUs);
	// The delays of the old path tell nothing of the new one's.
	m_Clock.Reset();
	m_Stats.PeerClock = {};
	m_BestTimestamp = 0;
	// What the old path lost is resent now, at the pace of the new one.
	for (uint32_t sequence = m_OldestUnacked; sequence != m_NextReliableSequence; ++sequence) {
		reliable_outgoing& slot = m_Outgoing.At(sequence);
		if (slot.Transmissions == 0 || slot.IsQueued) continue;
		slot.ResendDelayUs = ResendDelayUs();
		slot.NextResendUs = nowUs;
	}
}

void session_link::AddRttSample(uint64_t sampleUs) noexcept {
	m_LatestRttUs = sampleUs;
	if (!m_HasRttSample) {
		m_SmoothedRttUs = sampleUs;
		m_RttVariationUs = sampleUs / 2;
		m_HasRttSample = true;
		return;
	}
	const uint64_t deviation = sampleUs > m_SmoothedRttUs ? sampleUs - m_SmoothedRttUs : m_SmoothedRttUs - sampleUs;
	m_RttVariationUs = (3 * m_RttVariationUs + deviation) / 4;
	m_SmoothedRttUs = (7 * m_SmoothedRttUs + sampleUs) / 8;
}

uint64_t session_link::ResendDelayUs() const noexcept {
	return std::clamp(m_SmoothedRttUs + m_SmoothedRttUs / 2, MinResendDelayUs, MaxResendDelayUs);
}

// After RFC 8985: a COMMAND sent later was acknowledged, and this one's acknowledgement is later than the round-trip time
// varies.
uint64_t session_link::LossDelayUs() const noexcept {
	return (std::max)(m_SmoothedRttUs, m_LatestRttUs) + (std::max)(2 * m_RttVariationUs, uint64_t{ 1000 });
}

uint64_t session_link::ReassemblyTimeoutUs() const noexcept {
	return std::clamp(2 * m_SmoothedRttUs, MinReassemblyUs, MaxReassemblyUs);
}

bool session_link::IsIdle(uint64_t nowUs) const noexcept {
	return nowUs >= m_LastReceiveUs + MsToUs(m_Config.IdleTimeoutMs);
}

bool session_link::IsReliableTimedOut(uint64_t nowUs) const noexcept {
	if (ReliableInFlight() == 0) return false;
	const uint64_t firstSentUs = m_Outgoing.At(m_OldestUnacked).FirstSentUs;
	return firstSentUs != UINT64_MAX && nowUs >= firstSentUs + MsToUs(m_Config.ReliableTimeoutMs);
}

// ====================================================================================================================
// session_link: receiving

void session_link::ProcessAcks(uint32_t ack, uint32_t ackBits, uint64_t nowUs) {
	if (ReliableInFlight() == 0) return;
	const uint32_t lastSent = m_NextReliableSequence - 1;
	// Acknowledges a COMMAND never sent.
	if (Distance(ack, lastSent) < 0) return;

	const uint64_t ackedPacketNumber = m_AckedPacketNumber;
	for (uint32_t sequence = m_OldestUnacked; Distance(sequence, ack) >= 0; ++sequence) Acknowledge(sequence, nowUs);
	for (uint32_t bits = ackBits; bits != 0; bits &= bits - 1) {
		const uint32_t sequence = ack + 2 + static_cast<uint32_t>(std::countr_zero(bits));
		if (Distance(m_OldestUnacked, sequence) >= 0 && Distance(sequence, lastSent) >= 0) Acknowledge(sequence, nowUs);
	}
	FinishAcks(ackedPacketNumber, nowUs);
}

void session_link::ProcessReceived(uint32_t firstSequence, std::span<const uint8_t> bitmap, uint64_t nowUs) {
	if (ReliableInFlight() == 0) return;
	const uint32_t lastSent = m_NextReliableSequence - 1;
	const uint64_t ackedPacketNumber = m_AckedPacketNumber;
	for (uint32_t index = 0; index < bitmap.size(); ++index) {
		for (uint32_t bits = bitmap[index]; bits != 0; bits &= bits - 1) {
			const uint32_t sequence = firstSequence + 8 * index + static_cast<uint32_t>(std::countr_zero(bits));
			if (Distance(m_OldestUnacked, sequence) >= 0 && Distance(sequence, lastSent) >= 0) Acknowledge(sequence, nowUs);
		}
	}
	FinishAcks(ackedPacketNumber, nowUs);
}

void session_link::FinishAcks(uint64_t ackedPacketNumber, uint64_t nowUs) {
	while (m_OldestUnacked != m_NextReliableSequence && m_Outgoing.At(m_OldestUnacked).Transmissions == 0) ++m_OldestUnacked;
	if (m_AckedPacketNumber != ackedPacketNumber) ResendLost(nowUs);
}

void session_link::Acknowledge(uint32_t sequence, uint64_t nowUs) {
	reliable_outgoing& slot = m_Outgoing.At(sequence);
	if (slot.Transmissions == 0) return;
	// Karn: a resent COMMAND does not tell which transmission was acknowledged.
	if (slot.Transmissions == 1 && slot.LastPacketNumber != UINT64_MAX) {
		if (nowUs >= slot.LastSentUs) AddRttSample(nowUs - slot.LastSentUs);
		m_AckedPacketNumber = (std::max)(m_AckedPacketNumber, slot.LastPacketNumber);
	}
	slot.Data.Release();
	slot.Transmissions = 0;
	slot.IsQueued = false;
}

void session_link::ResendLost(uint64_t nowUs) {
	const uint64_t lossDelayUs = LossDelayUs();
	for (uint32_t sequence = m_OldestUnacked; sequence != m_NextReliableSequence; ++sequence) {
		reliable_outgoing& slot = m_Outgoing.At(sequence);
		if (slot.Transmissions == 0 || slot.IsQueued || slot.LastPacketNumber >= m_AckedPacketNumber || nowUs < slot.LastSentUs + lossDelayUs) {
			continue;
		}
		// Not a timeout: the path still delivers, the resend delay is kept.
		++m_Stats.FastResends;
		if (IsPaced()) {
			ScheduleResend(sequence, slot, nowUs);
			continue;
		}
		Resend(sequence, slot, nowUs);
		slot.NextResendUs = nowUs + slot.ResendDelayUs;
	}
}

void session_link::Resend(uint32_t sequence, reliable_outgoing& slot, uint64_t nowUs) {
	slot.LastPacketNumber = SendFragments(data_type::COMMAND, sequence, slot.OrderGap, slot.Data.Data(), nowUs);
	slot.LastSentUs = nowUs;
	if (slot.Transmissions < UINT16_MAX) ++slot.Transmissions;
	++m_Stats.Resends;
}

bool session_link::IsNewPacket(uint64_t packetNumber) const noexcept {
	if (packetNumber > m_HighestPacketNumber) return true;
	// The connection keeps the order: an older number is a copy.
	if (m_Transport == transport_type::TCP) return false;
	if (m_HighestPacketNumber - packetNumber >= PacketReplayWindow) return false;
	const uint64_t bit = packetNumber % PacketReplayWindow;
	return ((m_PacketWindow[bit / 64] >> (bit % 64)) & 1) == 0;
}

void session_link::MarkPacket(uint64_t packetNumber) noexcept {
	if (m_Transport == transport_type::TCP) {
		m_HighestPacketNumber = packetNumber;
		return;
	}
	if (packetNumber > m_HighestPacketNumber) {
		// The numbers skipped are not received yet; their bits still hold numbers a window older.
		const uint64_t ahead = packetNumber - m_HighestPacketNumber;
		if (ahead >= PacketReplayWindow) {
			m_PacketWindow.fill(0);
		}
		else {
			for (uint64_t skipped = m_HighestPacketNumber + 1; skipped < packetNumber; ++skipped) {
				const uint64_t bit = skipped % PacketReplayWindow;
				m_PacketWindow[bit / 64] &= ~(uint64_t{ 1 } << (bit % 64));
			}
		}
		m_HighestPacketNumber = packetNumber;
	}
	const uint64_t bit = packetNumber % PacketReplayWindow;
	m_PacketWindow[bit / 64] |= uint64_t{ 1 } << (bit % 64);
}

receive_status session_link::ReceiveEchoReply(const packet_header& header, std::span<uint8_t> text, const crypto::mac& tag,
	uint64_t datagramSize, uint64_t nowUs) {
	// Answers an older request, or a copy of the answer.
	if (header.PacketNumber != m_EchoPacketNumber) {
		++m_Stats.DuplicatesDropped;
		return receive_status::REPLAYED;
	}
	// Our own ECHO_REQUEST coming back: sealed with our key, before the peer changed its Flags.
	packet_header sent = header;
	sent.Flags = packet_flags::ECHO_REQUEST;
	if (!crypto::OpenPacket(text, tag, m_SendKey, header.PacketNumber, BytesOf(sent))) return receive_status::BAD_MAC;

	m_EchoPacketNumber = 0;
	m_LastReceiveUs = nowUs;
	++m_Stats.DatagramsReceived;
	m_Stats.BytesReceived += datagramSize;
	if (nowUs >= header.Timestamp) m_Stats.LastEchoRttUs = nowUs - header.Timestamp;
	return receive_status::IGNORED;
}

receive_status session_link::Receive(const packet_header& header, message& datagram, uint64_t nowUs, unseal_result unsealed) {
	if (datagram.Size() != HeaderSize + header.PayloadSize || datagram.Size() > MaxDatagramSize) return receive_status::MALFORMED;
	if (header.ClientId != m_ClientId || !IsKnownSignature(header.Signature, nowUs)) return receive_status::BAD_SIGNATURE;

	const std::span<uint8_t> bytes = datagram.Data();
	const uint64_t datagramSize = bytes.size();
	// Not sealed: the server has no key for a session it does not know. Its header repeats one of our Signatures.
	if (m_Role == session_role::CLIENT && header.PacketNumber == 0 && header.Flags == packet_flags::NONE) {
		const std::span<const uint8_t> control = UnsealedPayloadOf(bytes, data_type::CONTROL);
		if (control.size() == 1 && control[0] == static_cast<uint8_t>(control_type::UNKNOWN_SESSION)) return receive_status::UNKNOWN_SESSION;
	}
	// Number 0 marks a packet that is not sealed.
	if (header.PacketNumber == 0 || header.PayloadSize < PacketTagSize) return receive_status::BAD_MAC;

	const uint32_t textSize = header.PayloadSize - PacketTagSize;
	const std::span<uint8_t> text = bytes.subspan(HeaderSize, textSize);
	crypto::mac tag;
	std::memcpy(tag.data(), bytes.data() + HeaderSize + textSize, PacketTagSize);
	if (HasFlag(header.Flags, packet_flags::ECHO_REPLY)) return ReceiveEchoReply(header, text, tag, datagramSize, nowUs);

	if (!IsNewPacket(header.PacketNumber)) {
		++m_Stats.DuplicatesDropped;
		return receive_status::REPLAYED;
	}
	// The reply is the packet as it came, still sealed: only its sender can open it.
	std::array<uint8_t, MaxDatagramSize> reply;
	const bool isEchoRequest = HasFlag(header.Flags, packet_flags::ECHO_REQUEST);
	if (isEchoRequest) std::memcpy(reply.data(), bytes.data(), bytes.size());
	if (unsealed == unseal_result::BAD_MAC) return receive_status::BAD_MAC;
	if (unsealed != unseal_result::OPENED && !crypto::OpenPacket(text, tag, m_ReceiveKey, header.PacketNumber, bytes.first(HeaderSize))) {
		return receive_status::BAD_MAC;
	}
	MarkPacket(header.PacketNumber);
	if (m_Transport == transport_type::UDP) m_Feedback.Record(header.PacketNumber, nowUs);
	m_Clock.AddInbound(header.Timestamp, nowUs);
	m_Stats.PeerClock = m_Clock.Estimate();
	if (m_BestTimestamp == 0 || static_cast<int64_t>(nowUs - header.Timestamp) < static_cast<int64_t>(m_BestArrivalUs - m_BestTimestamp)) {
		m_BestTimestamp = header.Timestamp;
		m_BestArrivalUs = nowUs;
	}

	// Server: the client switched to the proposed Signature.
	if (m_ProposedSignature != 0 && header.Signature == m_ProposedSignature) {
		RollSignature(m_ProposedSignature, nowUs);
		m_ProposedSignature = 0;
	}
	// Client: the server switched too.
	if (m_PreviousSignatureExpiryUs == UINT64_MAX && header.Signature == m_Signature) {
		m_PreviousSignatureExpiryUs = nowUs + 2 * MsToUs(m_Config.HeartbeatMs);
	}

	m_LastReceiveUs = nowUs;
	++m_Stats.DatagramsReceived;
	m_Stats.BytesReceived += datagramSize;

	if (isEchoRequest) {
		reply[offsetof(packet_header, Flags)] = static_cast<uint8_t>(packet_flags::ECHO_REPLY);
		++m_Stats.DatagramsSent;
		m_Stats.BytesSent += datagramSize;
		m_Host.SendDatagram(*this, { reply.data(), static_cast<size_t>(datagramSize) }, datagram_route::PEER, {});
	}

	// From here on, the datagram is the opened header and frames, without the tag.
	datagram.SetData(0, HeaderSize + textSize);
	ProcessAcks(header.Ack, header.AckBits, nowUs);
	return ReceiveFrames(header, datagram, nowUs);
}

// The rank of a frame's status in its packet's.
static int RankOf(receive_status status) noexcept {
	switch (status) {
		case receive_status::ACCEPTED: return 0;
		case receive_status::IGNORED: return 1;
		case receive_status::PROBE_ACKED: return 3;
		default: return 2;
	}
}

static bool IsFeedback(const frame& value) noexcept {
	return value.Type == data_type::CONTROL && !value.Data.empty() && value.Data[0] == static_cast<uint8_t>(control_type::FEEDBACK);
}

receive_status session_link::ReceiveFrames(const packet_header& header, message& datagram, uint64_t nowUs) {
	// Read from this view: the last frame may move the datagram.
	const std::span<const uint8_t> frames = std::as_const(datagram).Data().subspan(HeaderSize);
	receive_status result = receive_status::ACCEPTED;
	bool isEliciting = m_Transport != transport_type::UDP;
	uint32_t offset = 0;
	while (offset < frames.size()) {
		frame value;
		if (!ReadFrame(frames, offset, value)) return receive_status::MALFORMED;
		if (!isEliciting && !IsFeedback(value)) {
			isEliciting = true;
			m_Feedback.Elicit(nowUs);
		}
		const bool isLast = offset == frames.size();
		receive_status status;
		switch (value.Type) {
			case data_type::CONTROL: status = ReceiveControl(header, value.Data, nowUs); break;
			case data_type::COMMAND: status = ReceiveReliable(header, value, datagram, isLast); break;
			case data_type::AUDIO:
			case data_type::VIDEO:
			case data_type::RAW: status = ReceiveUnreliable(header, value, datagram, isLast, nowUs); break;
			// Handshake answers resent after the session opened.
			default: status = receive_status::IGNORED; break;
		}
		if (status == receive_status::MALFORMED || status == receive_status::DISCONNECTED) return status;
		if (RankOf(status) > RankOf(result)) result = status;
	}
	return result;
}

unseal_result session_link::Unseal(const crypto::secret_key& receiveKey, const packet_header& header, message& datagram) noexcept {
	// What Receive drops before opening, or opens otherwise, it gets sealed.
	if (datagram.Size() != HeaderSize + header.PayloadSize || datagram.Size() > MaxDatagramSize) return unseal_result::SEALED;
	if (header.PacketNumber == 0 || header.PayloadSize < PacketTagSize) return unseal_result::SEALED;
	if (HasFlag(header.Flags, packet_flags::ECHO_REQUEST) || HasFlag(header.Flags, packet_flags::ECHO_REPLY)) return unseal_result::SEALED;

	const std::span<uint8_t> bytes = datagram.Data();
	const uint32_t textSize = header.PayloadSize - PacketTagSize;
	crypto::mac tag;
	std::memcpy(tag.data(), bytes.data() + HeaderSize + textSize, PacketTagSize);
	const bool isOpened = crypto::OpenPacket(bytes.subspan(HeaderSize, textSize), tag, receiveKey, header.PacketNumber, bytes.first(HeaderSize));
	return isOpened ? unseal_result::OPENED : unseal_result::BAD_MAC;
}

receive_status session_link::ReceiveControl(const packet_header& header, std::span<const uint8_t> payload, uint64_t nowUs) {
	if (payload.empty()) return receive_status::MALFORMED;

	switch (static_cast<control_type>(payload[0])) {
		case control_type::HEARTBEAT: {
			heartbeat_payload heartbeat;
			if (!ReadPayload(payload, heartbeat)) return receive_status::MALFORMED;
			// Older than the last one: a late copy must not undo a Signature roll.
			if (header.Timestamp <= m_EchoTimestamp) {
				++m_Stats.DuplicatesDropped;
				return receive_status::IGNORED;
			}
			m_EchoTimestamp = header.Timestamp;
			m_EchoReceivedUs = nowUs;

			const uint64_t echoTimestamp = heartbeat.EchoTimestamp;
			const uint64_t echoHoldUs = heartbeat.EchoHoldUs;
			// Held longer than the round trip: not an echo of ours to measure by.
			const bool isEchoValid = echoTimestamp != 0 && nowUs >= echoTimestamp + echoHoldUs;
			if (isEchoValid) AddRttSample(nowUs - echoTimestamp - echoHoldUs);
			// Over TCP the only outbound samples (over UDP, FEEDBACK has given them already). A packet waits there behind
			// the ones before it: the lowest of the peer's report places the line, our echoed one tells the queueing now.
			if (heartbeat.BestTimestamp != 0) m_Clock.AddOutboundLowest(heartbeat.BestTimestamp, heartbeat.BestArrivalUs);
			if (isEchoValid && header.Timestamp >= echoHoldUs) m_Clock.AddOutbound(echoTimestamp, header.Timestamp - echoHoldUs);
			m_Stats.PeerClock = m_Clock.Estimate();

			const uint32_t nextSignature = heartbeat.NextSignature;
			if (m_Role == session_role::CLIENT && nextSignature != 0 && nextSignature != m_Signature && nextSignature != m_PreviousSignature) {
				RollSignature(nextSignature, nowUs);
			}
			// The peer has no round-trip time yet: answered now, not a period later. The answer echoes, so is not answered.
			if (echoTimestamp == 0) SendHeartbeat(nowUs);
			return receive_status::ACCEPTED;
		}
		case control_type::DISCONNECT: {
			disconnect_payload disconnect;
			if (!ReadPayload(payload, disconnect)) return receive_status::MALFORMED;
			m_PeerCloseReason = disconnect.Reason;
			return receive_status::DISCONNECTED;
		}
		case control_type::PROBE: {
			if (m_Role != session_role::CLIENT) return receive_status::IGNORED;
			probe_payload probe;
			if (!ReadPayload(payload, probe)) return receive_status::MALFORMED;
			probe.Type = control_type::PROBE_ACK;
			AppendControl(BytesOf(probe), nowUs);
			return receive_status::ACCEPTED;
		}
		case control_type::PROBE_ACK: {
			if (m_Role != session_role::SERVER) return receive_status::IGNORED;
			probe_payload probeAck;
			if (!ReadPayload(payload, probeAck)) return receive_status::MALFORMED;
			m_ProbeNonce = probeAck.Nonce;
			return receive_status::PROBE_ACKED;
		}
		case control_type::FEEDBACK: {
			if (m_Transport != transport_type::UDP) return receive_status::IGNORED;
			const bool isValid = ReadFeedback(payload, [this](uint64_t packetNumber, bool isReceived, uint64_t arrivalUs) {
				OnPacketReport(packetNumber, isReceived, arrivalUs);
			});
			m_Congestion.Update(m_SmoothedRttUs, nowUs);
			OnRateUpdated();
			m_Stats.PeerClock = m_Clock.Estimate();
			return isValid ? receive_status::ACCEPTED : receive_status::MALFORMED;
		}
		case control_type::RECEIVED: {
			if (m_Transport != transport_type::UDP) return receive_status::IGNORED;
			received_payload received;
			if (!ReadPayload(payload, received) || payload.size() - sizeof(received) > ReliableWindow / 8) return receive_status::MALFORMED;
			ProcessReceived(received.FirstSequence, payload.subspan(sizeof(received)), nowUs);
			return receive_status::ACCEPTED;
		}
		// Handled before opening: a sealed one is not what the server sends.
		case control_type::UNKNOWN_SESSION:
			return receive_status::IGNORED;
		default:
			return receive_status::MALFORMED;
	}
}

receive_status session_link::StatusOf(fragment_assembly::result result) noexcept {
	switch (result) {
		case fragment_assembly::result::ADDED:
		case fragment_assembly::result::COMPLETE: return receive_status::ACCEPTED;
		case fragment_assembly::result::DUPLICATE: return receive_status::IGNORED;
		case fragment_assembly::result::TOO_LARGE: return receive_status::TOO_LARGE;
		case fragment_assembly::result::NO_MEMORY: return receive_status::NO_MEMORY;
		default: return receive_status::MALFORMED;
	}
}

void session_link::MarkSeen(unreliable_channel& channel, uint32_t sequence) noexcept {
	if (channel.Highest == 0) {
		channel.Highest = sequence;
		channel.Seen = 1;
		return;
	}
	const int32_t ahead = Distance(channel.Highest, sequence);
	if (ahead > 0) {
		channel.Seen = ahead >= 64 ? 0 : channel.Seen << ahead;
		channel.Seen |= 1;
		channel.Highest = sequence;
	}
	else {
		const uint32_t behind = channel.Highest - sequence;
		if (behind < 64) channel.Seen |= uint64_t{ 1 } << behind;
	}
}

bool session_link::WasSeen(const unreliable_channel& channel, uint32_t sequence, bool isWhole) noexcept {
	if (channel.Highest == 0 || Distance(channel.Highest, sequence) > 0) return false;
	const uint32_t behind = channel.Highest - sequence;
	// Too old to tell. Each fragment leaves once and the packet window drops copies, so a whole message is new: it is only
	// late, as when two threads' batches leave in either order. A fragment may belong to a message completed or dropped.
	if (behind >= ReplayWindow) return !isWhole;
	return ((channel.Seen >> behind) & 1) != 0;
}

void session_link::Stamp(message& received, const packet_header& header, const frame& value) const noexcept {
	received.Info.ClientId = m_ClientId;
	received.Info.Type = value.Type;
	received.Info.Sequence = value.Sequence;
	received.Info.SenderTimestamp = header.Timestamp;
}

message session_link::TakeFrame(const frame& value, message& datagram, bool isLast) {
	const uint32_t size = static_cast<uint32_t>(value.Data.size());
	if (isLast) {
		datagram.SetData(static_cast<uint32_t>(value.Data.data() - datagram.Buffer().data()), size);
		return std::move(datagram);
	}
	message copy = m_Pool.Acquire(size);
	if (copy && size != 0) std::memcpy(copy.Data().data(), value.Data.data(), size);
	return copy;
}

void session_link::Deliver(message& received) {
	++m_Stats.MessagesDelivered;
	m_Host.DeliverMessage(*this, received);
}

receive_status session_link::ReceiveUnreliable(const packet_header& header, const frame& value, message& datagram, bool isLast,
	uint64_t nowUs) {
	unreliable_channel& channel = m_Unreliable[static_cast<size_t>(ChannelOf(value.Type))];
	const uint32_t sequence = value.Sequence;
	if (sequence == 0) return receive_status::MALFORMED;
	if (WasSeen(channel, sequence, value.FragmentCount == 1)) {
		++m_Stats.DuplicatesDropped;
		return receive_status::IGNORED;
	}

	if (value.FragmentCount == 1) {
		if (value.Data.size() > m_Config.MaxMessageSize) return receive_status::TOO_LARGE;
		message received = TakeFrame(value, datagram, isLast);
		if (!received) return receive_status::NO_MEMORY;
		MarkSeen(channel, sequence);
		Stamp(received, header, value);
		Deliver(received);
		return receive_status::ACCEPTED;
	}

	fragment_assembly* assembly = nullptr;
	for (fragment_assembly& partial : channel.Partials) {
		if (partial.IsActive() && partial.Sequence == sequence) {
			assembly = &partial;
			break;
		}
	}

	if (assembly == nullptr) {
		// A free slot, or else the oldest message.
		assembly = &channel.Partials[0];
		for (fragment_assembly& partial : channel.Partials) {
			if (!partial.IsActive()) {
				assembly = &partial;
				break;
			}
			if (Distance(partial.Sequence, assembly->Sequence) > 0) assembly = &partial;
		}
		if (assembly->IsActive()) {
			MarkSeen(channel, assembly->Sequence);
			++m_Stats.IncompleteDropped;
			assembly->Clear();
		}

		const fragment_assembly::result started = assembly->Begin(m_Pool, sequence, value.FragmentCount, m_Config.MaxMessageSize, nowUs + ReassemblyTimeoutUs());
		if (started != fragment_assembly::result::ADDED) {
			// Its other fragments are dropped as already seen.
			MarkSeen(channel, sequence);
			return StatusOf(started);
		}
	}
	else if (assembly->FragmentCount != value.FragmentCount) {
		return receive_status::MALFORMED;
	}

	const fragment_assembly::result added = assembly->Add(value.FragmentIndex, value.Data);
	switch (added) {
		case fragment_assembly::result::ADDED:
			return receive_status::ACCEPTED;
		case fragment_assembly::result::DUPLICATE:
			++m_Stats.DuplicatesDropped;
			return receive_status::IGNORED;
		case fragment_assembly::result::COMPLETE: {
			MarkSeen(channel, sequence);
			message received = std::move(assembly->Data);
			assembly->Clear();
			Stamp(received, header, value);
			Deliver(received);
			return receive_status::ACCEPTED;
		}
		default:
			// The whole message is dropped.
			MarkSeen(channel, sequence);
			assembly->Clear();
			return StatusOf(added);
	}
}

receive_status session_link::ReceiveReliable(const packet_header& header, const frame& value, message& datagram, bool isLast) {
	const uint32_t sequence = value.Sequence;
	const int32_t ahead = Distance(m_Ack, sequence);
	// Sent once, in order: any other COMMAND was copied, or the one before it was removed from the connection.
	if (m_Transport == transport_type::TCP && ahead != 1) return receive_status::MALFORMED;
	if (ahead <= 0) {
		// Delivered already: the acknowledgement was lost, send it again.
		m_IsAckPending = true;
		++m_Stats.DuplicatesDropped;
		return receive_status::IGNORED;
	}
	// The sender never has more than ReliableWindow COMMANDs in flight.
	if (ahead > static_cast<int32_t>(ReliableWindow)) return receive_status::MALFORMED;
	if (value.FragmentCount > MaxReliableFragments) return receive_status::TOO_LARGE;

	m_Incoming.Reserve(m_Ack + 1, static_cast<uint32_t>(ahead));
	reliable_incoming& slot = m_Incoming.At(sequence);
	if (slot.IsComplete) {
		m_IsAckPending = true;
		if (ahead > static_cast<int32_t>(AckBitsReach)) m_IsReceivedPending = true;
		++m_Stats.DuplicatesDropped;
		return receive_status::IGNORED;
	}
	if (slot.Assembly.IsActive() && slot.Assembly.FragmentCount != value.FragmentCount) return receive_status::MALFORMED;

	if (value.FragmentCount == 1) {
		if (value.Data.size() > m_Config.MaxReliableMessageSize) return receive_status::TOO_LARGE;
		// Kept until the COMMANDs before it arrive. Not acknowledged when the pool is full: the sender resends it.
		slot.Assembly.Data = TakeFrame(value, datagram, isLast);
		if (!slot.Assembly.Data) return receive_status::NO_MEMORY;
	}
	else {
		if (!slot.Assembly.IsActive()) {
			const fragment_assembly::result started = slot.Assembly.Begin(m_Pool, sequence, value.FragmentCount, m_Config.MaxReliableMessageSize, 0);
			if (started != fragment_assembly::result::ADDED) return StatusOf(started);
		}
		const fragment_assembly::result added = slot.Assembly.Add(value.FragmentIndex, value.Data);
		if (added == fragment_assembly::result::DUPLICATE) {
			++m_Stats.DuplicatesDropped;
			return receive_status::IGNORED;
		}
		if (added == fragment_assembly::result::ADDED) return receive_status::ACCEPTED;
		if (added != fragment_assembly::result::COMPLETE) {
			// Dropped whole: the sender resends it.
			slot.Assembly.Clear();
			return StatusOf(added);
		}
	}

	slot.IsComplete = true;
	slot.After = sequence - value.OrderGap;
	Stamp(slot.Assembly.Data, header, value);
	if (m_Transport == transport_type::UDP) {
		m_IsAckPending = true;
		if (ahead > static_cast<int32_t>(AckBitsReach)) m_IsReceivedPending = true;
	}
	DeliverReliable(sequence);
	return receive_status::ACCEPTED;
}

bool session_link::IsDeliveredReliable(uint32_t sequence) noexcept {
	return Distance(m_Ack, sequence) <= 0 || m_Incoming.At(sequence).IsDelivered;
}

void session_link::DeliverReliable(uint32_t sequence) {
	if (!IsDeliveredReliable(m_Incoming.At(sequence).After)) {
		++m_HeldCount;
		UpdateAckBits();
		return;
	}
	DeliverSlot(sequence);
	// A held COMMAND waits for an earlier one: only those after this one may follow it, in one pass.
	for (uint32_t next = sequence + 1; m_HeldCount != 0; ++next) {
		const int32_t ahead = Distance(m_Ack, next);
		if (ahead > static_cast<int32_t>(m_Incoming.Capacity())) break;
		if (ahead <= 0) continue;
		const reliable_incoming& slot = m_Incoming.At(next);
		if (!slot.IsComplete || slot.IsDelivered || !IsDeliveredReliable(slot.After)) continue;
		--m_HeldCount;
		DeliverSlot(next);
	}
}

void session_link::DeliverSlot(uint32_t sequence) {
	reliable_incoming& slot = m_Incoming.At(sequence);
	message received = std::move(slot.Assembly.Data);
	slot.Assembly.Clear();
	slot.IsDelivered = true;
	for (;;) {
		reliable_incoming& first = m_Incoming.At(m_Ack + 1);
		if (!first.IsDelivered) break;
		first.IsComplete = false;
		first.IsDelivered = false;
		++m_Ack;
	}
	// Before delivering: the application may send from DeliverMessage, and every packet carries Ack and AckBits.
	UpdateAckBits();
	Deliver(received);
}

uint16_t session_link::NextOrderGap(uint32_t sequence, bool isBulk) noexcept {
	uint32_t& last = m_LastOfLane[isBulk ? 1 : 0];
	// Further back, the receiver has delivered everything up to sequence - ReliableWindow.
	const uint16_t gap = static_cast<uint16_t>((std::min)(sequence - last, ReliableWindow));
	last = sequence;
	return gap;
}

void session_link::UpdateAckBits() noexcept {
	// The ring holds the sequences m_Ack + 1 .. m_Ack + Capacity(); bit i is m_Ack + 2 + i.
	const uint32_t lastOffset = (std::min)(m_Incoming.Capacity(), AckBitsReach);
	uint32_t bits = 0;
	for (uint32_t offset = 2; offset <= lastOffset; ++offset) {
		if (m_Incoming.At(m_Ack + offset).IsComplete) bits |= 1u << (offset - 2);
	}
	m_AckBits = bits;
}

void session_link::AppendReceived(uint64_t nowUs) {
	m_IsReceivedPending = false;
	uint32_t lastOffset = m_Incoming.Capacity();
	while (lastOffset > AckBitsReach && !m_Incoming.At(m_Ack + lastOffset).IsComplete) --lastOffset;
	if (lastOffset <= AckBitsReach) return;

	std::array<uint8_t, sizeof(received_payload) + ReliableWindow / 8> payload{};
	received_payload received;
	received.FirstSequence = m_Ack + AckBitsReach + 1;
	std::memcpy(payload.data(), &received, sizeof(received));
	uint8_t* bitmap = payload.data() + sizeof(received);
	for (uint32_t offset = AckBitsReach + 1; offset <= lastOffset; ++offset) {
		const uint32_t bit = offset - AckBitsReach - 1;
		if (m_Incoming.At(m_Ack + offset).IsComplete) bitmap[bit / 8] |= static_cast<uint8_t>(1u << (bit % 8));
	}
	AppendControl({ payload.data(), sizeof(received) + (lastOffset - AckBitsReach - 1) / 8 + 1 }, nowUs);
}

// ====================================================================================================================
// session_link: timers

void session_link::Tick(uint64_t nowUs) {
	for (unreliable_channel& channel : m_Unreliable) {
		for (fragment_assembly& partial : channel.Partials) {
			if (partial.IsActive() && nowUs >= partial.ExpiryUs) {
				MarkSeen(channel, partial.Sequence);
				++m_Stats.IncompleteDropped;
				partial.Clear();
			}
		}
	}

	ResendLost(nowUs);
	for (uint32_t sequence = m_OldestUnacked; sequence != m_NextReliableSequence; ++sequence) {
		reliable_outgoing& slot = m_Outgoing.At(sequence);
		if (slot.Transmissions == 0 || slot.IsQueued || nowUs < slot.NextResendUs) continue;
		slot.ResendDelayUs = (std::min)(slot.ResendDelayUs * 2, MaxResendDelayUs);
		if (IsPaced()) {
			ScheduleResend(sequence, slot, nowUs);
			continue;
		}
		Resend(sequence, slot, nowUs);
		slot.NextResendUs = nowUs + slot.ResendDelayUs;
	}

	if (m_Transport == transport_type::UDP) {
		// Reports later than this are not waited for: the packet neither arrived nor was lost.
		const uint64_t reportWaitUs = 1'000'000 + 4 * m_SmoothedRttUs;
		if (nowUs > reportWaitUs) m_History.Expire(nowUs - reportWaitUs);
	}

	if (nowUs >= m_NextHeartbeatUs) SendHeartbeat(nowUs);
	FlushAck(nowUs);
	if (m_PreviousSignature != 0 && nowUs >= m_PreviousSignatureExpiryUs) m_PreviousSignature = 0;
}

void session_link::FlushAck(uint64_t nowUs) {
	Release(nowUs);
	AppendFeedback(nowUs);
	if (m_IsReceivedPending) AppendReceived(nowUs);
	if (m_PendingSize != 0 || m_IsAckPending) SendPending(nowUs);
}

// ====================================================================================================================
// server_session

// The amplification limit is checked before each PROBE.
static constexpr uint64_t ProbeDatagramSize = HeaderSize + FrameHeaderSize + sizeof(probe_payload) + PacketTagSize;

std::unique_ptr<session_definition> server_session::MakeDefinition(const session_config& config, nv::log_sink* logSink) {
	using guard_state = session_definition::GUARD_STATE_E;
	using state = session_state;
	using event = session_event;
	using transition = session_transition;
	using guard = session_guard;
	using action = session_action;

	auto definition = std::make_unique<session_definition>("server_session", state::AUTHENTICATING);
	definition->SetLogSink(logSink);

	definition->CreateState(state::AUTHENTICATING, "AUTHENTICATING");
	definition->CreateState(state::CONNECTED, "CONNECTED");
	definition->CreateState(state::MIGRATING, "MIGRATING");
	definition->CreateState(state::CLOSED, "CLOSED");

	definition->CreateEvent(event::ACCEPT, "ACCEPT");
	definition->CreateEvent(event::REJECT, "REJECT");
	definition->CreateEvent(event::CLOSE, "CLOSE");
	definition->CreateEvent(event::PEER_DISCONNECTED, "PEER_DISCONNECTED");
	definition->CreateEvent(event::AUTH_REPEATED, "AUTH_REPEATED");
	definition->CreateEvent(event::MIGRATION_CANDIDATE, "MIGRATION_CANDIDATE");
	definition->CreateEvent(event::PROBE_ACKED, "PROBE_ACKED");

	definition->CreateTimer(session_timer::AUTH_TIMEOUT, "AUTH_TIMEOUT", std::chrono::milliseconds(config.AuthTimeoutMs));

	definition->CreateTransition(transition::TO_CONNECTED_ACCEPTED, "TO_CONNECTED_ACCEPTED", state::CONNECTED);
	definition->CreateTransition(transition::TO_MIGRATING, "TO_MIGRATING", state::MIGRATING);
	definition->CreateTransition(transition::TO_CONNECTED_MIGRATED, "TO_CONNECTED_MIGRATED", state::CONNECTED);
	definition->CreateTransition(transition::TO_CONNECTED_MIGRATION_FAILED, "TO_CONNECTED_MIGRATION_FAILED", state::CONNECTED);
	definition->CreateTransition(transition::TO_CLOSED_REJECTED, "TO_CLOSED_REJECTED", state::CLOSED);
	definition->CreateTransition(transition::TO_CLOSED_AUTH_TIMEOUT, "TO_CLOSED_AUTH_TIMEOUT", state::CLOSED);
	definition->CreateTransition(transition::TO_CLOSED_REQUESTED, "TO_CLOSED_REQUESTED", state::CLOSED);
	definition->CreateTransition(transition::TO_CLOSED_BY_PEER, "TO_CLOSED_BY_PEER", state::CLOSED);
	definition->CreateTransition(transition::TO_CLOSED_IDLE, "TO_CLOSED_IDLE", state::CLOSED);
	definition->CreateTransition(transition::TO_CLOSED_RELIABLE_TIMEOUT, "TO_CLOSED_RELIABLE_TIMEOUT", state::CLOSED);

	// The state transitions are exclusive: a COMMAND timing out wins over idleness, which wins over the migration deadline.
	definition->CreateGuard(guard::IS_RELIABLE_TIMED_OUT, "IS_RELIABLE_TIMED_OUT",
		[](const server_session& session, const session_event_info& info, const state&, const guard&) {
			return session.m_Link.IsReliableTimedOut(info.NowUs) ? guard_state::OPENED : guard_state::CLOSED;
		});
	definition->CreateGuard(guard::IS_IDLE, "IS_IDLE",
		[](const server_session& session, const session_event_info& info, const state&, const guard&) {
			const bool isIdle = session.m_Link.IsIdle(info.NowUs) && !session.m_Link.IsReliableTimedOut(info.NowUs);
			return isIdle ? guard_state::OPENED : guard_state::CLOSED;
		});
	definition->CreateGuard(guard::IS_MIGRATION_EXPIRED, "IS_MIGRATION_EXPIRED",
		[](const server_session& session, const session_event_info& info, const state&, const guard&) {
			const bool isExpired = info.NowUs >= session.m_MigrationDeadlineUs
				&& !session.m_Link.IsIdle(info.NowUs) && !session.m_Link.IsReliableTimedOut(info.NowUs);
			return isExpired ? guard_state::OPENED : guard_state::CLOSED;
		});
	// A TCP session is its connection: a packet from elsewhere cannot be the client.
	definition->CreateGuard(guard::IS_MIGRATION_ALLOWED, "IS_MIGRATION_ALLOWED",
		[](const server_session& session, const session_event_info& info, const state&, const guard&) {
			const bool isAllowed = session.m_Link.Transport() == transport_type::UDP && info.NowUs >= session.m_NextMigrationAllowedUs;
			return isAllowed ? guard_state::OPENED : guard_state::CLOSED;
		});
	// The candidate itself answered the last PROBE: the client receives there.
	definition->CreateGuard(guard::IS_PROBE_ANSWERED, "IS_PROBE_ANSWERED",
		[](const server_session& session, const session_event_info& info, const state&, const guard&) {
			const bool isAnswered = session.m_Candidate.IsValid() && info.From == session.m_Candidate
				&& session.m_Link.ProbeNonce() == session.m_ProbeNonce;
			return isAnswered ? guard_state::OPENED : guard_state::CLOSED;
		});

	// Entry actions get the state entered.
	definition->CreateAction(action::MIRROR_STATE, "MIRROR_STATE",
		[](server_session& session, const session_event_info&, const state& entered, const action&) { session.m_State = entered; });
	definition->CreateAction(action::TICK_LINK, "TICK_LINK",
		[](server_session& session, const session_event_info& info, const state&, const action&) { session.m_Link.Tick(info.NowUs); });
	definition->CreateAction(action::SEND_ACCEPT, "SEND_ACCEPT",
		[](server_session& session, const session_event_info& info, const state&, const action&) {
			// The session starts now: idle time and heartbeats count from the ACCEPT.
			session.m_Link.Restart(info.NowUs);
			session.SendAccept(info.NowUs);
		});
	definition->CreateAction(action::RESEND_ACCEPT, "RESEND_ACCEPT",
		[](server_session& session, const session_event_info& info, const state&, const action&) { session.SendAccept(info.NowUs); });
	definition->CreateAction(action::SEND_PENDING, "SEND_PENDING",
		[](server_session& session, const session_event_info& info, const state&, const action&) {
			const auth_type pending = auth_type::PENDING;
			session.m_Link.SendAuth(BytesOf(pending), info.NowUs);
		});
	definition->CreateAction(action::SEND_REJECT, "SEND_REJECT",
		[](server_session& session, const session_event_info& info, const state&, const action&) {
			session.SendReject(info.Reason == close_reason::NONE ? close_reason::AUTH_REJECTED : info.Reason, info.NowUs);
		});
	definition->CreateAction(action::REJECT_AUTH_TIMEOUT, "REJECT_AUTH_TIMEOUT",
		[](server_session& session, const session_event_info& info, const state&, const action&) {
			session.SendReject(close_reason::AUTH_TIMEOUT, info.NowUs);
		});
	definition->CreateAction(action::SEND_DISCONNECT, "SEND_DISCONNECT",
		[](server_session& session, const session_event_info& info, const state&, const action&) {
			session.m_CloseReason = info.Reason == close_reason::NONE ? close_reason::KICKED : info.Reason;
			session.m_Link.SendDisconnect(session.m_CloseReason, info.NowUs);
		});
	definition->CreateAction(action::DISCONNECT_IDLE, "DISCONNECT_IDLE",
		[](server_session& session, const session_event_info& info, const state&, const action&) {
			session.m_CloseReason = close_reason::IDLE_TIMEOUT;
			session.m_Link.SendDisconnect(session.m_CloseReason, info.NowUs);
		});
	definition->CreateAction(action::DISCONNECT_RELIABLE_TIMEOUT, "DISCONNECT_RELIABLE_TIMEOUT",
		[](server_session& session, const session_event_info& info, const state&, const action&) {
			session.m_CloseReason = close_reason::RELIABLE_TIMEOUT;
			session.m_Link.SendDisconnect(session.m_CloseReason, info.NowUs);
		});
	definition->CreateAction(action::PEER_LEFT, "PEER_LEFT",
		[](server_session& session, const session_event_info& info, const state&, const action&) {
			session.m_CloseReason = info.Reason == close_reason::NONE ? close_reason::LEAVING : info.Reason;
		});
	// Entering MIGRATING, or replacing the candidate within it: the deadline counts from the first candidate.
	definition->CreateAction(action::START_MIGRATION, "START_MIGRATION",
		[](server_session& session, const session_event_info& info, const state&, const action&) {
			if (!session.m_Candidate.IsValid()) session.m_MigrationDeadlineUs = info.NowUs + MsToUs(MigrationTimeoutMs);
			session.m_Candidate = info.From;
			session.m_CandidateHighestTimestamp = info.Timestamp;
			session.m_CandidateBytesReceived = info.DatagramSize;
			session.m_CandidateBytesSent = 0;
			session.m_ProbeNonce = crypto::Random<uint64_t>();
			session.m_NextProbeUs = info.NowUs;
			session.TrySendProbe(info.NowUs);
		});
	definition->CreateAction(action::SEND_PROBE, "SEND_PROBE",
		[](server_session& session, const session_event_info& info, const state&, const action&) { session.TrySendProbe(info.NowUs); });
	definition->CreateAction(action::SWITCH_ADDRESS, "SWITCH_ADDRESS",
		[](server_session& session, const session_event_info& info, const state&, const action&) {
			const endpoint previous = session.m_Address;
			session.m_Address = session.m_Candidate;
			session.m_HighestTimestamp = (std::max)(session.m_HighestTimestamp, session.m_CandidateHighestTimestamp);
			// The PROBE_ACK may answer an earlier PROBE of the same nonce: the sample is then short, and the next ones fix it.
			const uint64_t probeRttUs = info.NowUs > session.m_LastProbeSentUs ? info.NowUs - session.m_LastProbeSentUs : 0;
			session.m_Link.ResetPath(probeRttUs, info.NowUs);
			session.ClearCandidate();
			session.m_State = state::CONNECTED;
			session.m_Host.OnSessionMigrated(session, previous);
		});
	definition->CreateAction(action::DROP_CANDIDATE, "DROP_CANDIDATE",
		[](server_session& session, const session_event_info& info, const state&, const action&) {
			session.ClearCandidate();
			session.m_NextMigrationAllowedUs = info.NowUs + MigrationRetryDelayUs;
		});
	// A transition action, so the host is told only when the session was accepted, not each time it enters CONNECTED.
	definition->CreateAction(action::NOTIFY_CONNECTED, "NOTIFY_CONNECTED",
		[](server_session& session, const session_event_info&, const state&, const action&) {
			session.m_State = state::CONNECTED;
			session.m_Host.OnSessionConnected(session);
		});
	definition->CreateAction(action::NOTIFY_CLOSED, "NOTIFY_CLOSED",
		[](server_session& session, const session_event_info&, const state&, const action&) {
			session.m_Host.OnSessionClosed(session, session.m_CloseReason);
		});

	// AUTHENTICATING
	definition->AddEntryAction(action::MIRROR_STATE, state::AUTHENTICATING);
	definition->AddTimer(session_timer::AUTH_TIMEOUT, state::AUTHENTICATING);
	definition->AddTransition(transition::TO_CLOSED_AUTH_TIMEOUT, session_timer::AUTH_TIMEOUT);
	definition->AddAction(action::REJECT_AUTH_TIMEOUT, transition::TO_CLOSED_AUTH_TIMEOUT);

	definition->AddTransition(transition::TO_CONNECTED_ACCEPTED, event::ACCEPT, state::AUTHENTICATING);
	definition->AddAction(action::SEND_ACCEPT, transition::TO_CONNECTED_ACCEPTED);
	definition->AddAction(action::NOTIFY_CONNECTED, transition::TO_CONNECTED_ACCEPTED);

	definition->AddTransition(transition::TO_CLOSED_REJECTED, event::REJECT, state::AUTHENTICATING);
	definition->AddTransition(transition::TO_CLOSED_REJECTED, event::CLOSE, state::AUTHENTICATING);
	definition->AddAction(action::SEND_REJECT, transition::TO_CLOSED_REJECTED);

	definition->AddAction(action::SEND_PENDING, event::AUTH_REPEATED, state::AUTHENTICATING);

	definition->AddTransition(transition::TO_CLOSED_BY_PEER, event::PEER_DISCONNECTED, state::AUTHENTICATING);

	// CONNECTED and MIGRATING: messages flow in both, and they close the same way.
	for (const state open : { state::CONNECTED, state::MIGRATING }) {
		definition->AddEntryAction(action::MIRROR_STATE, open);
		definition->AddPeriodicAction(action::TICK_LINK, open);
		definition->AddTransition(transition::TO_CLOSED_RELIABLE_TIMEOUT, open);
		definition->AddTransition(transition::TO_CLOSED_IDLE, open);
		definition->AddTransition(transition::TO_CLOSED_REQUESTED, event::CLOSE, open);
		definition->AddTransition(transition::TO_CLOSED_BY_PEER, event::PEER_DISCONNECTED, open);
		definition->AddAction(action::RESEND_ACCEPT, event::AUTH_REPEATED, open);
	}
	definition->AddGuard(guard::IS_RELIABLE_TIMED_OUT, transition::TO_CLOSED_RELIABLE_TIMEOUT);
	definition->AddAction(action::DISCONNECT_RELIABLE_TIMEOUT, transition::TO_CLOSED_RELIABLE_TIMEOUT);
	definition->AddGuard(guard::IS_IDLE, transition::TO_CLOSED_IDLE);
	definition->AddAction(action::DISCONNECT_IDLE, transition::TO_CLOSED_IDLE);
	definition->AddAction(action::SEND_DISCONNECT, transition::TO_CLOSED_REQUESTED);
	definition->AddAction(action::PEER_LEFT, transition::TO_CLOSED_BY_PEER);

	// CONNECTED
	definition->AddTransition(transition::TO_MIGRATING, event::MIGRATION_CANDIDATE, state::CONNECTED);
	definition->AddGuard(guard::IS_MIGRATION_ALLOWED, transition::TO_MIGRATING);
	definition->AddAction(action::START_MIGRATION, transition::TO_MIGRATING);

	// MIGRATING
	definition->AddPeriodicAction(action::SEND_PROBE, state::MIGRATING);
	definition->AddAction(action::START_MIGRATION, event::MIGRATION_CANDIDATE, state::MIGRATING);

	definition->AddTransition(transition::TO_CONNECTED_MIGRATED, event::PROBE_ACKED, state::MIGRATING);
	definition->AddGuard(guard::IS_PROBE_ANSWERED, transition::TO_CONNECTED_MIGRATED);
	definition->AddAction(action::SWITCH_ADDRESS, transition::TO_CONNECTED_MIGRATED);

	definition->AddTransition(transition::TO_CONNECTED_MIGRATION_FAILED, state::MIGRATING);
	definition->AddGuard(guard::IS_MIGRATION_EXPIRED, transition::TO_CONNECTED_MIGRATION_FAILED);
	definition->AddAction(action::DROP_CANDIDATE, transition::TO_CONNECTED_MIGRATION_FAILED);

	// CLOSED
	definition->AddEntryAction(action::MIRROR_STATE, state::CLOSED);
	definition->AddEntryAction(action::NOTIFY_CLOSED, state::CLOSED);

	return definition;
}

server_session::server_session(const session_definition& definition, const session_config& config, message_pool& pool,
	server_session_host& host, transport_type transport, uint32_t clientId, uint32_t signature, const crypto::session_keys& keys,
	const endpoint& address, uint64_t nowUs)
	: m_Host(host), m_Config(config), m_Link(session_role::SERVER, transport, m_Config, pool, *this), m_Address(address),
	  m_Fsm(definition, *this, clientId) {
	m_Link.Open(clientId, signature, keys, nowUs);
}

bool server_session::Start() {
	return m_Fsm.Initialize();
}

void server_session::Accept(uint64_t nowUs) {
	m_Fsm.Invoke(session_event::ACCEPT, { close_reason::NONE, nowUs });
}

void server_session::Reject(close_reason reason, uint64_t nowUs) {
	m_Fsm.Invoke(session_event::REJECT, { reason, nowUs });
}

void server_session::Close(close_reason reason, uint64_t nowUs) {
	m_Fsm.Invoke(session_event::CLOSE, { reason, nowUs });
}

void server_session::RepeatAuth(uint64_t nowUs) {
	m_Fsm.Invoke(session_event::AUTH_REPEATED, { close_reason::NONE, nowUs });
}

receive_status server_session::Receive(const packet_header& header, message& datagram, const endpoint& from, uint64_t nowUs,
	unseal_result unsealed) {
	// Before the ACCEPT the client has no session to send messages with (DeliverMessage drops them); it may only tell it left.
	if (m_State == session_state::AUTHENTICATING) {
		const uint32_t datagramSize = datagram.Size();
		const receive_status status = m_Link.Receive(header, datagram, nowUs, unsealed);
		if (status == receive_status::DISCONNECTED) {
			m_Fsm.Invoke(session_event::PEER_DISCONNECTED, { m_Link.PeerCloseReason(), nowUs, from, datagramSize, header.Timestamp });
		}
		return status;
	}
	if (m_State != session_state::CONNECTED && m_State != session_state::MIGRATING) return receive_status::IGNORED;
	// The link may deliver the datagram in place, moving it.
	const uint32_t datagramSize = datagram.Size();
	const receive_status status = m_Link.Receive(header, datagram, nowUs, unsealed);
	if (!IsFromPeer(status)) return status;

	const session_event_info info{ m_Link.PeerCloseReason(), nowUs, from, datagramSize, header.Timestamp };
	if (status == receive_status::DISCONNECTED) {
		m_Fsm.Invoke(session_event::PEER_DISCONNECTED, info);
		return status;
	}

	if (from == m_Address) {
		m_HighestTimestamp = (std::max)(m_HighestTimestamp, header.Timestamp);
	}
	else if (m_Candidate.IsValid() && from == m_Candidate) {
		m_CandidateBytesReceived += datagramSize;
		m_CandidateHighestTimestamp = (std::max)(m_CandidateHighestTimestamp, header.Timestamp);
	}
	else if (header.Timestamp > (std::max)(m_HighestTimestamp, m_CandidateHighestTimestamp)) {
		// Newer than anything from the known addresses: the client moved, not a late or replayed copy.
		m_Fsm.Invoke(session_event::MIGRATION_CANDIDATE, info);
	}

	if (status == receive_status::PROBE_ACKED) m_Fsm.Invoke(session_event::PROBE_ACKED, info);
	return status;
}

void server_session::Tick(uint64_t nowUs) {
	m_Fsm.CyclicRoutine({ close_reason::NONE, nowUs });
}

void server_session::SendDatagram(session_link&, std::span<const uint8_t> datagram, datagram_route route, packet_contents contents) {
	if (route == datagram_route::PEER) {
		m_Host.SendDatagram(*this, m_Address, datagram, contents);
		return;
	}
	if (!m_Candidate.IsValid()) return;
	m_CandidateBytesSent += datagram.size();
	m_Host.SendDatagram(*this, m_Candidate, datagram, contents);
}

void server_session::DeliverMessage(session_link&, message& received) {
	if (m_State == session_state::AUTHENTICATING) return;
	m_Host.DeliverMessage(*this, received);
}

uint32_t server_session::NextSignature() {
	return m_Host.NextSignature();
}

void server_session::OnRateChanged(session_link&, uint64_t bytesPerSecond) {
	m_Host.OnSessionRateChanged(*this, bytesPerSecond);
}

void server_session::SendAccept(uint64_t nowUs) {
	const session_config& config = m_Link.Config();
	accept_payload accept;
	accept.HeartbeatMs = config.HeartbeatMs;
	accept.IdleTimeoutMs = config.IdleTimeoutMs;
	accept.MaxMessageSize = config.MaxMessageSize;
	accept.MaxReliableMessageSize = config.MaxReliableMessageSize;
	m_Link.SendAuth(BytesOf(accept), nowUs);
}

void server_session::SendReject(close_reason reason, uint64_t nowUs) {
	m_CloseReason = reason;
	reject_payload reject;
	reject.Reason = reason;
	m_Link.SendAuth(BytesOf(reject), nowUs);
}

void server_session::TrySendProbe(uint64_t nowUs) {
	if (!m_Candidate.IsValid() || nowUs < m_NextProbeUs) return;
	if (m_CandidateBytesSent + ProbeDatagramSize > UnvalidatedAmplification * m_CandidateBytesReceived) return;
	m_LastProbeSentUs = nowUs;
	m_NextProbeUs = nowUs + (std::max)(m_Link.RttUs() + m_Link.RttUs() / 2, MinProbeIntervalUs);
	m_Link.SendProbe(m_ProbeNonce, nowUs);
}

void server_session::ClearCandidate() noexcept {
	m_Candidate = {};
	m_CandidateHighestTimestamp = 0;
	m_CandidateBytesReceived = 0;
	m_CandidateBytesSent = 0;
	m_ProbeNonce = 0;
	m_NextProbeUs = 0;
	m_MigrationDeadlineUs = 0;
}

} // namespace net
