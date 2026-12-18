#pragma once

// net::message: one complete message received from a peer (a video frame, an audio chunk, a command), in a buffer
// taken from a net::message_pool. Move-only: a handler can read it in place, or std::move it to keep it, and the
// buffer returns to the pool when the last owner releases it, from any thread. Neither path copies the data.
//
// net::message_pool: buffers in power-of-two size classes from 2 KB (one datagram) to the largest message allowed,
// each class with its own free list, so a buffer is recycled without a system allocation. The memory reserved
// (buffers in use + cached) never exceeds the pool's limit: when a new buffer would pass it, cached buffers of other
// classes are freed first, and if that is not enough Acquire returns an empty message and the caller drops the data.
// The pool may be destroyed while messages are still held: their buffers are freed when released.

#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <new>
#include <span>
#include <utility>

#include "network_protocol.h"
#include "Tools/type_mutex.h"

namespace net {

struct message_info {
	uint32_t ServerId = 0;
	uint32_t ClientId = 0;
	data_type Type = data_type::UNKNOWN;
	uint32_t Sequence = 0;
	// The sender's steady clock in microseconds when the message was sent.
	uint64_t SenderTimestamp = 0;
};

class message_pool;

namespace detail {
	struct message_pool_core;

	// Allocated with its buffer right after it. 32 bytes, so the buffer keeps operator new's 16-byte alignment.
	struct message_block {
		message_pool_core* Core;
		// Next free block while cached in the pool.
		message_block* NextFree;
		uint32_t Capacity;
		uint8_t SizeClass;
		uint8_t Padding[11];

		uint8_t* Bytes() noexcept { return reinterpret_cast<uint8_t*>(this + 1); }
	};

	static_assert(sizeof(message_block) == 32 && __STDCPP_DEFAULT_NEW_ALIGNMENT__ >= 16);

	void ReleaseBlock(message_block* block) noexcept;
}

class message {
public:
	message_info Info;

	message() noexcept = default;
	~message() { Release(); }

	message(message&& other) noexcept
		: Info(other.Info), m_Block(std::exchange(other.m_Block, nullptr)),
		  m_Offset(std::exchange(other.m_Offset, 0u)), m_Size(std::exchange(other.m_Size, 0u)) {}

	message& operator=(message&& other) noexcept {
		if (this != &other) {
			Release();
			Info = other.Info;
			m_Block = std::exchange(other.m_Block, nullptr);
			m_Offset = std::exchange(other.m_Offset, 0u);
			m_Size = std::exchange(other.m_Size, 0u);
		}
		return *this;
	}

	message(const message&) = delete;
	message& operator=(const message&) = delete;

	bool IsEmpty() const noexcept { return m_Block == nullptr; }
	explicit operator bool() const noexcept { return m_Block != nullptr; }

	std::span<const uint8_t> Data() const noexcept { return { Begin(), m_Size }; }
	std::span<uint8_t> Data() noexcept { return { Begin(), m_Size }; }
	uint32_t Size() const noexcept { return m_Size; }

	// The whole buffer and the part of it that holds the message: the network receives into Buffer() and then calls
	// SetData so Data() skips the header (single datagram) or spans the reassembled fragments.
	std::span<uint8_t> Buffer() noexcept { return m_Block ? std::span<uint8_t>{ m_Block->Bytes(), m_Block->Capacity } : std::span<uint8_t>{}; }
	uint32_t Capacity() const noexcept { return m_Block ? m_Block->Capacity : 0; }
	bool SetData(uint32_t offset, uint32_t size) noexcept {
		if (!m_Block || offset > m_Block->Capacity || size > m_Block->Capacity - offset) return false;
		m_Offset = offset;
		m_Size = size;
		return true;
	}

	// Returns the buffer to its pool now instead of at destruction.
	void Release() noexcept {
		if (m_Block) detail::ReleaseBlock(std::exchange(m_Block, nullptr));
		m_Offset = 0;
		m_Size = 0;
		Info = {};
	}

private:
	friend class message_pool;

	explicit message(detail::message_block* block, uint32_t size) noexcept : m_Block(block), m_Size(size) {}

	uint8_t* Begin() const noexcept { return m_Block ? m_Block->Bytes() + m_Offset : nullptr; }

	detail::message_block* m_Block = nullptr;
	uint32_t m_Offset = 0;
	uint32_t m_Size = 0;
};

namespace detail {
	struct message_pool_core {
		// Size classes 2 KB << 0 .. 2 KB << 20 (2 GB).
		static constexpr uint32_t MaxSizeClasses = 21;

		struct size_class {
			nv::mutex Lock;
			message_block* FreeList = nullptr;
		};

		size_class Classes[MaxSizeClasses];
		const uint32_t MaxMessageSize;
		const uint32_t SizeClassCount;
		const size_t MemoryLimit;
		// Bytes allocated from the system: buffers in use and cached.
		std::atomic<size_t> ReservedBytes{ 0 };
		// One for the pool, one per buffer in use: the last one deletes the core.
		std::atomic<uint32_t> References{ 1 };
		std::atomic<bool> IsPoolDestroyed{ false };

		message_pool_core(size_t memoryLimit, uint32_t maxMessageSize, uint32_t sizeClassCount) noexcept
			: MaxMessageSize(maxMessageSize), SizeClassCount(sizeClassCount), MemoryLimit(memoryLimit) {}

		~message_pool_core() {
			for (uint32_t sizeClass = 0; sizeClass < SizeClassCount; ++sizeClass) FreeCached(sizeClass, SIZE_MAX);
		}

		static size_t BlockBytes(uint32_t capacity) noexcept { return sizeof(message_block) + capacity; }

		void FreeBlock(message_block* block) noexcept {
			ReservedBytes.fetch_sub(BlockBytes(block->Capacity), std::memory_order_relaxed);
			::operator delete(block);
		}

		// Frees cached blocks of a class until at least bytesWanted were freed. Returns the bytes freed.
		size_t FreeCached(uint32_t sizeClass, size_t bytesWanted) noexcept {
			size_t bytesFreed = 0;
			while (bytesFreed < bytesWanted) {
				message_block* block;
				{
					std::scoped_lock lock(Classes[sizeClass].Lock);
					block = Classes[sizeClass].FreeList;
					if (!block) break;
					Classes[sizeClass].FreeList = block->NextFree;
				}
				bytesFreed += BlockBytes(block->Capacity);
				FreeBlock(block);
			}
			return bytesFreed;
		}

		void DropReference() noexcept {
			if (References.fetch_sub(1, std::memory_order_acq_rel) == 1) delete this;
		}

		void Return(message_block* block) noexcept {
			if (IsPoolDestroyed.load(std::memory_order_acquire)) {
				FreeBlock(block);
			}
			else {
				size_class& sizeClass = Classes[block->SizeClass];
				std::scoped_lock lock(sizeClass.Lock);
				block->NextFree = sizeClass.FreeList;
				sizeClass.FreeList = block;
			}
			DropReference();
		}
	};

	inline void ReleaseBlock(message_block* block) noexcept { block->Core->Return(block); }
}

class message_pool {
public:
	static constexpr uint32_t SmallestBlockSize = 2048;
	static_assert(std::has_single_bit(SmallestBlockSize) && SmallestBlockSize >= MaxDatagramSize);

	static constexpr uint32_t LargestAllowedMessageSize = SmallestBlockSize << (detail::message_pool_core::MaxSizeClasses - 1);

	// memoryLimit: bytes of buffers in use and cached. maxMessageSize: largest message Acquire accepts.
	message_pool(size_t memoryLimit, uint32_t maxMessageSize)
		: m_Core(new detail::message_pool_core(memoryLimit, ClampMessageSize(maxMessageSize), SizeClassOf(ClampMessageSize(maxMessageSize)) + 1)) {}

	~message_pool() {
		m_Core->IsPoolDestroyed.store(true, std::memory_order_release);
		Trim();
		m_Core->DropReference();
	}

	message_pool(const message_pool&) = delete;
	message_pool& operator=(const message_pool&) = delete;

	// A message of `size` bytes (contents undefined), or an empty message when size passes MaxMessageSize or the
	// memory limit would be passed.
	message Acquire(uint32_t size) {
		if (size > m_Core->MaxMessageSize) return {};
		const uint32_t sizeClass = SizeClassOf(size);

		detail::message_block* block = PopCached(sizeClass);
		if (!block) block = Allocate(sizeClass);
		if (!block) return {};

		m_Core->References.fetch_add(1, std::memory_order_relaxed);
		return message(block, size);
	}

	// Frees every cached buffer; buffers in use are not affected.
	void Trim() noexcept {
		for (uint32_t sizeClass = 0; sizeClass < m_Core->SizeClassCount; ++sizeClass) m_Core->FreeCached(sizeClass, SIZE_MAX);
	}

	uint32_t MaxMessageSize() const noexcept { return m_Core->MaxMessageSize; }
	size_t MemoryLimit() const noexcept { return m_Core->MemoryLimit; }
	size_t ReservedBytes() const noexcept { return m_Core->ReservedBytes.load(std::memory_order_relaxed); }
	uint32_t BuffersInUse() const noexcept { return m_Core->References.load(std::memory_order_relaxed) - 1; }

	static constexpr uint32_t SizeClassOf(uint32_t size) noexcept {
		if (size <= SmallestBlockSize) return 0;
		return static_cast<uint32_t>(std::bit_width((size - 1) / SmallestBlockSize));
	}

private:
	static constexpr uint32_t ClampMessageSize(uint32_t size) noexcept {
		return size < LargestAllowedMessageSize ? size : LargestAllowedMessageSize;
	}

	detail::message_block* PopCached(uint32_t sizeClass) noexcept {
		auto& cached = m_Core->Classes[sizeClass];
		std::scoped_lock lock(cached.Lock);
		detail::message_block* block = cached.FreeList;
		if (block) cached.FreeList = block->NextFree;
		return block;
	}

	detail::message_block* Allocate(uint32_t sizeClass) {
		const uint32_t capacity = SmallestBlockSize << sizeClass;
		const size_t bytes = detail::message_pool_core::BlockBytes(capacity);
		if (!Reserve(bytes)) {
			// Make room by freeing cached buffers of the other classes, the largest first, then try once more.
			size_t bytesFreed = 0;
			for (uint32_t other = m_Core->SizeClassCount; other-- > 0 && bytesFreed < bytes;) {
				if (other != sizeClass) bytesFreed += m_Core->FreeCached(other, bytes - bytesFreed);
			}
			if (!Reserve(bytes)) return nullptr;
		}

		void* memory = ::operator new(bytes, std::nothrow);
		if (!memory) {
			m_Core->ReservedBytes.fetch_sub(bytes, std::memory_order_relaxed);
			return nullptr;
		}
		return new (memory) detail::message_block{ m_Core, nullptr, capacity, static_cast<uint8_t>(sizeClass), {} };
	}

	bool Reserve(size_t bytes) noexcept {
		size_t reserved = m_Core->ReservedBytes.load(std::memory_order_relaxed);
		do {
			if (reserved + bytes > m_Core->MemoryLimit) return false;
		} while (!m_Core->ReservedBytes.compare_exchange_weak(reserved, reserved + bytes, std::memory_order_relaxed));
		return true;
	}

	detail::message_pool_core* m_Core;
};

} // namespace net
