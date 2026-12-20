#pragma once

// nv::set: a collection of unique elements. The kind chooses how they are stored:
//
//   SetKind::Sorted     sorted (operator<), in a B-tree (default)
//   SetKind::Unordered  in no particular order, in a hash table (nv::Hash and operator==); faster to add, find and remove
//
//   nv::set<uint32_t> identifiers = { 5, 1, 3 };
//   identifiers.Add(4);                                  // false when an equal element is already in the set
//   if (identifiers.Contains(3)) { ... }
//   identifiers.Remove(1);
//   for (uint32_t identifier : identifiers) { ... }      // 3 4 5, in sorted order
//   if (const uint32_t* found = identifiers.Find(4)) { ... }
//   identifiers.RemoveMatching([](uint32_t identifier) { return identifier > 4; });
//   nv::set<nv::string, nv::SetKind::Unordered> seenNames;
//
// Sorted elements are compared with operator< only: two elements are equal when neither is before the other.
// Each node of the B-tree holds many elements next to each other, so the set allocates once per node instead of once
// per element, and a search reads a few nodes instead of following one pointer per element like std::set.
// Unordered elements are compared with operator==, and equal elements must have equal nv::Hash values. The hash table
// keeps all elements in one array, so adding allocates only when the table grows.
// Adding and removing move elements: pointers returned by Find and iterators are only valid until the set changes.
// Elements cannot be modified in place; remove one and add the new value instead.
// The B-tree and the hash table in set_internal are shared with nv::map (type_map.h).

#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <new>
#include <string_view>
#include <type_traits>
#include <utility>
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
#include <intrin.h>
#endif
// NV_SET_NO_SIMD defined: the hash table searches one slot at a time, as without SSE2 or NEON.
#if !defined(NV_SET_NO_SIMD) && (defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2) || defined(__SSE2__))
#define NV_SET_SSE2
#define NV_SET_GROUP
#include <emmintrin.h>
#ifdef _MSC_VER
#include <intrin.h>
#endif
#elif !defined(NV_SET_NO_SIMD) && (defined(_M_ARM64) || (defined(__aarch64__) && defined(__ARM_NEON)))
#define NV_SET_NEON
#define NV_SET_GROUP
#include <arm_neon.h>
#endif

#ifdef Assert
#define NV_SET_ASSERT(Expression) do { Assert(Expression); } while (0)
#else
#include <cassert>
#define NV_SET_ASSERT(Expression) assert(Expression)
#endif

namespace nv {

enum class SetKind : uint8_t { Sorted, Unordered };

// The hash of the elements of an unordered nv::set and the keys of an unordered nv::map; defined after set_internal.
template <class KeyType>
struct Hash;

namespace set_internal {

// A B-tree of entries sorted by the key that KeyAccess::Of(entry) returns: the whole element for nv::set, the key
// part of an entry for nv::map.
template <class Entry, class KeyType, class KeyAccess>
class BTree {
private:
	static_assert(alignof(Entry) <= __STDCPP_DEFAULT_NEW_ALIGNMENT__, "nv::set/nv::map: over-aligned elements are not supported");

	struct InternalNode;

	// About 256 bytes per node: few nodes to read per search, and each node is still quick to search.
	static constexpr uint64_t TargetNodeBytes = 256;
	static constexpr uint64_t NodeHeaderBytes = 16;
	static constexpr uint64_t EntriesFittingTarget = (TargetNodeBytes - NodeHeaderBytes) / sizeof(Entry);

public:
	static constexpr uint32_t MaxEntriesPerNode = EntriesFittingTarget < 3 ? 3 : static_cast<uint32_t>(EntriesFittingTarget);

private:
	static constexpr uint32_t MinEntriesPerNode = MaxEntriesPerNode / 2;
	static constexpr bool     IsTriviallyCopyable = std::is_trivially_copyable_v<Entry>;

	#ifdef _MSC_VER
	#pragma warning(push)
	#pragma warning(disable : 4324) // the entries are meant to start at their alignment after the header
	#endif
		struct Node {
			InternalNode* Parent;
			uint16_t      PositionInParent;
			uint16_t      EntryCount;
			bool          IsLeaf;
			alignas(Entry) unsigned char EntryStorage[sizeof(Entry) * MaxEntriesPerNode];

			Entry*       Entries() noexcept { return reinterpret_cast<Entry*>(EntryStorage); }
			const Entry* Entries() const noexcept { return reinterpret_cast<const Entry*>(EntryStorage); }
		};
	#ifdef _MSC_VER
	#pragma warning(pop)
	#endif

	// Child i holds the entries between Entries()[i - 1] and Entries()[i].
	struct InternalNode : Node {
		Node* Children[MaxEntriesPerNode + 1];
	};

public:
	// The place of one entry in the tree; the default value is the position after the last entry.
	struct Position {
		Node*    NodePointer = nullptr;
		uint32_t Index = 0;

		Entry& GetEntry() const noexcept { return NodePointer->Entries()[Index]; }
		bool   IsValid() const noexcept { return NodePointer != nullptr; }
		bool   operator==(const Position&) const noexcept = default;

		// Moves to the next entry in sorted order.
		void Advance() noexcept {
			if (!NodePointer->IsLeaf) {
				NodePointer = AsInternal(NodePointer)->Children[Index + 1];
				while (!NodePointer->IsLeaf) NodePointer = AsInternal(NodePointer)->Children[0];
				Index = 0;
				return;
			}
			if (++Index < NodePointer->EntryCount) return;
			// The last entry of a leaf: the next one is in the first ancestor this leaf is left of.
			while (NodePointer->Parent != nullptr) {
				Index = NodePointer->PositionInParent;
				NodePointer = NodePointer->Parent;
				if (Index < NodePointer->EntryCount) return;
			}
			*this = Position();
		}
	};

	struct AddResult {
		Position Location;
		bool     WasAdded;
	};

	BTree() noexcept = default;
	BTree(const BTree& source) : Root(source.Root != nullptr ? CloneNode(source.Root) : nullptr), EntryTotal(source.EntryTotal) {}
	BTree(BTree&& source) noexcept : Root(source.Root), EntryTotal(source.EntryTotal) {
		source.Root = nullptr;
		source.EntryTotal = 0;
	}
	~BTree() { Clear(); }

	BTree& operator=(const BTree& source) {
		if (this != &source) {
			Clear();
			if (source.Root != nullptr) Root = CloneNode(source.Root);
			EntryTotal = source.EntryTotal;
		}
		return *this;
	}

	BTree& operator=(BTree&& source) noexcept {
		if (this != &source) {
			Clear();
			Root = source.Root;
			EntryTotal = source.EntryTotal;
			source.Root = nullptr;
			source.EntryTotal = 0;
		}
		return *this;
	}

	uint64_t Size() const noexcept { return EntryTotal; }

	void Clear() noexcept {
		if (Root != nullptr) DestroyNode(Root);
		Root = nullptr;
		EntryTotal = 0;
	}

	Position First() const noexcept {
		if (Root == nullptr) return {};
		Node* node = Root;
		while (!node->IsLeaf) node = AsInternal(node)->Children[0];
		return { node, 0 };
	}

	Position Last() const noexcept {
		if (Root == nullptr) return {};
		Node* node = Root;
		while (!node->IsLeaf) node = AsInternal(node)->Children[node->EntryCount];
		return { node, node->EntryCount - 1u };
	}

	Position Find(const KeyType& key) const {
		Node* node = Root;
		while (node != nullptr) {
			const uint32_t position = FirstPositionNotBefore(node, key);
			if (position < node->EntryCount && !(key < KeyAccess::Of(node->Entries()[position]))) return { node, position };
			if (node->IsLeaf) break;
			node = AsInternal(node)->Children[position];
		}
		return {};
	}

	// The entry is built from 'entryArguments' only when no entry has an equal key.
	template <class... EntryArguments>
	AddResult FindOrAdd(const KeyType& key, EntryArguments&&... entryArguments) {
		Node* node = Root;
		uint32_t position = 0;
		while (node != nullptr) {
			position = FirstPositionNotBefore(node, key);
			if (position < node->EntryCount && !(key < KeyAccess::Of(node->Entries()[position]))) return { { node, position }, false };
			if (node->IsLeaf) break;
			node = AsInternal(node)->Children[position];
		}

		// Built before the tree changes: the arguments may refer to entries that adding moves.
		alignas(Entry) unsigned char newEntryStorage[sizeof(Entry)];
		Entry* newEntry = ::new (static_cast<void*>(newEntryStorage)) Entry(std::forward<EntryArguments>(entryArguments)...);
		if (node == nullptr) node = Root = AllocateNode(true);
		++EntryTotal;
		return { InsertIntoNode(node, position, newEntry, nullptr), true };
	}

	bool Remove(const KeyType& key) {
		const Position found = Find(key);
		if (!found.IsValid()) return false;
		RemoveAt(found);
		return true;
	}

	void RemoveAt(Position location) noexcept {
		Node* node = location.NodePointer;
		const uint32_t index = location.Index;
		Entry* entries = node->Entries();
		entries[index].~Entry();
		if (node->IsLeaf) {
			Relocate(entries + index, entries + index + 1, node->EntryCount - index - 1);
		} else {
			// The entry just before it in sorted order is the last one of a leaf, and takes its place.
			Node* leaf = AsInternal(node)->Children[index];
			while (!leaf->IsLeaf) leaf = AsInternal(leaf)->Children[leaf->EntryCount];
			RelocateOne(entries + index, leaf->Entries() + leaf->EntryCount - 1);
			node = leaf;
		}
		--node->EntryCount;
		--EntryTotal;
		RebalanceAfterRemove(node);
	}

	// Removes the entries for which 'isMatch(entry)' is true, calling it once per entry, and returns how many were
	// removed. The kept entries are moved, in order, into a new tree; adding at the end fills each node completely.
	template <class Predicate>
	uint64_t RemoveMatching(Predicate&& isMatch) {
		Position firstMatch = First();
		while (firstMatch.IsValid() && !isMatch(static_cast<const Entry&>(firstMatch.GetEntry()))) firstMatch.Advance();
		if (!firstMatch.IsValid()) return 0;

		BTree keptEntries;
		Position position = First();
		for (; position != firstMatch; position.Advance()) keptEntries.AppendLargest(std::move(position.GetEntry()));
		uint64_t removedCount = 1;
		for (position.Advance(); position.IsValid(); position.Advance()) {
			Entry& entry = position.GetEntry();
			if (isMatch(static_cast<const Entry&>(entry))) ++removedCount;
			else keptEntries.AppendLargest(std::move(entry));
		}
		*this = std::move(keptEntries);
		return removedCount;
	}

private:
	static InternalNode*       AsInternal(Node* node) noexcept { return static_cast<InternalNode*>(node); }
	static const InternalNode* AsInternal(const Node* node) noexcept { return static_cast<const InternalNode*>(node); }

	static Node* AllocateNode(bool isLeaf) {
		Node* node = static_cast<Node*>(malloc(isLeaf ? sizeof(Node) : sizeof(InternalNode)));
		NV_SET_ASSERT(node != nullptr);
		node->Parent = nullptr;
		node->PositionInParent = 0;
		node->EntryCount = 0;
		node->IsLeaf = isLeaf;
		return node;
	}

	static void DestroyNode(Node* node) noexcept {
		if constexpr (!std::is_trivially_destructible_v<Entry>) {
			for (uint32_t index = 0; index < node->EntryCount; ++index) node->Entries()[index].~Entry();
		}
		if (!node->IsLeaf) {
			for (uint32_t index = 0; index <= node->EntryCount; ++index) DestroyNode(AsInternal(node)->Children[index]);
		}
		free(node);
	}

	static Node* CloneNode(const Node* source) {
		Node* copy = AllocateNode(source->IsLeaf);
		if constexpr (IsTriviallyCopyable) {
			memcpy(copy->Entries(), source->Entries(), source->EntryCount * sizeof(Entry));
		} else {
			for (uint32_t index = 0; index < source->EntryCount; ++index) ::new (static_cast<void*>(copy->Entries() + index)) Entry(source->Entries()[index]);
		}
		copy->EntryCount = source->EntryCount;
		if (!source->IsLeaf) {
			for (uint32_t index = 0; index <= source->EntryCount; ++index) SetChild(AsInternal(copy), index, CloneNode(AsInternal(source)->Children[index]));
		}
		return copy;
	}

	static void SetChild(InternalNode* parent, uint32_t position, Node* child) noexcept {
		parent->Children[position] = child;
		child->Parent = parent;
		child->PositionInParent = static_cast<uint16_t>(position);
	}

	// Moves 'count' children, which may overlap, and tells each one where it now is.
	static void MoveChildren(InternalNode* destination, uint32_t destinationIndex, InternalNode* source, uint32_t sourceIndex, uint32_t count) noexcept {
		memmove(destination->Children + destinationIndex, source->Children + sourceIndex, count * sizeof(Node*));
		for (uint32_t index = destinationIndex; index < destinationIndex + count; ++index) SetChild(destination, index, destination->Children[index]);
	}

	// Moves an entry to uninitialized memory and leaves its old place uninitialized.
	static void RelocateOne(Entry* destination, Entry* source) noexcept {
		::new (static_cast<void*>(destination)) Entry(std::move(*source));
		source->~Entry();
	}

	// Moves 'count' entries, which may overlap, to uninitialized memory and leaves the places they leave uninitialized.
	static void Relocate(Entry* destination, Entry* source, uint32_t count) noexcept {
		if (count == 0 || destination == source) return;
		if constexpr (IsTriviallyCopyable) {
			memmove(static_cast<void*>(destination), static_cast<const void*>(source), count * sizeof(Entry));
		} else if (destination < source) {
			for (uint32_t index = 0; index < count; ++index) RelocateOne(destination + index, source + index);
		} else {
			for (uint32_t index = count; index-- > 0;) RelocateOne(destination + index, source + index);
		}
	}

	// Binary search for the first entry whose key is not before 'key'. Each step only chooses where the remaining range
	// starts, which compiles to a conditional move instead of a branch the processor would mispredict.
	static uint32_t FirstPositionNotBefore(const Node* node, const KeyType& key) {
		const Entry* entries = node->Entries();
		uint32_t remaining = node->EntryCount;
		if (remaining == 0) return 0;
		uint32_t first = 0;
		while (remaining > 1) {
			const uint32_t half = remaining / 2;
			first = KeyAccess::Of(entries[first + half]) < key ? first + half : first;
			remaining -= half;
		}
		return first + (KeyAccess::Of(entries[first]) < key ? 1 : 0);
	}

	// Moves 'source' to 'position' in 'node'; for an internal node 'rightChild' becomes the child after it.
	// A full node is split first.
	Position InsertIntoNode(Node* node, uint32_t position, Entry* source, Node* rightChild) {
		if (node->EntryCount == MaxEntriesPerNode) {
			// Adding at either end splits next to that end, so entries added in order fill the nodes completely.
			const uint32_t splitIndex = position == MaxEntriesPerNode ? MaxEntriesPerNode - 1 : position == 0 ? 0 : MaxEntriesPerNode / 2;
			Node* sibling = SplitNode(node, splitIndex);
			if (position > splitIndex) {
				node = sibling;
				position -= splitIndex + 1;
			}
		}
		Entry* entries = node->Entries();
		Relocate(entries + position + 1, entries + position, node->EntryCount - position);
		RelocateOne(entries + position, source);
		if (!node->IsLeaf) {
			InternalNode* internal = AsInternal(node);
			MoveChildren(internal, position + 2, internal, position + 1, node->EntryCount - position);
			SetChild(internal, position + 1, rightChild);
		}
		++node->EntryCount;
		return { node, position };
	}

	// Moves the entries after 'splitIndex' to a new right sibling and the entry at 'splitIndex' up into the parent.
	Node* SplitNode(Node* node, uint32_t splitIndex) {
		Node* sibling = AllocateNode(node->IsLeaf);
		const uint32_t movedCount = node->EntryCount - splitIndex - 1;
		Relocate(sibling->Entries(), node->Entries() + splitIndex + 1, movedCount);
		if (!node->IsLeaf) MoveChildren(AsInternal(sibling), 0, AsInternal(node), splitIndex + 1, movedCount + 1);
		sibling->EntryCount = static_cast<uint16_t>(movedCount);
		node->EntryCount = static_cast<uint16_t>(splitIndex);

		Entry* separator = node->Entries() + splitIndex;
		if (node == Root) {
			InternalNode* newRoot = AsInternal(AllocateNode(false));
			RelocateOne(newRoot->Entries(), separator);
			newRoot->EntryCount = 1;
			SetChild(newRoot, 0, node);
			SetChild(newRoot, 1, sibling);
			Root = newRoot;
		} else {
			InsertIntoNode(node->Parent, node->PositionInParent, separator, sibling);
		}
		return sibling;
	}

	// Gives a node that has too few entries one from a sibling, or merges it with a sibling and continues with the parent.
	void RebalanceAfterRemove(Node* node) noexcept {
		for (;;) {
			if (node == Root) {
				if (node->EntryCount == 0) {
					Root = node->IsLeaf ? nullptr : AsInternal(node)->Children[0];
					if (Root != nullptr) {
						Root->Parent = nullptr;
						Root->PositionInParent = 0;
					}
					free(node);
				}
				return;
			}
			if (node->EntryCount >= MinEntriesPerNode) return;

			InternalNode* parent = node->Parent;
			const uint32_t position = node->PositionInParent;
			Node* leftSibling = position > 0 ? parent->Children[position - 1] : nullptr;
			Node* rightSibling = position < parent->EntryCount ? parent->Children[position + 1] : nullptr;
			if (leftSibling != nullptr && leftSibling->EntryCount > MinEntriesPerNode) {
				MoveLastOfLeftIntoRight(parent, position - 1);
				return;
			}
			if (rightSibling != nullptr && rightSibling->EntryCount > MinEntriesPerNode) {
				MoveFirstOfRightIntoLeft(parent, position);
				return;
			}
			MergeWithRightSibling(parent, leftSibling != nullptr ? position - 1 : position);
			node = parent;
		}
	}

	// The separator at 'separatorIndex' moves down into the right child and the left child's last entry replaces it.
	static void MoveLastOfLeftIntoRight(InternalNode* parent, uint32_t separatorIndex) noexcept {
		Node* left = parent->Children[separatorIndex];
		Node* right = parent->Children[separatorIndex + 1];
		Relocate(right->Entries() + 1, right->Entries(), right->EntryCount);
		RelocateOne(right->Entries(), parent->Entries() + separatorIndex);
		RelocateOne(parent->Entries() + separatorIndex, left->Entries() + left->EntryCount - 1);
		if (!left->IsLeaf) {
			MoveChildren(AsInternal(right), 1, AsInternal(right), 0, right->EntryCount + 1u);
			SetChild(AsInternal(right), 0, AsInternal(left)->Children[left->EntryCount]);
		}
		--left->EntryCount;
		++right->EntryCount;
	}

	// The separator at 'separatorIndex' moves down into the left child and the right child's first entry replaces it.
	static void MoveFirstOfRightIntoLeft(InternalNode* parent, uint32_t separatorIndex) noexcept {
		Node* left = parent->Children[separatorIndex];
		Node* right = parent->Children[separatorIndex + 1];
		RelocateOne(left->Entries() + left->EntryCount, parent->Entries() + separatorIndex);
		RelocateOne(parent->Entries() + separatorIndex, right->Entries());
		Relocate(right->Entries(), right->Entries() + 1, right->EntryCount - 1u);
		if (!left->IsLeaf) {
			SetChild(AsInternal(left), left->EntryCount + 1u, AsInternal(right)->Children[0]);
			MoveChildren(AsInternal(right), 0, AsInternal(right), 1, right->EntryCount);
		}
		++left->EntryCount;
		--right->EntryCount;
	}

	// The left child takes the separator at 'separatorIndex' and everything from the right child, which is freed.
	static void MergeWithRightSibling(InternalNode* parent, uint32_t separatorIndex) noexcept {
		Node* left = parent->Children[separatorIndex];
		Node* right = parent->Children[separatorIndex + 1];
		const uint32_t leftCount = left->EntryCount;
		RelocateOne(left->Entries() + leftCount, parent->Entries() + separatorIndex);
		Relocate(left->Entries() + leftCount + 1, right->Entries(), right->EntryCount);
		if (!left->IsLeaf) MoveChildren(AsInternal(left), leftCount + 1, AsInternal(right), 0, right->EntryCount + 1u);
		left->EntryCount = static_cast<uint16_t>(leftCount + 1 + right->EntryCount);

		Relocate(parent->Entries() + separatorIndex, parent->Entries() + separatorIndex + 1, parent->EntryCount - separatorIndex - 1);
		MoveChildren(parent, separatorIndex + 1, parent, separatorIndex + 2, parent->EntryCount - separatorIndex - 1);
		--parent->EntryCount;
		free(right);
	}

	// Adds an entry that is after every entry in the tree, without searching.
	void AppendLargest(Entry&& entry) {
		alignas(Entry) unsigned char newEntryStorage[sizeof(Entry)];
		Entry* newEntry = ::new (static_cast<void*>(newEntryStorage)) Entry(std::move(entry));
		if (Root == nullptr) Root = AllocateNode(true);
		Node* node = Root;
		while (!node->IsLeaf) node = AsInternal(node)->Children[node->EntryCount];
		++EntryTotal;
		InsertIntoNode(node, node->EntryCount, newEntry, nullptr);
	}

	Node*    Root = nullptr;
	uint64_t EntryTotal = 0;
};

// ------------------------------------------------------------------ hashing
// Multiplies the values into 128 bits and combines both halves with xor: each bit of the result depends on many bits
// of both values.
inline uint64_t MultiplyFold(uint64_t left, uint64_t right) noexcept {
#if defined(__SIZEOF_INT128__)
	const unsigned __int128 product = static_cast<unsigned __int128>(left) * right;
	return static_cast<uint64_t>(product) ^ static_cast<uint64_t>(product >> 64);
#elif defined(_M_X64)
	uint64_t high;
	const uint64_t low = _umul128(left, right, &high);
	return low ^ high;
#elif defined(_M_ARM64)
	return (left * right) ^ __umulh(left, right);
#else
	const uint64_t lowLow = (left & 0xFFFFFFFF) * (right & 0xFFFFFFFF);
	const uint64_t lowHigh = (left & 0xFFFFFFFF) * (right >> 32);
	const uint64_t highLow = (left >> 32) * (right & 0xFFFFFFFF);
	const uint64_t highHigh = (left >> 32) * (right >> 32);
	const uint64_t middle = (lowLow >> 32) + (lowHigh & 0xFFFFFFFF) + (highLow & 0xFFFFFFFF);
	return ((lowLow & 0xFFFFFFFF) | (middle << 32)) ^ (highHigh + (lowHigh >> 32) + (highLow >> 32) + (middle >> 32));
#endif
}

inline constexpr uint64_t HashConstant0 = 0xA0761D6478BD642Full;
inline constexpr uint64_t HashConstant1 = 0xE7037ED1A0B428DBull;
inline constexpr uint64_t HashConstant2 = 0x8EBC6AF09C88C6E3ull;

inline uint64_t HashWord(uint64_t value) noexcept { return MultiplyFold(value ^ HashConstant0, HashConstant1); }

// Fibonacci hashing: the value times 2^64 divided by the golden ratio. Only the top bits are well mixed, and they are
// the ones the hash table uses. Consecutive values, and values a power of two apart, land in slots spread evenly
// around the table instead of at random: they almost never share a home, so searches seldom go past the first slot.
inline constexpr uint64_t HashInteger(uint64_t value) noexcept { return value * 0x9E3779B97F4A7C15ull; }

inline uint64_t ReadUnaligned64(const unsigned char* bytes) noexcept {
	uint64_t value;
	memcpy(&value, bytes, sizeof(value));
	return value;
}

inline uint64_t ReadUnaligned32(const unsigned char* bytes) noexcept {
	uint32_t value;
	memcpy(&value, bytes, sizeof(value));
	return value;
}

// Hashes 16 bytes per multiplication, in the way of wyhash, instead of one byte per step like std::hash.
inline uint64_t HashBytes(const void* data, size_t length) noexcept {
	const unsigned char* bytes = static_cast<const unsigned char*>(data);
	uint64_t state = MultiplyFold(length ^ HashConstant0, HashConstant1);
	size_t remaining = length;
	while (remaining > 16) {
		state = MultiplyFold(ReadUnaligned64(bytes) ^ HashConstant1, ReadUnaligned64(bytes + 8) ^ state);
		bytes += 16;
		remaining -= 16;
	}
	// The last 1 to 16 bytes as two reads that may overlap; the length, mixed in first, tells overlapping reads apart.
	uint64_t first = 0;
	uint64_t last = 0;
	if (remaining >= 8) {
		first = ReadUnaligned64(bytes);
		last = ReadUnaligned64(bytes + remaining - 8);
	} else if (remaining >= 4) {
		first = ReadUnaligned32(bytes);
		last = ReadUnaligned32(bytes + remaining - 4);
	} else if (remaining > 0) {
		first = (static_cast<uint64_t>(bytes[0]) << 16) | (static_cast<uint64_t>(bytes[remaining / 2]) << 8) | bytes[remaining - 1];
	}
	return MultiplyFold(MultiplyFold(first ^ HashConstant1, last ^ state) ^ HashConstant2, length ^ HashConstant1);
}

// Robin Hood hashing with linear probing. Next to the entries is one 32-bit word per slot: 0 for an empty slot,
// otherwise the top bits of the entry's hash with the lowest bit set. The top bits of the word are the slot the entry
// belongs in, its home; when that slot is taken, the entry goes in a slot after it.
// The entries are kept in the order of their home, so the further an entry is from home, the later it comes:
//  - a search stops at the first entry closer to its home than the searched key would be,
//  - adding moves the entries from the new entry's slot up to the next empty slot one slot further,
//  - removing moves the entries after it that are not at home one slot back.
// Comparing the words first means keys are almost only compared when they are equal. With SSE2 (x86) or NEON (ARM64) a
// search checks 4 words at once; with SSE2, measured against one at a time, lookups at high load and of string keys are
// about 2x faster. 4 words at once in plain code was measured slower than one at a time: other CPUs search one at a time.
template <class Entry, class KeyType, class KeyAccess>
class HashTable {
private:
	static_assert(alignof(Entry) <= __STDCPP_DEFAULT_NEW_ALIGNMENT__, "nv::set/nv::map: over-aligned entries are not supported");
	static_assert(requires(const KeyType& key) { static_cast<bool>(key == key); }, "nv::set/nv::map: unordered keys need operator==");

	static constexpr uint32_t MinimumSlotCount = 8;
	static constexpr uint64_t MaximumSlotCount = uint64_t(1) << 31;

public:
	// The place of one entry in the table; the default value is the position after the last entry.
	struct Position {
		Entry*          EntryPointer = nullptr;
		const uint32_t* HashWordPointer = nullptr;
		const uint32_t* HashWordEnd = nullptr;

		Entry& GetEntry() const noexcept { return *EntryPointer; }
		bool   IsValid() const noexcept { return EntryPointer != nullptr; }
		bool   operator==(const Position&) const noexcept = default;

		// Moves to the next used slot. The word after the last slot is never 0, so the loop needs no end check.
		void Advance() noexcept {
			do {
				++EntryPointer;
				++HashWordPointer;
			} while (*HashWordPointer == 0);
			if (HashWordPointer == HashWordEnd) *this = Position();
		}
	};

	struct AddResult {
		Position Location;
		bool     WasAdded;
	};

	HashTable() noexcept = default;
	HashTable(const HashTable& source) { CopyFrom(source); }
	HashTable(HashTable&& source) noexcept { TakeSlotsFrom(source); }
	~HashTable() { FreeSlots(); }

	HashTable& operator=(const HashTable& source) {
		if (this != &source) {
			FreeSlots();
			CopyFrom(source);
		}
		return *this;
	}

	HashTable& operator=(HashTable&& source) noexcept {
		if (this != &source) {
			FreeSlots();
			TakeSlotsFrom(source);
		}
		return *this;
	}

	uint64_t Size() const noexcept { return EntryCount; }

	// Destroys the entries and keeps the slots for the entries added next.
	void Clear() noexcept {
		if (EntryCount == 0) return;
		DestroyEntries();
		memset(HashWords, 0, SlotCount * sizeof(uint32_t));
		EntryCount = 0;
	}

	Position First() const noexcept {
		if (EntryCount == 0) return {};
		uint32_t slot = 0;
		while (HashWords[slot] == 0) ++slot;
		return PositionAt(slot);
	}

	Position Find(const KeyType& key) const {
		if (EntryCount == 0) return {};
		const SearchResult result = Search(key, HashWordOf(key));
		return result.IsFound ? PositionAt(result.Slot) : Position();
	}

	// The entry is built from 'entryArguments' only when no entry has an equal key.
	template <class... EntryArguments>
	AddResult FindOrAdd(const KeyType& key, EntryArguments&&... entryArguments) {
		const uint32_t word = HashWordOf(key);
		uint32_t slot = 0;
		if (SlotCount != 0) {
			const SearchResult result = Search(key, word);
			if (result.IsFound) return { PositionAt(result.Slot), false };
			slot = result.Slot;
		}

		// Built before the table changes: the arguments may refer to entries that adding moves.
		alignas(Entry) unsigned char newEntryStorage[sizeof(Entry)];
		Entry* newEntry = ::new (static_cast<void*>(newEntryStorage)) Entry(std::forward<EntryArguments>(entryArguments)...);
		if (EntryCount + 1 > MaxEntryCountFor(SlotCount)) {
			Rehash(SlotCount == 0 ? MinimumSlotCount : uint64_t(SlotCount) * 2);
			slot = InsertionSlot(word);
		}
		InsertAt(slot, word, newEntry);
		++EntryCount;
		return { PositionAt(slot), true };
	}

	bool Remove(const KeyType& key) {
		const Position found = Find(key);
		if (!found.IsValid()) return false;
		RemoveAt(found);
		return true;
	}

	void RemoveAt(Position location) noexcept { RemoveAtSlot(static_cast<uint32_t>(location.HashWordPointer - HashWords)); }

	// Removes the entries for which 'isMatch(entry)' is true, calling it once per entry, and returns how many were
	// removed. Going once around the table from an empty slot, removing only moves back entries not checked yet:
	// no entry moves back past an empty slot.
	template <class Predicate>
	uint64_t RemoveMatching(Predicate&& isMatch) {
		if (EntryCount == 0) return 0;
		const uint64_t countBefore = EntryCount;
		uint32_t slot = 0;
		while (HashWords[slot] != 0) ++slot;
		for (uint32_t step = 0; step < SlotCount; ++step) {
			slot = NextSlot(slot);
			while (HashWords[slot] != 0 && isMatch(static_cast<const Entry&>(Entries[slot]))) RemoveAtSlot(slot);
		}
		return countBefore - EntryCount;
	}

	// Makes room for 'entryCount' entries, so adding up to that many does not move the entries again.
	void Reserve(uint64_t entryCount) {
		uint64_t slotCount = MinimumSlotCount;
		while (MaxEntryCountFor(slotCount) < entryCount) slotCount *= 2;
		if (slotCount > SlotCount) Rehash(slotCount);
	}

private:
	struct SearchResult {
		uint32_t Slot;
		bool     IsFound;
	};

	static uint32_t HashWordOf(const KeyType& key) { return static_cast<uint32_t>(Hash<KeyType>{}(key) >> 32) | 1u; }

	// At most 3 of 4 slots are used: there is always an empty slot, and the entries stay close to home.
	// Measured against 7 of 8: lookups at high load are up to 2x faster, for some extra memory.
	static constexpr uint64_t MaxEntryCountFor(uint64_t slotCount) noexcept { return slotCount - slotCount / 4; }

	uint32_t NextSlot(uint32_t slot) const noexcept { return (slot + 1) & (SlotCount - 1); }
	uint32_t PreviousSlot(uint32_t slot) const noexcept { return (slot - 1) & (SlotCount - 1); }
	uint32_t HomeOf(uint32_t word) const noexcept { return word >> HomeShift; }
	uint32_t DistanceFromHome(uint32_t slot, uint32_t word) const noexcept { return (slot - HomeOf(word)) & (SlotCount - 1); }
	Position PositionAt(uint32_t slot) const noexcept { return { Entries + slot, HashWords + slot, HashWords + SlotCount }; }

#ifdef NV_SET_GROUP
	static uint32_t LowestSetBit(uint32_t mask) noexcept {
#ifdef _MSC_VER
		unsigned long index;
		_BitScanForward(&index, mask);
		return static_cast<uint32_t>(index);
#else
		return static_cast<uint32_t>(__builtin_ctz(mask));
#endif
	}

	// The words of 4 slots from 'slot', and masks of them, bit i for slot + i.
#ifdef NV_SET_SSE2
	using word_group = __m128i;

	word_group LoadGroup(uint32_t slot) const noexcept { return _mm_loadu_si128(reinterpret_cast<const __m128i*>(HashWords + slot)); }

	static uint32_t MaskOf(__m128i lanes) noexcept { return static_cast<uint32_t>(_mm_movemask_ps(_mm_castsi128_ps(lanes))); }

	static uint32_t MatchMask(word_group words, uint32_t word) noexcept {
		return MaskOf(_mm_cmpeq_epi32(words, _mm_set1_epi32(static_cast<int>(word))));
	}

	uint32_t StopMask(word_group words, uint32_t slot) const noexcept {
		const __m128i lanes = _mm_setr_epi32(0, 1, 2, 3);
		const __m128i homes = _mm_srl_epi32(words, _mm_cvtsi32_si128(static_cast<int>(HomeShift)));
		const __m128i distances = _mm_and_si128(_mm_sub_epi32(_mm_add_epi32(_mm_set1_epi32(static_cast<int>(slot)), lanes), homes), _mm_set1_epi32(static_cast<int>(SlotCount - 1)));
		return MaskOf(_mm_or_si128(_mm_cmpeq_epi32(words, _mm_setzero_si128()), _mm_cmplt_epi32(distances, lanes)));
	}
#else
	using word_group = uint32x4_t;

	word_group LoadGroup(uint32_t slot) const noexcept { return vld1q_u32(HashWords + slot); }

	static uint32_t MaskOf(uint32x4_t lanes) noexcept {
		static constexpr uint32_t Bits[4] = { 1, 2, 4, 8 };
		return vaddvq_u32(vandq_u32(lanes, vld1q_u32(Bits)));
	}

	static uint32_t MatchMask(word_group words, uint32_t word) noexcept { return MaskOf(vceqq_u32(words, vdupq_n_u32(word))); }

	uint32_t StopMask(word_group words, uint32_t slot) const noexcept {
		static constexpr uint32_t Lanes[4] = { 0, 1, 2, 3 };
		const uint32x4_t lanes = vld1q_u32(Lanes);
		const uint32x4_t homes = vshlq_u32(words, vdupq_n_s32(-static_cast<int32_t>(HomeShift)));
		const uint32x4_t distances = vandq_u32(vsubq_u32(vaddq_u32(vdupq_n_u32(slot), lanes), homes), vdupq_n_u32(SlotCount - 1));
		return MaskOf(vorrq_u32(vceqzq_u32(words), vcltq_u32(distances, lanes)));
	}
#endif
#endif

	// The slot of the entry with the key, or the slot where it would be added: an empty slot, or the first entry closer
	// to its home than the key would be. The table must have slots.
	// With SSE2 or NEON the first 4 slots are checked at once: first the words equal to the key's, then where the search
	// stops. No equal word can come after a stop, since along a run of entries the distance from home grows by at most 1.
	SearchResult Search(const KeyType& key, uint32_t word) const {
		uint32_t slot = HomeOf(word);
		uint32_t distance = 0;
#ifdef NV_SET_GROUP
		if (slot + 4 <= SlotCount) {
			const word_group words = LoadGroup(slot);
			for (uint32_t matches = MatchMask(words, word); matches != 0; matches &= matches - 1) {
				const uint32_t matchSlot = slot + LowestSetBit(matches);
				if (key == KeyAccess::Of(Entries[matchSlot])) return { matchSlot, true };
			}
			const uint32_t stopMask = StopMask(words, slot);
			if (stopMask != 0) return { slot + LowestSetBit(stopMask), false };
			slot = NextSlot(slot + 3);
			distance = 4;
		}
#endif
		for (;; ++distance, slot = NextSlot(slot)) {
			const uint32_t slotWord = HashWords[slot];
			if (slotWord == word && key == KeyAccess::Of(Entries[slot])) return { slot, true };
			if (slotWord == 0 || DistanceFromHome(slot, slotWord) < distance) return { slot, false };
		}
	}

	// Where Search stops for a key that is not in the table.
	uint32_t InsertionSlot(uint32_t word) const noexcept {
		uint32_t slot = HomeOf(word);
		for (uint32_t distance = 0; HashWords[slot] != 0 && DistanceFromHome(slot, HashWords[slot]) >= distance; ++distance) slot = NextSlot(slot);
		return slot;
	}

	// Moves 'source' into 'slot'; the entries from 'slot' up to the next empty slot each move one slot further.
	void InsertAt(uint32_t slot, uint32_t word, Entry* source) noexcept {
		uint32_t emptySlot = slot;
		while (HashWords[emptySlot] != 0) emptySlot = NextSlot(emptySlot);
		for (; emptySlot != slot; emptySlot = PreviousSlot(emptySlot)) {
			const uint32_t previous = PreviousSlot(emptySlot);
			RelocateOne(Entries + emptySlot, Entries + previous);
			HashWords[emptySlot] = HashWords[previous];
		}
		RelocateOne(Entries + slot, source);
		HashWords[slot] = word;
	}

	// Destroys the entry in 'slot'; the entries after it that are not at home each move one slot back.
	void RemoveAtSlot(uint32_t slot) noexcept {
		Entries[slot].~Entry();
		for (uint32_t next = NextSlot(slot); HashWords[next] != 0 && DistanceFromHome(next, HashWords[next]) != 0; next = NextSlot(next)) {
			RelocateOne(Entries + slot, Entries + next);
			HashWords[slot] = HashWords[next];
			slot = next;
		}
		HashWords[slot] = 0;
		--EntryCount;
	}

	// Moves the entries into 'slotCount' new slots; the words keep the hashes, so no key is hashed again.
	void Rehash(uint64_t slotCount) {
		NV_SET_ASSERT(slotCount <= MaximumSlotCount);
		Entry* const    oldEntries = Entries;
		uint32_t* const oldHashWords = HashWords;
		const uint32_t  oldSlotCount = SlotCount;
		AllocateSlots(static_cast<uint32_t>(slotCount));
		for (uint32_t oldSlot = 0; oldSlot < oldSlotCount; ++oldSlot) {
			const uint32_t word = oldHashWords[oldSlot];
			if (word != 0) InsertAt(InsertionSlot(word), word, oldEntries + oldSlot);
		}
		free(oldEntries);
	}

	// One allocation: the entries, then the words.
	void AllocateSlots(uint32_t slotCount) {
		const size_t entryBytes = (static_cast<size_t>(slotCount) * sizeof(Entry) + alignof(uint32_t) - 1) & ~(alignof(uint32_t) - 1);
		unsigned char* block = static_cast<unsigned char*>(malloc(entryBytes + (static_cast<size_t>(slotCount) + 1) * sizeof(uint32_t)));
		NV_SET_ASSERT(block != nullptr);
		Entries = reinterpret_cast<Entry*>(block);
		HashWords = reinterpret_cast<uint32_t*>(block + entryBytes);
		memset(HashWords, 0, slotCount * sizeof(uint32_t));
		HashWords[slotCount] = 1;
		SlotCount = slotCount;
		HomeShift = 32 - static_cast<uint32_t>(std::countr_zero(slotCount));
	}

	void DestroyEntries() noexcept {
		if constexpr (!std::is_trivially_destructible_v<Entry>) {
			for (uint32_t slot = 0; slot < SlotCount; ++slot) {
				if (HashWords[slot] != 0) Entries[slot].~Entry();
			}
		}
	}

	void FreeSlots() noexcept {
		DestroyEntries();
		free(Entries);
		Entries = nullptr;
		HashWords = nullptr;
		EntryCount = 0;
		SlotCount = 0;
		HomeShift = 0;
	}

	// The table must not have slots.
	void CopyFrom(const HashTable& source) {
		if (source.EntryCount == 0) return;
		AllocateSlots(source.SlotCount);
		for (uint32_t slot = 0; slot < SlotCount; ++slot) {
			if (source.HashWords[slot] == 0) continue;
			::new (static_cast<void*>(Entries + slot)) Entry(source.Entries[slot]);
			HashWords[slot] = source.HashWords[slot];
		}
		EntryCount = source.EntryCount;
	}

	// The table must not have slots.
	void TakeSlotsFrom(HashTable& source) noexcept {
		Entries = std::exchange(source.Entries, nullptr);
		HashWords = std::exchange(source.HashWords, nullptr);
		EntryCount = std::exchange(source.EntryCount, 0);
		SlotCount = std::exchange(source.SlotCount, 0);
		HomeShift = std::exchange(source.HomeShift, 0);
	}

	// Moves an entry to uninitialized memory and leaves its old place uninitialized.
	static void RelocateOne(Entry* destination, Entry* source) noexcept {
		::new (static_cast<void*>(destination)) Entry(std::move(*source));
		source->~Entry();
	}

	Entry*    Entries = nullptr;
	uint32_t* HashWords = nullptr;   // SlotCount words, then one that is never 0 to stop Position::Advance
	uint64_t  EntryCount = 0;
	uint32_t  SlotCount = 0;         // 0 or a power of two
	uint32_t  HomeShift = 0;         // the home of a word is word >> HomeShift
};

} // namespace set_internal

// The 64-bit hash of an element of an unordered nv::set or a key of an unordered nv::map:
//  - integers, enums and pointers: their value multiplied, mixed in the top bits only (a pointer by its address, not by
//    what it points to),
//  - types convertible to std::string_view (nv::string, std::string): their characters,
//  - other types: std::hash, mixed.
// Keys equal with operator== must have equal hashes. For other key types, specialize nv::Hash or std::hash. The hash
// table uses the top 32 bits of the hash: a specialization must mix its key into those.
template <class KeyType>
struct Hash {
	uint64_t operator()(const KeyType& key) const {
		if constexpr (std::is_integral_v<KeyType> || std::is_enum_v<KeyType>) {
			return set_internal::HashInteger(static_cast<uint64_t>(key));
		} else if constexpr (std::is_pointer_v<KeyType>) {
			return set_internal::HashInteger(reinterpret_cast<uintptr_t>(key));
		} else if constexpr (std::is_convertible_v<const KeyType&, std::string_view>) {
			const std::string_view text = key;
			return set_internal::HashBytes(text.data(), text.size());
		} else {
			static_assert(std::is_default_constructible_v<std::hash<KeyType>>, "nv::Hash: this key type has no hash; specialize nv::Hash or std::hash for it");
			return set_internal::HashWord(static_cast<uint64_t>(std::hash<KeyType>{}(key)));
		}
	}
};

template <class Element, SetKind Kind = SetKind::Sorted>
class set {
	static_assert(std::is_object_v<Element> && !std::is_const_v<Element> && !std::is_volatile_v<Element>, "nv::set: elements must be non-const, non-volatile objects");

	static constexpr bool IsSorted = Kind == SetKind::Sorted;

	struct ElementIsKey {
		static const Element& Of(const Element& element) noexcept { return element; }
	};
	using Table = std::conditional_t<IsSorted, set_internal::BTree<Element, Element, ElementIsKey>, set_internal::HashTable<Element, Element, ElementIsKey>>;

public:
	// Goes through the elements: in sorted order for a sorted set.
	class Iterator {
	public:
		using iterator_category = std::forward_iterator_tag;
		using value_type = Element;
		using difference_type = std::ptrdiff_t;
		using pointer = const Element*;
		using reference = const Element&;

		Iterator() noexcept = default;

		const Element& operator*() const noexcept { return Location.GetEntry(); }
		const Element* operator->() const noexcept { return &Location.GetEntry(); }
		Iterator&      operator++() noexcept {
			Location.Advance();
			return *this;
		}
		Iterator operator++(int) noexcept {
			const Iterator previous = *this;
			Location.Advance();
			return previous;
		}
		bool operator==(const Iterator&) const noexcept = default;

	private:
		friend class set;
		explicit Iterator(typename Table::Position location) noexcept : Location(location) {}

		typename Table::Position Location;
	};

	// ------------------------------------------------------------------ construction
	set() noexcept = default;
	set(std::initializer_list<Element> elements) { AddRange(elements); }

	// ------------------------------------------------------------------ access
	uint64_t Size() const noexcept { return Elements.Size(); }
	bool     IsEmpty() const noexcept { return Elements.Size() == 0; }

	// The smallest and the largest element of a sorted set; the set must not be empty.
	const Element& First() const requires IsSorted {
		NV_SET_ASSERT(!IsEmpty());
		return Elements.First().GetEntry();
	}
	const Element& Last() const requires IsSorted {
		NV_SET_ASSERT(!IsEmpty());
		return Elements.Last().GetEntry();
	}

	// Makes room in an unordered set for 'elementCount' elements, so adding up to that many does not grow the table again.
	void Reserve(uint64_t elementCount) requires (!IsSorted) { Elements.Reserve(elementCount); }

	Iterator begin() const noexcept { return Iterator(Elements.First()); }
	Iterator end() const noexcept { return Iterator(); }

	// ------------------------------------------------------------------ adding
	// Returns false when an equal element is already in the set.
	bool Add(const Element& element) { return Elements.FindOrAdd(element, element).WasAdded; }
	bool Add(Element&& element) { return Elements.FindOrAdd(element, std::move(element)).WasAdded; }

	// Returns the element equal to 'element', adding it first if the set does not contain one.
	const Element& FindOrAdd(const Element& element) { return Elements.FindOrAdd(element, element).Location.GetEntry(); }
	const Element& FindOrAdd(Element&& element) { return Elements.FindOrAdd(element, std::move(element)).Location.GetEntry(); }

	// Adds every element of 'elements' (any container or array) and returns how many were added.
	template <class Range>
	uint64_t AddRange(const Range& elements) requires std::is_constructible_v<Element, decltype(*std::begin(std::declval<const Range&>()))> {
		uint64_t addedCount = 0;
		for (const auto& element : elements) {
			if constexpr (std::is_same_v<std::remove_cvref_t<decltype(element)>, Element>) {
				addedCount += Add(element) ? 1 : 0;
			} else {
				addedCount += Add(Element(element)) ? 1 : 0;
			}
		}
		return addedCount;
	}

	uint64_t AddRange(std::initializer_list<Element> elements) { return AddRange<std::initializer_list<Element>>(elements); }

	// ------------------------------------------------------------------ searching
	// Returns the element equal to 'element', or nullptr.
	const Element* Find(const Element& element) const {
		const typename Table::Position found = Elements.Find(element);
		return found.IsValid() ? &found.GetEntry() : nullptr;
	}

	bool Contains(const Element& element) const { return Elements.Find(element).IsValid(); }

	// Returns the first element, in iteration order, for which 'isMatch(element)' is true, or nullptr.
	template <class Predicate>
	const Element* FindMatching(Predicate&& isMatch) const {
		for (const Element& element : *this) {
			if (isMatch(element)) return &element;
		}
		return nullptr;
	}

	// ------------------------------------------------------------------ removing
	// Returns false when the set does not contain an equal element.
	bool Remove(const Element& element) { return Elements.Remove(element); }

	// Removes every element for which 'isMatch(element)' is true and returns how many were removed.
	template <class Predicate>
	uint64_t RemoveMatching(Predicate&& isMatch) { return Elements.RemoveMatching(std::forward<Predicate>(isMatch)); }

	// A sorted set frees its nodes; an unordered set keeps its slots for the elements added next.
	void Clear() noexcept { Elements.Clear(); }

	// ------------------------------------------------------------------ comparison
	friend bool operator==(const set& left, const set& right) {
		if (left.Size() != right.Size()) return false;
		if constexpr (IsSorted) {
			Iterator rightElement = right.begin();
			for (const Element& leftElement : left) {
				if (leftElement < *rightElement || *rightElement < leftElement) return false;
				++rightElement;
			}
		} else {
			for (const Element& leftElement : left) {
				if (!right.Contains(leftElement)) return false;
			}
		}
		return true;
	}

private:
	Table Elements;
};

} // namespace nv
