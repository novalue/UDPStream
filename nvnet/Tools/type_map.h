#pragma once

// nv::map: entries of a unique key and a value. The kind chooses how they are stored:
//
//   MapKind::Sorted     sorted by key (operator<), in the B-tree of nv::set (type_set.h) (default)
//   MapKind::Unordered  in no particular order, in the hash table of nv::set (nv::Hash and operator==); faster to add,
//                       find and remove
//
//   nv::map<SOCKET, sockaddr_in> clients;
//   clients.Add(socket, address);                       // nullptr when the key is already in the map
//   clients.AddOrReplace(socket, address);              // replaces the value of an existing key
//   if (sockaddr_in* address = clients.Find(socket)) { ... }
//   nv::string& queue = messages.FindOrAdd(socket);     // adds an empty value when the key is missing
//   for (auto [socket, address] : clients) { ... }      // sorted by key; 'address' can be modified
//   clients.Remove(socket);
//   clients.RemoveMatching([](SOCKET, const sockaddr_in& address) { return address.sin_port == 0; });
//   nv::map<nv::string, uint32_t, nv::MapKind::Unordered> wordCounts;
//   ++wordCounts.FindOrAdd(word);
//
// Sorted keys are compared with operator< only: two keys are equal when neither is before the other.
// Unordered keys are compared with operator==, and equal keys must have equal nv::Hash values.
// Adding and removing move entries: pointers returned by Find, Add and FindOrAdd and iterators are only valid until
// the map changes. Keys cannot be modified; values can.

#include "type_set.h"

namespace nv {

enum class MapKind : uint8_t { Sorted, Unordered };

template <class KeyType, class ValueType, MapKind Kind = MapKind::Sorted>
class map {
	static_assert(std::is_object_v<KeyType> && !std::is_const_v<KeyType> && !std::is_volatile_v<KeyType>, "nv::map: keys must be non-const, non-volatile objects");
	static_assert(std::is_object_v<ValueType> && !std::is_const_v<ValueType> && !std::is_volatile_v<ValueType>, "nv::map: values must be non-const, non-volatile objects");

	static constexpr bool IsSorted = Kind == MapKind::Sorted;

public:
	struct Entry {
		KeyType   Key;
		ValueType Value;

		template <class... ValueArguments>
		Entry(const KeyType& key, ValueArguments&&... valueArguments) : Key(key), Value(std::forward<ValueArguments>(valueArguments)...) {}
		template <class... ValueArguments>
		Entry(KeyType&& key, ValueArguments&&... valueArguments) : Key(std::move(key)), Value(std::forward<ValueArguments>(valueArguments)...) {}
	};

	// What iterating gives: the key, which cannot be modified, and the value. Works with 'auto [key, value]'.
	template <class ValueReference>
	struct EntryReferenceOf {
		const KeyType& Key;
		ValueReference Value;
	};
	using EntryReference = EntryReferenceOf<ValueType&>;
	using ConstEntryReference = EntryReferenceOf<const ValueType&>;

private:
	struct KeyOfEntry {
		static const KeyType& Of(const Entry& entry) noexcept { return entry.Key; }
	};
	using Table = std::conditional_t<IsSorted, set_internal::BTree<Entry, KeyType, KeyOfEntry>, set_internal::HashTable<Entry, KeyType, KeyOfEntry>>;

	template <bool IsConst>
	class IteratorOf {
	public:
		using Reference = std::conditional_t<IsConst, ConstEntryReference, EntryReference>;
		using iterator_category = std::input_iterator_tag;
		using value_type = Reference;
		using difference_type = std::ptrdiff_t;
		using pointer = void;
		using reference = Reference;

		// Lets 'iterator->Value' work although iterating gives references made on the fly.
		struct ArrowProxy {
			Reference       Target;
			const Reference* operator->() const noexcept { return &Target; }
		};

		IteratorOf() noexcept = default;

		Reference operator*() const noexcept {
			Entry& entry = Location.GetEntry();
			return { entry.Key, entry.Value };
		}
		ArrowProxy  operator->() const noexcept { return { **this }; }
		IteratorOf& operator++() noexcept {
			Location.Advance();
			return *this;
		}
		IteratorOf operator++(int) noexcept {
			const IteratorOf previous = *this;
			Location.Advance();
			return previous;
		}
		bool operator==(const IteratorOf&) const noexcept = default;

	private:
		friend class map;
		explicit IteratorOf(typename Table::Position location) noexcept : Location(location) {}

		typename Table::Position Location;
	};

public:
	using Iterator = IteratorOf<false>;
	using ConstIterator = IteratorOf<true>;

	// ------------------------------------------------------------------ construction
	map() noexcept = default;

	// nv::map<uint32_t, nv::string> names = { { 1, "one" }, { 2, "two" } };   later entries with an equal key are ignored
	map(std::initializer_list<Entry> entries) {
		for (const Entry& entry : entries) Entries.FindOrAdd(entry.Key, entry);
	}

	// ------------------------------------------------------------------ access
	uint64_t Size() const noexcept { return Entries.Size(); }
	bool     IsEmpty() const noexcept { return Entries.Size() == 0; }

	// The entries with the smallest and the largest key of a sorted map; the map must not be empty.
	EntryReference      First() requires IsSorted { return ReferenceTo(Entries.First()); }
	EntryReference      Last() requires IsSorted { return ReferenceTo(Entries.Last()); }
	ConstEntryReference First() const requires IsSorted { return ReferenceTo(Entries.First()); }
	ConstEntryReference Last() const requires IsSorted { return ReferenceTo(Entries.Last()); }

	// Makes room in an unordered map for 'entryCount' entries, so adding up to that many does not grow the table again.
	void Reserve(uint64_t entryCount) requires (!IsSorted) { Entries.Reserve(entryCount); }

	Iterator      begin() noexcept { return Iterator(Entries.First()); }
	Iterator      end() noexcept { return Iterator(); }
	ConstIterator begin() const noexcept { return ConstIterator(Entries.First()); }
	ConstIterator end() const noexcept { return ConstIterator(); }

	// ------------------------------------------------------------------ adding
	// Builds the value from 'valueArguments' (none: a default value) and returns it, or returns nullptr without
	// building anything when the key is already in the map.
	template <class... ValueArguments>
	ValueType* Add(const KeyType& key, ValueArguments&&... valueArguments) {
		return AddedValue(Entries.FindOrAdd(key, key, std::forward<ValueArguments>(valueArguments)...));
	}
	template <class... ValueArguments>
	ValueType* Add(KeyType&& key, ValueArguments&&... valueArguments) {
		return AddedValue(Entries.FindOrAdd(key, std::move(key), std::forward<ValueArguments>(valueArguments)...));
	}

	// Adds the entry, or replaces the value when the key is already in the map. Returns true when the entry was added.
	template <class ValueArgument>
	bool AddOrReplace(const KeyType& key, ValueArgument&& value) {
		const typename Table::AddResult result = Entries.FindOrAdd(key, key, std::forward<ValueArgument>(value));
		if (!result.WasAdded) result.Location.GetEntry().Value = std::forward<ValueArgument>(value);
		return result.WasAdded;
	}
	template <class ValueArgument>
	bool AddOrReplace(KeyType&& key, ValueArgument&& value) {
		const typename Table::AddResult result = Entries.FindOrAdd(key, std::move(key), std::forward<ValueArgument>(value));
		if (!result.WasAdded) result.Location.GetEntry().Value = std::forward<ValueArgument>(value);
		return result.WasAdded;
	}

	// Returns the value of 'key', adding the key with a default value first if the map does not contain it.
	ValueType& FindOrAdd(const KeyType& key) { return Entries.FindOrAdd(key, key).Location.GetEntry().Value; }
	ValueType& FindOrAdd(KeyType&& key) { return Entries.FindOrAdd(key, std::move(key)).Location.GetEntry().Value; }

	// ------------------------------------------------------------------ searching
	// Returns the value of 'key', or nullptr.
	ValueType* Find(const KeyType& key) {
		const typename Table::Position found = Entries.Find(key);
		return found.IsValid() ? &found.GetEntry().Value : nullptr;
	}
	const ValueType* Find(const KeyType& key) const {
		const typename Table::Position found = Entries.Find(key);
		return found.IsValid() ? &found.GetEntry().Value : nullptr;
	}

	bool Contains(const KeyType& key) const { return Entries.Find(key).IsValid(); }

	// Returns the first entry, in iteration order, for which 'isMatch(key, value)' is true, or end().
	template <class Predicate>
	Iterator FindMatching(Predicate&& isMatch) {
		for (Iterator entry = begin(); entry != end(); ++entry) {
			if (isMatch(static_cast<const KeyType&>(entry->Key), static_cast<const ValueType&>(entry->Value))) return entry;
		}
		return end();
	}
	template <class Predicate>
	ConstIterator FindMatching(Predicate&& isMatch) const {
		for (ConstIterator entry = begin(); entry != end(); ++entry) {
			if (isMatch(entry->Key, entry->Value)) return entry;
		}
		return end();
	}

	// ------------------------------------------------------------------ removing
	// Returns false when the map does not contain the key.
	bool Remove(const KeyType& key) { return Entries.Remove(key); }

	// Removes every entry for which 'isMatch(key, value)' is true and returns how many were removed.
	template <class Predicate>
	uint64_t RemoveMatching(Predicate&& isMatch) {
		return Entries.RemoveMatching([&isMatch](const Entry& entry) { return isMatch(entry.Key, entry.Value); });
	}

	// A sorted map frees its nodes; an unordered map keeps its slots for the entries added next.
	void Clear() noexcept { Entries.Clear(); }

	// ------------------------------------------------------------------ comparison
	friend bool operator==(const map& left, const map& right) {
		if (left.Size() != right.Size()) return false;
		if constexpr (IsSorted) {
			ConstIterator rightEntry = right.begin();
			for (const ConstEntryReference leftEntry : left) {
				if (leftEntry.Key < rightEntry->Key || rightEntry->Key < leftEntry.Key || !(leftEntry.Value == rightEntry->Value)) return false;
				++rightEntry;
			}
		} else {
			for (const ConstEntryReference leftEntry : left) {
				const ValueType* rightValue = right.Find(leftEntry.Key);
				if (rightValue == nullptr || !(leftEntry.Value == *rightValue)) return false;
			}
		}
		return true;
	}

private:
	static ValueType* AddedValue(const typename Table::AddResult& result) noexcept {
		return result.WasAdded ? &result.Location.GetEntry().Value : nullptr;
	}

	EntryReference ReferenceTo(typename Table::Position location) {
		NV_SET_ASSERT(location.IsValid());
		Entry& entry = location.GetEntry();
		return { entry.Key, entry.Value };
	}
	ConstEntryReference ReferenceTo(typename Table::Position location) const {
		NV_SET_ASSERT(location.IsValid());
		const Entry& entry = location.GetEntry();
		return { entry.Key, entry.Value };
	}

	Table Entries;
};

} // namespace nv
