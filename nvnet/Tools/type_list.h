#pragma once

// nv::list: a growable array that keeps its elements next to each other in memory. The second template argument
// chooses how elements are kept:
//   ListKind::Collection        in the order they were added (default)
//   ListKind::CollectionSorted  sorted with operator<; equal elements keep the order they were added in
//   ListKind::Unique            in the order they were added; an element equal (operator==) to one already in the list is not added
//   ListKind::UniqueSorted      sorted and unique
//
//   nv::list<SOCKET> clients;
//   clients.Add(socket);
//   for (SOCKET client : clients) { ... }
//   clients.RemoveUnordered(socket);                  // moves the last element into the gap instead of shifting
//
//   nv::list<uint32_t, nv::ListKind::UniqueSorted> identifiers = { 5, 1, 3, 1 };  // 1 3 5
//   identifiers.AddRange(receivedIdentifiers);                                  // any container or array
//
// Searching is a binary search for the sorted kinds and a vectorized scan otherwise. Elements that are trivially
// copyable grow with realloc, shift with memmove and are copied from arrays with memcpy; other elements are moved one
// by one. Remove removes the first equal element only; RemoveAll removes every equal element.
// Adding one element to a sorted kind moves every element after it, unless it goes at the end: adding in order costs
// a single comparison. For many elements at once use AddRange, which sorts the new elements a single time (a linear
// radix sort for integers) and merges them in. When single adds and removes keep coming into a sorted collection of
// thousands of elements, nv::set (type_set.h) is faster.
// Only Collection lists give modifiable access to their elements: changing an element of a sorted or unique list
// could break its order or uniqueness. To change one, remove it and add the new value.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <iterator>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

#ifdef Assert
#define NV_LIST_ASSERT(Expression) do { Assert(Expression); } while (0)
#else
#include <cassert>
#define NV_LIST_ASSERT(Expression) assert(Expression)
#endif

namespace nv {

enum class ListKind : uint8_t { Collection, CollectionSorted, Unique, UniqueSorted };

template <class Element, ListKind Kind = ListKind::Collection>
class list {
	static_assert(std::is_object_v<Element> && !std::is_const_v<Element> && !std::is_volatile_v<Element>, "nv::list: elements must be non-const, non-volatile objects");
	static_assert(alignof(Element) <= __STDCPP_DEFAULT_NEW_ALIGNMENT__, "nv::list: over-aligned elements are not supported");

	template <class, ListKind>
	friend class list;

public:
	static constexpr uint64_t NotFound = UINT64_MAX;
	static constexpr bool     IsSorted = Kind == ListKind::CollectionSorted || Kind == ListKind::UniqueSorted;
	static constexpr bool     IsUnique = Kind == ListKind::Unique || Kind == ListKind::UniqueSorted;
	static constexpr bool     ElementsAreModifiable = Kind == ListKind::Collection;

	// ------------------------------------------------------------------ construction
	list() noexcept = default;

	list(std::initializer_list<Element> elements) { AddRange(elements); }

	list(const list& source) { CopyElementsFrom(source); }
	list(list&& source) noexcept { TakeOwnershipFrom(source); }
	~list() { ClearAndFreeMemory(); }

	list& operator=(const list& source) {
		if (this != &source) {
			Clear();
			CopyElementsFrom(source);
		}
		return *this;
	}

	list& operator=(list&& source) noexcept {
		if (this != &source) {
			ClearAndFreeMemory();
			TakeOwnershipFrom(source);
		}
		return *this;
	}

	static list WithCapacity(uint64_t capacity) {
		list result;
		result.Reserve(capacity);
		return result;
	}

	// ------------------------------------------------------------------ access
	uint64_t Size() const noexcept { return ElementCount; }
	uint64_t Capacity() const noexcept { return ElementCapacity; }
	bool     IsEmpty() const noexcept { return ElementCount == 0; }

	const Element* Data() const noexcept { return ElementPointer; }
	Element*       Data() noexcept requires ElementsAreModifiable { return ElementPointer; }

	const Element& operator[](uint64_t index) const {
		NV_LIST_ASSERT(index < ElementCount);
		return ElementPointer[index];
	}
	Element& operator[](uint64_t index) requires ElementsAreModifiable {
		NV_LIST_ASSERT(index < ElementCount);
		return ElementPointer[index];
	}

	const Element& First() const { return (*this)[0]; }
	const Element& Last() const { return (*this)[ElementCount - 1]; }
	Element&       First() requires ElementsAreModifiable { return (*this)[0]; }
	Element&       Last() requires ElementsAreModifiable { return (*this)[ElementCount - 1]; }

	const Element* begin() const noexcept { return ElementPointer; }
	const Element* end() const noexcept { return ElementPointer + ElementCount; }
	Element*       begin() noexcept requires ElementsAreModifiable { return ElementPointer; }
	Element*       end() noexcept requires ElementsAreModifiable { return ElementPointer + ElementCount; }

	// ------------------------------------------------------------------ memory
	// Makes room for at least 'minimumCapacity' elements without growing further.
	void Reserve(uint64_t minimumCapacity) {
		if (minimumCapacity > ElementCapacity) Reallocate(minimumCapacity);
	}

	// Keeps the allocated memory, so the list can be refilled without allocating.
	void Clear() noexcept { DestroyElementsFrom(0); }

	void ClearAndFreeMemory() noexcept {
		Clear();
		free(ElementPointer);
		ElementPointer = nullptr;
		ElementCapacity = 0;
	}

	// ------------------------------------------------------------------ adding
	// Returns the index of the added element. Unique kinds return NotFound when an equal element is already in the list.
	uint64_t Add(const Element& element) { return AddElement(element); }
	uint64_t Add(Element&& element) { return AddElement(std::move(element)); }

	// Adds every element of 'elements' (any container or array) and returns how many were added. Arrays of the same
	// trivially copyable type are copied with memcpy. Sorted kinds sort the new elements once and merge them in, instead
	// of moving the list for each one; equal elements keep the order they were added in, and unique kinds keep the
	// first of equal elements.
	template <class Range>
	uint64_t AddRange(const Range& elements) requires std::is_constructible_v<Element, decltype(*std::begin(std::declval<const Range&>()))> {
		using SourceIterator = decltype(std::begin(elements));
		constexpr bool IsSameTypeArray = std::contiguous_iterator<SourceIterator> && std::is_same_v<SourceIterator, decltype(std::end(elements))> &&
										 std::is_same_v<std::iter_value_t<SourceIterator>, Element>;
		if constexpr (IsSameTypeArray) {
			const Element* const source = std::to_address(std::begin(elements));
			const uint64_t sourceCount = static_cast<uint64_t>(std::end(elements) - std::begin(elements));
			// Growing would move the elements of this list that 'elements' is part of.
			if (sourceCount != 0 && PointsIntoElements(source)) {
				list<Element> sourceCopy;
				sourceCopy.AppendElements(source, sourceCount);
				return AddRange(sourceCopy);
			}
		}

		const uint64_t previousCount = ElementCount;
		if constexpr (Kind == ListKind::Unique) {
			for (const auto& element : elements) {
				if constexpr (std::is_same_v<std::remove_cvref_t<decltype(element)>, Element>) {
					AddElement(element);
				} else {
					AddElement(Element(element));
				}
			}
		} else {
			if constexpr (IsSameTypeArray) {
				AppendElements(std::to_address(std::begin(elements)), static_cast<uint64_t>(std::end(elements) - std::begin(elements)));
			} else {
				if constexpr (requires { std::size(elements); }) GrowToFit(ElementCount + static_cast<uint64_t>(std::size(elements)));
				for (const auto& element : elements) ConstructLast(element);
			}
			if constexpr (IsSorted) MergeElementsFrom(previousCount);
		}
		return ElementCount - previousCount;
	}

	uint64_t AddRange(std::initializer_list<Element> elements) { return AddRange<std::initializer_list<Element>>(elements); }

	// Returns the index of the element equal to 'element', adding it first if the list does not contain one.
	uint64_t FindOrAdd(const Element& element) requires IsUnique { return FindOrAddElement(element); }
	uint64_t FindOrAdd(Element&& element) requires IsUnique { return FindOrAddElement(std::move(element)); }

	// Builds a new element at the end from the constructor arguments, without a temporary.
	template <class... ConstructorArguments>
	Element& AddNew(ConstructorArguments&&... constructorArguments) requires ElementsAreModifiable {
		const uint64_t index = ConstructLast(std::forward<ConstructorArguments>(constructorArguments)...);
		return ElementPointer[index];
	}

	// Moves the elements from 'index' onwards one place further to make room.
	void InsertAt(uint64_t index, const Element& element) requires ElementsAreModifiable { InsertElementAt(index, element); }
	void InsertAt(uint64_t index, Element&& element) requires ElementsAreModifiable { InsertElementAt(index, std::move(element)); }

	// ------------------------------------------------------------------ searching
	// Returns the index of the first element equal to 'element', or NotFound.
	uint64_t Find(const Element& element) const {
		if constexpr (IsSorted) {
			const uint64_t position = FirstPositionNotBefore(element);
			return position < ElementCount && ElementPointer[position] == element ? position : NotFound;
		} else {
			// std::find is vectorized for simple types such as integers and pointers.
			const Element* found = std::find(ElementPointer, ElementPointer + ElementCount, element);
			return found != ElementPointer + ElementCount ? static_cast<uint64_t>(found - ElementPointer) : NotFound;
		}
	}

	// Returns the index of the first element for which 'isMatch(element)' is true, or NotFound.
	template <class Predicate>
	uint64_t FindMatching(Predicate&& isMatch) const {
		for (uint64_t index = 0; index < ElementCount; ++index) {
			if (isMatch(static_cast<const Element&>(ElementPointer[index]))) return index;
		}
		return NotFound;
	}

	bool Contains(const Element& element) const { return Find(element) != NotFound; }

	// ------------------------------------------------------------------ removing
	// Removes the first element equal to 'element', keeping the order of the others. Returns false when there is none.
	bool Remove(const Element& element) {
		const uint64_t index = Find(element);
		if (index == NotFound) return false;
		RemoveRange(index, 1);
		return true;
	}

	// Removes the first element equal to 'element' by moving the last element into its place: nothing shifts, but the
	// order changes. Returns false when there is none.
	bool RemoveUnordered(const Element& element) requires (!IsSorted) {
		const uint64_t index = Find(element);
		if (index == NotFound) return false;
		RemoveAtUnordered(index);
		return true;
	}

	// Removes every element equal to 'element', keeping the order of the others. Returns how many were removed.
	uint64_t RemoveAll(const Element& element) {
		if constexpr (IsUnique) {
			return Remove(element) ? 1 : 0;
		} else if constexpr (IsSorted) {
			const uint64_t firstIndex = FirstPositionNotBefore(element);
			const uint64_t endIndex = FirstPositionAfter(element);
			RemoveRange(firstIndex, endIndex - firstIndex);
			return endIndex - firstIndex;
		} else {
			// The comparison must not see 'element' change while the list moves its elements.
			if (PointsIntoElements(&element)) {
				const Element elementCopy(element);
				return RemoveAll(elementCopy);
			}
			// std::remove is vectorized for simple types such as integers and pointers, and moves nothing when no element is equal.
			return RemoveFrom(std::remove(ElementPointer, ElementPointer + ElementCount, element));
		}
	}

	// Removes every element for which 'isMatch(element)' is true, keeping the order of the others. Returns how many were removed.
	template <class Predicate>
	uint64_t RemoveMatching(Predicate&& isMatch) {
		return RemoveFrom(std::remove_if(ElementPointer, ElementPointer + ElementCount, [&isMatch](const Element& element) { return static_cast<bool>(isMatch(element)); }));
	}

	// Keeps the order of the other elements by moving the following ones back one place.
	void RemoveAt(uint64_t index) {
		NV_LIST_ASSERT(index < ElementCount);
		RemoveRange(index, 1);
	}

	// Moves the last element into the gap: constant time, but the order changes.
	void RemoveAtUnordered(uint64_t index) requires (!IsSorted) {
		NV_LIST_ASSERT(index < ElementCount);
		if (index != ElementCount - 1) ElementPointer[index] = std::move(ElementPointer[ElementCount - 1]);
		DestroyElementsFrom(ElementCount - 1);
	}

	void RemoveLast() {
		NV_LIST_ASSERT(ElementCount != 0);
		DestroyElementsFrom(ElementCount - 1);
	}

	// Removes the element and gives it back to the caller.
	Element TakeAt(uint64_t index) {
		NV_LIST_ASSERT(index < ElementCount);
		Element element(std::move(ElementPointer[index]));
		RemoveRange(index, 1);
		return element;
	}

	Element TakeLast() {
		NV_LIST_ASSERT(ElementCount != 0);
		Element element(std::move(ElementPointer[ElementCount - 1]));
		DestroyElementsFrom(ElementCount - 1);
		return element;
	}

	// ------------------------------------------------------------------ comparison
	// std::equal compares simple types such as integers and pointers with a single memcmp.
	friend bool operator==(const list& left, const list& right) {
		return left.ElementCount == right.ElementCount && std::equal(left.begin(), left.end(), right.begin());
	}

private:
	static constexpr bool     IsTriviallyCopyable = std::is_trivially_copyable_v<Element>;
	static constexpr uint64_t FirstAllocationCapacity = sizeof(Element) >= 16 ? 4 : 64 / sizeof(Element);

	bool PointsIntoElements(const Element* address) const noexcept {
		const uintptr_t candidateAddress = reinterpret_cast<uintptr_t>(address);
		const uintptr_t firstAddress = reinterpret_cast<uintptr_t>(ElementPointer);
		return candidateAddress >= firstAddress && candidateAddress < firstAddress + ElementCount * sizeof(Element);
	}

	void TakeOwnershipFrom(list& source) noexcept {
		ElementPointer = source.ElementPointer;
		ElementCount = source.ElementCount;
		ElementCapacity = source.ElementCapacity;
		source.ElementPointer = nullptr;
		source.ElementCount = 0;
		source.ElementCapacity = 0;
	}

	// The list must be empty.
	void CopyElementsFrom(const list& source) {
		Reserve(source.ElementCount);
		AppendElements(source.ElementPointer, source.ElementCount);
	}

	// 'source' must not point into this list.
	void AppendElements(const Element* source, uint64_t sourceCount) {
		if (sourceCount == 0) return;
		GrowToFit(ElementCount + sourceCount);
		if constexpr (IsTriviallyCopyable) {
			memcpy(ElementPointer + ElementCount, source, sourceCount * sizeof(Element));
			ElementCount += sourceCount;
		} else {
			for (uint64_t index = 0; index < sourceCount; ++index, ++ElementCount) ::new (static_cast<void*>(ElementPointer + ElementCount)) Element(source[index]);
		}
	}

	// Sorts the elements from 'firstAddedIndex' onwards and merges them with the sorted ones before. The work that cannot
	// change anything is skipped: sorting new elements that are already in order, and merging when they all come after
	// the old ones.
	void MergeElementsFrom(uint64_t firstAddedIndex) {
		Element* const firstAdded = ElementPointer + firstAddedIndex;
		Element* const end = ElementPointer + ElementCount;
		if (firstAdded == end) return;
		if (!std::is_sorted(firstAdded, end)) {
			// Equal integers, enums or pointers cannot be told apart, so their order does not need to be kept.
			if constexpr (IsRadixSortable) {
				if (static_cast<uint64_t>(end - firstAdded) >= RadixSortMinimumCount) {
					RadixSort(firstAdded, static_cast<uint64_t>(end - firstAdded));
				} else {
					std::sort(firstAdded, end);
				}
			} else if constexpr (std::is_enum_v<Element> || std::is_pointer_v<Element>) {
				std::sort(firstAdded, end);
			} else {
				std::stable_sort(firstAdded, end);
			}
		}
		const bool needsMerge = firstAddedIndex != 0 && *firstAdded < firstAdded[-1];
		if (needsMerge) std::inplace_merge(ElementPointer, firstAdded, end);
		if constexpr (IsUnique) {
			// Without a merge, duplicates can only be among the new elements or next to the last old one.
			Element* const uniqueFrom = needsMerge || firstAddedIndex == 0 ? ElementPointer : firstAdded - 1;
			DestroyElementsFrom(static_cast<uint64_t>(std::unique(uniqueFrom, end) - ElementPointer));
		}
	}

	static constexpr bool     IsRadixSortable = std::is_integral_v<Element> && !std::is_same_v<Element, bool>;
	static constexpr uint64_t RadixSortMinimumCount = 1024;

	// Sorts integers one byte at a time, lowest byte first: linear time instead of n log n. A byte that is the same
	// in every element is skipped.
	static void RadixSort(Element* elements, uint64_t count) requires IsRadixSortable {
		using Key = std::make_unsigned_t<Element>;
		// Flipping the sign bit puts negative numbers before positive ones.
		constexpr Key SignFlip = std::is_signed_v<Element> ? static_cast<Key>(Key(1) << (sizeof(Element) * 8 - 1)) : Key(0);
		Element* const buffer = static_cast<Element*>(malloc(count * sizeof(Element)));
		if (buffer == nullptr) {
			std::sort(elements, elements + count);
			return;
		}

		uint64_t byteCounts[sizeof(Element)][256] = {};
		for (uint64_t index = 0; index < count; ++index) {
			const Key key = static_cast<Key>(static_cast<Key>(elements[index]) ^ SignFlip);
			for (uint32_t byteIndex = 0; byteIndex < sizeof(Element); ++byteIndex) ++byteCounts[byteIndex][(key >> (byteIndex * 8)) & 0xFF];
		}

		Element* source = elements;
		Element* destination = buffer;
		for (uint32_t byteIndex = 0; byteIndex < sizeof(Element); ++byteIndex) {
			uint64_t* const counts = byteCounts[byteIndex];
			if (counts[(static_cast<Key>(static_cast<Key>(source[0]) ^ SignFlip) >> (byteIndex * 8)) & 0xFF] == count) continue;
			uint64_t offset = 0;
			for (uint32_t byteValue = 0; byteValue < 256; ++byteValue) {
				const uint64_t byteValueCount = counts[byteValue];
				counts[byteValue] = offset;
				offset += byteValueCount;
			}
			for (uint64_t index = 0; index < count; ++index) {
				const Key key = static_cast<Key>(static_cast<Key>(source[index]) ^ SignFlip);
				destination[counts[(key >> (byteIndex * 8)) & 0xFF]++] = source[index];
			}
			std::swap(source, destination);
		}
		if (source != elements) memcpy(elements, source, count * sizeof(Element));
		free(buffer);
	}

	void Reallocate(uint64_t newCapacity) {
		Element* newPointer;
		if constexpr (IsTriviallyCopyable) {
			newPointer = static_cast<Element*>(realloc(ElementPointer, newCapacity * sizeof(Element)));
			NV_LIST_ASSERT(newPointer != nullptr);
		} else {
			newPointer = static_cast<Element*>(malloc(newCapacity * sizeof(Element)));
			NV_LIST_ASSERT(newPointer != nullptr);
			for (uint64_t index = 0; index < ElementCount; ++index) {
				::new (static_cast<void*>(newPointer + index)) Element(std::move(ElementPointer[index]));
				ElementPointer[index].~Element();
			}
			free(ElementPointer);
		}
		ElementPointer = newPointer;
		ElementCapacity = newCapacity;
	}

	void GrowToFit(uint64_t minimumCapacity) {
		if (minimumCapacity <= ElementCapacity) return;
		uint64_t newCapacity = ElementCapacity == 0 ? FirstAllocationCapacity : ElementCapacity * 2;
		if (newCapacity < minimumCapacity) newCapacity = minimumCapacity;
		Reallocate(newCapacity);
	}

	void DestroyElementsFrom(uint64_t firstIndex) noexcept {
		if constexpr (!std::is_trivially_destructible_v<Element>) {
			for (uint64_t index = firstIndex; index < ElementCount; ++index) ElementPointer[index].~Element();
		}
		ElementCount = firstIndex;
	}

	// Destroys the elements from 'newEnd' onwards, which std::remove left moved-from; returns how many there were.
	uint64_t RemoveFrom(Element* newEnd) noexcept {
		const uint64_t keptCount = static_cast<uint64_t>(newEnd - ElementPointer);
		const uint64_t removedCount = ElementCount - keptCount;
		DestroyElementsFrom(keptCount);
		return removedCount;
	}

	template <class... ConstructorArguments>
	uint64_t ConstructLast(ConstructorArguments&&... constructorArguments) {
		if (ElementCount == ElementCapacity) {
			// The arguments may refer to an element of this list, which growing would move.
			Element newElement(std::forward<ConstructorArguments>(constructorArguments)...);
			GrowToFit(ElementCount + 1);
			::new (static_cast<void*>(ElementPointer + ElementCount)) Element(std::move(newElement));
		} else {
			::new (static_cast<void*>(ElementPointer + ElementCount)) Element(std::forward<ConstructorArguments>(constructorArguments)...);
		}
		return ElementCount++;
	}

	template <class Value>
	uint64_t InsertElementAt(uint64_t index, Value&& element) {
		NV_LIST_ASSERT(index <= ElementCount);
		if (index == ElementCount) return ConstructLast(std::forward<Value>(element));

		// The element may be part of this list; growing or shifting would change it.
		Element newElement(std::forward<Value>(element));
		GrowToFit(ElementCount + 1);
		if constexpr (IsTriviallyCopyable) {
			memmove(ElementPointer + index + 1, ElementPointer + index, (ElementCount - index) * sizeof(Element));
			::new (static_cast<void*>(ElementPointer + index)) Element(std::move(newElement));
		} else {
			::new (static_cast<void*>(ElementPointer + ElementCount)) Element(std::move(ElementPointer[ElementCount - 1]));
			for (uint64_t moveIndex = ElementCount - 1; moveIndex > index; --moveIndex) ElementPointer[moveIndex] = std::move(ElementPointer[moveIndex - 1]);
			ElementPointer[index] = std::move(newElement);
		}
		++ElementCount;
		return index;
	}

	void RemoveRange(uint64_t firstIndex, uint64_t removeCount) {
		if (removeCount == 0) return;
		if constexpr (IsTriviallyCopyable) {
			memmove(ElementPointer + firstIndex, ElementPointer + firstIndex + removeCount, (ElementCount - firstIndex - removeCount) * sizeof(Element));
			ElementCount -= removeCount;
		} else {
			for (uint64_t index = firstIndex; index + removeCount < ElementCount; ++index) ElementPointer[index] = std::move(ElementPointer[index + removeCount]);
			DestroyElementsFrom(ElementCount - removeCount);
		}
	}

	// Binary searches for the sorted kinds.
	uint64_t FirstPositionNotBefore(const Element& element) const {
		return FirstPositionNotMatching([&element](const Element& candidate) { return candidate < element; });
	}

	uint64_t FirstPositionAfter(const Element& element) const {
		return FirstPositionNotMatching([&element](const Element& candidate) { return !(element < candidate); });
	}

	// The elements matching 'isBefore' all come first; returns the position of the first one that does not match.
	// Each step only chooses where the remaining range starts, which compiles to a conditional move instead of a
	// branch the processor would mispredict half of the time.
	template <class Predicate>
	uint64_t FirstPositionNotMatching(Predicate isBefore) const {
		if (ElementCount == 0) return 0;
		uint64_t first = 0;
		uint64_t remaining = ElementCount;
		while (remaining > 1) {
			const uint64_t half = remaining / 2;
			first = isBefore(ElementPointer[first + half]) ? first + half : first;
			remaining -= half;
		}
		return first + (isBefore(ElementPointer[first]) ? 1 : 0);
	}

	template <class Value>
	uint64_t AddElement(Value&& element) {
		if constexpr (Kind == ListKind::Collection) {
			return ConstructLast(std::forward<Value>(element));
		} else if constexpr (Kind == ListKind::Unique) {
			if (Find(element) != NotFound) return NotFound;
			return ConstructLast(std::forward<Value>(element));
		} else if constexpr (Kind == ListKind::CollectionSorted) {
			if (ElementCount == 0 || !(element < ElementPointer[ElementCount - 1])) return ConstructLast(std::forward<Value>(element));
			return InsertElementAt(FirstPositionAfter(element), std::forward<Value>(element));
		} else {
			if (ElementCount == 0 || ElementPointer[ElementCount - 1] < element) return ConstructLast(std::forward<Value>(element));
			if (!(element < ElementPointer[ElementCount - 1])) return NotFound;
			const uint64_t position = FirstPositionNotBefore(element);
			if (ElementPointer[position] == element) return NotFound;
			return InsertElementAt(position, std::forward<Value>(element));
		}
	}

	template <class Value>
	uint64_t FindOrAddElement(Value&& element) {
		if constexpr (Kind == ListKind::Unique) {
			const uint64_t index = Find(element);
			return index != NotFound ? index : ConstructLast(std::forward<Value>(element));
		} else {
			if (ElementCount == 0 || ElementPointer[ElementCount - 1] < element) return ConstructLast(std::forward<Value>(element));
			if (!(element < ElementPointer[ElementCount - 1])) return ElementCount - 1;
			const uint64_t position = FirstPositionNotBefore(element);
			if (ElementPointer[position] == element) return position;
			return InsertElementAt(position, std::forward<Value>(element));
		}
	}

	Element* ElementPointer = nullptr;
	uint64_t ElementCount = 0;
	uint64_t ElementCapacity = 0;
};

} // namespace nv
