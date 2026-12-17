#pragma once

// nv::string: an owning string with inline storage for short text, plus type-safe formatting and scanning.
//
// Placeholder syntax:  %[alignment][_fill][width][.precision]^
//   alignment : '<' left (default), '-' center, '>' right
//   _fill     : '_' followed by the fill character, e.g. %>_08^ pads with '0' up to 8 characters
//   width     : digits, or '*' to take the width from the next argument
//   precision : '.' then digits, or '.*' to take it from the next argument (floating-point values only)
//   ^         : closes the placeholder; the argument's type decides how it is printed
// A value longer than its width keeps its last 'width' characters (same behaviour as nv_string's SFormat).
// '\' escapes the next character: "\\%^" in C++ source prints "%^".
//
//   nv::string text = nv::string::Format<"id=%^ speed=%>8.2^">(id, speed);    // format parsed at compile time
//   text.AppendFormat<" name=%^">(name);                                        // appends, reusing capacity
//   text = nv::string::Format(formatLoadedFromFile, id, speed);                 // no <>: format read at run time
//   uint32_t readCount = nv::string::Scan<"%^,%^">("12, 3.5", &count, &ratio);  // returns the number of values read
//   readCount = nv::string::Scan(sourceText, formatLoadedFromFile, &count, &ratio);
// A string literal must go between <>: Format("id=%^", id) is a compile error, so the checks are never skipped by accident.
//
// Custom types become printable by specializing nv::string::Formatter:
//   template <> struct nv::string::Formatter<Vector2> {
//       static void Write(nv::string& destination, const Vector2& value, const nv::string::FormatOptions& options) {
//           destination.AppendFormat<"(%^, %^)">(value.X, value.Y);
//       }
//   };

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <charconv>
#include <compare>
#include <string_view>
#include <type_traits>

#ifdef Assert
#define NV_STRING_ASSERT(Expression) do { Assert(Expression); } while (0)
#else
#include <cassert>
#define NV_STRING_ASSERT(Expression) assert(Expression)
#endif

namespace nv {

using float32_t = float;
using float64_t = double;
static_assert(sizeof(float32_t) == 4 && sizeof(float64_t) == 8, "nv: float32_t/float64_t must be IEEE single/double precision");

// A string literal that can be passed as a template argument: string::Format<"...">(...).
template <std::size_t CharacterCountWithTerminator>
struct FormatLiteral {
	char Characters[CharacterCountWithTerminator]{};

	consteval FormatLiteral(const char (&literal)[CharacterCountWithTerminator]) {
		for (std::size_t index = 0; index < CharacterCountWithTerminator; ++index) Characters[index] = literal[index];
	}

	constexpr std::string_view View() const { return { Characters, CharacterCountWithTerminator - 1 }; }
};

class string {
public:
	static constexpr uint64_t NotFound = UINT64_MAX;
	static constexpr uint64_t InlineCapacity = 23;
	static constexpr int32_t  DefaultFloatPrecision = 7;

	enum class CaseSensitivity : uint8_t { Sensitive, Insensitive };
	enum class TextAlignment : uint8_t { Left, Center, Right };

	struct FormatOptions {
		uint32_t      Width = 0;                        // 0: no padding and no truncation
		int32_t       Precision = -1;                   // digits after the decimal point, -1: DefaultFloatPrecision
		char          FillCharacter = ' ';
		TextAlignment Alignment = TextAlignment::Left;
	};

	// Specialize with: static void Write(string& destination, const Type& value, const FormatOptions& options);
	template <class Type> struct Formatter;

	// ------------------------------------------------------------------ construction
	string() noexcept { InlineBuffer[0] = '\0'; }
	string(const char* nullTerminatedText) : string(nullTerminatedText, nullTerminatedText ? strlen(nullTerminatedText) : 0) {}
	string(const char* text, uint64_t textLength) { InlineBuffer[0] = '\0'; Append(text, textLength); }
	string(std::string_view text) : string(text.data(), text.size()) {}

	string(const string& source) : string(source.BufferPointer, source.CharacterCount) {}
	string(string&& source) noexcept { TakeOwnershipFrom(source); }
	~string() { if (IsUsingHeap()) free(BufferPointer); }

	string& operator=(const string& source) { return Assign(source.View()); }
	string& operator=(string&& source) noexcept {
		if (this != &source) {
			if (IsUsingHeap()) free(BufferPointer);
			TakeOwnershipFrom(source);
		}
		return *this;
	}
	string& operator=(std::string_view text) { return Assign(text); }
	string& operator=(const char* nullTerminatedText) { return Assign(nullTerminatedText ? std::string_view(nullTerminatedText) : std::string_view()); }

	static string Repeat(char character, uint64_t repeatCount) {
		string result;
		memset(result.AppendUninitialized(repeatCount), character, repeatCount);
		return result;
	}

	static string WithCapacity(uint64_t capacity) {
		string result;
		result.Reserve(capacity);
		return result;
	}

	// ------------------------------------------------------------------ access
	const char* Data() const noexcept { return BufferPointer; }
	char*       Data() noexcept { return BufferPointer; }
	const char* CString() const noexcept { return BufferPointer; }
	uint64_t    Size() const noexcept { return CharacterCount; }
	uint64_t    Capacity() const noexcept { return CapacityInBytes; }
	bool        IsEmpty() const noexcept { return CharacterCount == 0; }

	char&       operator[](uint64_t index) { return BufferPointer[index]; }
	const char& operator[](uint64_t index) const { return BufferPointer[index]; }

	char*       begin() noexcept { return BufferPointer; }
	char*       end() noexcept { return BufferPointer + CharacterCount; }
	const char* begin() const noexcept { return BufferPointer; }
	const char* end() const noexcept { return BufferPointer + CharacterCount; }

	std::string_view View() const noexcept { return { BufferPointer, CharacterCount }; }
	operator std::string_view() const noexcept { return View(); }

	// ------------------------------------------------------------------ modification
	// Guarantees room for at least 'minimumCapacity' characters; grows geometrically.
	void Reserve(uint64_t minimumCapacity) {
		if (minimumCapacity <= CapacityInBytes) return;
		uint64_t newCapacity = CapacityInBytes * 2;
		if (newCapacity < minimumCapacity) newCapacity = minimumCapacity;

		char* newBuffer;
		if (IsUsingHeap()) {
			newBuffer = static_cast<char*>(realloc(BufferPointer, newCapacity + 1));
		} else {
			newBuffer = static_cast<char*>(malloc(newCapacity + 1));
			if (newBuffer) memcpy(newBuffer, InlineBuffer, CharacterCount + 1);
		}
		NV_STRING_ASSERT(newBuffer != nullptr);
		BufferPointer = newBuffer;
		CapacityInBytes = newCapacity;
	}

	// Keeps the allocated capacity, so the string can be refilled without allocating.
	void Clear() noexcept {
		CharacterCount = 0;
		BufferPointer[0] = '\0';
	}

	// Grows the string by 'characterCount' and returns where those characters must be written.
	char* AppendUninitialized(uint64_t characterCount) {
		Reserve(CharacterCount + characterCount);
		char* writePosition = BufferPointer + CharacterCount;
		CharacterCount += characterCount;
		BufferPointer[CharacterCount] = '\0';
		return writePosition;
	}

	string& Append(const char* text, uint64_t textLength) {
		if (textLength == 0) return *this;
		if (PointsIntoBuffer(text)) {
			const uint64_t sourceOffset = static_cast<uint64_t>(text - BufferPointer);
			Reserve(CharacterCount + textLength);
			char* writePosition = AppendUninitialized(textLength);
			memmove(writePosition, BufferPointer + sourceOffset, textLength);
			return *this;
		}
		memcpy(AppendUninitialized(textLength), text, textLength);
		return *this;
	}
	string& Append(std::string_view text) { return Append(text.data(), text.size()); }
	string& Append(char character) {
		*AppendUninitialized(1) = character;
		return *this;
	}
	string& AppendRepeated(char character, uint64_t repeatCount) {
		memset(AppendUninitialized(repeatCount), character, repeatCount);
		return *this;
	}

	// Appends 'text' padded or truncated according to the width, fill character and alignment of 'options'.
	string& AppendAligned(std::string_view text, const FormatOptions& options) {
		if (options.Width == 0) return Append(text);

		const char* textCharacters = text.data();
		uint64_t textLength = text.size();
		if (textLength > options.Width) {
			textCharacters += textLength - options.Width;
			textLength = options.Width;
		}

		const uint64_t paddingLength = options.Width - textLength;
		const uint64_t leftPaddingLength = options.Alignment == TextAlignment::Right  ? paddingLength
										 : options.Alignment == TextAlignment::Center ? paddingLength / 2
										 : 0;

		if (PointsIntoBuffer(textCharacters)) {
			const uint64_t sourceOffset = static_cast<uint64_t>(textCharacters - BufferPointer);
			Reserve(CharacterCount + options.Width);
			textCharacters = BufferPointer + sourceOffset;
		}

		char* writePosition = AppendUninitialized(options.Width);
		memset(writePosition, options.FillCharacter, leftPaddingLength);
		if (textLength != 0) memcpy(writePosition + leftPaddingLength, textCharacters, textLength);
		memset(writePosition + leftPaddingLength + textLength, options.FillCharacter, paddingLength - leftPaddingLength);
		return *this;
	}

	string& Assign(std::string_view text) {
		if (PointsIntoBuffer(text.data())) {
			memmove(BufferPointer, text.data(), text.size());
			CharacterCount = text.size();
			BufferPointer[CharacterCount] = '\0';
			return *this;
		}
		Clear();
		return Append(text);
	}

	string& operator+=(std::string_view text) { return Append(text); }
	string& operator+=(const char* nullTerminatedText) { return nullTerminatedText ? Append(std::string_view(nullTerminatedText)) : *this; }
	string& operator+=(char character) { return Append(character); }

	friend string operator+(const string& left, const string& right)     { return Concatenate(left, right); }
	friend string operator+(const string& left, const char* right)       { return Concatenate(left, right); }
	friend string operator+(const char* left, const string& right)       { return Concatenate(left, right); }
	friend string operator+(const string& left, std::string_view right)  { return Concatenate(left, right); }
	friend string operator+(std::string_view left, const string& right)  { return Concatenate(left, right); }
	friend string operator+(const string& left, char right)              { return Concatenate(left, std::string_view(&right, 1)); }
	friend string operator+(char left, const string& right)              { return Concatenate(std::string_view(&left, 1), right); }

	friend bool operator==(const string& left, const string& right) noexcept     { return left.View() == right.View(); }
	friend bool operator==(const string& left, const char* right) noexcept       { return left.View() == std::string_view(right); }
	friend bool operator==(const string& left, std::string_view right) noexcept  { return left.View() == right; }
	friend std::strong_ordering operator<=>(const string& left, const string& right) noexcept    { return left.View() <=> right.View(); }
	friend std::strong_ordering operator<=>(const string& left, const char* right) noexcept      { return left.View() <=> std::string_view(right); }
	friend std::strong_ordering operator<=>(const string& left, std::string_view right) noexcept { return left.View() <=> right; }

	// ------------------------------------------------------------------ queries
	bool StartsWith(std::string_view prefix, CaseSensitivity sensitivity = CaseSensitivity::Sensitive) const;
	bool EndsWith(std::string_view suffix, CaseSensitivity sensitivity = CaseSensitivity::Sensitive) const;

	// Returns the index of the first match at or after 'startOffset', or NotFound.
	uint64_t Find(std::string_view needle, uint64_t startOffset = 0) const { return View().find(needle, startOffset); }
	uint64_t FindLast(std::string_view needle) const { return View().rfind(needle); }
	bool     Contains(std::string_view needle) const { return Find(needle) != NotFound; }

	// 'length' is clamped to the end of the string; an offset past the end gives an empty string.
	string SubString(uint64_t offset, uint64_t length = NotFound) const {
		if (offset >= CharacterCount) return string();
		const uint64_t availableLength = CharacterCount - offset;
		return string(BufferPointer + offset, length < availableLength ? length : availableLength);
	}

	string ReplaceAll(std::string_view needle, std::string_view replacement) const {
		if (needle.empty()) return *this;
		string result = WithCapacity(CharacterCount);
		uint64_t searchOffset = 0;
		for (uint64_t matchOffset = Find(needle); matchOffset != NotFound; matchOffset = Find(needle, searchOffset)) {
			result.Append(BufferPointer + searchOffset, matchOffset - searchOffset);
			result.Append(replacement);
			searchOffset = matchOffset + needle.size();
		}
		result.Append(BufferPointer + searchOffset, CharacterCount - searchOffset);
		return result;
	}

	// Whitespace is every character <= ' ' (spaces, tabs, line breaks, control characters).
	string Trim() const { return string(TrimmedView(true, true)); }
	string TrimStart() const { return string(TrimmedView(true, false)); }
	string TrimEnd() const { return string(TrimmedView(false, true)); }

	// ------------------------------------------------------------------ conversions
	// Converts any printable value (numbers, text, pointers, types with a Formatter) to a string.
	template <class Value>
	static string From(const Value& value, const FormatOptions& options = {});

	// Parses an integer or floating-point number; leading whitespace and a leading '+' are accepted.
	// 'consumedLength' receives how many characters of 'text' were read. 'result' is unchanged on failure.
	template <class Number>
	static bool TryParse(std::string_view text, Number& result, uint64_t* consumedLength = nullptr);

	// ------------------------------------------------------------------ formatting
	// With the format between <>, it is parsed at compile time; argument count and '*' argument types are checked at compile time.
	template <FormatLiteral FormatText, class... Arguments>
	static string Format(const Arguments&... arguments);

	template <FormatLiteral FormatText, class... Arguments>
	string& AppendFormat(const Arguments&... arguments);

	// Without <>, the format is read on every call: for formats only known at run time. Malformed formats trigger NV_STRING_ASSERT.
	template <class... Arguments>
	static string Format(std::string_view formatText, const Arguments&... arguments);

	template <class... Arguments>
	string& AppendFormat(std::string_view formatText, const Arguments&... arguments);

	// Reads values from 'sourceText' following the format, whose placeholders are written %^.
	// Destinations: bool, char, integers, float32_t, float64_t and nv::string. Whitespace in the format skips
	// any whitespace in the source; a text value stops at the format's next literal character.
	// Returns the number of destinations that were assigned.
	// With the format between <>, placeholders are checked at compile time to be %^ and to match the number of destinations.
	template <FormatLiteral FormatText, class... Destinations>
	static uint32_t Scan(std::string_view sourceText, Destinations*... destinations);

	// Without <>, for formats only known at run time; malformed formats trigger NV_STRING_ASSERT.
	template <class... Destinations>
	static uint32_t Scan(std::string_view sourceText, std::string_view formatText, Destinations*... destinations);

	// A char array as format: a buffer filled at run time is read like a string_view; a string literal (const) must go between <>.
	template <class CharacterArray, class... Arguments> requires std::is_array_v<std::remove_reference_t<CharacterArray>>
	static string Format(CharacterArray&& formatArray, const Arguments&... arguments) {
		static_assert(!std::is_const_v<std::remove_reference_t<CharacterArray>>, "nv::string::Format: put a literal format between <>: Format<\"...\">(arguments...)");
		return Format(std::string_view(formatArray), arguments...);
	}

	template <class CharacterArray, class... Arguments> requires std::is_array_v<std::remove_reference_t<CharacterArray>>
	string& AppendFormat(CharacterArray&& formatArray, const Arguments&... arguments) {
		static_assert(!std::is_const_v<std::remove_reference_t<CharacterArray>>, "nv::string::AppendFormat: put a literal format between <>: AppendFormat<\"...\">(arguments...)");
		return AppendFormat(std::string_view(formatArray), arguments...);
	}

	template <class CharacterArray, class... Destinations> requires std::is_array_v<std::remove_reference_t<CharacterArray>>
	static uint32_t Scan(std::string_view sourceText, CharacterArray&& formatArray, Destinations*... destinations) {
		static_assert(!std::is_const_v<std::remove_reference_t<CharacterArray>>, "nv::string::Scan: put a literal format between <>: Scan<\"...\">(sourceText, destinations...)");
		return Scan(sourceText, std::string_view(formatArray), destinations...);
	}

private:
	bool IsUsingHeap() const noexcept { return BufferPointer != InlineBuffer; }

	bool PointsIntoBuffer(const char* address) const noexcept {
		const uintptr_t candidateAddress = reinterpret_cast<uintptr_t>(address);
		const uintptr_t bufferStart = reinterpret_cast<uintptr_t>(BufferPointer);
		return candidateAddress >= bufferStart && candidateAddress <= bufferStart + CapacityInBytes;
	}

	void TakeOwnershipFrom(string& source) noexcept {
		CharacterCount = source.CharacterCount;
		if (source.IsUsingHeap()) {
			BufferPointer = source.BufferPointer;
			CapacityInBytes = source.CapacityInBytes;
			source.BufferPointer = source.InlineBuffer;
			source.CapacityInBytes = InlineCapacity;
		} else {
			BufferPointer = InlineBuffer;
			CapacityInBytes = InlineCapacity;
			memcpy(InlineBuffer, source.InlineBuffer, CharacterCount + 1);
		}
		source.CharacterCount = 0;
		source.InlineBuffer[0] = '\0';
	}

	static string Concatenate(std::string_view left, std::string_view right) {
		string result = WithCapacity(left.size() + right.size());
		result.Append(left);
		result.Append(right);
		return result;
	}

	std::string_view TrimmedView(bool trimStart, bool trimEnd) const;

	char*    BufferPointer = InlineBuffer;
	uint64_t CharacterCount = 0;
	uint64_t CapacityInBytes = InlineCapacity;   // characters that fit, not counting the terminating '\0'
	char     InlineBuffer[InlineCapacity + 1];
};

namespace string_internal {

	template <class> inline constexpr bool AlwaysFalse = false;

	constexpr bool IsWhitespace(char character) { return static_cast<unsigned char>(character) <= ' '; }

	constexpr char ToLowerAscii(char character) {
		return (character >= 'A' && character <= 'Z') ? static_cast<char>(character + ('a' - 'A')) : character;
	}

	constexpr bool EqualsIgnoringCase(std::string_view left, std::string_view right) {
		if (left.size() != right.size()) return false;
		for (std::size_t index = 0; index < left.size(); ++index) {
			if (ToLowerAscii(left[index]) != ToLowerAscii(right[index])) return false;
		}
		return true;
	}

	// ------------------------------------------------------------------ argument capture
	enum class ArgumentType : uint8_t { None, Boolean, Character, SignedInteger, UnsignedInteger, Float32, Float64, Text, Pointer, Custom };

	using CustomWriteFunction = void (*)(string& destination, const void* object, const string::FormatOptions& options);

	// Every argument is stored in 16 bytes; its type travels separately in ArgumentTypesOf.
	struct FormatArgument {
		union {
			uint64_t  UnsignedInteger;
			int64_t   SignedInteger;
			float64_t Float;
			struct { const char* Characters; uint64_t Length; } Text;
			struct { const void* Object; CustomWriteFunction Write; } Custom;
		};
	};

	template <class Type>
	concept HasFormatter = requires(string& destination, const Type& value, const string::FormatOptions& options) {
		string::Formatter<Type>::Write(destination, value, options);
	};

	template <class Type>
	consteval ArgumentType ClassifyArgument() {
		if constexpr (std::is_same_v<Type, bool>)                               return ArgumentType::Boolean;
		else if constexpr (std::is_same_v<Type, char>)                          return ArgumentType::Character;
		else if constexpr (std::is_integral_v<Type>)                            return std::is_signed_v<Type> ? ArgumentType::SignedInteger : ArgumentType::UnsignedInteger;
		else if constexpr (std::is_enum_v<Type>)                                return std::is_signed_v<std::underlying_type_t<Type>> ? ArgumentType::SignedInteger : ArgumentType::UnsignedInteger;
		else if constexpr (std::is_same_v<Type, float32_t>)                     return ArgumentType::Float32;
		else if constexpr (std::is_floating_point_v<Type>)                      return ArgumentType::Float64;
		else if constexpr (std::is_null_pointer_v<Type>)                        return ArgumentType::Pointer;   // must precede Text: nullptr converts to std::string_view
		else if constexpr (std::is_convertible_v<const Type&, std::string_view>) return ArgumentType::Text;
		else if constexpr (std::is_pointer_v<Type>)                             return ArgumentType::Pointer;
		else                                                                    return ArgumentType::Custom;
	}

	template <class Type>
	inline constexpr ArgumentType ArgumentTypeOf = ClassifyArgument<std::remove_cvref_t<Type>>();

	// One extra None entry so the array is never empty.
	template <class... Arguments>
	inline constexpr ArgumentType ArgumentTypesOf[sizeof...(Arguments) + 1] = { ArgumentTypeOf<Arguments>..., ArgumentType::None };

	constexpr bool IsIntegerType(ArgumentType argumentType) {
		return argumentType == ArgumentType::SignedInteger || argumentType == ArgumentType::UnsignedInteger;
	}

	template <class Type>
	void WriteCustomArgument(string& destination, const void* object, const string::FormatOptions& options) {
		string::Formatter<Type>::Write(destination, *static_cast<const Type*>(object), options);
	}

	template <class Type>
	FormatArgument CaptureArgument(const Type& value) {
		using ValueType = std::remove_cvref_t<Type>;
		constexpr ArgumentType argumentType = ArgumentTypeOf<Type>;

		FormatArgument argument{};
		if constexpr (argumentType == ArgumentType::SignedInteger) {
			argument.SignedInteger = static_cast<int64_t>(value);
		} else if constexpr (argumentType == ArgumentType::Boolean || argumentType == ArgumentType::Character || argumentType == ArgumentType::UnsignedInteger) {
			argument.UnsignedInteger = static_cast<uint64_t>(value);
		} else if constexpr (argumentType == ArgumentType::Float32 || argumentType == ArgumentType::Float64) {
			argument.Float = static_cast<float64_t>(value);
		} else if constexpr (argumentType == ArgumentType::Text) {
			if constexpr (std::is_pointer_v<ValueType>) {
				if (value == nullptr) {
					argument.Text.Characters = "(null)";
					argument.Text.Length = 6;
					return argument;
				}
			}
			const std::string_view text(value);
			argument.Text.Characters = text.data();
			argument.Text.Length = text.size();
		} else if constexpr (argumentType == ArgumentType::Pointer) {
			if constexpr (std::is_null_pointer_v<ValueType>) argument.UnsignedInteger = 0;
			else argument.UnsignedInteger = reinterpret_cast<uintptr_t>(value);
		} else {
			static_assert(HasFormatter<ValueType>, "nv::string::Format: this type is not printable; specialize nv::string::Formatter<Type>");
			argument.Custom.Object = &value;
			argument.Custom.Write = &WriteCustomArgument<ValueType>;
		}
		return argument;
	}

	// ------------------------------------------------------------------ output
	template <class FloatType>
	std::to_chars_result ConvertFloat(char* bufferStart, char* bufferEnd, FloatType value, int32_t precision) {
		const int32_t digitsAfterPoint = precision < 0 ? string::DefaultFloatPrecision : precision;
		std::to_chars_result conversion = std::to_chars(bufferStart, bufferEnd, value, std::chars_format::fixed, digitsAfterPoint);
		// Too long for fixed notation (huge value or precision): fall back to the shortest exact form.
		if (conversion.ec != std::errc{}) conversion = std::to_chars(bufferStart, bufferEnd, value);
		return conversion;
	}

	inline void WriteArgument(string& destination, ArgumentType argumentType, const FormatArgument& argument, const string::FormatOptions& options) {
		char numberBuffer[512];
		char* const bufferEnd = numberBuffer + sizeof(numberBuffer);
		std::to_chars_result conversion{ numberBuffer, std::errc{} };

		switch (argumentType) {
			case ArgumentType::Boolean:
				destination.AppendAligned(argument.UnsignedInteger ? std::string_view("true") : std::string_view("false"), options);
				return;
			case ArgumentType::Character: {
				const char character = static_cast<char>(argument.UnsignedInteger);
				destination.AppendAligned(std::string_view(&character, 1), options);
				return;
			}
			case ArgumentType::SignedInteger:   conversion = std::to_chars(numberBuffer, bufferEnd, argument.SignedInteger); break;
			case ArgumentType::UnsignedInteger: conversion = std::to_chars(numberBuffer, bufferEnd, argument.UnsignedInteger); break;
			case ArgumentType::Float32:         conversion = ConvertFloat(numberBuffer, bufferEnd, static_cast<float32_t>(argument.Float), options.Precision); break;
			case ArgumentType::Float64:         conversion = ConvertFloat(numberBuffer, bufferEnd, argument.Float, options.Precision); break;
			case ArgumentType::Text:
				destination.AppendAligned(std::string_view(argument.Text.Characters, argument.Text.Length), options);
				return;
			case ArgumentType::Pointer:
				numberBuffer[0] = '0';
				numberBuffer[1] = 'x';
				conversion = std::to_chars(numberBuffer + 2, bufferEnd, argument.UnsignedInteger, 16);
				break;
			case ArgumentType::Custom:
				argument.Custom.Write(destination, argument.Custom.Object, options);
				return;
			default:
				NV_STRING_ASSERT(!"nv::string::Format: a placeholder has no matching argument");
				return;
		}
		destination.AppendAligned(std::string_view(numberBuffer, static_cast<std::size_t>(conversion.ptr - numberBuffer)), options);
	}

	// ------------------------------------------------------------------ placeholder parsing (shared by both paths)
	struct FormatSegment {
		uint32_t LiteralOffset = 0;               // literal text written before the placeholder
		uint32_t LiteralLength = 0;
		uint32_t ValueArgumentIndex = 0;
		uint32_t WidthArgumentIndex = 0;
		uint32_t PrecisionArgumentIndex = 0;
		string::FormatOptions Options{};
		bool     HasPlaceholder = false;          // false only for the trailing literal text
		bool     WidthFromArgument = false;
		bool     PrecisionFromArgument = false;
	};

	enum class PlaceholderParseResult : uint8_t { Success, MissingFillCharacter, MissingTerminator };

	// 'position' starts right after '%' and ends right after '^'.
	constexpr PlaceholderParseResult ParsePlaceholder(const char* formatText, uint64_t formatLength, uint64_t& position,
													  FormatSegment& segment, uint32_t& nextArgumentIndex) {
		const auto CharacterAt = [formatText, formatLength](uint64_t index) -> char { return index < formatLength ? formatText[index] : '\0'; };
		const auto IsDigit = [](char character) { return character >= '0' && character <= '9'; };

		switch (CharacterAt(position)) {
			case '<': segment.Options.Alignment = string::TextAlignment::Left;   ++position; break;
			case '-': segment.Options.Alignment = string::TextAlignment::Center; ++position; break;
			case '>': segment.Options.Alignment = string::TextAlignment::Right;  ++position; break;
			default: break;
		}

		if (CharacterAt(position) == '_') {
			if (position + 1 >= formatLength) return PlaceholderParseResult::MissingFillCharacter;
			segment.Options.FillCharacter = formatText[position + 1];
			position += 2;
		}

		if (CharacterAt(position) == '*') {
			segment.WidthFromArgument = true;
			segment.WidthArgumentIndex = nextArgumentIndex++;
			++position;
		} else {
			while (IsDigit(CharacterAt(position))) segment.Options.Width = segment.Options.Width * 10 + static_cast<uint32_t>(formatText[position++] - '0');
		}

		if (CharacterAt(position) == '.') {
			++position;
			if (CharacterAt(position) == '*') {
				segment.PrecisionFromArgument = true;
				segment.PrecisionArgumentIndex = nextArgumentIndex++;
				++position;
			} else {
				segment.Options.Precision = 0;
				while (IsDigit(CharacterAt(position))) segment.Options.Precision = segment.Options.Precision * 10 + (formatText[position++] - '0');
			}
		}

		if (CharacterAt(position) != '^') return PlaceholderParseResult::MissingTerminator;
		++position;

		segment.HasPlaceholder = true;
		segment.ValueArgumentIndex = nextArgumentIndex++;
		return PlaceholderParseResult::Success;
	}

	inline uint64_t ReadCountArgument(ArgumentType argumentType, const FormatArgument& argument) {
		if (argumentType == ArgumentType::SignedInteger) return argument.SignedInteger < 0 ? 0 : static_cast<uint64_t>(argument.SignedInteger);
		if (argumentType == ArgumentType::UnsignedInteger) return argument.UnsignedInteger;
		NV_STRING_ASSERT(!"nv::string::Format: '*' width and '.*' precision need integer arguments");
		return 0;
	}

	inline void WriteSegmentArgument(string& destination, const FormatSegment& segment, const ArgumentType* argumentTypes, const FormatArgument* arguments) {
		string::FormatOptions options = segment.Options;
		if (segment.WidthFromArgument) {
			const uint64_t width = ReadCountArgument(argumentTypes[segment.WidthArgumentIndex], arguments[segment.WidthArgumentIndex]);
			options.Width = static_cast<uint32_t>(width < UINT32_MAX ? width : UINT32_MAX);
		}
		if (segment.PrecisionFromArgument) {
			const uint64_t precision = ReadCountArgument(argumentTypes[segment.PrecisionArgumentIndex], arguments[segment.PrecisionArgumentIndex]);
			options.Precision = static_cast<int32_t>(precision < INT32_MAX ? precision : INT32_MAX);
		}
		WriteArgument(destination, argumentTypes[segment.ValueArgumentIndex], arguments[segment.ValueArgumentIndex], options);
	}

	// ------------------------------------------------------------------ compile-time path
	template <uint64_t TextCapacity, uint64_t SegmentCapacity>
	struct CompiledFormat {
		char          Text[TextCapacity]{};       // literal text with escapes already resolved
		FormatSegment Segments[SegmentCapacity]{};
		uint32_t      SegmentCount = 0;
		uint32_t      ArgumentCount = 0;
	};

	template <FormatLiteral FormatText>
	consteval uint64_t CountPercentSigns() {
		uint64_t percentSignCount = 0;
		for (const char character : FormatText.Characters) percentSignCount += (character == '%');
		return percentSignCount;
	}

	// A 'throw' reached during constant evaluation turns into a compile error pointing at that line.
	template <FormatLiteral FormatText>
	consteval auto CompileFormat() {
		constexpr uint64_t formatLength = sizeof(FormatText.Characters) - 1;
		CompiledFormat<formatLength + 1, CountPercentSigns<FormatText>() + 1> compiledFormat{};

		const char* formatCharacters = FormatText.Characters;
		uint64_t position = 0;
		uint32_t textLength = 0;
		FormatSegment currentSegment{};

		while (position < formatLength) {
			const char character = formatCharacters[position];
			if (character == '\\') {
				if (position + 1 >= formatLength) throw "nv::string::Format: the format ends with a lone '\\'";
				compiledFormat.Text[textLength++] = formatCharacters[position + 1];
				position += 2;
				continue;
			}
			if (character != '%') {
				compiledFormat.Text[textLength++] = character;
				++position;
				continue;
			}

			++position;
			currentSegment.LiteralLength = textLength - currentSegment.LiteralOffset;
			const PlaceholderParseResult parseResult = ParsePlaceholder(formatCharacters, formatLength, position, currentSegment, compiledFormat.ArgumentCount);
			if (parseResult == PlaceholderParseResult::MissingFillCharacter) throw "nv::string::Format: '_' must be followed by a fill character";
			if (parseResult == PlaceholderParseResult::MissingTerminator) throw "nv::string::Format: placeholders are %[<-> ][_fill][width][.precision]^ and must end with '^'";

			compiledFormat.Segments[compiledFormat.SegmentCount++] = currentSegment;
			currentSegment = FormatSegment{};
			currentSegment.LiteralOffset = textLength;
		}

		currentSegment.LiteralLength = textLength - currentSegment.LiteralOffset;
		compiledFormat.Segments[compiledFormat.SegmentCount++] = currentSegment;
		return compiledFormat;
	}

	template <FormatLiteral FormatText>
	inline constexpr auto CompiledFormatOf = CompileFormat<FormatText>();

	template <class... Arguments, uint64_t TextCapacity, uint64_t SegmentCapacity>
	consteval bool CountArgumentsAreIntegers(const CompiledFormat<TextCapacity, SegmentCapacity>& compiledFormat) {
		for (uint32_t segmentIndex = 0; segmentIndex < compiledFormat.SegmentCount; ++segmentIndex) {
			const FormatSegment& segment = compiledFormat.Segments[segmentIndex];
			if (segment.WidthFromArgument && !IsIntegerType(ArgumentTypesOf<Arguments...>[segment.WidthArgumentIndex])) return false;
			if (segment.PrecisionFromArgument && !IsIntegerType(ArgumentTypesOf<Arguments...>[segment.PrecisionArgumentIndex])) return false;
		}
		return true;
	}

	// ------------------------------------------------------------------ run-time path
	inline void FormatWithArguments(string& destination, std::string_view formatText, const ArgumentType* argumentTypes,
									const FormatArgument* arguments, uint32_t argumentCount) {
		const char* formatCharacters = formatText.data();
		const uint64_t formatLength = formatText.size();
		uint64_t position = 0;
		uint32_t nextArgumentIndex = 0;

		while (position < formatLength) {
			const uint64_t literalStart = position;
			while (position < formatLength && formatCharacters[position] != '%' && formatCharacters[position] != '\\') ++position;
			destination.Append(formatCharacters + literalStart, position - literalStart);
			if (position >= formatLength) break;

			if (formatCharacters[position] == '\\') {
				if (position + 1 < formatLength) destination.Append(formatCharacters[position + 1]);
				position += 2;
				continue;
			}

			++position;
			FormatSegment segment{};
			if (ParsePlaceholder(formatCharacters, formatLength, position, segment, nextArgumentIndex) != PlaceholderParseResult::Success) {
				NV_STRING_ASSERT(!"nv::string::Format: placeholders are %[<-> ][_fill][width][.precision]^");
				return;
			}
			if (nextArgumentIndex > argumentCount) {
				NV_STRING_ASSERT(!"nv::string::Format: more placeholders than arguments");
				return;
			}
			WriteSegmentArgument(destination, segment, argumentTypes, arguments);
		}
		NV_STRING_ASSERT(nextArgumentIndex == argumentCount && "nv::string::Format: more arguments than placeholders");
	}

	// ------------------------------------------------------------------ scanning
	enum class ScanTargetType : uint8_t { None, Boolean, Character, SignedInteger, UnsignedInteger, Float32, Float64, Text };

	struct ScanTarget {
		ScanTargetType Type = ScanTargetType::None;
		uint8_t        ByteSize = 0;
		void*          Address = nullptr;
	};

	template <class Type>
	ScanTarget MakeScanTarget(Type* destination) {
		static_assert(!std::is_const_v<Type> && !std::is_volatile_v<Type>, "nv::string::Scan: destinations must point to modifiable, non-volatile values");
		if constexpr (std::is_same_v<Type, bool>)           return { ScanTargetType::Boolean, sizeof(Type), destination };
		else if constexpr (std::is_same_v<Type, char>)      return { ScanTargetType::Character, sizeof(Type), destination };
		else if constexpr (std::is_integral_v<Type>)        return { std::is_signed_v<Type> ? ScanTargetType::SignedInteger : ScanTargetType::UnsignedInteger, sizeof(Type), destination };
		else if constexpr (std::is_same_v<Type, float32_t>) return { ScanTargetType::Float32, sizeof(Type), destination };
		else if constexpr (std::is_same_v<Type, float64_t>) return { ScanTargetType::Float64, sizeof(Type), destination };
		else if constexpr (std::is_same_v<Type, string>)    return { ScanTargetType::Text, sizeof(Type), destination };
		else static_assert(AlwaysFalse<Type>, "nv::string::Scan: unsupported destination type");
	}

	// Stores 'value' into an integer of 'NarrowType'; fails when the value does not fit.
	template <class NarrowType, class WideType>
	bool StoreNarrowed(void* address, WideType value) {
		const NarrowType narrowedValue = static_cast<NarrowType>(value);
		if (static_cast<WideType>(narrowedValue) != value) return false;
		memcpy(address, &narrowedValue, sizeof(NarrowType));
		return true;
	}

	template <class WideType>
	bool StoreInteger(const ScanTarget& target, WideType value) {
		using Narrow8  = std::conditional_t<std::is_signed_v<WideType>, int8_t,  uint8_t>;
		using Narrow16 = std::conditional_t<std::is_signed_v<WideType>, int16_t, uint16_t>;
		using Narrow32 = std::conditional_t<std::is_signed_v<WideType>, int32_t, uint32_t>;
		switch (target.ByteSize) {
			case 1: return StoreNarrowed<Narrow8>(target.Address, value);
			case 2: return StoreNarrowed<Narrow16>(target.Address, value);
			case 4: return StoreNarrowed<Narrow32>(target.Address, value);
			case 8: memcpy(target.Address, &value, sizeof(value)); return true;
			default: return false;
		}
	}

	// Describes where a text value ends: at the next literal character of the format, at whitespace, or at the end of the source.
	struct TextTerminator {
		char StopCharacter = '\0';
		bool StopsAtWhitespace = false;
		bool ReadsToEnd = false;
	};

	inline TextTerminator FindTextTerminator(std::string_view formatText, uint64_t formatPosition) {
		if (formatPosition >= formatText.size()) return { '\0', false, true };
		const char nextCharacter = formatText[formatPosition];
		if (nextCharacter == '\\' && formatPosition + 1 < formatText.size()) return { formatText[formatPosition + 1], false, false };
		if (nextCharacter == '%' || IsWhitespace(nextCharacter)) return { '\0', true, false };
		return { nextCharacter, false, false };
	}

	inline uint64_t SkipWhitespace(std::string_view text, uint64_t position) {
		while (position < text.size() && IsWhitespace(text[position])) ++position;
		return position;
	}

	template <class Number>
	bool ScanNumber(std::string_view sourceText, uint64_t& position, Number& result) {
		uint64_t consumedLength = 0;
		if (!string::TryParse(sourceText.substr(position), result, &consumedLength)) return false;
		position += consumedLength;
		return true;
	}

	inline bool ScanValue(std::string_view sourceText, uint64_t& position, const ScanTarget& target, const TextTerminator& terminator) {
		switch (target.Type) {
			case ScanTargetType::Character:
				if (position >= sourceText.size()) return false;
				*static_cast<char*>(target.Address) = sourceText[position++];
				return true;

			case ScanTargetType::Text: {
				const uint64_t textStart = position;
				while (position < sourceText.size()) {
					const char character = sourceText[position];
					if (!terminator.ReadsToEnd && (terminator.StopsAtWhitespace ? IsWhitespace(character) : character == terminator.StopCharacter)) break;
					++position;
				}
				static_cast<string*>(target.Address)->Assign(sourceText.substr(textStart, position - textStart));
				return true;
			}

			case ScanTargetType::Boolean: {
				position = SkipWhitespace(sourceText, position);
				const std::string_view remainingText = sourceText.substr(position);
				bool value;
				if (EqualsIgnoringCase(remainingText.substr(0, 4), "true"))       { value = true;  position += 4; }
				else if (EqualsIgnoringCase(remainingText.substr(0, 5), "false")) { value = false; position += 5; }
				else if (!remainingText.empty() && (remainingText[0] == '0' || remainingText[0] == '1')) { value = remainingText[0] == '1'; position += 1; }
				else return false;
				*static_cast<bool*>(target.Address) = value;
				return true;
			}

			case ScanTargetType::SignedInteger: {
				int64_t value = 0;
				return ScanNumber(sourceText, position, value) && StoreInteger(target, value);
			}
			case ScanTargetType::UnsignedInteger: {
				uint64_t value = 0;
				return ScanNumber(sourceText, position, value) && StoreInteger(target, value);
			}
			case ScanTargetType::Float32: {
				float32_t value = 0.0f;
				if (!ScanNumber(sourceText, position, value)) return false;
				*static_cast<float32_t*>(target.Address) = value;
				return true;
			}
			case ScanTargetType::Float64: {
				float64_t value = 0.0;
				if (!ScanNumber(sourceText, position, value)) return false;
				*static_cast<float64_t*>(target.Address) = value;
				return true;
			}
			default:
				return false;
		}
	}

	// Counts the %^ placeholders the same way ScanWithTargets reads them; a malformed one fails compilation.
	consteval uint32_t CountScanPlaceholders(std::string_view formatText) {
		uint32_t placeholderCount = 0;
		for (uint64_t position = 0; position < formatText.size(); ++position) {
			if (formatText[position] == '\\') { ++position; continue; }
			if (formatText[position] != '%') continue;
			if (position + 1 >= formatText.size() || formatText[position + 1] != '^') throw "nv::string::Scan: placeholders are written %^";
			++placeholderCount;
			++position;
		}
		return placeholderCount;
	}

	inline uint32_t ScanWithTargets(std::string_view sourceText, std::string_view formatText, const ScanTarget* targets, uint32_t targetCount) {
		uint64_t sourcePosition = 0;
		uint64_t formatPosition = 0;
		uint32_t assignedCount = 0;

		while (formatPosition < formatText.size()) {
			const char formatCharacter = formatText[formatPosition];

			if (formatCharacter == '%') {
				if (formatPosition + 1 >= formatText.size() || formatText[formatPosition + 1] != '^') {
					NV_STRING_ASSERT(!"nv::string::Scan: placeholders are written %^");
					return assignedCount;
				}
				formatPosition += 2;
				if (assignedCount >= targetCount) {
					NV_STRING_ASSERT(!"nv::string::Scan: more placeholders than destinations");
					return assignedCount;
				}
				if (!ScanValue(sourceText, sourcePosition, targets[assignedCount], FindTextTerminator(formatText, formatPosition))) return assignedCount;
				++assignedCount;
				continue;
			}

			if (IsWhitespace(formatCharacter)) {
				sourcePosition = SkipWhitespace(sourceText, sourcePosition);
				++formatPosition;
				continue;
			}

			char expectedCharacter = formatCharacter;
			if (formatCharacter == '\\' && formatPosition + 1 < formatText.size()) expectedCharacter = formatText[++formatPosition];

			if (sourcePosition < sourceText.size() && sourceText[sourcePosition] != expectedCharacter) sourcePosition = SkipWhitespace(sourceText, sourcePosition);
			if (sourcePosition >= sourceText.size() || sourceText[sourcePosition] != expectedCharacter) return assignedCount;
			++sourcePosition;
			++formatPosition;
		}
		return assignedCount;
	}

} // namespace string_internal

// ---------------------------------------------------------------------- nv::string members that use string_internal
inline bool string::StartsWith(std::string_view prefix, CaseSensitivity sensitivity) const {
	if (prefix.size() > CharacterCount) return false;
	const std::string_view start = View().substr(0, prefix.size());
	return sensitivity == CaseSensitivity::Sensitive ? start == prefix : string_internal::EqualsIgnoringCase(start, prefix);
}

inline bool string::EndsWith(std::string_view suffix, CaseSensitivity sensitivity) const {
	if (suffix.size() > CharacterCount) return false;
	const std::string_view ending = View().substr(CharacterCount - suffix.size());
	return sensitivity == CaseSensitivity::Sensitive ? ending == suffix : string_internal::EqualsIgnoringCase(ending, suffix);
}

inline std::string_view string::TrimmedView(bool trimStart, bool trimEnd) const {
	uint64_t startOffset = 0;
	uint64_t endOffset = CharacterCount;
	if (trimStart) while (startOffset < endOffset && string_internal::IsWhitespace(BufferPointer[startOffset])) ++startOffset;
	if (trimEnd) while (endOffset > startOffset && string_internal::IsWhitespace(BufferPointer[endOffset - 1])) --endOffset;
	return View().substr(startOffset, endOffset - startOffset);
}

template <class Number>
bool string::TryParse(std::string_view text, Number& result, uint64_t* consumedLength) {
	static_assert(std::is_arithmetic_v<Number> && !std::is_same_v<Number, bool>, "nv::string::TryParse: only numbers can be parsed");
	const char* first = text.data();
	const char* const last = first + text.size();
	while (first < last && string_internal::IsWhitespace(*first)) ++first;
	if (first < last && *first == '+') {
		++first;
		if (first < last && *first == '-') return false;
	}
	const std::from_chars_result conversion = std::from_chars(first, last, result);
	if (conversion.ec != std::errc{}) return false;
	if (consumedLength) *consumedLength = static_cast<uint64_t>(conversion.ptr - text.data());
	return true;
}

template <class Value>
string string::From(const Value& value, const FormatOptions& options) {
	string result;
	string_internal::WriteArgument(result, string_internal::ArgumentTypeOf<Value>, string_internal::CaptureArgument(value), options);
	return result;
}

template <FormatLiteral FormatText, class... Arguments>
string& string::AppendFormat(const Arguments&... arguments) {
	using namespace string_internal;
	constexpr const auto& compiledFormat = CompiledFormatOf<FormatText>;
	static_assert(compiledFormat.ArgumentCount == sizeof...(Arguments), "nv::string::Format: the number of arguments does not match the placeholders");
	static_assert(CountArgumentsAreIntegers<Arguments...>(compiledFormat), "nv::string::Format: '*' width and '.*' precision need integer arguments");

	const FormatArgument capturedArguments[sizeof...(Arguments) + 1] = { CaptureArgument(arguments)... };
	for (uint32_t segmentIndex = 0; segmentIndex < compiledFormat.SegmentCount; ++segmentIndex) {
		const FormatSegment& segment = compiledFormat.Segments[segmentIndex];
		if (segment.LiteralLength != 0) Append(compiledFormat.Text + segment.LiteralOffset, segment.LiteralLength);
		if (segment.HasPlaceholder) WriteSegmentArgument(*this, segment, ArgumentTypesOf<Arguments...>, capturedArguments);
	}
	return *this;
}

template <FormatLiteral FormatText, class... Arguments>
string string::Format(const Arguments&... arguments) {
	string result;
	result.AppendFormat<FormatText>(arguments...);
	return result;
}

template <class... Arguments>
string& string::AppendFormat(std::string_view formatText, const Arguments&... arguments) {
	// The format must survive reallocation of this string's buffer.
	if (PointsIntoBuffer(formatText.data())) {
		const string formatCopy(formatText);
		return AppendFormat(formatCopy.View(), arguments...);
	}
	const string_internal::FormatArgument capturedArguments[sizeof...(Arguments) + 1] = { string_internal::CaptureArgument(arguments)... };
	string_internal::FormatWithArguments(*this, formatText, string_internal::ArgumentTypesOf<Arguments...>, capturedArguments, sizeof...(Arguments));
	return *this;
}

template <class... Arguments>
string string::Format(std::string_view formatText, const Arguments&... arguments) {
	string result;
	result.AppendFormat(formatText, arguments...);
	return result;
}

template <FormatLiteral FormatText, class... Destinations>
uint32_t string::Scan(std::string_view sourceText, Destinations*... destinations) {
	static_assert(string_internal::CountScanPlaceholders(FormatText.View()) == sizeof...(Destinations), "nv::string::Scan: the number of destinations does not match the placeholders");
	const string_internal::ScanTarget targets[sizeof...(Destinations) + 1] = { string_internal::MakeScanTarget(destinations)... };
	return string_internal::ScanWithTargets(sourceText, FormatText.View(), targets, sizeof...(Destinations));
}

template <class... Destinations>
uint32_t string::Scan(std::string_view sourceText, std::string_view formatText, Destinations*... destinations) {
	const string_internal::ScanTarget targets[sizeof...(Destinations) + 1] = { string_internal::MakeScanTarget(destinations)... };
	return string_internal::ScanWithTargets(sourceText, formatText, targets, sizeof...(Destinations));
}

} // namespace nv

template <>
struct std::hash<nv::string> {
	std::size_t operator()(const nv::string& text) const noexcept { return std::hash<std::string_view>{}(text.View()); }
};
