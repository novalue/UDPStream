#pragma once
// Text drawn from a TrueType font file of the system, the outlines filled here with antialiasing at the size asked and
// without hinting, so the interface looks the same everywhere and needs no font library.

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>
#include "Tools/type_map.h"

namespace gui {

struct glyph {
	// The bitmap's top left, from the pen on the baseline.
	int32_t Left = 0;
	int32_t Top = 0;
	int32_t Width = 0;
	int32_t Height = 0;
	float Advance = 0;
	// Width * Height coverages, 0 to 255.
	std::vector<uint8_t> Coverage;
};

struct line_segment {
	float X0, Y0, X1, Y1;
};

// The outlines and metrics of a .ttf file (or the first font of a .ttc), with TrueType outlines.
class font_file {
public:
	bool Load(const std::filesystem::path& path, std::string& error);
	uint32_t GlyphIndex(uint32_t codepoint) const noexcept;
	// In font units.
	float Advance(uint32_t glyphIndex) const noexcept;
	float UnitsPerEm() const noexcept { return m_UnitsPerEm; }
	float Ascender() const noexcept { return m_Ascender; }
	float Descender() const noexcept { return m_Descender; }
	float LineGap() const noexcept { return m_LineGap; }
	// The outline as lines, through transform: x' = t[0]x + t[2]y + t[4], y' = t[1]x + t[3]y + t[5].
	void Outline(uint32_t glyphIndex, const float transform[6], std::vector<line_segment>& output, uint32_t depth = 0) const;

private:
	uint8_t U8(size_t offset) const noexcept { return offset < m_Data.size() ? m_Data[offset] : 0; }
	uint16_t U16(size_t offset) const noexcept { return static_cast<uint16_t>(U8(offset) << 8 | U8(offset + 1)); }
	int16_t I16(size_t offset) const noexcept { return static_cast<int16_t>(U16(offset)); }
	uint32_t U32(size_t offset) const noexcept { return static_cast<uint32_t>(U16(offset)) << 16 | U16(offset + 2); }
	bool GlyphRange(uint32_t glyphIndex, size_t& start, size_t& end) const noexcept;

	std::vector<uint8_t> m_Data;
	size_t m_Cmap = 0;
	uint16_t m_CmapFormat = 0;
	size_t m_Loca = 0;
	size_t m_Glyf = 0;
	size_t m_Hmtx = 0;
	uint16_t m_HMetricCount = 0;
	uint16_t m_GlyphCount = 0;
	bool m_IsLongLoca = false;
	float m_UnitsPerEm = 1000;
	float m_Ascender = 0;
	float m_Descender = 0;
	float m_LineGap = 0;
};

// A font file at a size in pixels, the glyphs made as they are first asked for.
class font {
public:
	font() = default;
	font(std::shared_ptr<const font_file> file, float pixelSize);

	bool IsValid() const noexcept { return m_File != nullptr; }
	float Size() const noexcept { return m_Size; }
	// Pixels above and below the baseline.
	float Ascent() const noexcept { return m_Ascent; }
	float Descent() const noexcept { return m_Descent; }
	float LineHeight() const noexcept { return m_Ascent + m_Descent; }

	// Valid until the next call: making a glyph moves the others.
	const glyph& Glyph(uint32_t codepoint);
	float Measure(std::string_view text);
	// The byte offset in text of the character boundary closest to x.
	size_t OffsetAt(std::string_view text, float x);

private:
	std::shared_ptr<const font_file> m_File;
	float m_Size = 0;
	float m_Scale = 0;
	float m_Ascent = 0;
	float m_Descent = 0;
	nv::map<uint32_t, glyph, nv::MapKind::Unordered> m_Glyphs;
	std::vector<line_segment> m_Lines;
	std::vector<float> m_Accumulation;
};

// The first of a few well known files of a sans serif, or monospace, font. Empty when none is found.
std::filesystem::path FindSystemFont(bool isMonospace);

// The code point at offset in UTF-8 text, moving offset past it. Invalid bytes give U+FFFD.
uint32_t NextCodepoint(std::string_view text, size_t& offset) noexcept;
void AppendUtf8(std::string& output, uint32_t codepoint);

} // namespace gui
