#pragma once
// A picture drawn in memory, 32 bits a pixel (0xAARRGGBB, the alpha ignored when shown), that the window then shows as it
// is: filled and rounded rectangles, antialiased lines, and text.

#include <cstdint>
#include <string_view>
#include <vector>
#include "gui_font.h"

namespace gui {

using color = uint32_t;

constexpr color Rgb(uint32_t rgb) noexcept { return 0xFF000000u | rgb; }
constexpr color WithAlpha(color value, uint32_t alpha) noexcept { return (value & 0x00FFFFFFu) | (alpha << 24); }
// From a to b, t from 0 to 1.
color Mix(color a, color b, float t) noexcept;

struct rect {
	int32_t X = 0;
	int32_t Y = 0;
	int32_t W = 0;
	int32_t H = 0;

	int32_t Right() const noexcept { return X + W; }
	int32_t Bottom() const noexcept { return Y + H; }
	bool IsEmpty() const noexcept { return W <= 0 || H <= 0; }
	bool Contains(float x, float y) const noexcept {
		return x >= static_cast<float>(X) && y >= static_cast<float>(Y) && x < static_cast<float>(X + W) && y < static_cast<float>(Y + H);
	}
	rect Shrink(int32_t by) const noexcept { return { X + by, Y + by, W - 2 * by, H - 2 * by }; }
	rect Shrink(int32_t horizontal, int32_t vertical) const noexcept {
		return { X + horizontal, Y + vertical, W - 2 * horizontal, H - 2 * vertical };
	}
	rect Intersect(const rect& other) const noexcept;
	// Cuts off a part of this rectangle and returns it.
	rect TakeLeft(int32_t width, int32_t gap = 0) noexcept;
	rect TakeRight(int32_t width, int32_t gap = 0) noexcept;
	rect TakeTop(int32_t height, int32_t gap = 0) noexcept;
	rect TakeBottom(int32_t height, int32_t gap = 0) noexcept;
};

enum class align : uint8_t { LEFT, CENTER, RIGHT };

class canvas {
public:
	void Resize(int32_t width, int32_t height);
	int32_t Width() const noexcept { return m_Width; }
	int32_t Height() const noexcept { return m_Height; }
	const uint32_t* Pixels() const noexcept { return m_Pixels.data(); }

	// Drawing stays within the intersection of the clips pushed.
	void PushClip(const rect& area);
	void PopClip();
	const rect& Clip() const noexcept { return m_Clip; }

	void Clear(color value);
	void Fill(const rect& area, color value);
	void FillRounded(const rect& area, float radius, color value);
	void Frame(const rect& area, color value, int32_t thickness = 1);
	void FrameRounded(const rect& area, float radius, color value, float thickness = 1);
	void Line(float x0, float y0, float x1, float y1, color value, float width = 1);
	void Circle(float x, float y, float radius, color value);
	// Text with its top at y: returns the x after it.
	float Text(font& face, float x, float y, std::string_view text, color value);
	// Within area, vertically centered, cut with "..." when too long.
	void Text(font& face, const rect& area, std::string_view text, color value, align alignment = align::LEFT);

private:
	void Blend(uint32_t& pixel, color value, uint32_t coverage) noexcept;
	void Rounded(const rect& area, float radius, color value, float thickness);

	std::vector<uint32_t> m_Pixels;
	int32_t m_Width = 0;
	int32_t m_Height = 0;
	rect m_Clip;
	std::vector<rect> m_Clips;
};

} // namespace gui
