#include "gui_canvas.h"

#include <algorithm>
#include <cmath>

namespace gui {

color Mix(color a, color b, float t) noexcept {
	const float u = std::clamp(t, 0.0f, 1.0f);
	color result = 0;
	for (uint32_t shift = 0; shift < 32; shift += 8) {
		const float from = static_cast<float>(a >> shift & 0xFF);
		const float to = static_cast<float>(b >> shift & 0xFF);
		result |= static_cast<uint32_t>(from + (to - from) * u + 0.5f) << shift;
	}
	return result;
}

rect rect::Intersect(const rect& other) const noexcept {
	const int32_t left = std::max(X, other.X);
	const int32_t top = std::max(Y, other.Y);
	const int32_t right = std::min(Right(), other.Right());
	const int32_t bottom = std::min(Bottom(), other.Bottom());
	return { left, top, std::max(0, right - left), std::max(0, bottom - top) };
}

rect rect::TakeLeft(int32_t width, int32_t gap) noexcept {
	width = std::min(width, W);
	const rect taken{ X, Y, width, H };
	X += width + gap;
	W = std::max(0, W - width - gap);
	return taken;
}

rect rect::TakeRight(int32_t width, int32_t gap) noexcept {
	width = std::min(width, W);
	const rect taken{ Right() - width, Y, width, H };
	W = std::max(0, W - width - gap);
	return taken;
}

rect rect::TakeTop(int32_t height, int32_t gap) noexcept {
	height = std::min(height, H);
	const rect taken{ X, Y, W, height };
	Y += height + gap;
	H = std::max(0, H - height - gap);
	return taken;
}

rect rect::TakeBottom(int32_t height, int32_t gap) noexcept {
	height = std::min(height, H);
	const rect taken{ X, Bottom() - height, W, height };
	H = std::max(0, H - height - gap);
	return taken;
}

void canvas::Resize(int32_t width, int32_t height) {
	m_Width = std::max(1, width);
	m_Height = std::max(1, height);
	m_Pixels.assign(static_cast<size_t>(m_Width) * static_cast<size_t>(m_Height), 0xFF000000u);
	m_Clips.clear();
	m_Clip = { 0, 0, m_Width, m_Height };
}

void canvas::PushClip(const rect& area) {
	m_Clips.push_back(m_Clip);
	m_Clip = m_Clip.Intersect(area);
}

void canvas::PopClip() {
	if (m_Clips.empty()) return;
	m_Clip = m_Clips.back();
	m_Clips.pop_back();
}

void canvas::Blend(uint32_t& pixel, color value, uint32_t coverage) noexcept {
	const uint32_t alpha = (value >> 24) * coverage / 255;
	if (alpha == 0) return;
	if (alpha >= 255) {
		pixel = value | 0xFF000000u;
		return;
	}
	const uint32_t inverse = 255 - alpha;
	const uint32_t redBlue = ((value & 0x00FF00FFu) * alpha + (pixel & 0x00FF00FFu) * inverse + 0x00800080u) >> 8 & 0x00FF00FFu;
	const uint32_t green = ((value & 0x0000FF00u) * alpha + (pixel & 0x0000FF00u) * inverse + 0x00008000u) >> 8 & 0x0000FF00u;
	pixel = 0xFF000000u | redBlue | green;
}

void canvas::Clear(color value) {
	std::fill(m_Pixels.begin(), m_Pixels.end(), value | 0xFF000000u);
}

void canvas::Fill(const rect& area, color value) {
	const rect visible = area.Intersect(m_Clip);
	if (visible.IsEmpty() || (value >> 24) == 0) return;
	for (int32_t y = visible.Y; y < visible.Bottom(); ++y) {
		uint32_t* row = m_Pixels.data() + static_cast<size_t>(y) * static_cast<size_t>(m_Width);
		if ((value >> 24) == 255) {
			std::fill(row + visible.X, row + visible.Right(), value);
		} else {
			for (int32_t x = visible.X; x < visible.Right(); ++x) Blend(row[x], value, 255);
		}
	}
}

void canvas::Frame(const rect& area, color value, int32_t thickness) {
	Fill({ area.X, area.Y, area.W, thickness }, value);
	Fill({ area.X, area.Bottom() - thickness, area.W, thickness }, value);
	Fill({ area.X, area.Y + thickness, thickness, area.H - 2 * thickness }, value);
	Fill({ area.Right() - thickness, area.Y + thickness, thickness, area.H - 2 * thickness }, value);
}

// thickness 0 fills.
void canvas::Rounded(const rect& area, float radius, color value, float thickness) {
	const rect visible = area.Intersect(m_Clip);
	if (visible.IsEmpty()) return;
	const float r = std::clamp(radius, 0.0f, static_cast<float>(std::min(area.W, area.H)) / 2);
	const float left = static_cast<float>(area.X), top = static_cast<float>(area.Y);
	const float right = static_cast<float>(area.Right()), bottom = static_cast<float>(area.Bottom());
	const int32_t band = static_cast<int32_t>(std::ceil(std::max(r, thickness))) + 1;
	for (int32_t y = visible.Y; y < visible.Bottom(); ++y) {
		uint32_t* row = m_Pixels.data() + static_cast<size_t>(y) * static_cast<size_t>(m_Width);
		const float py = static_cast<float>(y) + 0.5f;
		const bool isMiddleRow = y >= area.Y + band && y < area.Bottom() - band;
		for (int32_t x = visible.X; x < visible.Right(); ++x) {
			if (isMiddleRow && x >= area.X + band && x < area.Right() - band) {
				if (thickness > 0) {
					x = area.Right() - band - 1;
					continue;
				}
				Blend(row[x], value, 255);
				continue;
			}
			const float px = static_cast<float>(x) + 0.5f;
			const float dx = px - std::clamp(px, left + r, right - r);
			const float dy = py - std::clamp(py, top + r, bottom - r);
			const float distance = dx != 0 && dy != 0 ? std::sqrt(dx * dx + dy * dy) - r
				: -std::min({ px - left, right - px, py - top, bottom - py });
			float coverage = std::clamp(0.5f - distance, 0.0f, 1.0f);
			if (thickness > 0) coverage -= std::clamp(0.5f - (distance + thickness), 0.0f, 1.0f);
			if (coverage > 0) Blend(row[x], value, static_cast<uint32_t>(coverage * 255 + 0.5f));
		}
	}
}

void canvas::FillRounded(const rect& area, float radius, color value) {
	Rounded(area, radius, value, 0);
}

void canvas::FrameRounded(const rect& area, float radius, color value, float thickness) {
	Rounded(area, radius, value, std::max(thickness, 0.5f));
}

void canvas::Line(float x0, float y0, float x1, float y1, color value, float width) {
	const float half = width / 2;
	const rect bounds{ static_cast<int32_t>(std::floor(std::min(x0, x1) - half - 1)), static_cast<int32_t>(std::floor(std::min(y0, y1) - half - 1)),
		static_cast<int32_t>(std::ceil(std::abs(x1 - x0) + width + 2)) + 1, static_cast<int32_t>(std::ceil(std::abs(y1 - y0) + width + 2)) + 1 };
	const rect visible = bounds.Intersect(m_Clip);
	if (visible.IsEmpty()) return;
	const float dx = x1 - x0, dy = y1 - y0;
	const float lengthSquared = dx * dx + dy * dy;
	const float inverse = lengthSquared > 0 ? 1 / lengthSquared : 0;
	for (int32_t y = visible.Y; y < visible.Bottom(); ++y) {
		uint32_t* row = m_Pixels.data() + static_cast<size_t>(y) * static_cast<size_t>(m_Width);
		const float py = static_cast<float>(y) + 0.5f - y0;
		for (int32_t x = visible.X; x < visible.Right(); ++x) {
			const float px = static_cast<float>(x) + 0.5f - x0;
			const float t = std::clamp((px * dx + py * dy) * inverse, 0.0f, 1.0f);
			const float ex = px - t * dx, ey = py - t * dy;
			const float coverage = std::clamp(half + 0.5f - std::sqrt(ex * ex + ey * ey), 0.0f, 1.0f);
			if (coverage > 0) Blend(row[x], value, static_cast<uint32_t>(coverage * 255 + 0.5f));
		}
	}
}

void canvas::Circle(float x, float y, float radius, color value) {
	const rect bounds{ static_cast<int32_t>(std::floor(x - radius - 1)), static_cast<int32_t>(std::floor(y - radius - 1)),
		static_cast<int32_t>(std::ceil(radius * 2 + 3)), static_cast<int32_t>(std::ceil(radius * 2 + 3)) };
	const rect visible = bounds.Intersect(m_Clip);
	for (int32_t py = visible.Y; py < visible.Bottom(); ++py) {
		uint32_t* row = m_Pixels.data() + static_cast<size_t>(py) * static_cast<size_t>(m_Width);
		for (int32_t px = visible.X; px < visible.Right(); ++px) {
			const float ex = static_cast<float>(px) + 0.5f - x, ey = static_cast<float>(py) + 0.5f - y;
			const float coverage = std::clamp(radius + 0.5f - std::sqrt(ex * ex + ey * ey), 0.0f, 1.0f);
			if (coverage > 0) Blend(row[px], value, static_cast<uint32_t>(coverage * 255 + 0.5f));
		}
	}
}

float canvas::Text(font& face, float x, float y, std::string_view text, color value) {
	const int32_t baseline = static_cast<int32_t>(std::lround(y + face.Ascent()));
	float pen = x;
	for (size_t offset = 0; offset < text.size();) {
		const glyph& shape = face.Glyph(NextCodepoint(text, offset));
		const int32_t left = static_cast<int32_t>(std::lround(pen)) + shape.Left;
		const int32_t top = baseline + shape.Top;
		pen += shape.Advance;
		const rect visible = rect{ left, top, shape.Width, shape.Height }.Intersect(m_Clip);
		for (int32_t py = visible.Y; py < visible.Bottom(); ++py) {
			uint32_t* row = m_Pixels.data() + static_cast<size_t>(py) * static_cast<size_t>(m_Width);
			const uint8_t* coverage = shape.Coverage.data() + static_cast<size_t>(py - top) * static_cast<size_t>(shape.Width) - left;
			for (int32_t px = visible.X; px < visible.Right(); ++px) {
				if (coverage[px] != 0) Blend(row[px], value, coverage[px]);
			}
		}
	}
	return pen;
}

void canvas::Text(font& face, const rect& area, std::string_view text, color value, align alignment) {
	float width = face.Measure(text);
	std::string_view shown = text;
	bool isCut = false;
	if (width > static_cast<float>(area.W)) {
		const float room = static_cast<float>(area.W) - face.Measure("...");
		float pen = 0;
		size_t end = 0;
		for (size_t offset = 0; offset < text.size();) {
			const size_t before = offset;
			pen += face.Glyph(NextCodepoint(text, offset)).Advance;
			if (pen > room) {
				end = before;
				break;
			}
			end = offset;
		}
		shown = text.substr(0, end);
		isCut = true;
		width = face.Measure(shown) + face.Measure("...");
	}
	float x = static_cast<float>(area.X);
	if (alignment == align::CENTER) x += (static_cast<float>(area.W) - width) / 2;
	else if (alignment == align::RIGHT) x += static_cast<float>(area.W) - width;
	const float y = static_cast<float>(area.Y) + std::floor((static_cast<float>(area.H) - face.LineHeight()) / 2);
	const float after = Text(face, x, y, shown, value);
	if (isCut) Text(face, after, y, "...", value);
}

} // namespace gui
