#include "gui_font.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fstream>

namespace gui {

static uint32_t Tag(const char name[5]) noexcept {
	return static_cast<uint32_t>(static_cast<uint8_t>(name[0])) << 24 | static_cast<uint32_t>(static_cast<uint8_t>(name[1])) << 16
		| static_cast<uint32_t>(static_cast<uint8_t>(name[2])) << 8 | static_cast<uint8_t>(name[3]);
}

bool font_file::Load(const std::filesystem::path& path, std::string& error) {
	std::ifstream file(path, std::ios::binary);
	if (!file) {
		error = "cannot open " + path.string();
		return false;
	}
	m_Data.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
	if (m_Data.size() < 12) {
		error = path.string() + " is not a font";
		return false;
	}
	size_t fontStart = 0;
	if (U32(0) == Tag("ttcf")) fontStart = U32(12);
	const uint32_t version = U32(fontStart);
	if (version != 0x00010000 && version != Tag("true")) {
		error = path.string() + " has no TrueType outlines";
		return false;
	}
	size_t head = 0, hhea = 0, maxp = 0, cmap = 0;
	const uint16_t tableCount = U16(fontStart + 4);
	for (uint16_t index = 0; index < tableCount; ++index) {
		const size_t record = fontStart + 12 + static_cast<size_t>(index) * 16;
		const uint32_t tag = U32(record);
		const size_t offset = U32(record + 8);
		if (tag == Tag("head")) head = offset;
		else if (tag == Tag("hhea")) hhea = offset;
		else if (tag == Tag("maxp")) maxp = offset;
		else if (tag == Tag("cmap")) cmap = offset;
		else if (tag == Tag("loca")) m_Loca = offset;
		else if (tag == Tag("glyf")) m_Glyf = offset;
		else if (tag == Tag("hmtx")) m_Hmtx = offset;
	}
	if (head == 0 || hhea == 0 || maxp == 0 || cmap == 0 || m_Loca == 0 || m_Glyf == 0 || m_Hmtx == 0) {
		error = path.string() + " lacks a table this reader needs";
		return false;
	}
	m_UnitsPerEm = std::max<float>(16, U16(head + 18));
	m_IsLongLoca = I16(head + 50) != 0;
	m_Ascender = I16(hhea + 4);
	m_Descender = -static_cast<float>(I16(hhea + 6));
	m_LineGap = I16(hhea + 8);
	m_HMetricCount = U16(hhea + 34);
	m_GlyphCount = U16(maxp + 4);

	// A Unicode map: the full repertoire (format 12) rather than the basic plane (format 4).
	int32_t bestRank = 0;
	const uint16_t encodingCount = U16(cmap + 2);
	for (uint16_t index = 0; index < encodingCount; ++index) {
		const size_t record = cmap + 4 + static_cast<size_t>(index) * 8;
		const uint16_t platform = U16(record);
		const uint16_t encoding = U16(record + 2);
		const size_t subtable = cmap + U32(record + 4);
		const uint16_t format = U16(subtable);
		const bool isUnicode = platform == 0 || (platform == 3 && (encoding == 1 || encoding == 10));
		if (!isUnicode || (format != 4 && format != 12)) continue;
		const int32_t rank = format == 12 ? 2 : 1;
		if (rank > bestRank) {
			bestRank = rank;
			m_Cmap = subtable;
			m_CmapFormat = format;
		}
	}
	if (bestRank == 0) {
		error = path.string() + " has no Unicode character map";
		return false;
	}
	return true;
}

uint32_t font_file::GlyphIndex(uint32_t codepoint) const noexcept {
	if (m_CmapFormat == 12) {
		const uint32_t groupCount = U32(m_Cmap + 12);
		uint32_t low = 0, high = groupCount;
		while (low < high) {
			const uint32_t middle = (low + high) / 2;
			const size_t group = m_Cmap + 16 + static_cast<size_t>(middle) * 12;
			const uint32_t start = U32(group);
			const uint32_t end = U32(group + 4);
			if (codepoint < start) high = middle;
			else if (codepoint > end) low = middle + 1;
			else return U32(group + 8) + (codepoint - start);
		}
		return 0;
	}
	if (codepoint > 0xFFFF) return 0;
	const uint16_t segmentCount = U16(m_Cmap + 6) / 2;
	const size_t ends = m_Cmap + 14;
	const size_t starts = ends + static_cast<size_t>(segmentCount) * 2 + 2;
	const size_t deltas = starts + static_cast<size_t>(segmentCount) * 2;
	const size_t rangeOffsets = deltas + static_cast<size_t>(segmentCount) * 2;
	for (uint16_t segment = 0; segment < segmentCount; ++segment) {
		if (codepoint > U16(ends + segment * 2u)) continue;
		const uint16_t start = U16(starts + segment * 2u);
		if (codepoint < start) return 0;
		const uint16_t delta = U16(deltas + segment * 2u);
		const size_t rangeOffsetAt = rangeOffsets + segment * 2u;
		const uint16_t rangeOffset = U16(rangeOffsetAt);
		if (rangeOffset == 0) return (codepoint + delta) & 0xFFFF;
		const uint16_t glyphIndex = U16(rangeOffsetAt + rangeOffset + (codepoint - start) * 2);
		return glyphIndex == 0 ? 0 : (glyphIndex + delta) & 0xFFFF;
	}
	return 0;
}

float font_file::Advance(uint32_t glyphIndex) const noexcept {
	if (m_HMetricCount == 0) return 0;
	const uint32_t metric = std::min<uint32_t>(glyphIndex, m_HMetricCount - 1u);
	return U16(m_Hmtx + static_cast<size_t>(metric) * 4);
}

bool font_file::GlyphRange(uint32_t glyphIndex, size_t& start, size_t& end) const noexcept {
	if (glyphIndex >= m_GlyphCount) return false;
	if (m_IsLongLoca) {
		start = U32(m_Loca + static_cast<size_t>(glyphIndex) * 4);
		end = U32(m_Loca + static_cast<size_t>(glyphIndex) * 4 + 4);
	} else {
		start = static_cast<size_t>(U16(m_Loca + static_cast<size_t>(glyphIndex) * 2)) * 2;
		end = static_cast<size_t>(U16(m_Loca + static_cast<size_t>(glyphIndex) * 2 + 2)) * 2;
	}
	if (end <= start || m_Glyf + end > m_Data.size()) return false;
	start += m_Glyf;
	end += m_Glyf;
	return true;
}

struct outline_point {
	float X, Y;
};
using point = outline_point;

static void AddQuadratic(std::vector<line_segment>& output, point from, point control, point to) {
	const float ddx = from.X - 2 * control.X + to.X;
	const float ddy = from.Y - 2 * control.Y + to.Y;
	const float deviation = std::sqrt(ddx * ddx + ddy * ddy);
	const int32_t steps = std::clamp(static_cast<int32_t>(std::ceil(std::sqrt(deviation * 0.6f))), 1, 16);
	point previous = from;
	for (int32_t step = 1; step <= steps; ++step) {
		const float t = static_cast<float>(step) / static_cast<float>(steps);
		const float u = 1 - t;
		const point next{ u * u * from.X + 2 * u * t * control.X + t * t * to.X, u * u * from.Y + 2 * u * t * control.Y + t * t * to.Y };
		output.push_back({ previous.X, previous.Y, next.X, next.Y });
		previous = next;
	}
}

void font_file::Outline(uint32_t glyphIndex, const float transform[6], std::vector<line_segment>& output, uint32_t depth) const {
	size_t start = 0, end = 0;
	if (depth > 8 || !GlyphRange(glyphIndex, start, end)) return;
	const int16_t contourCount = I16(start);
	if (contourCount < 0) {
		size_t at = start + 10;
		uint16_t flags = 0;
		do {
			flags = U16(at);
			const uint16_t component = U16(at + 2);
			at += 4;
			float dx = 0, dy = 0;
			if (flags & 0x0001) {
				dx = I16(at);
				dy = I16(at + 2);
				at += 4;
			} else {
				dx = static_cast<int8_t>(U8(at));
				dy = static_cast<int8_t>(U8(at + 1));
				at += 2;
			}
			if ((flags & 0x0002) == 0) dx = dy = 0;  // matched points: not supported
			float a = 1, b = 0, c = 0, d = 1;
			if (flags & 0x0008) {
				a = d = I16(at) / 16384.0f;
				at += 2;
			} else if (flags & 0x0040) {
				a = I16(at) / 16384.0f;
				d = I16(at + 2) / 16384.0f;
				at += 4;
			} else if (flags & 0x0080) {
				a = I16(at) / 16384.0f;
				b = I16(at + 2) / 16384.0f;
				c = I16(at + 4) / 16384.0f;
				d = I16(at + 6) / 16384.0f;
				at += 8;
			}
			const float combined[6] = {
				transform[0] * a + transform[2] * b, transform[1] * a + transform[3] * b,
				transform[0] * c + transform[2] * d, transform[1] * c + transform[3] * d,
				transform[0] * dx + transform[2] * dy + transform[4], transform[1] * dx + transform[3] * dy + transform[5] };
			Outline(component, combined, output, depth + 1);
		} while ((flags & 0x0020) && at < end);
		return;
	}
	if (contourCount == 0) return;

	const size_t contourEnds = start + 10;
	const uint32_t pointCount = static_cast<uint32_t>(U16(contourEnds + (static_cast<size_t>(contourCount) - 1) * 2)) + 1;
	size_t at = contourEnds + static_cast<size_t>(contourCount) * 2;
	at += 2 + U16(at);
	std::vector<uint8_t> flags(pointCount);
	for (uint32_t index = 0; index < pointCount && at < end;) {
		const uint8_t flag = U8(at++);
		flags[index++] = flag;
		if (flag & 0x08) {
			for (uint8_t repeat = U8(at++); repeat > 0 && index < pointCount; --repeat) flags[index++] = flag;
		}
	}
	std::vector<point> points(pointCount);
	int32_t value = 0;
	for (uint32_t index = 0; index < pointCount; ++index) {
		const uint8_t flag = flags[index];
		if (flag & 0x02) value += (flag & 0x10) ? U8(at++) : -static_cast<int32_t>(U8(at++));
		else if ((flag & 0x10) == 0) value += I16(at), at += 2;
		points[index].X = static_cast<float>(value);
	}
	value = 0;
	for (uint32_t index = 0; index < pointCount; ++index) {
		const uint8_t flag = flags[index];
		if (flag & 0x04) value += (flag & 0x20) ? U8(at++) : -static_cast<int32_t>(U8(at++));
		else if ((flag & 0x20) == 0) value += I16(at), at += 2;
		points[index].Y = static_cast<float>(value);
	}
	for (point& each : points) {
		const point original = each;
		each.X = transform[0] * original.X + transform[2] * original.Y + transform[4];
		each.Y = transform[1] * original.X + transform[3] * original.Y + transform[5];
	}

	uint32_t first = 0;
	for (int16_t contour = 0; contour < contourCount; ++contour) {
		const uint32_t last = U16(contourEnds + static_cast<size_t>(contour) * 2);
		if (last >= pointCount || last < first) break;
		const uint32_t count = last - first + 1;
		auto pointAt = [&](uint32_t index) { return points[first + index % count]; };
		auto isOn = [&](uint32_t index) { return (flags[first + index % count] & 0x01) != 0; };
		auto middle = [](point a, point b) { return point{ (a.X + b.X) / 2, (a.Y + b.Y) / 2 }; };
		if (count >= 2) {
			uint32_t onIndex = count;
			for (uint32_t index = 0; index < count; ++index) {
				if (isOn(index)) {
					onIndex = index;
					break;
				}
			}
			point begin{};
			uint32_t next = 0, remaining = count;
			if (onIndex < count) {
				begin = pointAt(onIndex);
				next = onIndex + 1;
				remaining = count - 1;
			} else {
				begin = middle(pointAt(count - 1), pointAt(0));
			}
			point current = begin, control{};
			bool hasControl = false;
			for (uint32_t step = 0; step < remaining; ++step, ++next) {
				const point here = pointAt(next);
				if (isOn(next)) {
					if (hasControl) AddQuadratic(output, current, control, here);
					else output.push_back({ current.X, current.Y, here.X, here.Y });
					current = here;
					hasControl = false;
				} else {
					if (hasControl) {
						const point between = middle(control, here);
						AddQuadratic(output, current, control, between);
						current = between;
					}
					control = here;
					hasControl = true;
				}
			}
			if (hasControl) AddQuadratic(output, current, control, begin);
			else output.push_back({ current.X, current.Y, begin.X, begin.Y });
		}
		first = last + 1;
	}
}

font::font(std::shared_ptr<const font_file> file, float pixelSize) : m_File(std::move(file)), m_Size(pixelSize) {
	m_Scale = pixelSize / m_File->UnitsPerEm();
	m_Ascent = std::ceil(m_File->Ascender() * m_Scale);
	m_Descent = std::ceil((m_File->Descender() + m_File->LineGap() * 0.5f) * m_Scale);
}

// The signed area each line covers, accumulated along the rows into coverage (as font-rs does).
static void Accumulate(std::vector<float>& cells, int32_t width, int32_t height, const line_segment& segment) {
	float x0 = segment.X0, y0 = segment.Y0, x1 = segment.X1, y1 = segment.Y1;
	if (y0 == y1) return;
	float direction = 1;
	if (y0 > y1) {
		direction = -1;
		std::swap(x0, x1);
		std::swap(y0, y1);
	}
	const float slope = (x1 - x0) / (y1 - y0);
	float x = x0;
	if (y0 < 0) {
		x -= y0 * slope;
		y0 = 0;
	}
	y1 = std::min(y1, static_cast<float>(height));
	for (int32_t row = static_cast<int32_t>(y0); row < height && static_cast<float>(row) < y1; ++row) {
		const size_t rowStart = static_cast<size_t>(row) * static_cast<size_t>(width);
		const float dy = std::min(static_cast<float>(row + 1), y1) - std::max(static_cast<float>(row), y0);
		const float xNext = x + slope * dy;
		const float d = dy * direction;
		const float left = std::max(0.0f, std::min(x, xNext));
		const float right = std::max(0.0f, std::max(x, xNext));
		const float leftFloor = std::floor(left);
		const int32_t leftIndex = static_cast<int32_t>(leftFloor);
		const int32_t rightIndex = static_cast<int32_t>(std::ceil(right));
		if (rightIndex <= leftIndex + 1) {
			const float middle = 0.5f * (x + xNext) - leftFloor;
			cells[rowStart + leftIndex] += d - d * middle;
			cells[rowStart + leftIndex + 1] += d * middle;
		} else {
			const float inverse = 1 / (right - left);
			const float leftFraction = left - leftFloor;
			const float firstArea = 0.5f * inverse * (1 - leftFraction) * (1 - leftFraction);
			const float rightFraction = right - static_cast<float>(rightIndex) + 1;
			const float lastArea = 0.5f * inverse * rightFraction * rightFraction;
			cells[rowStart + leftIndex] += d * firstArea;
			if (rightIndex == leftIndex + 2) {
				cells[rowStart + leftIndex + 1] += d * (1 - firstArea - lastArea);
			} else {
				const float secondArea = inverse * (1.5f - leftFraction);
				cells[rowStart + leftIndex + 1] += d * (secondArea - firstArea);
				for (int32_t column = leftIndex + 2; column < rightIndex - 1; ++column) cells[rowStart + column] += d * inverse;
				const float beforeLast = secondArea + inverse * static_cast<float>(rightIndex - leftIndex - 3);
				cells[rowStart + rightIndex - 1] += d * (1 - beforeLast - lastArea);
			}
			cells[rowStart + rightIndex] += d * lastArea;
		}
		x = xNext;
	}
}

const glyph& font::Glyph(uint32_t codepoint) {
	const auto found = m_Glyphs.find(codepoint);
	if (found != m_Glyphs.end()) return found->second;
	glyph& made = m_Glyphs[codepoint];
	uint32_t glyphIndex = m_File->GlyphIndex(codepoint);
	if (glyphIndex == 0 && codepoint != 0xFFFD && codepoint >= 0x20) glyphIndex = m_File->GlyphIndex(0xFFFD);
	made.Advance = m_File->Advance(glyphIndex) * m_Scale;

	const float transform[6] = { m_Scale, 0, 0, -m_Scale, 0, 0 };
	m_Lines.clear();
	m_File->Outline(glyphIndex, transform, m_Lines);
	if (m_Lines.empty()) return made;
	float minX = m_Lines[0].X0, maxX = minX, minY = m_Lines[0].Y0, maxY = minY;
	for (const line_segment& line : m_Lines) {
		minX = std::min({ minX, line.X0, line.X1 });
		maxX = std::max({ maxX, line.X0, line.X1 });
		minY = std::min({ minY, line.Y0, line.Y1 });
		maxY = std::max({ maxY, line.Y0, line.Y1 });
	}
	made.Left = static_cast<int32_t>(std::floor(minX));
	made.Top = static_cast<int32_t>(std::floor(minY));
	made.Width = static_cast<int32_t>(std::ceil(maxX)) - made.Left + 1;
	made.Height = static_cast<int32_t>(std::ceil(maxY)) - made.Top;
	if (made.Width <= 0 || made.Height <= 0 || made.Width > 4096 || made.Height > 4096) {
		made.Width = made.Height = 0;
		return made;
	}
	const size_t cellCount = static_cast<size_t>(made.Width) * static_cast<size_t>(made.Height);
	m_Accumulation.assign(cellCount + 4, 0.0f);
	for (line_segment line : m_Lines) {
		line.X0 -= static_cast<float>(made.Left);
		line.X1 -= static_cast<float>(made.Left);
		line.Y0 -= static_cast<float>(made.Top);
		line.Y1 -= static_cast<float>(made.Top);
		Accumulate(m_Accumulation, made.Width, made.Height, line);
	}
	made.Coverage.resize(cellCount);
	float sum = 0;
	for (size_t index = 0; index < cellCount; ++index) {
		sum += m_Accumulation[index];
		// A touch darker than linear: unhinted strokes at small sizes are a pixel wide spread over two.
		const float coverage = std::pow(std::min(std::abs(sum), 1.0f), 0.85f);
		made.Coverage[index] = static_cast<uint8_t>(coverage * 255 + 0.5f);
	}
	return made;
}

float font::Measure(std::string_view text) {
	float width = 0;
	for (size_t offset = 0; offset < text.size();) width += Glyph(NextCodepoint(text, offset)).Advance;
	return width;
}

size_t font::OffsetAt(std::string_view text, float x) {
	float pen = 0;
	for (size_t offset = 0; offset < text.size();) {
		const size_t before = offset;
		const float advance = Glyph(NextCodepoint(text, offset)).Advance;
		if (x < pen + advance / 2) return before;
		pen += advance;
	}
	return text.size();
}

static std::filesystem::path EnvironmentPath(const char* name) {
#ifdef _WIN32
	const std::wstring wideName(name, name + std::strlen(name));
	wchar_t* value = nullptr;
	size_t size = 0;
	if (_wdupenv_s(&value, &size, wideName.c_str()) != 0 || value == nullptr) return {};
	std::filesystem::path path(value);
	std::free(value);
	return path;
#else
	const char* value = std::getenv(name);
	return value != nullptr && *value != 0 ? std::filesystem::path(value) : std::filesystem::path{};
#endif
}

static std::filesystem::path FindFile(const std::vector<std::filesystem::path>& directories, const std::vector<const char*>& names) {
	std::error_code error;
	for (const char* name : names) {
		for (const std::filesystem::path& directory : directories) {
			const std::filesystem::path direct = directory / name;
			if (std::filesystem::is_regular_file(direct, error)) return direct;
		}
	}
	for (const std::filesystem::path& directory : directories) {
		if (!std::filesystem::is_directory(directory, error)) continue;
		for (auto entry = std::filesystem::recursive_directory_iterator(directory, std::filesystem::directory_options::skip_permission_denied, error);
			 entry != std::filesystem::recursive_directory_iterator(); entry.increment(error)) {
			if (error) break;
			const std::string file = entry->path().filename().string();
			for (const char* name : names) {
				if (file == name) return entry->path();
			}
		}
	}
	return {};
}

std::filesystem::path FindSystemFont(bool isMonospace) {
#ifdef _WIN32
	const std::filesystem::path windows = EnvironmentPath("WINDIR");
	const std::filesystem::path fonts = (windows.empty() ? std::filesystem::path("C:\\Windows") : windows) / "Fonts";
	if (isMonospace) return FindFile({ fonts }, { "consola.ttf", "cour.ttf", "lucon.ttf" });
	return FindFile({ fonts }, { "segoeui.ttf", "arial.ttf", "tahoma.ttf" });
#else
	std::vector<std::filesystem::path> directories{ "/usr/share/fonts/truetype", "/usr/share/fonts/TTF", "/usr/share/fonts" };
	const std::filesystem::path home = EnvironmentPath("HOME");
	if (!home.empty()) directories.push_back(home / ".local/share/fonts");
	directories.push_back("/usr/local/share/fonts");
	if (isMonospace) {
		return FindFile(directories, { "DejaVuSansMono.ttf", "NotoSansMono-Regular.ttf", "LiberationMono-Regular.ttf",
			"Hack-Regular.ttf", "UbuntuMono-R.ttf", "FreeMono.ttf" });
	}
	return FindFile(directories, { "NotoSans-Regular.ttf", "DejaVuSans.ttf", "Ubuntu-R.ttf", "LiberationSans-Regular.ttf",
		"Cantarell-Regular.ttf", "FreeSans.ttf" });
#endif
}

uint32_t NextCodepoint(std::string_view text, size_t& offset) noexcept {
	const uint8_t lead = static_cast<uint8_t>(text[offset++]);
	if (lead < 0x80) return lead;
	uint32_t length = 0, value = 0;
	if ((lead & 0xE0) == 0xC0) length = 1, value = lead & 0x1F;
	else if ((lead & 0xF0) == 0xE0) length = 2, value = lead & 0x0F;
	else if ((lead & 0xF8) == 0xF0) length = 3, value = lead & 0x07;
	else return 0xFFFD;
	for (uint32_t index = 0; index < length; ++index) {
		if (offset >= text.size() || (static_cast<uint8_t>(text[offset]) & 0xC0) != 0x80) return 0xFFFD;
		value = value << 6 | (static_cast<uint8_t>(text[offset++]) & 0x3F);
	}
	return value;
}

void AppendUtf8(std::string& output, uint32_t codepoint) {
	if (codepoint < 0x80) {
		output += static_cast<char>(codepoint);
	} else if (codepoint < 0x800) {
		output += static_cast<char>(0xC0 | codepoint >> 6);
		output += static_cast<char>(0x80 | (codepoint & 0x3F));
	} else if (codepoint < 0x10000) {
		output += static_cast<char>(0xE0 | codepoint >> 12);
		output += static_cast<char>(0x80 | (codepoint >> 6 & 0x3F));
		output += static_cast<char>(0x80 | (codepoint & 0x3F));
	} else {
		output += static_cast<char>(0xF0 | codepoint >> 18);
		output += static_cast<char>(0x80 | (codepoint >> 12 & 0x3F));
		output += static_cast<char>(0x80 | (codepoint >> 6 & 0x3F));
		output += static_cast<char>(0x80 | (codepoint & 0x3F));
	}
}

} // namespace gui
