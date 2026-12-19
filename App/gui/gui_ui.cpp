#include "gui_ui.h"

#include <algorithm>
#include <cmath>
#include <cstdio>

namespace gui {

const theme& DarkTheme() noexcept {
	static const theme value{
		.IsDark = true,
		.Background = Rgb(0x15171C),
		.Surface = Rgb(0x1E2128),
		.SurfaceRaised = Rgb(0x272B34),
		.Border = Rgb(0x323743),
		.Text = Rgb(0xE6E8EE),
		.TextDim = Rgb(0x8B93A5),
		.Accent = Rgb(0x4C8DFF),
		.AccentText = Rgb(0xFFFFFF),
		.Control = Rgb(0x2C313C),
		.ControlHover = Rgb(0x363C49),
		.ControlPressed = Rgb(0x424959),
		.Field = Rgb(0x14161B),
		.Grid = Rgb(0x2A2F3A),
		.Good = Rgb(0x3FB950),
		.Warning = Rgb(0xD29922),
		.Bad = Rgb(0xF85149),
		.Selection = WithAlpha(Rgb(0x4C8DFF), 0x70),
		.Series = { Rgb(0x4C8DFF), Rgb(0xF2994A), Rgb(0x3FB950), Rgb(0xE05BD0), Rgb(0xF2C94C), Rgb(0x56CCF2), Rgb(0xEB5757), Rgb(0xA78BFA) },
	};
	return value;
}

const theme& LightTheme() noexcept {
	static const theme value{
		.IsDark = false,
		.Background = Rgb(0xF0F2F5),
		.Surface = Rgb(0xFFFFFF),
		.SurfaceRaised = Rgb(0xF3F5F8),
		.Border = Rgb(0xD9DDE5),
		.Text = Rgb(0x1F2329),
		.TextDim = Rgb(0x687284),
		.Accent = Rgb(0x2F6FEB),
		.AccentText = Rgb(0xFFFFFF),
		.Control = Rgb(0xE8EBF0),
		.ControlHover = Rgb(0xDDE1E8),
		.ControlPressed = Rgb(0xCFD5DE),
		.Field = Rgb(0xFFFFFF),
		.Grid = Rgb(0xE6E9EF),
		.Good = Rgb(0x1A7F37),
		.Warning = Rgb(0x9A6700),
		.Bad = Rgb(0xCF222E),
		.Selection = WithAlpha(Rgb(0x2F6FEB), 0x50),
		.Series = { Rgb(0x2F6FEB), Rgb(0xE8590C), Rgb(0x2B8A3E), Rgb(0xC2255C), Rgb(0xB08800), Rgb(0x1098AD), Rgb(0xE03131), Rgb(0x7048E8) },
	};
	return value;
}

static uint64_t Hash(uint64_t seed, const void* data, size_t size) noexcept {
	uint64_t hash = 0xCBF29CE484222325ull ^ seed;
	const auto* bytes = static_cast<const uint8_t*>(data);
	for (size_t index = 0; index < size; ++index) {
		hash ^= bytes[index];
		hash *= 0x100000001B3ull;
	}
	return hash == 0 ? 1 : hash;
}

void ui::BeginFrame(window& host, canvas& target, const input& events, const theme& colors, font_set& fonts, float scale) {
	m_Host = &host;
	m_Canvas = &target;
	m_Input = events;
	m_Theme = &colors;
	m_Fonts = &fonts;
	m_Scale = scale;
	m_IdStack.clear();
	m_FocusOrder.clear();
	m_Scrolls.clear();
	m_Panels.clear();
	m_Tooltip.clear();
	m_Cursor = cursor_shape::ARROW;
	m_IsFocusClaimed = false;
	m_IsWheelTaken = false;
	m_NeedsRedraw = false;
	m_Submitted = 0;
	m_LastField = 0;
	if (m_FocusNext != 0) {
		m_Focus = m_FocusNext;
		m_FocusNext = 0;
		m_Edit = { SIZE_MAX, 0, 0 };
	}
	if (!m_Input.IsMouseDown && !m_Input.IsMouseReleased) m_Active = 0;
}

void ui::EndFrame() {
	if (m_Focus != 0 && std::find(m_FocusOrder.begin(), m_FocusOrder.end(), m_Focus) == m_FocusOrder.end()) m_Focus = 0;
	if (m_Focus != 0 && m_Input.IsKeyPressed(key::TAB) && !m_FocusOrder.empty()) {
		const size_t index = static_cast<size_t>(std::find(m_FocusOrder.begin(), m_FocusOrder.end(), m_Focus) - m_FocusOrder.begin());
		const size_t count = m_FocusOrder.size();
		m_FocusNext = m_FocusOrder[m_Input.IsShift ? (index + count - 1) % count : (index + 1) % count];
		m_NeedsRedraw = true;
	}
	if (m_Input.IsMousePressed && !m_IsFocusClaimed) m_Focus = 0;
	if (m_Input.IsMouseReleased) m_Active = 0;

	if (!m_Tooltip.empty() && m_Input.MouseX >= 0) {
		font& face = m_Fonts->Small;
		std::vector<std::string_view> lines;
		for (size_t start = 0; start <= m_Tooltip.size();) {
			const size_t end = std::min(m_Tooltip.find('\n', start), m_Tooltip.size());
			lines.push_back(std::string_view(m_Tooltip).substr(start, end - start));
			start = end + 1;
		}
		float width = 0;
		for (std::string_view line : lines) width = std::max(width, face.Measure(line));
		const int32_t padding = Px(8);
		const int32_t lineHeight = static_cast<int32_t>(face.LineHeight()) + Px(2);
		rect box{ static_cast<int32_t>(m_Input.MouseX) + Px(14), static_cast<int32_t>(m_Input.MouseY) + Px(16),
			static_cast<int32_t>(width) + 2 * padding, lineHeight * static_cast<int32_t>(lines.size()) + 2 * padding - Px(2) };
		if (box.Right() > m_Canvas->Width()) box.X = static_cast<int32_t>(m_Input.MouseX) - box.W - Px(10);
		if (box.Bottom() > m_Canvas->Height()) box.Y = static_cast<int32_t>(m_Input.MouseY) - box.H - Px(10);
		box.X = std::max(0, box.X);
		box.Y = std::max(0, box.Y);
		m_Canvas->FillRounded(box, static_cast<float>(Px(6)), m_Theme->SurfaceRaised);
		m_Canvas->FrameRounded(box, static_cast<float>(Px(6)), m_Theme->Border);
		int32_t y = box.Y + padding;
		for (std::string_view line : lines) {
			m_Canvas->Text(face, static_cast<float>(box.X + padding), static_cast<float>(y), line, m_Theme->Text);
			y += lineHeight;
		}
	}
	m_Host->SetCursor(m_Cursor);
}

void ui::PushId(std::string_view name) {
	m_IdStack.push_back(Id(name));
}

void ui::PushId(uint64_t value) {
	m_IdStack.push_back(Hash(m_IdStack.empty() ? 0 : m_IdStack.back(), &value, sizeof(value)));
}

void ui::PopId() {
	if (!m_IdStack.empty()) m_IdStack.pop_back();
}

widget_id ui::Id(std::string_view name) const noexcept {
	return Hash(m_IdStack.empty() ? 0 : m_IdStack.back(), name.data(), name.size());
}

bool ui::IsMouseOver(const rect& area) const noexcept {
	return area.Contains(m_Input.MouseX, m_Input.MouseY) && m_Canvas->Clip().Contains(m_Input.MouseX, m_Input.MouseY);
}

bool ui::IsHovered(const rect& area) const noexcept {
	return m_Active == 0 && IsMouseOver(area);
}

bool ui::IsClicked(const rect& area, widget_id id) {
	const bool isOver = IsMouseOver(area) && (m_Active == 0 || m_Active == id);
	if (isOver && m_Input.IsMousePressed) m_Active = id;
	const bool isClicked = m_Input.IsMouseReleased && m_Active == id && isOver;
	if (m_Input.IsMouseReleased && m_Active == id) m_Active = 0;
	return isClicked;
}

float ui::TakeWheel(const rect& area) noexcept {
	if (m_IsWheelTaken || m_Input.Wheel == 0 || !IsMouseOver(area)) return 0;
	m_IsWheelTaken = true;
	return m_Input.Wheel;
}

float& ui::State(widget_id id, float initial) {
	const auto [found, isNew] = m_States.try_emplace(id, initial);
	return found->second;
}

void ui::Label(const rect& area, std::string_view text, color value, align alignment, font* face) {
	m_Canvas->Text(face != nullptr ? *face : m_Fonts->Text, area, text, value, alignment);
}

bool ui::Button(const rect& area, std::string_view label, button_style style, bool isEnabled) {
	const widget_id id = Id(label);
	const theme& colors = *m_Theme;
	const float radius = static_cast<float>(Px(6));
	if (!isEnabled) {
		if (style != button_style::FLAT) m_Canvas->FillRounded(area, radius, Mix(colors.Control, colors.Surface, 0.5f));
		m_Canvas->Text(m_Fonts->Text, area, label, colors.TextDim, align::CENTER);
		return false;
	}
	const bool isClicked = IsClicked(area, id);
	const bool isOver = IsMouseOver(area) && (m_Active == 0 || m_Active == id);
	const bool isPressed = isOver && m_Active == id && m_Input.IsMouseDown;
	if (isOver) m_Cursor = cursor_shape::HAND;
	color fill = colors.Control, text = colors.Text;
	switch (style) {
	case button_style::NORMAL:
		fill = isPressed ? colors.ControlPressed : isOver ? colors.ControlHover : colors.Control;
		break;
	case button_style::PRIMARY:
	case button_style::DANGER: {
		const color base = style == button_style::PRIMARY ? colors.Accent : colors.Bad;
		fill = isPressed ? Mix(base, Rgb(0x000000), 0.15f) : isOver ? Mix(base, Rgb(0xFFFFFF), 0.12f) : base;
		text = colors.AccentText;
		break;
	}
	case button_style::FLAT:
		fill = isPressed ? colors.ControlPressed : isOver ? colors.ControlHover : 0;
		break;
	}
	if (fill != 0) m_Canvas->FillRounded(area, radius, fill);
	m_Canvas->Text(m_Fonts->Text, area, label, text, align::CENTER);
	return isClicked;
}

bool ui::Checkbox(const rect& area, std::string_view label, bool& value, bool isEnabled) {
	const widget_id id = Id(label);
	const theme& colors = *m_Theme;
	const int32_t size = Px(16);
	const rect box{ area.X, area.Y + (area.H - size) / 2, size, size };
	bool isChanged = false;
	if (isEnabled && IsClicked(area, id)) {
		value = !value;
		isChanged = true;
	}
	const bool isOver = isEnabled && IsMouseOver(area) && (m_Active == 0 || m_Active == id);
	if (isOver) m_Cursor = cursor_shape::HAND;
	const float radius = static_cast<float>(Px(4));
	if (value) {
		m_Canvas->FillRounded(box, radius, isEnabled ? (isOver ? Mix(colors.Accent, Rgb(0xFFFFFF), 0.12f) : colors.Accent) : colors.TextDim);
		const float x = static_cast<float>(box.X), y = static_cast<float>(box.Y), s = static_cast<float>(size);
		const float stroke = std::max(1.5f, 2 * m_Scale);
		m_Canvas->Line(x + s * 0.25f, y + s * 0.52f, x + s * 0.43f, y + s * 0.70f, colors.AccentText, stroke);
		m_Canvas->Line(x + s * 0.43f, y + s * 0.70f, x + s * 0.76f, y + s * 0.32f, colors.AccentText, stroke);
	} else {
		m_Canvas->FillRounded(box, radius, colors.Field);
		m_Canvas->FrameRounded(box, radius, isOver ? colors.Accent : colors.Border, std::max(1.0f, m_Scale));
	}
	rect text = area;
	text.TakeLeft(size + Px(8));
	m_Canvas->Text(m_Fonts->Text, text, label, isEnabled ? colors.Text : colors.TextDim);
	return isChanged;
}

static std::string Mask(std::string_view text) {
	std::string masked;
	for (size_t offset = 0; offset < text.size();) {
		NextCodepoint(text, offset);
		masked += "\xE2\x80\xA2";
	}
	return masked;
}

// Between the offsets of the text and of its mask, three bytes a character.
static size_t ToMasked(std::string_view text, size_t offset) {
	size_t count = 0;
	for (size_t at = 0; at < offset && at < text.size();) {
		NextCodepoint(text, at);
		++count;
	}
	return count * 3;
}

static size_t FromMasked(std::string_view text, size_t maskedOffset) {
	size_t at = 0;
	for (size_t count = maskedOffset / 3; count > 0 && at < text.size(); --count) NextCodepoint(text, at);
	return at;
}

void ui::EditKeys(std::string& text, bool isPassword, bool& isChanged) {
	auto previous = [&](size_t at) {
		if (at == 0) return size_t{ 0 };
		--at;
		while (at > 0 && (static_cast<uint8_t>(text[at]) & 0xC0) == 0x80) --at;
		return at;
	};
	auto next = [&](size_t at) {
		if (at >= text.size()) return text.size();
		++at;
		while (at < text.size() && (static_cast<uint8_t>(text[at]) & 0xC0) == 0x80) ++at;
		return at;
	};
	auto eraseSelection = [&]() {
		if (m_Edit.Caret == m_Edit.Anchor) return false;
		const size_t low = std::min(m_Edit.Caret, m_Edit.Anchor), high = std::max(m_Edit.Caret, m_Edit.Anchor);
		text.erase(low, high - low);
		m_Edit.Caret = m_Edit.Anchor = low;
		isChanged = true;
		return true;
	};
	auto insert = [&](std::string_view typed) {
		std::string clean;
		for (char each : typed) {
			if (each != '\r' && each != '\n' && each != '\t') clean += each;
		}
		if (clean.empty()) return;
		eraseSelection();
		text.insert(m_Edit.Caret, clean);
		m_Edit.Caret += clean.size();
		m_Edit.Anchor = m_Edit.Caret;
		isChanged = true;
	};
	const bool isShift = m_Input.IsShift;
	const bool hasSelection = m_Edit.Caret != m_Edit.Anchor;
	const size_t low = std::min(m_Edit.Caret, m_Edit.Anchor), high = std::max(m_Edit.Caret, m_Edit.Anchor);
	for (key pressed : m_Input.Keys) {
		switch (pressed) {
		case key::BACKSPACE:
			if (!eraseSelection() && m_Edit.Caret > 0) {
				const size_t start = previous(m_Edit.Caret);
				text.erase(start, m_Edit.Caret - start);
				m_Edit.Caret = m_Edit.Anchor = start;
				isChanged = true;
			}
			break;
		case key::DELETE_KEY:
			if (!eraseSelection() && m_Edit.Caret < text.size()) {
				text.erase(m_Edit.Caret, next(m_Edit.Caret) - m_Edit.Caret);
				isChanged = true;
			}
			break;
		case key::LEFT:
			if (isShift) m_Edit.Caret = previous(m_Edit.Caret);
			else m_Edit.Caret = m_Edit.Anchor = hasSelection ? low : previous(m_Edit.Caret);
			break;
		case key::RIGHT:
			if (isShift) m_Edit.Caret = next(m_Edit.Caret);
			else m_Edit.Caret = m_Edit.Anchor = hasSelection ? high : next(m_Edit.Caret);
			break;
		case key::HOME:
			m_Edit.Caret = 0;
			if (!isShift) m_Edit.Anchor = 0;
			break;
		case key::END:
			m_Edit.Caret = text.size();
			if (!isShift) m_Edit.Anchor = m_Edit.Caret;
			break;
		case key::A:
			m_Edit.Anchor = 0;
			m_Edit.Caret = text.size();
			break;
		case key::C:
		case key::X:
			if (!isPassword && m_Edit.Caret != m_Edit.Anchor) {
				const size_t from = std::min(m_Edit.Caret, m_Edit.Anchor), to = std::max(m_Edit.Caret, m_Edit.Anchor);
				m_Host->SetClipboard(text.substr(from, to - from));
				if (pressed == key::X) eraseSelection();
			}
			break;
		case key::V:
			insert(m_Host->Clipboard());
			break;
		case key::ENTER:
			m_Submitted = m_Focus;
			break;
		default:
			break;
		}
	}
	if (!m_Input.Text.empty()) insert(m_Input.Text);
}

bool ui::TextField(const rect& area, std::string_view name, std::string& text, std::string_view hint, bool isPassword, bool isEnabled) {
	const widget_id id = Id(name);
	m_LastField = id;
	const theme& colors = *m_Theme;
	font& face = m_Fonts->Text;
	if (isEnabled) m_FocusOrder.push_back(id);
	else if (m_Focus == id) m_Focus = 0;
	const bool isOver = IsMouseOver(area);
	if (isOver && isEnabled) m_Cursor = cursor_shape::TEXT;
	const float padding = static_cast<float>(Px(8));
	const float textX = static_cast<float>(area.X) + padding;
	std::string shown = isPassword ? Mask(text) : text;
	auto toShown = [&](size_t offset) { return isPassword ? ToMasked(text, offset) : offset; };
	auto fromShown = [&](size_t offset) { return isPassword ? FromMasked(text, offset) : offset; };

	if (isEnabled && isOver && m_Input.IsMousePressed && m_Active == 0) {
		m_Active = id;
		m_IsFocusClaimed = true;
		if (m_Focus != id) {
			m_Focus = id;
			m_Edit = {};
		}
		const size_t at = fromShown(face.OffsetAt(shown, m_Input.MouseX - textX + m_Edit.Offset));
		m_Edit.Caret = at;
		if (!m_Input.IsShift) m_Edit.Anchor = at;
	} else if (m_Active == id && m_Input.IsMouseDown) {
		m_Edit.Caret = fromShown(face.OffsetAt(shown, m_Input.MouseX - textX + m_Edit.Offset));
	}
	const bool isFocused = m_Focus == id;
	bool isChanged = false;
	if (isFocused) {
		m_Edit.Caret = std::min(m_Edit.Caret, text.size());
		m_Edit.Anchor = std::min(m_Edit.Anchor, text.size());
		EditKeys(text, isPassword, isChanged);
		if (isChanged) shown = isPassword ? Mask(text) : text;
	}

	const float radius = static_cast<float>(Px(6));
	m_Canvas->FillRounded(area, radius, isEnabled ? colors.Field : Mix(colors.Field, colors.Surface, 0.6f));
	m_Canvas->FrameRounded(area, radius, isFocused ? colors.Accent : (isOver && isEnabled ? colors.TextDim : colors.Border),
		isFocused ? std::max(1.0f, 1.5f * m_Scale) : std::max(1.0f, m_Scale));
	m_Canvas->PushClip(area.Shrink(Px(2)));
	const float room = static_cast<float>(area.W) - 2 * padding;
	float caretX = 0;
	if (isFocused) {
		caretX = face.Measure(std::string_view(shown).substr(0, toShown(m_Edit.Caret)));
		const float total = face.Measure(shown);
		if (caretX - m_Edit.Offset > room) m_Edit.Offset = caretX - room;
		if (caretX < m_Edit.Offset) m_Edit.Offset = caretX;
		if (total - m_Edit.Offset < room) m_Edit.Offset = std::max(0.0f, total - room);
	}
	const float offset = isFocused ? m_Edit.Offset : 0;
	const float y = static_cast<float>(area.Y) + std::floor((static_cast<float>(area.H) - face.LineHeight()) / 2);
	if (isFocused && m_Edit.Caret != m_Edit.Anchor) {
		const size_t low = toShown(std::min(m_Edit.Caret, m_Edit.Anchor)), high = toShown(std::max(m_Edit.Caret, m_Edit.Anchor));
		const float from = face.Measure(std::string_view(shown).substr(0, low));
		const float to = face.Measure(std::string_view(shown).substr(0, high));
		m_Canvas->Fill({ static_cast<int32_t>(textX - offset + from), static_cast<int32_t>(y), static_cast<int32_t>(to - from),
						   static_cast<int32_t>(face.LineHeight()) },
			colors.Selection);
	}
	if (shown.empty() && !isFocused) m_Canvas->Text(face, textX, y, hint, colors.TextDim);
	else m_Canvas->Text(face, textX - offset, y, shown, isEnabled ? colors.Text : colors.TextDim);
	if (isFocused) {
		m_Canvas->Fill({ static_cast<int32_t>(textX - offset + caretX), static_cast<int32_t>(y), std::max(1, Px(1.5f)),
						   static_cast<int32_t>(face.LineHeight()) },
			colors.Text);
	}
	m_Canvas->PopClip();
	return isChanged;
}

bool ui::Slider(const rect& area, std::string_view name, float& value, float minimum, float maximum, bool isLogarithmic, bool isEnabled) {
	const widget_id id = Id(name);
	const theme& colors = *m_Theme;
	const float knob = static_cast<float>(Px(7));
	const float left = static_cast<float>(area.X) + knob, right = static_cast<float>(area.Right()) - knob;
	const float centerY = static_cast<float>(area.Y) + static_cast<float>(area.H) / 2;
	auto toFraction = [&](float at) {
		if (isLogarithmic) return std::clamp(std::log(std::max(at, minimum) / minimum) / std::log(maximum / minimum), 0.0f, 1.0f);
		return std::clamp((at - minimum) / (maximum - minimum), 0.0f, 1.0f);
	};
	const bool isOver = isEnabled && IsMouseOver(area) && (m_Active == 0 || m_Active == id);
	if (isOver && m_Input.IsMousePressed) m_Active = id;
	bool isChanged = false;
	if (isEnabled && m_Active == id && m_Input.IsMouseDown) {
		const float fraction = std::clamp((m_Input.MouseX - left) / std::max(1.0f, right - left), 0.0f, 1.0f);
		const float wanted = isLogarithmic ? minimum * std::pow(maximum / minimum, fraction) : minimum + (maximum - minimum) * fraction;
		if (wanted != value) {
			value = wanted;
			isChanged = true;
		}
	}
	if (isOver) m_Cursor = cursor_shape::HAND;
	const float x = left + (right - left) * toFraction(value);
	const int32_t track = std::max(2, Px(4));
	const rect whole{ static_cast<int32_t>(left), static_cast<int32_t>(centerY) - track / 2, static_cast<int32_t>(right - left), track };
	m_Canvas->FillRounded(whole, static_cast<float>(track) / 2, colors.Grid);
	const color accent = isEnabled ? colors.Accent : colors.TextDim;
	m_Canvas->FillRounded({ whole.X, whole.Y, static_cast<int32_t>(x - left), track }, static_cast<float>(track) / 2, accent);
	const bool isDragged = m_Active == id && m_Input.IsMouseDown;
	m_Canvas->Circle(x, centerY, knob + (isOver || isDragged ? m_Scale : 0), accent);
	m_Canvas->Circle(x, centerY, knob * 0.42f, colors.Surface);
	return isChanged;
}

bool ui::Choice(const rect& area, std::string_view name, std::span<const std::string_view> options, int32_t& selected, bool isEnabled) {
	const theme& colors = *m_Theme;
	const float radius = static_cast<float>(Px(6));
	m_Canvas->FillRounded(area, radius, isEnabled ? colors.Field : Mix(colors.Field, colors.Surface, 0.6f));
	m_Canvas->FrameRounded(area, radius, colors.Border, std::max(1.0f, m_Scale));
	if (options.empty()) return false;
	PushId(name);
	bool isChanged = false;
	const int32_t count = static_cast<int32_t>(options.size());
	for (int32_t index = 0; index < count; ++index) {
		const int32_t start = area.X + area.W * index / count, end = area.X + area.W * (index + 1) / count;
		const rect cell{ start, area.Y, end - start, area.H };
		const widget_id id = Id(options[static_cast<size_t>(index)]);
		if (isEnabled && IsClicked(cell, id) && selected != index) {
			selected = index;
			isChanged = true;
		}
		const bool isOver = isEnabled && IsMouseOver(cell) && (m_Active == 0 || m_Active == id);
		if (isOver) m_Cursor = cursor_shape::HAND;
		color text = isEnabled ? colors.Text : colors.TextDim;
		if (index == selected) {
			m_Canvas->FillRounded(cell.Shrink(Px(2)), radius - static_cast<float>(Px(2)), isEnabled ? colors.Accent : colors.ControlPressed);
			text = isEnabled ? colors.AccentText : colors.Text;
		} else if (isOver) {
			m_Canvas->FillRounded(cell.Shrink(Px(2)), radius - static_cast<float>(Px(2)), colors.ControlHover);
		}
		m_Canvas->Text(m_Fonts->Text, cell.Shrink(Px(4), 0), options[static_cast<size_t>(index)], text, align::CENTER);
	}
	PopId();
	return isChanged;
}

bool ui::Tabs(const rect& area, std::string_view name, std::span<const std::string_view> options, int32_t& selected) {
	const theme& colors = *m_Theme;
	PushId(name);
	bool isChanged = false;
	int32_t x = area.X;
	m_Canvas->Fill({ area.X, area.Bottom() - std::max(1, Px(1)), area.W, std::max(1, Px(1)) }, colors.Border);
	for (int32_t index = 0; index < static_cast<int32_t>(options.size()); ++index) {
		const std::string_view label = options[static_cast<size_t>(index)];
		const int32_t width = static_cast<int32_t>(m_Fonts->Text.Measure(label)) + Px(28);
		const rect cell{ x, area.Y, width, area.H };
		const widget_id id = Id(label);
		if (IsClicked(cell, id) && selected != index) {
			selected = index;
			isChanged = true;
		}
		const bool isOver = IsMouseOver(cell) && (m_Active == 0 || m_Active == id);
		if (isOver) m_Cursor = cursor_shape::HAND;
		const bool isSelected = index == selected;
		if (isOver && !isSelected) m_Canvas->FillRounded(cell.Shrink(Px(2)), static_cast<float>(Px(6)), colors.ControlHover);
		m_Canvas->Text(m_Fonts->Text, cell, label, isSelected || isOver ? colors.Text : colors.TextDim, align::CENTER);
		if (isSelected) m_Canvas->FillRounded({ cell.X + Px(8), cell.Bottom() - Px(3), cell.W - Px(16), Px(3) }, static_cast<float>(Px(1.5f)), colors.Accent);
		x += width;
	}
	PopId();
	return isChanged;
}

int32_t ui::BeginScroll(const rect& area, std::string_view name) {
	const widget_id id = Id(name);
	m_Scrolls.push_back({ id, area });
	m_Canvas->PushClip(area);
	return area.Y - static_cast<int32_t>(State(id));
}

void ui::EndScroll(int32_t contentHeight) {
	if (m_Scrolls.empty()) return;
	const scroll current = m_Scrolls.back();
	m_Scrolls.pop_back();
	const rect& area = current.Area;
	float& offset = State(current.Id);
	const float before = offset;
	const float maximum = static_cast<float>(std::max(0, contentHeight - area.H));
	if (maximum > 0) offset -= TakeWheel(area) * static_cast<float>(Px(60));
	if (maximum > 0) {
		const widget_id barId = current.Id ^ 0x5A5A5A5Aull;
		const int32_t barWidth = Px(6);
		const rect track{ area.Right() - barWidth - Px(3), area.Y + Px(3), barWidth, area.H - Px(6) };
		const int32_t thumbHeight = std::max(Px(28), static_cast<int32_t>(static_cast<int64_t>(track.H) * area.H / std::max(1, contentHeight)));
		const int32_t travel = std::max(1, track.H - thumbHeight);
		const rect thumb{ track.X, track.Y + static_cast<int32_t>(static_cast<float>(travel) * std::clamp(offset / maximum, 0.0f, 1.0f)), barWidth, thumbHeight };
		const rect grab{ track.X - Px(4), track.Y, track.W + Px(8), track.H };
		float& grabbed = State(barId);
		if (IsMouseOver(grab) && m_Active == 0 && m_Input.IsMousePressed) {
			m_Active = barId;
			grabbed = thumb.Contains(m_Input.MouseX, m_Input.MouseY) ? m_Input.MouseY - static_cast<float>(thumb.Y) : static_cast<float>(thumbHeight) / 2;
		}
		if (m_Active == barId && m_Input.IsMouseDown) {
			offset = (m_Input.MouseY - grabbed - static_cast<float>(track.Y)) / static_cast<float>(travel) * maximum;
		}
		const bool isLit = m_Active == barId || IsMouseOver(grab);
		m_Canvas->FillRounded(thumb, static_cast<float>(barWidth) / 2, WithAlpha(m_Theme->TextDim, isLit ? 0xD0 : 0x70));
	}
	offset = std::clamp(offset, 0.0f, maximum);
	if (offset != before) m_NeedsRedraw = true;
	m_Canvas->PopClip();
}

column ui::BeginPanel(int32_t x, int32_t y, int32_t width, std::string_view name, std::string_view title) {
	const widget_id id = Id(name);
	const int32_t height = static_cast<int32_t>(State(id, static_cast<float>(Px(120))));
	const rect area{ x, y, width, height };
	const float radius = static_cast<float>(Px(8));
	m_Canvas->FillRounded(area, radius, m_Theme->Surface);
	m_Canvas->FrameRounded(area, radius, m_Theme->Border, std::max(1.0f, m_Scale));
	const int32_t padding = Px(14);
	int32_t top = y + padding;
	if (!title.empty()) {
		m_Canvas->Text(m_Fonts->Heading, { x + padding, top, width - 2 * padding, Px(20) }, title, m_Theme->Text);
		top += Px(30);
	}
	m_Panels.push_back({ id, y });
	PushId(name);
	return { x + padding, top, width - 2 * padding, Gap() };
}

int32_t ui::EndPanel(const column& content) {
	PopId();
	if (m_Panels.empty()) return content.Y;
	const panel current = m_Panels.back();
	m_Panels.pop_back();
	const int32_t bottom = content.Y - content.Gap + Px(14);
	float& stored = State(current.Id);
	const float height = static_cast<float>(bottom - current.Y);
	if (stored != height) {
		stored = height;
		m_NeedsRedraw = true;
	}
	return bottom;
}

int32_t ui::PanelHeight(std::string_view name) const {
	const auto found = m_States.find(Id(name));
	return found != m_States.end() ? static_cast<int32_t>(found->second) : Px(120);
}

rect ui::Panel(const rect& area, std::string_view title) {
	const float radius = static_cast<float>(Px(8));
	m_Canvas->FillRounded(area, radius, m_Theme->Surface);
	m_Canvas->FrameRounded(area, radius, m_Theme->Border, std::max(1.0f, m_Scale));
	rect content = area.Shrink(Px(12));
	if (!title.empty()) {
		m_Canvas->Text(m_Fonts->Heading, { content.X, content.Y, content.W, Px(20) }, title, m_Theme->Text);
		content.TakeTop(Px(26));
	}
	return content;
}

std::string FormatNumber(double value, int32_t decimals) {
	char text[48];
	const double magnitude = std::abs(value);
	if (magnitude >= 1e9) std::snprintf(text, sizeof(text), "%.1fG", value / 1e9);
	else if (magnitude >= 1e6) std::snprintf(text, sizeof(text), "%.1fM", value / 1e6);
	else if (magnitude >= 1e4) std::snprintf(text, sizeof(text), "%.1fk", value / 1e3);
	else std::snprintf(text, sizeof(text), "%.*f", std::clamp(decimals, 0, 6), value);
	return text;
}

std::string FormatRate(double bytesPerSecond) {
	char text[48];
	const double bits = bytesPerSecond * 8;
	if (bits >= 1e9) std::snprintf(text, sizeof(text), "%.2f Gbit/s", bits / 1e9);
	else if (bits >= 1e6) std::snprintf(text, sizeof(text), "%.2f Mbit/s", bits / 1e6);
	else if (bits >= 1e3) std::snprintf(text, sizeof(text), "%.1f kbit/s", bits / 1e3);
	else std::snprintf(text, sizeof(text), "%.0f bit/s", bits);
	return text;
}

std::string FormatBytes(double bytes) {
	char text[48];
	if (bytes >= 1e9) std::snprintf(text, sizeof(text), "%.2f GB", bytes / 1e9);
	else if (bytes >= 1e6) std::snprintf(text, sizeof(text), "%.2f MB", bytes / 1e6);
	else if (bytes >= 1e3) std::snprintf(text, sizeof(text), "%.1f kB", bytes / 1e3);
	else std::snprintf(text, sizeof(text), "%.0f B", bytes);
	return text;
}

std::string FormatDuration(double seconds) {
	char text[48];
	const int64_t whole = static_cast<int64_t>(std::max(0.0, seconds));
	if (whole < 60) std::snprintf(text, sizeof(text), "%lld s", static_cast<long long>(whole));
	else if (whole < 3600) std::snprintf(text, sizeof(text), "%lld:%02lld", static_cast<long long>(whole / 60), static_cast<long long>(whole % 60));
	else std::snprintf(text, sizeof(text), "%lld:%02lld:%02lld", static_cast<long long>(whole / 3600), static_cast<long long>(whole / 60 % 60), static_cast<long long>(whole % 60));
	return text;
}

} // namespace gui
