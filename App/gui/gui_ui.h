#pragma once
// An immediate mode interface: every frame the application calls the widgets in order, each draws itself at once and
// answers what the user did to it. What a widget keeps between frames (scrolling, the text being edited) is kept here by
// its id, made of its name and the names pushed before it.

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "Tools/type_map.h"
#include "Tools/type_string.h"
#include "gui_canvas.h"
#include "gui_window.h"

namespace gui {

struct theme {
	bool IsDark = true;
	color Background;
	color Surface;
	color SurfaceRaised;
	color Border;
	color Text;
	color TextDim;
	color Accent;
	color AccentText;
	color Control;
	color ControlHover;
	color ControlPressed;
	color Field;
	color Grid;
	color Good;
	color Warning;
	color Bad;
	color Selection;
	std::array<color, 8> Series;
};

const theme& DarkTheme() noexcept;
const theme& LightTheme() noexcept;

struct font_set {
	font Text;
	font Small;
	font Heading;
	font Title;
	font Mono;
};

enum class button_style : uint8_t { NORMAL, PRIMARY, DANGER, FLAT };

using widget_id = uint64_t;

// Rows one under the other.
struct column {
	int32_t X = 0;
	int32_t Y = 0;
	int32_t W = 0;
	int32_t Gap = 0;

	rect Row(int32_t height) noexcept {
		const rect taken{ X, Y, W, height };
		Y += height + Gap;
		return taken;
	}
};

class ui {
public:
	void BeginFrame(window& host, canvas& target, const input& events, const theme& colors, font_set& fonts, float scale);
	void EndFrame();

	int32_t Px(float points) const noexcept { return static_cast<int32_t>(points * m_Scale + 0.5f); }
	float Scale() const noexcept { return m_Scale; }
	const theme& Colors() const noexcept { return *m_Theme; }
	font_set& Fonts() noexcept { return *m_Fonts; }
	canvas& Canvas() noexcept { return *m_Canvas; }
	const input& Input() const noexcept { return m_Input; }
	window& Host() noexcept { return *m_Host; }
	// The standard height of a control, and the gap between them.
	int32_t ControlHeight() const noexcept { return Px(28); }
	int32_t Gap() const noexcept { return Px(8); }

	void PushId(std::string_view name);
	void PushId(uint64_t value);
	void PopId();
	widget_id Id(std::string_view name) const noexcept;

	// The pointer is over the area, within the clip, and no widget holds the mouse.
	bool IsHovered(const rect& area) const noexcept;
	bool IsMouseOver(const rect& area) const noexcept;
	bool IsClicked(const rect& area, widget_id id);
	// A text field has the keyboard: keys are its.
	bool HasKeyboard() const noexcept { return m_Focus != 0; }
	// Taken once by the first scroll area under the pointer.
	float TakeWheel(const rect& area) noexcept;
	// Valid until the next State: adding a state may move the others.
	float& State(widget_id id, float initial = 0);

	void Label(const rect& area, std::string_view text, color value, align alignment = align::LEFT, font* face = nullptr);
	bool Button(const rect& area, std::string_view label, button_style style = button_style::NORMAL, bool isEnabled = true);
	bool Checkbox(const rect& area, std::string_view label, bool& value, bool isEnabled = true);
	// True when the text changed. Enter in it makes WasSubmitted true for that frame.
	bool TextField(const rect& area, std::string_view name, std::string& text, std::string_view hint = {}, bool isPassword = false,
		bool isEnabled = true);
	// Enter was pressed in the text field just drawn.
	bool WasSubmitted() const noexcept { return m_Submitted != 0 && m_Submitted == m_LastField; }
	// True while the value changes. Logarithmic needs minimum > 0.
	bool Slider(const rect& area, std::string_view name, float& value, float minimum, float maximum, bool isLogarithmic = false,
		bool isEnabled = true);
	bool Choice(const rect& area, std::string_view name, std::span<const std::string_view> options, int32_t& selected, bool isEnabled = true);
	bool Tabs(const rect& area, std::string_view name, std::span<const std::string_view> options, int32_t& selected);

	// A region taller content scrolls in: draw from the y returned, then EndScroll with the content's height.
	int32_t BeginScroll(const rect& area, std::string_view name);
	void EndScroll(int32_t contentHeight);
	// A titled panel as tall as its content was last frame: draw from the column returned, then EndPanel with it.
	column BeginPanel(int32_t x, int32_t y, int32_t width, std::string_view name, std::string_view title);
	// The panel's bottom.
	int32_t EndPanel(const column& content);
	int32_t PanelHeight(std::string_view name) const;
	// A titled panel of a given size: returns where its content goes.
	rect Panel(const rect& area, std::string_view title);

	// Shown by the pointer over everything else, at EndFrame.
	void Tooltip(std::string_view text) { m_Tooltip = text; }
	void SetCursor(cursor_shape shape) noexcept { m_Cursor = shape; }
	// What was drawn depends on what is learned only by drawing it (a panel's height, a scroll): draw again at once.
	bool NeedsRedraw() const noexcept { return m_NeedsRedraw; }

private:
	struct scroll {
		widget_id Id;
		rect Area;
	};
	struct panel {
		widget_id Id;
		int32_t Y;
	};
	struct edit {
		size_t Caret = 0;
		size_t Anchor = 0;
		float Offset = 0;
	};
	void EditKeys(std::string& text, bool isPassword, bool& isChanged);

	window* m_Host = nullptr;
	canvas* m_Canvas = nullptr;
	const theme* m_Theme = nullptr;
	font_set* m_Fonts = nullptr;
	input m_Input;
	float m_Scale = 1;
	std::vector<widget_id> m_IdStack;
	nv::map<widget_id, float, nv::MapKind::Unordered> m_States;
	widget_id m_Active = 0;
	widget_id m_Focus = 0;
	widget_id m_FocusNext = 0;
	bool m_IsFocusClaimed = false;
	bool m_IsWheelTaken = false;
	bool m_NeedsRedraw = false;
	widget_id m_Submitted = 0;
	widget_id m_LastField = 0;
	edit m_Edit;
	std::vector<widget_id> m_FocusOrder;
	std::vector<scroll> m_Scrolls;
	std::vector<panel> m_Panels;
	std::string m_Tooltip;
	cursor_shape m_Cursor = cursor_shape::ARROW;
};

// "1.5", "12", "1.2k": a number in little room.
nv::string FormatNumber(double value, int32_t decimals);
// "512 B/s", "1.2 MB/s"
nv::string FormatRate(double bytesPerSecond);
nv::string FormatBytes(double bytes);
// "1:02:03", "2:03", "3 s"
nv::string FormatDuration(double seconds);

} // namespace gui
