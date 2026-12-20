#pragma once
// The window the interface draws in, Win32 on Windows and X11 on Linux: it shows a canvas as it is, and gathers what the
// user does between two frames.

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include "gui_canvas.h"

namespace gui {

enum class key : uint8_t { TAB, ENTER, ESCAPE, BACKSPACE, DELETE_KEY, LEFT, RIGHT, UP, DOWN, HOME, END, PAGE_UP, PAGE_DOWN, A, C, V, X };

enum class cursor_shape : uint8_t { ARROW, TEXT, HAND };

struct input {
	// Pixels; negative when the pointer is outside the window.
	float MouseX = -1;
	float MouseY = -1;
	bool IsMouseDown = false;
	bool IsControl = false;
	bool IsShift = false;
	// Since the last frame.
	bool IsMousePressed = false;
	bool IsMouseReleased = false;
	// Lines, positive away from the user.
	float Wheel = 0;
	std::vector<key> Keys;
	// Typed, UTF-8.
	std::string Text;
	// Anything happened, the window resized or needs painting: the frame should be drawn again.
	bool HasChanged = false;

	bool IsKeyPressed(key wanted) const noexcept {
		for (key each : Keys) {
			if (each == wanted) return true;
		}
		return false;
	}
	void ClearEvents() noexcept {
		IsMousePressed = IsMouseReleased = HasChanged = false;
		Wheel = 0;
		Keys.clear();
		Text.clear();
	}
};

class window {
public:
	virtual ~window() = default;
	// Width and height in points, made pixels for the screen's density.
	static std::unique_ptr<window> Create(const std::string& title, int32_t width, int32_t height, std::string& error);

	// Waits up to timeoutMs for something to happen, then gathers all that did since the last call. False once the user
	// closed the window.
	virtual bool Pump(input& events, uint32_t timeoutMs) = 0;
	virtual void Present(const canvas& image) = 0;
	virtual int32_t Width() const noexcept = 0;
	virtual int32_t Height() const noexcept = 0;
	// Pixels per point: 1 at 96 dots per inch.
	virtual float Scale() const noexcept = 0;
	virtual void SetCursor(cursor_shape shape) = 0;
	virtual void SetTitle(const std::string& title) = 0;
	virtual void SetClipboard(const std::string& text) = 0;
	virtual std::string Clipboard() = 0;
	// Shows the system's folder dialog over the window, opened at start, until the user answers: the folder picked, UTF-8,
	// or empty when cancelled or no dialog is available (Linux: zenity or kdialog).
	virtual std::string PickFolder(const std::string& title, const std::string& start) = 0;

	// Called while Pump cannot return, the user dragging the window's border on Windows: draw and present a frame.
	std::function<void()> OnResize;
};

} // namespace gui
