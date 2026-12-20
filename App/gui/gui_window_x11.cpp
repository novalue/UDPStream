#ifndef _WIN32

#include "gui_window.h"

#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <X11/Xresource.h>
#include <X11/Xutil.h>
#include <X11/cursorfont.h>
#include <X11/keysym.h>
#include <sys/select.h>
#include <sys/wait.h>

#include <chrono>
#include <clocale>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace gui {

// For the shell: between single quotes, each quote closed, escaped and opened again.
static std::string Quote(const std::string& text) {
	std::string quoted = "'";
	for (const char each : text) {
		if (each == '\'') quoted += "'\\''";
		else quoted += each;
	}
	return quoted + "'";
}

class x11_window final : public window {
public:
	~x11_window() override {
		if (m_Display == nullptr) return;
		if (m_Context != nullptr) XDestroyIC(m_Context);
		if (m_Method != nullptr) XCloseIM(m_Method);
		for (Cursor each : m_Cursors) {
			if (each != 0) XFreeCursor(m_Display, each);
		}
		if (m_Graphics != nullptr) XFreeGC(m_Display, m_Graphics);
		if (m_Window != 0) XDestroyWindow(m_Display, m_Window);
		XCloseDisplay(m_Display);
	}

	bool Open(const std::string& title, int32_t width, int32_t height, std::string& error) {
		std::setlocale(LC_CTYPE, "");
		XSetLocaleModifiers("");
		m_Display = XOpenDisplay(nullptr);
		if (m_Display == nullptr) {
			error = "cannot open the X display: is DISPLAY set?";
			return false;
		}
		const int32_t screen = DefaultScreen(m_Display);
		XVisualInfo wanted{};
		if (!XMatchVisualInfo(m_Display, screen, 24, TrueColor, &wanted) || wanted.red_mask != 0xFF0000 || wanted.blue_mask != 0xFF) {
			error = "the X display has no 24 bit RGB visual";
			return false;
		}
		m_Visual = wanted.visual;
		m_Depth = wanted.depth;
		m_Scale = ReadScale();
		m_Width = static_cast<int32_t>(static_cast<float>(width) * m_Scale);
		m_Height = static_cast<int32_t>(static_cast<float>(height) * m_Scale);

		const Window root = RootWindow(m_Display, screen);
		XSetWindowAttributes attributes{};
		attributes.background_pixmap = None;
		attributes.border_pixel = 0;
		attributes.colormap = XCreateColormap(m_Display, root, m_Visual, AllocNone);
		attributes.event_mask = ExposureMask | KeyPressMask | ButtonPressMask | ButtonReleaseMask | PointerMotionMask
			| LeaveWindowMask | StructureNotifyMask | FocusChangeMask;
		m_Window = XCreateWindow(m_Display, root, 0, 0, static_cast<uint32_t>(m_Width), static_cast<uint32_t>(m_Height), 0, m_Depth,
			InputOutput, m_Visual, CWBackPixmap | CWBorderPixel | CWColormap | CWEventMask, &attributes);
		m_Graphics = XCreateGC(m_Display, m_Window, 0, nullptr);
		m_DeleteWindow = XInternAtom(m_Display, "WM_DELETE_WINDOW", False);
		XSetWMProtocols(m_Display, m_Window, &m_DeleteWindow, 1);
		m_ClipboardAtom = XInternAtom(m_Display, "CLIPBOARD", False);
		m_Utf8 = XInternAtom(m_Display, "UTF8_STRING", False);
		m_Targets = XInternAtom(m_Display, "TARGETS", False);
		m_Transfer = XInternAtom(m_Display, "NVNET_CLIPBOARD", False);
		m_Cursors[0] = XCreateFontCursor(m_Display, XC_left_ptr);
		m_Cursors[1] = XCreateFontCursor(m_Display, XC_xterm);
		m_Cursors[2] = XCreateFontCursor(m_Display, XC_hand2);
		XDefineCursor(m_Display, m_Window, m_Cursors[0]);
		SetTitle(title);

		m_Method = XOpenIM(m_Display, nullptr, nullptr, nullptr);
		if (m_Method != nullptr) {
			m_Context = XCreateIC(m_Method, XNInputStyle, XIMPreeditNothing | XIMStatusNothing, XNClientWindow, m_Window,
				XNFocusWindow, m_Window, nullptr);
		}
		XMapWindow(m_Display, m_Window);
		XFlush(m_Display);
		return true;
	}

	bool Pump(input& events, uint32_t timeoutMs) override {
		XFlush(m_Display);
		if (XPending(m_Display) == 0) Wait(timeoutMs);
		while (XPending(m_Display) > 0) {
			XEvent event{};
			XNextEvent(m_Display, &event);
			if (XFilterEvent(&event, None)) continue;
			Handle(event);
		}
		events = m_Events;
		m_Events.ClearEvents();
		return !m_IsClosed;
	}

	void Present(const canvas& image) override {
		m_Last = &image;
		Put();
		XFlush(m_Display);
	}

	int32_t Width() const noexcept override { return m_Width; }
	int32_t Height() const noexcept override { return m_Height; }
	float Scale() const noexcept override { return m_Scale; }

	void SetCursor(cursor_shape shape) override {
		if (shape == m_Shape) return;
		m_Shape = shape;
		XDefineCursor(m_Display, m_Window, m_Cursors[static_cast<size_t>(shape)]);
	}

	void SetTitle(const std::string& title) override {
		XStoreName(m_Display, m_Window, title.c_str());
		XChangeProperty(m_Display, m_Window, XInternAtom(m_Display, "_NET_WM_NAME", False), XInternAtom(m_Display, "UTF8_STRING", False),
			8, PropModeReplace, reinterpret_cast<const unsigned char*>(title.data()), static_cast<int32_t>(title.size()));
	}

	void SetClipboard(const std::string& text) override {
		m_ClipboardText = text;
		XSetSelectionOwner(m_Display, m_ClipboardAtom, m_Window, CurrentTime);
	}

	std::string Clipboard() override {
		if (XGetSelectionOwner(m_Display, m_ClipboardAtom) == m_Window) return m_ClipboardText;
		XConvertSelection(m_Display, m_ClipboardAtom, m_Utf8, m_Transfer, m_Window, CurrentTime);
		XFlush(m_Display);
		const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
		while (std::chrono::steady_clock::now() < deadline) {
			XEvent event{};
			if (!XCheckTypedWindowEvent(m_Display, m_Window, SelectionNotify, &event)) {
				Wait(20);
				continue;
			}
			if (event.xselection.property == None) return {};
			Atom type = None;
			int32_t format = 0;
			unsigned long count = 0, remaining = 0;
			unsigned char* data = nullptr;
			std::string text;
			if (XGetWindowProperty(m_Display, m_Window, m_Transfer, 0, 1 << 20, True, AnyPropertyType, &type, &format, &count,
					&remaining, &data) == Success && data != nullptr) {
				if (format == 8) text.assign(reinterpret_cast<const char*>(data), count);
				XFree(data);
			}
			return text;
		}
		return {};
	}

	std::string PickFolder(const std::string& title, const std::string& start) override {
		const std::string from = Quote(start.empty() ? std::string("./") : start + "/");
		const std::string commands[] = {
			"zenity --file-selection --directory --title=" + Quote(title) + " --filename=" + from + " 2>/dev/null",
			"kdialog --getexistingdirectory " + from + " --title " + Quote(title) + " 2>/dev/null",
		};
		std::string picked;
		for (const std::string& command : commands) {
			FILE* pipe = popen(command.c_str(), "r");
			if (pipe == nullptr) continue;
			std::string output;
			char buffer[512];
			size_t read;
			while ((read = std::fread(buffer, 1, sizeof(buffer), pipe)) > 0) output.append(buffer, read);
			const int32_t status = pclose(pipe);
			// 127: the shell did not find the program, the next one is tried. Anything else: the user answered.
			if (WIFEXITED(status) && WEXITSTATUS(status) == 127) continue;
			while (!output.empty() && (output.back() == '\n' || output.back() == '\r')) output.pop_back();
			if (WIFEXITED(status) && WEXITSTATUS(status) == 0) picked = std::move(output);
			break;
		}
		// The pointer moved while the dialog had it.
		m_Events.MouseX = m_Events.MouseY = -1;
		m_Events.IsMouseDown = false;
		m_Events.HasChanged = true;
		return picked;
	}

private:
	void Wait(uint32_t timeoutMs) {
		const int32_t descriptor = ConnectionNumber(m_Display);
		fd_set readable;
		FD_ZERO(&readable);
		FD_SET(descriptor, &readable);
		timeval timeout{ static_cast<time_t>(timeoutMs / 1000), static_cast<suseconds_t>((timeoutMs % 1000) * 1000) };
		select(descriptor + 1, &readable, nullptr, nullptr, &timeout);
	}

	float ReadScale() {
		if (const char* forced = std::getenv("NVNET_SCALE")) {
			const float value = std::strtof(forced, nullptr);
			if (value >= 0.5f && value <= 4) return value;
		}
		XrmInitialize();
		const char* resources = XResourceManagerString(m_Display);
		if (resources == nullptr) return 1;
		float scale = 1;
		const XrmDatabase database = XrmGetStringDatabase(resources);
		char* type = nullptr;
		XrmValue value{};
		if (XrmGetResource(database, "Xft.dpi", "Xft.Dpi", &type, &value) && value.addr != nullptr) {
			const float dpi = std::strtof(value.addr, nullptr);
			if (dpi >= 48 && dpi <= 384) scale = dpi / 96.0f;
		}
		XrmDestroyDatabase(database);
		return scale;
	}

	void Put() {
		if (m_Last == nullptr) return;
		XImage* image = XCreateImage(m_Display, m_Visual, static_cast<uint32_t>(m_Depth), ZPixmap, 0,
			reinterpret_cast<char*>(const_cast<uint32_t*>(m_Last->Pixels())), static_cast<uint32_t>(m_Last->Width()),
			static_cast<uint32_t>(m_Last->Height()), 32, m_Last->Width() * 4);
		if (image == nullptr) return;
		XPutImage(m_Display, m_Window, m_Graphics, image, 0, 0, 0, 0, static_cast<uint32_t>(m_Last->Width()),
			static_cast<uint32_t>(m_Last->Height()));
		image->data = nullptr;
		XDestroyImage(image);
	}

	void PushKey(KeySym symbol, bool isControl) {
		key pressed{};
		switch (symbol) {
		case XK_Tab: case XK_ISO_Left_Tab: pressed = key::TAB; break;
		case XK_Return: case XK_KP_Enter: pressed = key::ENTER; break;
		case XK_Escape: pressed = key::ESCAPE; break;
		case XK_BackSpace: pressed = key::BACKSPACE; break;
		case XK_Delete: case XK_KP_Delete: pressed = key::DELETE_KEY; break;
		case XK_Left: case XK_KP_Left: pressed = key::LEFT; break;
		case XK_Right: case XK_KP_Right: pressed = key::RIGHT; break;
		case XK_Up: case XK_KP_Up: pressed = key::UP; break;
		case XK_Down: case XK_KP_Down: pressed = key::DOWN; break;
		case XK_Home: case XK_KP_Home: pressed = key::HOME; break;
		case XK_End: case XK_KP_End: pressed = key::END; break;
		case XK_Page_Up: pressed = key::PAGE_UP; break;
		case XK_Page_Down: pressed = key::PAGE_DOWN; break;
		case XK_a: case XK_A: if (!isControl) return; pressed = key::A; break;
		case XK_c: case XK_C: if (!isControl) return; pressed = key::C; break;
		case XK_v: case XK_V: if (!isControl) return; pressed = key::V; break;
		case XK_x: case XK_X: if (!isControl) return; pressed = key::X; break;
		default: return;
		}
		m_Events.Keys.push_back(pressed);
	}

	void AnswerSelection(const XSelectionRequestEvent& request) {
		XSelectionEvent reply{};
		reply.type = SelectionNotify;
		reply.requestor = request.requestor;
		reply.selection = request.selection;
		reply.target = request.target;
		reply.time = request.time;
		reply.property = None;
		if (request.target == m_Targets) {
			const Atom offered[] = { m_Targets, m_Utf8, XA_STRING };
			XChangeProperty(m_Display, request.requestor, request.property, XA_ATOM, 32, PropModeReplace,
				reinterpret_cast<const unsigned char*>(offered), 3);
			reply.property = request.property;
		} else if (request.target == m_Utf8 || request.target == XA_STRING) {
			XChangeProperty(m_Display, request.requestor, request.property, request.target, 8, PropModeReplace,
				reinterpret_cast<const unsigned char*>(m_ClipboardText.data()), static_cast<int32_t>(m_ClipboardText.size()));
			reply.property = request.property;
		}
		XSendEvent(m_Display, request.requestor, False, 0, reinterpret_cast<XEvent*>(&reply));
	}

	void Handle(XEvent& event) {
		switch (event.type) {
		case ClientMessage:
			if (static_cast<Atom>(event.xclient.data.l[0]) == m_DeleteWindow) m_IsClosed = true;
			break;
		case ConfigureNotify:
			if (event.xconfigure.width != m_Width || event.xconfigure.height != m_Height) {
				m_Width = event.xconfigure.width;
				m_Height = event.xconfigure.height;
				m_Events.HasChanged = true;
			}
			break;
		case Expose:
			if (event.xexpose.count == 0) {
				Put();
				m_Events.HasChanged = true;
			}
			break;
		case FocusIn:
			if (m_Context != nullptr) XSetICFocus(m_Context);
			break;
		case FocusOut:
			if (m_Context != nullptr) XUnsetICFocus(m_Context);
			break;
		case MotionNotify:
			m_Events.MouseX = static_cast<float>(event.xmotion.x);
			m_Events.MouseY = static_cast<float>(event.xmotion.y);
			m_Events.HasChanged = true;
			break;
		case LeaveNotify:
			if (!m_Events.IsMouseDown) m_Events.MouseX = m_Events.MouseY = -1;
			m_Events.HasChanged = true;
			break;
		case ButtonPress:
			m_Events.MouseX = static_cast<float>(event.xbutton.x);
			m_Events.MouseY = static_cast<float>(event.xbutton.y);
			if (event.xbutton.button == Button1) {
				m_Events.IsMouseDown = true;
				m_Events.IsMousePressed = true;
			} else if (event.xbutton.button == Button4) {
				m_Events.Wheel += 1;
			} else if (event.xbutton.button == Button5) {
				m_Events.Wheel -= 1;
			}
			m_Events.HasChanged = true;
			break;
		case ButtonRelease:
			if (event.xbutton.button == Button1) {
				m_Events.IsMouseDown = false;
				m_Events.IsMouseReleased = true;
				m_Events.HasChanged = true;
			}
			break;
		case KeyPress: {
			m_Events.IsControl = (event.xkey.state & ControlMask) != 0;
			m_Events.IsShift = (event.xkey.state & ShiftMask) != 0;
			char text[64]{};
			KeySym symbol = NoSymbol;
			int32_t length = 0;
			if (m_Context != nullptr) {
				Status status = 0;
				length = Xutf8LookupString(m_Context, &event.xkey, text, sizeof(text) - 1, &symbol, &status);
				if (status != XLookupChars && status != XLookupBoth) length = 0;
			} else {
				length = XLookupString(&event.xkey, text, sizeof(text) - 1, &symbol, nullptr);
			}
			PushKey(symbol, m_Events.IsControl);
			if (length > 0 && !m_Events.IsControl && static_cast<uint8_t>(text[0]) >= 32 && text[0] != 127) {
				m_Events.Text.append(text, static_cast<size_t>(length));
			}
			m_Events.HasChanged = true;
			break;
		}
		case SelectionRequest:
			AnswerSelection(event.xselectionrequest);
			break;
		default:
			break;
		}
	}

	Display* m_Display = nullptr;
	Visual* m_Visual = nullptr;
	int32_t m_Depth = 24;
	Window m_Window = 0;
	GC m_Graphics = nullptr;
	XIM m_Method = nullptr;
	XIC m_Context = nullptr;
	Atom m_DeleteWindow = 0;
	Atom m_ClipboardAtom = 0;
	Atom m_Utf8 = 0;
	Atom m_Targets = 0;
	Atom m_Transfer = 0;
	Cursor m_Cursors[3]{};
	cursor_shape m_Shape = cursor_shape::ARROW;
	std::string m_ClipboardText;
	const canvas* m_Last = nullptr;
	input m_Events;
	int32_t m_Width = 0;
	int32_t m_Height = 0;
	float m_Scale = 1;
	bool m_IsClosed = false;
};

std::unique_ptr<window> window::Create(const std::string& title, int32_t width, int32_t height, std::string& error) {
	auto created = std::make_unique<x11_window>();
	if (!created->Open(title, width, height, error)) return nullptr;
	return created;
}

} // namespace gui

#endif
