#ifdef _WIN32

#include "gui_window.h"

#include <algorithm>
#include <cstring>

#include "Tools/type_string.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef UNICODE
#define UNICODE
#endif
#include <windows.h>
#include <windowsx.h>
#include <shobjidl.h>

namespace gui {

static std::wstring Widen(const std::string& text) {
	if (text.empty()) return {};
	const int32_t length = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int32_t>(text.size()), nullptr, 0);
	std::wstring wide(static_cast<size_t>(length), L'\0');
	MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int32_t>(text.size()), wide.data(), length);
	return wide;
}

static std::string Narrow(const wchar_t* text) {
	const int32_t length = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
	if (length <= 1) return {};
	std::string narrow(static_cast<size_t>(length - 1), '\0');
	WideCharToMultiByte(CP_UTF8, 0, text, -1, narrow.data(), length, nullptr, nullptr);
	return narrow;
}

class win32_window final : public window {
public:
	~win32_window() override {
		if (m_Window != nullptr) DestroyWindow(m_Window);
	}

	bool Open(const std::string& title, int32_t width, int32_t height, std::string& error) {
		SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
		const HINSTANCE instance = GetModuleHandleW(nullptr);
		WNDCLASSEXW windowClass{};
		windowClass.cbSize = sizeof(windowClass);
		windowClass.style = CS_HREDRAW | CS_VREDRAW;
		windowClass.lpfnWndProc = &win32_window::Procedure;
		windowClass.hInstance = instance;
		windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
		windowClass.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
		windowClass.lpszClassName = L"nvnet_window";
		RegisterClassExW(&windowClass);
		m_Cursors[0] = LoadCursorW(nullptr, IDC_ARROW);
		m_Cursors[1] = LoadCursorW(nullptr, IDC_IBEAM);
		m_Cursors[2] = LoadCursorW(nullptr, IDC_HAND);
		m_Cursor = m_Cursors[0];

		RECT workArea{ 0, 0, 1920, 1080 };
		SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
		// No larger than most of the screen.
		auto fit = [&](RECT& outer) {
			outer.right = outer.left + (std::min)(outer.right - outer.left, (workArea.right - workArea.left) * 9 / 10);
			outer.bottom = outer.top + (std::min)(outer.bottom - outer.top, (workArea.bottom - workArea.top) * 9 / 10);
		};
		const float systemScale = static_cast<float>(GetDpiForSystem()) / 96.0f;
		RECT frame{ 0, 0, static_cast<LONG>(static_cast<float>(width) * systemScale), static_cast<LONG>(static_cast<float>(height) * systemScale) };
		AdjustWindowRectExForDpi(&frame, WS_OVERLAPPEDWINDOW, FALSE, 0, GetDpiForSystem());
		fit(frame);
		m_Window = CreateWindowExW(0, windowClass.lpszClassName, Widen(title).c_str(), WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
			frame.right - frame.left, frame.bottom - frame.top, nullptr, nullptr, instance, this);
		if (m_Window == nullptr) {
			error = nv::string::Format<"cannot create the window (error %^)">(GetLastError());
			return false;
		}
		const UINT dpi = GetDpiForWindow(m_Window);
		m_Scale = static_cast<float>(dpi) / 96.0f;
		if (dpi != GetDpiForSystem()) {
			RECT resized{ 0, 0, static_cast<LONG>(static_cast<float>(width) * m_Scale), static_cast<LONG>(static_cast<float>(height) * m_Scale) };
			AdjustWindowRectExForDpi(&resized, WS_OVERLAPPEDWINDOW, FALSE, 0, dpi);
			fit(resized);
			SetWindowPos(m_Window, nullptr, 0, 0, resized.right - resized.left, resized.bottom - resized.top, SWP_NOMOVE | SWP_NOZORDER);
		}
		RECT client{};
		GetClientRect(m_Window, &client);
		m_Width = client.right;
		m_Height = client.bottom;
		ShowWindow(m_Window, SW_SHOWDEFAULT);
		return true;
	}

	bool Pump(input& events, uint32_t timeoutMs) override {
		MsgWaitForMultipleObjectsEx(0, nullptr, timeoutMs, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
		MSG message{};
		while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
			if (message.message == WM_QUIT) m_IsClosed = true;
			TranslateMessage(&message);
			DispatchMessageW(&message);
		}
		m_Events.IsControl = GetKeyState(VK_CONTROL) < 0;
		m_Events.IsShift = GetKeyState(VK_SHIFT) < 0;
		events = m_Events;
		m_Events.ClearEvents();
		return !m_IsClosed;
	}

	void Present(const canvas& image) override {
		m_Last = &image;
		const HDC context = GetDC(m_Window);
		Blit(context);
		ReleaseDC(m_Window, context);
	}

	int32_t Width() const noexcept override { return m_Width; }
	int32_t Height() const noexcept override { return m_Height; }
	float Scale() const noexcept override { return m_Scale; }

	void SetCursor(cursor_shape shape) override {
		const HCURSOR wanted = m_Cursors[static_cast<size_t>(shape)];
		if (wanted == m_Cursor) return;
		m_Cursor = wanted;
		POINT pointer{};
		GetCursorPos(&pointer);
		if (WindowFromPoint(pointer) == m_Window) ::SetCursor(m_Cursor);
	}

	void SetTitle(const std::string& title) override { SetWindowTextW(m_Window, Widen(title).c_str()); }

	void SetClipboard(const std::string& text) override {
		if (!OpenClipboard(m_Window)) return;
		EmptyClipboard();
		const std::wstring wide = Widen(text);
		const HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, (wide.size() + 1) * sizeof(wchar_t));
		if (memory != nullptr) {
			if (void* bytes = GlobalLock(memory)) {
				std::memcpy(bytes, wide.c_str(), (wide.size() + 1) * sizeof(wchar_t));
				GlobalUnlock(memory);
				if (SetClipboardData(CF_UNICODETEXT, memory) == nullptr) GlobalFree(memory);
			} else {
				GlobalFree(memory);
			}
		}
		CloseClipboard();
	}

	std::string Clipboard() override {
		std::string text;
		if (!OpenClipboard(m_Window)) return text;
		if (const HANDLE data = GetClipboardData(CF_UNICODETEXT)) {
			if (const auto* wide = static_cast<const wchar_t*>(GlobalLock(data))) {
				text = Narrow(wide);
				GlobalUnlock(data);
			}
		}
		CloseClipboard();
		return text;
	}

	std::string PickFolder(const std::string& title, const std::string& start) override {
		const HRESULT initialized = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
		std::string picked;
		IFileOpenDialog* dialog = nullptr;
		if (SUCCEEDED(CoCreateInstance(__uuidof(FileOpenDialog), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog)))) {
			FILEOPENDIALOGOPTIONS options = 0;
			dialog->GetOptions(&options);
			dialog->SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
			dialog->SetTitle(Widen(title).c_str());
			IShellItem* folder = nullptr;
			if (!start.empty() && SUCCEEDED(SHCreateItemFromParsingName(Widen(start).c_str(), nullptr, IID_PPV_ARGS(&folder)))) {
				dialog->SetFolder(folder);
				folder->Release();
			}
			IShellItem* result = nullptr;
			if (SUCCEEDED(dialog->Show(m_Window)) && SUCCEEDED(dialog->GetResult(&result))) {
				PWSTR path = nullptr;
				if (SUCCEEDED(result->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
					picked = Narrow(path);
					CoTaskMemFree(path);
				}
				result->Release();
			}
			dialog->Release();
		}
		if (SUCCEEDED(initialized)) CoUninitialize();
		// The pointer moved while the dialog had it.
		m_Events.MouseX = m_Events.MouseY = -1;
		m_Events.IsMouseDown = false;
		m_Events.HasChanged = true;
		return picked;
	}

private:
	void Blit(HDC context) {
		if (m_Last == nullptr) return;
		BITMAPINFO info{};
		info.bmiHeader.biSize = sizeof(info.bmiHeader);
		info.bmiHeader.biWidth = m_Last->Width();
		info.bmiHeader.biHeight = -m_Last->Height();
		info.bmiHeader.biPlanes = 1;
		info.bmiHeader.biBitCount = 32;
		info.bmiHeader.biCompression = BI_RGB;
		SetDIBitsToDevice(context, 0, 0, static_cast<DWORD>(m_Last->Width()), static_cast<DWORD>(m_Last->Height()), 0, 0, 0,
			static_cast<UINT>(m_Last->Height()), m_Last->Pixels(), &info, DIB_RGB_COLORS);
	}

	void PushKey(WPARAM virtualKey) {
		const bool isControl = GetKeyState(VK_CONTROL) < 0;
		switch (virtualKey) {
		case VK_TAB: m_Events.Keys.push_back(key::TAB); break;
		case VK_RETURN: m_Events.Keys.push_back(key::ENTER); break;
		case VK_ESCAPE: m_Events.Keys.push_back(key::ESCAPE); break;
		case VK_BACK: m_Events.Keys.push_back(key::BACKSPACE); break;
		case VK_DELETE: m_Events.Keys.push_back(key::DELETE_KEY); break;
		case VK_LEFT: m_Events.Keys.push_back(key::LEFT); break;
		case VK_RIGHT: m_Events.Keys.push_back(key::RIGHT); break;
		case VK_UP: m_Events.Keys.push_back(key::UP); break;
		case VK_DOWN: m_Events.Keys.push_back(key::DOWN); break;
		case VK_HOME: m_Events.Keys.push_back(key::HOME); break;
		case VK_END: m_Events.Keys.push_back(key::END); break;
		case VK_PRIOR: m_Events.Keys.push_back(key::PAGE_UP); break;
		case VK_NEXT: m_Events.Keys.push_back(key::PAGE_DOWN); break;
		case 'A': if (isControl) m_Events.Keys.push_back(key::A); break;
		case 'C': if (isControl) m_Events.Keys.push_back(key::C); break;
		case 'V': if (isControl) m_Events.Keys.push_back(key::V); break;
		case 'X': if (isControl) m_Events.Keys.push_back(key::X); break;
		default: return;
		}
		m_Events.HasChanged = true;
	}

	LRESULT Handle(UINT message, WPARAM wParam, LPARAM lParam) {
		switch (message) {
		case WM_CLOSE:
			m_IsClosed = true;
			return 0;
		case WM_ERASEBKGND:
			return 1;
		case WM_PAINT: {
			PAINTSTRUCT paint{};
			const HDC context = BeginPaint(m_Window, &paint);
			Blit(context);
			EndPaint(m_Window, &paint);
			m_Events.HasChanged = true;
			return 0;
		}
		case WM_SIZE:
			m_Width = LOWORD(lParam);
			m_Height = HIWORD(lParam);
			m_Events.HasChanged = true;
			if (m_IsSizing && OnResize) OnResize();
			return 0;
		case WM_ENTERSIZEMOVE:
			m_IsSizing = true;
			return 0;
		case WM_EXITSIZEMOVE:
			m_IsSizing = false;
			return 0;
		case WM_DPICHANGED: {
			m_Scale = static_cast<float>(HIWORD(wParam)) / 96.0f;
			const RECT* suggested = reinterpret_cast<const RECT*>(lParam);
			SetWindowPos(m_Window, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
				suggested->bottom - suggested->top, SWP_NOZORDER | SWP_NOACTIVATE);
			m_Events.HasChanged = true;
			return 0;
		}
		case WM_SETCURSOR:
			if (LOWORD(lParam) == HTCLIENT) {
				::SetCursor(m_Cursor);
				return TRUE;
			}
			break;
		case WM_MOUSEMOVE:
			m_Events.MouseX = static_cast<float>(GET_X_LPARAM(lParam));
			m_Events.MouseY = static_cast<float>(GET_Y_LPARAM(lParam));
			m_Events.HasChanged = true;
			if (!m_IsTracking) {
				TRACKMOUSEEVENT track{ sizeof(track), TME_LEAVE, m_Window, 0 };
				m_IsTracking = TrackMouseEvent(&track) != FALSE;
			}
			return 0;
		case WM_MOUSELEAVE:
			m_IsTracking = false;
			if (!m_Events.IsMouseDown) m_Events.MouseX = m_Events.MouseY = -1;
			m_Events.HasChanged = true;
			return 0;
		case WM_LBUTTONDOWN:
		case WM_LBUTTONDBLCLK:
			SetCapture(m_Window);
			m_Events.MouseX = static_cast<float>(GET_X_LPARAM(lParam));
			m_Events.MouseY = static_cast<float>(GET_Y_LPARAM(lParam));
			m_Events.IsMouseDown = true;
			m_Events.IsMousePressed = true;
			m_Events.HasChanged = true;
			return 0;
		case WM_LBUTTONUP:
			ReleaseCapture();
			m_Events.IsMouseDown = false;
			m_Events.IsMouseReleased = true;
			m_Events.HasChanged = true;
			return 0;
		case WM_MOUSEWHEEL:
			m_Events.Wheel += static_cast<float>(GET_WHEEL_DELTA_WPARAM(wParam)) / WHEEL_DELTA;
			m_Events.HasChanged = true;
			return 0;
		case WM_KEYDOWN:
		case WM_SYSKEYDOWN:
			PushKey(wParam);
			break;
		case WM_CHAR: {
			const wchar_t unit = static_cast<wchar_t>(wParam);
			if (unit >= 0xD800 && unit < 0xDC00) {
				m_HighSurrogate = unit;
				return 0;
			}
			uint32_t codepoint = unit;
			if (unit >= 0xDC00 && unit < 0xE000) {
				codepoint = 0x10000 + ((static_cast<uint32_t>(m_HighSurrogate) - 0xD800) << 10) + (unit - 0xDC00);
				m_HighSurrogate = 0;
			}
			if (codepoint >= 32 && codepoint != 127) {
				AppendUtf8(m_Events.Text, codepoint);
				m_Events.HasChanged = true;
			}
			return 0;
		}
		default:
			break;
		}
		return DefWindowProcW(m_Window, message, wParam, lParam);
	}

	static LRESULT CALLBACK Procedure(HWND handle, UINT message, WPARAM wParam, LPARAM lParam) {
		if (message == WM_NCCREATE) {
			auto* created = static_cast<win32_window*>(reinterpret_cast<CREATESTRUCTW*>(lParam)->lpCreateParams);
			created->m_Window = handle;
			SetWindowLongPtrW(handle, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(created));
		}
		auto* owner = reinterpret_cast<win32_window*>(GetWindowLongPtrW(handle, GWLP_USERDATA));
		if (owner == nullptr) return DefWindowProcW(handle, message, wParam, lParam);
		return owner->Handle(message, wParam, lParam);
	}

	HWND m_Window = nullptr;
	HCURSOR m_Cursors[3]{};
	HCURSOR m_Cursor = nullptr;
	const canvas* m_Last = nullptr;
	input m_Events;
	int32_t m_Width = 0;
	int32_t m_Height = 0;
	float m_Scale = 1;
	wchar_t m_HighSurrogate = 0;
	bool m_IsClosed = false;
	bool m_IsSizing = false;
	bool m_IsTracking = false;
};

std::unique_ptr<window> window::Create(const std::string& title, int32_t width, int32_t height, std::string& error) {
	auto created = std::make_unique<win32_window>();
	if (!created->Open(title, width, height, error)) return nullptr;
	return created;
}

} // namespace gui

#endif
