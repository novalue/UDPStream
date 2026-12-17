#include <Windows.h>

class CustomWindow {
public:
	CustomWindow(HINSTANCE hInst, LPSTR cmdLine);
	~CustomWindow();

	static LRESULT CALLBACK WinProc(HWND hWnd, UINT hMsg, WPARAM wParam, LPARAM lParam);

	bool IsRunning();
	void Shutdown();
private:
	bool m_IsRunning;

	HWND m_WindowHandle;
	char const* m_WindowClass;
	char const* m_WindowTitle;
};
