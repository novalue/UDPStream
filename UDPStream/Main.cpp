#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS

#define WM_IDC_SERVER_LISTENING WM_USER + 1
#define WM_IDC_SERVER_CONNECTED WM_USER + 2
#define WM_IDC_SERVER_DISCONNECTED WM_USER + 3
#define WM_IDC_SERVER_SEND WM_USER + 4
#define WM_IDC_SERVER_RECEIVE WM_USER + 5

#define WM_IDC_CLIENT_CONNECTED WM_USER + 11
#define WM_IDC_CLIENT_DISCONNECTED WM_USER + 12
#define WM_IDC_CLIENT_SEND WM_USER + 13
#define WM_IDC_CLIENT_RECEIVE WM_USER + 14

#include "Main.h"
#include "NetWork.h"
#include "ClockDrift.h"

//static network Network = {};

_Use_decl_annotations_
int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
	CustomWindow window(hInstance, lpCmdLine);

	nv::file_log_sink logFile("UDPStream.log");
	Network network;
	network.SetLogSink(&logFile);
	/*
	ClockDrift clockDrift;
	
	clockDrift.Monitor();
	//Network.Create(UDP, IPv4, 7777);
	Network.Create(UDP, IPv6, 19030);

	//Network.Connect(UDP, IPv4, "109.88.24.105", 7777);
	Network.Connect(UDP, IPv6, "::1", 19030);
	// ::1
	// 2a01:cc00:c641:1400:36b7:4284:afa7:e166
	clockDrift.Compute();
	OutputDebugString(SFormat("Clock Drift: %f ppm\n", clockDrift.GetDriftPartsPerMillion()).Source);
	*/
	do {
		MSG hMSG = {};

		GetMessage(&hMSG, NULL, 0, 0);
		if (hMSG.message == WM_QUIT)
			window.Shutdown();
		else {
			TranslateMessage(&hMSG);
			DispatchMessage(&hMSG);
		}

	} while (window.IsRunning());

	return 0;
}

CustomWindow::CustomWindow(HINSTANCE hInst, LPSTR cmdLine) : m_WindowHandle(nullptr), m_IsRunning(true), m_WindowClass("WndViewPort"), m_WindowTitle("UdpStream Server") {
	WNDCLASSEX wc = {};

	wc.cbClsExtra = NULL;
	wc.cbSize = sizeof(WNDCLASSEX);
	wc.hbrBackground = (HBRUSH)COLOR_INACTIVEBORDER;
	wc.hCursor = LoadCursor(NULL, IDC_ARROW);
	wc.hIcon = LoadIcon(NULL, IDI_WINLOGO);
	wc.hIconSm = NULL;
	wc.hInstance = hInst;
	wc.lpfnWndProc = (WNDPROC)WinProc;
	wc.lpszClassName = m_WindowClass;
	wc.lpszMenuName = NULL;
	wc.style = CS_HREDRAW | CS_VREDRAW;

	if (!RegisterClassEx(&wc)) {
		MessageBox(NULL, "Window Class couldn't be registered !", "ERROR", MB_OK);
		return;
	}

	m_WindowHandle = CreateWindow(m_WindowClass, m_WindowTitle, WS_OVERLAPPEDWINDOW, 200, 50, 640, 320, NULL, NULL, hInst, NULL);
	if (m_WindowHandle == NULL) {
		MessageBox(NULL, "Window Handle couldn't be created !", "ERROR", MB_OK);
		return;
	}

	ShowWindow(m_WindowHandle, 1);
}

CustomWindow::~CustomWindow() {}

LRESULT CALLBACK CustomWindow::WinProc(HWND hWnd, UINT hMsg, WPARAM wParam, LPARAM lParam) {
	switch (hMsg) {
		case WM_DESTROY: PostQuitMessage(0); break;
	}

	return DefWindowProc(hWnd, hMsg, wParam, lParam);
}

bool CustomWindow::IsRunning() {
	return m_IsRunning; 
}

void CustomWindow::Shutdown() {
	m_IsRunning = false;
}