#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS

#include "Main.h"

tNetWork NetWork;
int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrevInst, LPSTR cmdLine, int flag) {
	tWinHdl WinHdl(hInst, cmdLine);

	sockInfo sInfo(WinHdl.hWnd, WM_SERVER_TCPv4, WM_SERVER_UDPv4, WM_SERVER_TCPv6, WM_SERVER_UDPv6);
	NetWork.SetUp(&sInfo, TCPUDP, IPv4v6);
	NetWork.Create(1930);

	NetWork.Connect("localhost", 1930);
	NetWork.Connect("2a02:2788:84:7f8:1158:611e:3ebb:a98d", 1930);

	while(WinHdl.isRunning()) {
		WinHdl.readMSG();

		Sleep(10);
	}

	return 0;
}

tWinHdl::tWinHdl(HINSTANCE hInst, LPSTR cmdLine) {
	setRunning(true);

	wndClass = "WndViewPort";
	wndTitle = "UdpStream Server";

	WNDCLASSEX wc;
	ZeroMemory(&wc, sizeof(WNDCLASSEX));

	wc.cbClsExtra = NULL;
	wc.cbSize = sizeof(WNDCLASSEX);
	wc.hbrBackground = (HBRUSH) COLOR_INACTIVEBORDER;
	wc.hCursor = LoadCursor(NULL, IDC_ARROW);
	wc.hIcon = LoadIcon(NULL, IDI_WINLOGO);
	wc.hIconSm = NULL;
	wc.hInstance = hInst;
	wc.lpfnWndProc = (WNDPROC) WinProc;
	wc.lpszClassName = wndClass;
	wc.lpszMenuName = NULL;
	wc.style = CS_HREDRAW | CS_VREDRAW;

	if(!RegisterClassEx(&wc)) {
		MessageBox(NULL, "Window Class couldn't be registered !", "ERROR", MB_OK);
		return;
	}

	if((hWnd = CreateWindow(wndClass, wndTitle, WS_POPUP, 200, 50, 640, 320, NULL, NULL, hInst, NULL)) == NULL) {
		MessageBox(NULL, "Window Handle couldn't be created !", "ERROR", MB_OK);
		return;
	}

	ShowWindow(hWnd, 1);
}

tWinHdl::~tWinHdl() {}

LRESULT CALLBACK tWinHdl::WinProc(HWND hWnd, UINT hMsg, WPARAM wParam, LPARAM lParam) {
	switch(hMsg) {
		case WM_SERVER_TCPv4:
			break;
		case WM_SERVER_UDPv4:
			break;
		case WM_SERVER_TCPv6:
			break;
		case WM_SERVER_UDPv6:
			break;
		case WM_DESTROY:
			PostQuitMessage(0);
			break;
		case WM_CLOSE:
			break;
	}

	return DefWindowProc(hWnd, hMsg, wParam, lParam);
}

bool tWinHdl::isRunning() {
	return stateRunning;
}

void tWinHdl::setRunning(bool isOnRun) {
	stateRunning = isOnRun;
}

void tWinHdl::readMSG() {
	MSG hMSG;
	ZeroMemory(&hMSG, sizeof(MSG));

	PeekMessage(&hMSG, NULL, 0, 0, PM_REMOVE);
	if(hMSG.message == WM_QUIT)
		setRunning(false);
	else {
		TranslateMessage(&hMSG);
		DispatchMessage(&hMSG);
	}

	Sleep(10);
}