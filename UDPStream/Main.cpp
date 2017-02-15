#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS

#include "Main.h"


int nScreenWidth = GetSystemMetrics(SM_CXSCREEN);
int nScreenHeight = GetSystemMetrics(SM_CYSCREEN);

int srcX = 1920 / 3 * 2, srcY = 1080 / 3 * 2;

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrevInst, LPSTR cmdLine, int flag) {
	tWinHdl WinHdl(hInst, cmdLine);
	RECT r;
	GetClientRect(GetDesktopWindow(), &r);

	WinHdl.CaptureInit(srcX, srcY);

	while(WinHdl.isRunning()) {
		WinHdl.readMSG();

		WinHdl.CaptureScreen(0, 0, nScreenWidth, nScreenHeight);

		InvalidateRect(WinHdl.getWHDL(), &r, FALSE);
		Sleep(10);
	}
	
	WinHdl.CaptureRelease();
	
	return 0;
}
tWinHdl::tWinHdl() {
	hDesktopWnd = GetDesktopWindow();

	setRunning(true);
	loadSettings();
}

tWinHdl::tWinHdl(HINSTANCE hInst, LPSTR cmdLine): tWinHdl() {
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

	if((hWnd = CreateWindow(wndClass, wndTitle, WS_POPUP, hRect.x, hRect.y, hRect.w, hRect.h, NULL, NULL, hInst, NULL)) == NULL) {
		MessageBox(NULL, "Window Handle couldn't be created !", "ERROR", MB_OK);
		return;
	}

	ShowWindow(hWnd, 1);
}

tWinHdl::~tWinHdl() {}

BYTE keys[256];

LRESULT CALLBACK tWinHdl::WinProc(HWND hWnd, UINT hMsg, WPARAM wParam, LPARAM lParam) {
	PAINTSTRUCT pStruct;

	switch(hMsg) {
	case WM_CREATE: {
		//sockInfo sInfo = *new sockInfo(hWnd, hWnd, hWnd, hWnd, WM_SERVER_TCPv4, WM_SERVER_UDPv4, WM_SERVER_TCPv6, WM_SERVER_UDPv6);
		//NetWork.SetUp(sInfo, TCPUDP, IPv4v6);
		//NetWork.Create(1930);

		//MessageBox(NULL, "WAIT", NULL, MB_OK);
		
		//NetWork.Connect("localhost", 1030);
		//NetWork.Connect("2a02:2788:84:7f8:1158:611e:3ebb:a98d", 1030);
	}break;
	case WM_SERVER_TCPv4:
		break;
	case WM_SERVER_UDPv4:
		break;
	case WM_SERVER_TCPv6:
		break;
	case WM_SERVER_UDPv6:
		break;

	case WM_KEYDOWN:
		keys[wParam] = true;

		if(keys['Q'])
			setRunning(false);
		break;
	case WM_KEYUP:
		keys[wParam] = true;
		break;
	case WM_PAINT: case WM_ACTIVATE: case WM_SIZING: case WM_CLEAR: case WM_SIZE:
		RedrawScreen(pStruct, hWnd);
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

void tWinHdl::loadSettings() {
	int nScreen = GetSystemMetrics(SM_CMONITORS);
	/*char bugg[32];
	sprintf_s(bugg, 32, "%d", nScreen);
	MessageBox(NULL, bugg, NULL, MB_OK);*/

	int ScreenX = GetSystemMetrics(SM_CXSCREEN);
	int ScreenY = GetSystemMetrics(SM_CYSCREEN);
	hRect = tRectangle(1920, 0, ScreenX, ScreenY);

}

HWND tWinHdl::getWHDL() {
	return hWnd;
}

void tWinHdl::CaptureInit(int width, int height) {
	hDesktopDC = GetDC(hDesktopWnd);
	hMemoryDC = CreateCompatibleDC(hDesktopDC);
	hMemoryDC2 = CreateCompatibleDC(hDesktopDC);
	bgImage = CreateCompatibleBitmap(hDesktopDC, width, height);
	bgImage2 = CreateCompatibleBitmap(hDesktopDC, 1920, 1080);

	ScreenData = (BYTE*) malloc(width * height * 3);
}

void tWinHdl::CaptureRelease() {
	DeleteDC(hMemoryDC);
	ReleaseDC(hDesktopWnd, hDesktopDC);

	free(ScreenData);
}

void tWinHdl::CaptureScreen(int x, int y, int width, int height) {
	SelectObject(hMemoryDC, bgImage);

	SetStretchBltMode(hMemoryDC, HALFTONE);
	StretchBlt(hMemoryDC, 0, 0, srcX, srcY, hDesktopDC, 0, 0, width, height, SRCCOPY);

	BITMAPINFOHEADER bmi = {0};
	bmi.biSize = sizeof(BITMAPINFOHEADER);
	bmi.biPlanes = 1;
	bmi.biBitCount = 24;
	bmi.biWidth = srcX;
	bmi.biHeight = -srcY;
	bmi.biCompression = BI_RGB;
	bmi.biSizeImage = 0;

	GetDIBits(hMemoryDC, bgImage, 0, srcY, ScreenData, (BITMAPINFO*) &bmi, DIB_RGB_COLORS);


	SelectObject(hMemoryDC2, bgImage2);
	StretchDIBits(hMemoryDC2, 0, 0, width, height, 0, 0, srcX, srcY, ScreenData, (BITMAPINFO*) &bmi, DIB_RGB_COLORS, SRCCOPY);

}

void tWinHdl::RedrawScreen(PAINTSTRUCT& pStruct, HWND winHDL) {
	RECT r;
	GetClientRect(winHDL, &r);

	HDC hAppDC = BeginPaint(winHDL, &pStruct);

	StretchBlt(hAppDC, r.left, r.top, r.right - r.left, r.bottom - r.top, hMemoryDC2, 0, 0, 1920, 1080, SRCCOPY);
	//MaskBlt(hAppDC, 10, 10, bm.bmWidth, bm.bmHeight, memDC, 0, 0, maskBmp, 0, 0, MAKEROP4(SRCPAINT, SRCCOPY));
	
	EndPaint(winHDL, &pStruct);
}