#include <Windows.h>
#include <stdlib.h>

#include "NetWork.h"

#include <iostream>

using namespace std;

struct tRectangle {
	int x, y, w, h;

	tRectangle(){ x = y = w = h = 0; };
	tRectangle(int x, int y, int w, int h) {
		this->x = x;
		this->y = y;
		this->w = w;
		this->h = h;
	}
};

class tWinHdl {
public:
	HWND hDesktopWnd;
	HWND hWnd;

	MSG hMSG;

	HDC hDesktopDC;
	static HDC hMemoryDC;
	static HDC hMemoryDC2;

	BYTE* ScreenData;

	static bool stateRunning;

	char* wndClass;
	char* wndTitle;

	tRectangle hRect;
	
	// Interfaces
	static gNetWork GNW;
	static tNetWork NetWork;

	void loadSettings();

	tWinHdl();
	tWinHdl(HINSTANCE hInst, LPSTR cmdLine);
	~tWinHdl();

	static LRESULT CALLBACK WinProc(HWND hWnd, UINT hMsg, WPARAM wParam, LPARAM lParam);
	static void RedrawScreen(PAINTSTRUCT& pStruct, HWND winHDL);

	static HBITMAP bgImage;
	static HBITMAP bgImage2;

	static bool isRunning();
	static void setRunning(bool isOnRun);
	void readMSG();

	HWND getWHDL();
	void CaptureInit(int width, int height);
	void CaptureScreen(int x, int y, int width, int height);
	void CaptureRelease();
};

gNetWork tWinHdl::GNW;
tNetWork tWinHdl::NetWork;

HDC tWinHdl::hMemoryDC;
HDC tWinHdl::hMemoryDC2;
HBITMAP tWinHdl::bgImage;
HBITMAP tWinHdl::bgImage2;

bool tWinHdl::stateRunning = false;