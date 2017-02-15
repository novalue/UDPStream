#include <Windows.h>
#include <stdlib.h>

#include "NetWork.h"

#include <iostream>

using namespace std;


class tWinHdl {
public:
	HWND hWnd;

	bool stateRunning;

	char* wndClass;
	char* wndTitle;

	// Interfaces
	tWinHdl(HINSTANCE hInst, LPSTR cmdLine);
	~tWinHdl();

	static LRESULT CALLBACK WinProc(HWND hWnd, UINT hMsg, WPARAM wParam, LPARAM lParam);

	bool isRunning();
	void setRunning(bool isOnRun);
	void readMSG();
};
