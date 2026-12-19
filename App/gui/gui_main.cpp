#include <cstdio>
#include <string>
#include "gui_app.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

static void ShowError(const std::string& text) {
#ifdef _WIN32
	MessageBoxA(nullptr, text.c_str(), "nvnet", MB_OK | MB_ICONERROR);
#else
	std::fprintf(stderr, "nvnet: %s\n", text.c_str());
#endif
}

int main(int argc, char** argv) {
	gui::application application;
	std::string error;
	if (!application.ParseArguments(argc, argv, error)) {
		ShowError(error + "\n\nnvnet [local|server|client|proxy] [options]");
		return 2;
	}
	std::unique_ptr<gui::window> window = gui::window::Create("nvnet", 1360, 860, error);
	if (window == nullptr) {
		ShowError("The window could not open: " + error);
		return 1;
	}
	const int code = application.Run(*window, error);
	if (!error.empty()) ShowError(error);
	return code;
}
