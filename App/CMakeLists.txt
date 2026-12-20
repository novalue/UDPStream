# The application: a server, a client and an impairment proxy with their statistics (nvnet_app), and its console front
# (nvnet_cli).

add_library(nvnet_app STATIC
	app_host.cpp
	app_host.h
	app_join.cpp
	app_join.h
	app_local.cpp
	app_local.h
	app_proxy.cpp
	app_proxy.h
	app_stats.cpp
	app_stats.h
	app_store.cpp
	app_store.h
	app_timer.h
	app_traffic.cpp
	app_traffic.h
	app_transfer.cpp
	app_transfer.h)
target_include_directories(nvnet_app PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(nvnet_app PUBLIC nvnet PRIVATE nvnet_warnings)
if(WIN32)
	target_link_libraries(nvnet_app PUBLIC winmm)
endif()

add_executable(nvnet_cli cli_main.cpp)
target_link_libraries(nvnet_cli PRIVATE nvnet_app nvnet_warnings)

# The window front (nvnet): its own drawing, fonts and widgets, over Win32 or X11 and nothing else.
set(NVNET_GUI_SOURCES
	gui/gui_app.cpp
	gui/gui_app.h
	gui/gui_canvas.cpp
	gui/gui_canvas.h
	gui/gui_charts.cpp
	gui/gui_charts.h
	gui/gui_font.cpp
	gui/gui_font.h
	gui/gui_frame.cpp
	gui/gui_main.cpp
	gui/gui_panels.cpp
	gui/gui_stats.cpp
	gui/gui_ui.cpp
	gui/gui_ui.h
	gui/gui_window.h)
if(WIN32)
	add_executable(nvnet_gui WIN32 ${NVNET_GUI_SOURCES} gui/gui_window_win32.cpp)
	target_link_libraries(nvnet_gui PRIVATE user32 gdi32 ole32 shell32)
	if(MSVC)
		target_compile_options(nvnet_gui PRIVATE /utf-8)
		target_link_options(nvnet_gui PRIVATE /ENTRY:mainCRTStartup)
	endif()
else()
	find_package(X11)
	if(X11_FOUND)
		add_executable(nvnet_gui ${NVNET_GUI_SOURCES} gui/gui_window_x11.cpp)
		target_link_libraries(nvnet_gui PRIVATE X11::X11)
	else()
		message(STATUS "X11 not found: the window front (nvnet) is not built")
	endif()
endif()
if(TARGET nvnet_gui)
	set_target_properties(nvnet_gui PROPERTIES OUTPUT_NAME nvnet)
	target_include_directories(nvnet_gui PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/gui)
	target_link_libraries(nvnet_gui PRIVATE nvnet_app nvnet_warnings)
endif()
