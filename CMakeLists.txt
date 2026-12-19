cmake_minimum_required(VERSION 3.23)
project(nvnet LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(NVNET_BUILD_TESTS "Build the test programs and register them with CTest" ON)
set(NVNET_SANITIZER "" CACHE STRING "GCC and Clang: the -fsanitize= value for every target, e.g. thread or address,undefined")

if(NVNET_SANITIZER)
	if(MSVC)
		message(FATAL_ERROR "NVNET_SANITIZER is for GCC and Clang")
	endif()
	add_compile_options(-fsanitize=${NVNET_SANITIZER} -fno-omit-frame-pointer)
	add_link_options(-fsanitize=${NVNET_SANITIZER})
endif()

if(MSVC)
	# RelWithDebInfo inlines as Release does: /Ob1 would make it a slower build than the one measured.
	string(REPLACE "/Ob1" "/Ob2" CMAKE_C_FLAGS_RELWITHDEBINFO "${CMAKE_C_FLAGS_RELWITHDEBINFO}")
	string(REPLACE "/Ob1" "/Ob2" CMAKE_CXX_FLAGS_RELWITHDEBINFO "${CMAKE_CXX_FLAGS_RELWITHDEBINFO}")
endif()

# The warnings our own code builds clean with; third-party code does not get them.
add_library(nvnet_warnings INTERFACE)
if(MSVC)
	target_compile_options(nvnet_warnings INTERFACE /W4 /permissive-)
else()
	target_compile_options(nvnet_warnings INTERFACE -Wall -Wextra -Wno-missing-field-initializers)
endif()

set(NVNET_SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/nvnet)

add_library(monocypher STATIC
	${NVNET_SOURCE_DIR}/ThirdParty/monocypher/monocypher.c
	${NVNET_SOURCE_DIR}/ThirdParty/monocypher/monocypher.h)

# The network library: sockets, sessions, congestion control, server and client.
add_library(nvnet STATIC
	${NVNET_SOURCE_DIR}/network_client.cpp
	${NVNET_SOURCE_DIR}/network_client.h
	${NVNET_SOURCE_DIR}/network_clock.cpp
	${NVNET_SOURCE_DIR}/network_clock.h
	${NVNET_SOURCE_DIR}/network_congestion.cpp
	${NVNET_SOURCE_DIR}/network_congestion.h
	${NVNET_SOURCE_DIR}/network_crypto.cpp
	${NVNET_SOURCE_DIR}/network_crypto.h
	${NVNET_SOURCE_DIR}/network_endpoint.h
	${NVNET_SOURCE_DIR}/network_message.h
	${NVNET_SOURCE_DIR}/network_protocol.h
	${NVNET_SOURCE_DIR}/network_server.cpp
	${NVNET_SOURCE_DIR}/network_server.h
	${NVNET_SOURCE_DIR}/network_session.cpp
	${NVNET_SOURCE_DIR}/network_session.h
	${NVNET_SOURCE_DIR}/network_socket.cpp
	${NVNET_SOURCE_DIR}/network_socket.h
	${NVNET_SOURCE_DIR}/network_worker.cpp
	${NVNET_SOURCE_DIR}/network_worker.h)
target_include_directories(nvnet PUBLIC ${NVNET_SOURCE_DIR})
target_link_libraries(nvnet PUBLIC monocypher PRIVATE nvnet_warnings)
if(WIN32)
	target_link_libraries(nvnet PUBLIC ws2_32 mswsock bcrypt)
else()
	find_package(Threads REQUIRED)
	target_link_libraries(nvnet PUBLIC Threads::Threads)
endif()

# The nv:: tools are header-only.
add_library(nvnet_tools INTERFACE)
target_include_directories(nvnet_tools INTERFACE ${NVNET_SOURCE_DIR})
target_sources(nvnet_tools INTERFACE FILE_SET HEADERS BASE_DIRS ${NVNET_SOURCE_DIR} FILES
	${NVNET_SOURCE_DIR}/Tools/Core/enum.h
	${NVNET_SOURCE_DIR}/Tools/Core/fsm.h
	${NVNET_SOURCE_DIR}/Tools/Core/fsm_graph.h
	${NVNET_SOURCE_DIR}/Tools/type_list.h
	${NVNET_SOURCE_DIR}/Tools/type_log.h
	${NVNET_SOURCE_DIR}/Tools/type_map.h
	${NVNET_SOURCE_DIR}/Tools/type_mutex.h
	${NVNET_SOURCE_DIR}/Tools/type_set.h
	${NVNET_SOURCE_DIR}/Tools/type_string.h)

if(WIN32)
	# The application's front of the server and client, and the Win32 application on it.
	add_library(nvnet_facade STATIC
		${NVNET_SOURCE_DIR}/NetWork.cpp
		${NVNET_SOURCE_DIR}/NetWork.h)
	target_link_libraries(nvnet_facade PUBLIC nvnet nvnet_tools PRIVATE nvnet_warnings)

	add_executable(nvnet_win32 WIN32
		${NVNET_SOURCE_DIR}/Main.cpp
		${NVNET_SOURCE_DIR}/Main.h)
	target_compile_definitions(nvnet_win32 PRIVATE _MBCS)
	target_link_libraries(nvnet_win32 PRIVATE nvnet_facade)
endif()

if(NVNET_BUILD_TESTS)
	enable_testing()
	add_subdirectory(Tests)
endif()
