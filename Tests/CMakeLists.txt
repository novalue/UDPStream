# Each test is a program that prints what it checks and returns non-zero on a failure.
# The network tests run on loopback; "slow" ones also measure throughput: ctest -LE slow skips them.
function(nvnet_test name)
	cmake_parse_arguments(ARG "" "TIMEOUT" "LIBRARIES;LABELS" ${ARGN})
	if(NOT ARG_TIMEOUT)
		set(ARG_TIMEOUT 300)
	endif()
	add_executable(${name} ${name}.cpp)
	target_link_libraries(${name} PRIVATE nvnet nvnet_warnings ${ARG_LIBRARIES})
	add_test(NAME ${name} COMMAND ${name})
	set_tests_properties(${name} PROPERTIES TIMEOUT ${ARG_TIMEOUT} LABELS "network;${ARG_LABELS}")
endfunction()

nvnet_test(message_test)
nvnet_test(session_test)
nvnet_test(socket_test)
nvnet_test(worker_test)
nvnet_test(server_test)
nvnet_test(client_test)
nvnet_test(resolve_test)
nvnet_test(e2e_test TIMEOUT 600 LABELS slow)
# Measures throughput: alone, so other tests do not take its CPU.
set_tests_properties(e2e_test PROPERTIES RUN_SERIAL TRUE)
