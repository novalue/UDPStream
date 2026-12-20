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
nvnet_test(app_test LIBRARIES nvnet_app)
nvnet_test(e2e_test TIMEOUT 600 LABELS slow)
# Measures throughput: alone, so other tests do not take its CPU.
set_tests_properties(e2e_test PROPERTIES RUN_SERIAL TRUE)

# The console with several local clients: it exits with 1 when one never joined or got no echo. Its server identity is
# kept in the build tree, not the user's configuration.
set(NVNET_CLI_TEST_HOME ${CMAKE_CURRENT_BINARY_DIR}/cli_home)
file(MAKE_DIRECTORY ${NVNET_CLI_TEST_HOME})
add_test(NAME cli_local_clients_udp COMMAND nvnet_cli local --clients 3 --duration 3 --quiet)
add_test(NAME cli_local_clients_tcp COMMAND nvnet_cli local --tcp --clients 3 --duration 3 --quiet)
add_test(NAME cli_clients_range COMMAND nvnet_cli local --clients 65)
add_test(NAME cli_clients_not_local COMMAND nvnet_cli client 127.0.0.1 --clients 2)
# Lists of traffic: the clients take their values in turn, each list on its own.
add_test(NAME cli_local_traffic_lists COMMAND nvnet_cli local --clients 3 --rate 200,0 --type raw,command --duration 3 --quiet)
add_test(NAME cli_traffic_lists_not_local COMMAND nvnet_cli client 127.0.0.1 --rate 10,20)
add_test(NAME cli_traffic_list_range COMMAND nvnet_cli local --clients 2 --size 100,5)
# Lists of impairment: each client its own network, through its own port of the proxy.
add_test(NAME cli_local_impairment_lists COMMAND nvnet_cli local --clients 2 --loss 0,5 --up-delay 0,20 --duration 3 --quiet)
set_tests_properties(cli_local_clients_udp cli_local_clients_tcp cli_clients_range cli_clients_not_local cli_local_traffic_lists
	cli_traffic_lists_not_local cli_traffic_list_range cli_local_impairment_lists PROPERTIES
	TIMEOUT 60 LABELS "network;cli" ENVIRONMENT "APPDATA=${NVNET_CLI_TEST_HOME};XDG_CONFIG_HOME=${NVNET_CLI_TEST_HOME}")
set_tests_properties(cli_local_clients_udp cli_local_clients_tcp cli_local_traffic_lists cli_local_impairment_lists PROPERTIES
	FAIL_REGULAR_EXPRESSION "never joined|got no echo")
set_tests_properties(cli_local_impairment_lists PROPERTIES
	PASS_REGULAR_EXPRESSION "proxy on [^\n]* and 1 more ports?, one per client[^$]*local-1 network, both ways: none\nlocal-2 network, up: loss 5.0%[^\n]*delay 20 ms[^\n]*; down: loss 5.0%")
set_tests_properties(cli_clients_range PROPERTIES PASS_REGULAR_EXPRESSION "out of range, 1 to 64")
set_tests_properties(cli_clients_not_local PROPERTIES PASS_REGULAR_EXPRESSION "--clients is for local")
set_tests_properties(cli_local_traffic_lists PROPERTIES
	PASS_REGULAR_EXPRESSION "local-1 sends RAW messages of 200 bytes, 200 per second\nlocal-2 sends no traffic\nlocal-3 sends RAW messages of 200 bytes, 200 per second")
set_tests_properties(cli_traffic_lists_not_local PROPERTIES PASS_REGULAR_EXPRESSION "lists of values are for local")
set_tests_properties(cli_traffic_list_range PROPERTIES PASS_REGULAR_EXPRESSION "traffic out of range")
