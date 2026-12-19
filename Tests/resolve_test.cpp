// Names and addresses resolved to endpoints, for each family asked.
#include "network_socket.h"

#include <cstdio>

using namespace net;

static int g_Failures = 0;
#define CHECK(expression) do { if (!(expression)) { ++g_Failures; std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #expression); } } while (0)

static void TestResolve() {
	int error = -1;
	endpoint found = Resolve("127.0.0.1", 4000, ip_family::IPV4, error);
	CHECK(error == 0 && found.ToString() == "127.0.0.1:4000");
	found = Resolve("127.0.0.1", 4000, ip_family::NONE, error);
	CHECK(found.Family == ip_family::IPV4 && found.Port == 4000);
	found = Resolve("127.0.0.1", 4000, ip_family::IPV6, error);
	CHECK(!found.IsValid() && found.Port == 0);

	found = Resolve("::1", 4001, ip_family::NONE, error);
	CHECK(error == 0 && found.Family == ip_family::IPV6 && found.Port == 4001 && found.Address[15] == 1);
	found = Resolve("::1", 4001, ip_family::IPV6, error);
	CHECK(found.Family == ip_family::IPV6);
	found = Resolve("::1", 4001, ip_family::IPV4, error);
	CHECK(!found.IsValid());

	found = Resolve("localhost", 4002, ip_family::IPV4, error);
	CHECK(error == 0 && found.ToString() == "127.0.0.1:4002");
	found = Resolve("localhost", 4002, ip_family::NONE, error);
	CHECK(found.IsValid() && found.Port == 4002);

	found = Resolve("no-such-host.invalid", 4003, ip_family::NONE, error);
	CHECK(!found.IsValid() && error != 0);
	found = Resolve("", 4003, ip_family::NONE, error);
	CHECK(!found.IsValid() && error != 0);
}

int main() {
	TestResolve();
	if (g_Failures == 0) std::printf("ALL PASSED\n");
	return g_Failures == 0 ? 0 : 1;
}
