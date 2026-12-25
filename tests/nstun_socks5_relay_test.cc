#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <array>

#include "nstun/socks5_relay.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

static uint32_t ip4(const char* s) {
	uint32_t addr = 0;
	CHECK(inet_pton(AF_INET, s, &addr) == 1);
	return addr;
}

static std::array<uint8_t, 10> ipv4_reply(const char* ip, uint16_t port) {
	std::array<uint8_t, 10> reply = {
	    nstun::SOCKS5_VERSION,
	    nstun::SOCKS5_REP_SUCCESS,
	    0x00,
	    nstun::SOCKS5_ATYP_IPV4,
	    0,
	    0,
	    0,
	    0,
	    0,
	    0,
	};
	uint32_t addr = ip4(ip);
	memcpy(&reply[4], &addr, sizeof(addr));
	uint16_t port_nbo = htons(port);
	memcpy(&reply[8], &port_nbo, sizeof(port_nbo));
	return reply;
}

static void test_relay_addr_allowed() {
	/* Normal public relay for a public proxy is allowed. */
	CHECK(nstun::socks5_udp_relay_addr_allowed(ip4("198.51.100.20"), ip4("203.0.113.10")));
	/* Private relay addresses remain allowed (proxies on private networks). */
	CHECK(nstun::socks5_udp_relay_addr_allowed(ip4("10.0.0.5"), ip4("203.0.113.10")));

	/* Loopback is allowed only for a proxy that is itself on loopback. */
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("127.0.0.1"), ip4("203.0.113.10")));
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("127.0.0.2"), ip4("198.51.100.20")));
	CHECK(nstun::socks5_udp_relay_addr_allowed(ip4("127.0.0.1"), ip4("127.0.0.1")));
	CHECK(nstun::socks5_udp_relay_addr_allowed(ip4("127.0.0.2"), ip4("127.0.0.1")));

	/* Link-local (including 169.254.169.254 metadata) follows the same rule. */
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("169.254.169.254"), ip4("203.0.113.10")));
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("169.254.1.2"), ip4("127.0.0.1")));
	CHECK(nstun::socks5_udp_relay_addr_allowed(ip4("169.254.1.2"), ip4("169.254.1.1")));
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("127.0.0.1"), ip4("169.254.1.1")));

	/* Multicast and broadcast are never valid relay endpoints. */
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("224.0.0.1"), ip4("203.0.113.10")));
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("239.255.255.250"), ip4("127.0.0.1")));
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("255.255.255.255"), ip4("203.0.113.10")));

	/* Cloud metadata/local service endpoints are never legitimate relays. */
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("168.63.129.16"), ip4("203.0.113.10")));
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("100.100.100.200"), ip4("203.0.113.10")));
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("100.100.100.100"), ip4("203.0.113.10")));
	CHECK(!nstun::socks5_udp_relay_addr_allowed(ip4("192.0.0.192"), ip4("203.0.113.10")));
}

static void test_parse_udp_associate_reply() {
	uint32_t public_proxy = ip4("203.0.113.10");
	uint32_t loopback_proxy = ip4("127.0.0.1");

	auto bad_loopback = ipv4_reply("127.0.0.1", 5353);
	nstun::Socks5Reply out = {};
	CHECK(!nstun::parse_socks5_udp_associate_reply(bad_loopback, &out, public_proxy));

	auto good_loopback = ipv4_reply("127.0.0.1", 5353);
	out = {};
	CHECK(nstun::parse_socks5_udp_associate_reply(good_loopback, &out, loopback_proxy));
	CHECK(out.atyp == nstun::SOCKS5_ATYP_IPV4);
	CHECK(out.bind_ip4 == ip4("127.0.0.1"));
	CHECK(out.bind_port == htons(5353));

	auto bad_metadata = ipv4_reply("169.254.169.254", 80);
	CHECK(!nstun::parse_socks5_udp_associate_reply(bad_metadata, &out, public_proxy));

	auto good_public = ipv4_reply("198.51.100.20", 1080);
	out = {};
	CHECK(nstun::parse_socks5_udp_associate_reply(good_public, &out, public_proxy));
	CHECK(out.bind_ip4 == ip4("198.51.100.20"));
	CHECK(out.bind_port == htons(1080));

	/* Malformed replies still fail parsing. */
	auto bad_reply = ipv4_reply("198.51.100.20", 1080);
	bad_reply[1] = 0x01;
	CHECK(!nstun::parse_socks5_udp_associate_reply(bad_reply, &out, public_proxy));
}

int main() {
	test_relay_addr_allowed();
	test_parse_udp_associate_reply();
	printf("PASS: SOCKS5 UDP relay address validation\n");
	return 0;
}
