#ifndef NSTUN_SOCKS5_RELAY_H_
#define NSTUN_SOCKS5_RELAY_H_

#include <arpa/inet.h>
#include <stdint.h>

#include <span>

#include "encap.h"
#include "net_defs.h"

namespace nstun {

/*
 * A SOCKS5 proxy supplies the UDP relay endpoint (BND.ADDR/BND.PORT) in its
 * UDP ASSOCIATE reply. nstun then sendto()s guest payloads to that address
 * from the privileged supervisor. Reject relay addresses that only name
 * host-local services unless the configured proxy itself is in the same
 * local class (e.g. a local proxy on 127.0.0.1 advertising 127.0.0.1), as
 * well as multicast/broadcast and cloud metadata endpoints that are never a
 * legitimate relay.
 */
inline bool socks5_udp_relay_addr_allowed(uint32_t relay_ip_nbo, uint32_t proxy_ip_nbo) {
	if (relay_ip_nbo == htonl(INADDR_BROADCAST) || ip4_is_multicast(relay_ip_nbo)) {
		return false;
	}
	if (IN_LOOPBACK(ntohl(relay_ip_nbo)) && !IN_LOOPBACK(ntohl(proxy_ip_nbo))) {
		return false;
	}
	if (ip4_is_link_local(relay_ip_nbo) && !ip4_is_link_local(proxy_ip_nbo)) {
		return false;
	}
	switch (ntohl(relay_ip_nbo)) {
	case 0xA83F8110U: /* 168.63.129.16 Azure WireServer/metadata */
	case 0x646464C8U: /* 100.100.100.200 Alibaba ECS metadata */
	case 0x64646464U: /* 100.100.100.100 Tailscale LocalAPI */
	case 0xC00000C0U: /* 192.0.0.192 Oracle Cloud metadata */
		return false;
	default:
		return true;
	}
}

inline bool parse_socks5_udp_associate_reply(
    std::span<const uint8_t> data, Socks5Reply* out, uint32_t proxy_ip_nbo) {
	if (!parse_socks5_connect_reply(data, out)) {
		return false;
	}
	if (out->atyp == SOCKS5_ATYP_IPV4 &&
	    !socks5_udp_relay_addr_allowed(out->bind_ip4, proxy_ip_nbo)) {
		return false;
	}
	return true;
}

}  // namespace nstun

#endif	// NSTUN_SOCKS5_RELAY_H_
