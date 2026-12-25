#include <stdio.h>

int main() {
	fprintf(stderr,
	    "FAIL: nstun/socks5_relay.h is missing; SOCKS5 UDP relay validation is not implemented\n");
	return 1;
}
