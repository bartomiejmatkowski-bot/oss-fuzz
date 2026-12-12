// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

// Parses a configuration file and serialises the Router Advertisement that
// radvd would send for every configured interface. send.c is included
// directly so that its static packet-building functions can be called
// without opening a socket.

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "send.c"

int sock = -1;
char *conf_file = NULL;
char *pname = "fuzz_send";

void dlog(int level, int flevel, char const *fmt, ...) {}
void flog(int level, char const *fmt, ...) {}
void set_debuglevel(int level) {}
int get_debuglevel(void) { return 0; }

static void build_packet(struct Interface *iface, struct in6_addr const *dest, int cease_adv)
{
	iface->state_info.cease_adv = cease_adv;

	struct safe_buffer_list *ra_opts = build_ra_options(iface, dest);
	struct safe_buffer *sb = new_safe_buffer();
	add_ra_header(sb, &iface->ra_header_info, cease_adv);
	safe_buffer_list_to_safe_buffer(ra_opts, sb);

	safe_buffer_free(sb);
	safe_buffer_list_free(ra_opts);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char filename[] = "/tmp/fuzz-send-XXXXXX";
	int fd = mkstemp(filename);
	if (fd < 0) {
		return 0;
	}
	if (write(fd, data, size) != (ssize_t)size) {
		close(fd);
		unlink(filename);
		return 0;
	}
	close(fd);

	struct Interface *ifaces = readin_config(filename);
	unlink(filename);
	if (!ifaces) {
		return 0;
	}

	// A solicited unicast reply and an unsolicited multicast advertisement
	// select different sets of options.
	struct in6_addr unicast;
	memset(&unicast, 0, sizeof(unicast));
	unicast.s6_addr[0] = 0xfe;
	unicast.s6_addr[1] = 0x80;
	unicast.s6_addr[15] = 0x01;

	for (struct Interface *iface = ifaces; iface; iface = iface->next) {
		// Pretend the link layer address was read from the device so that
		// the source link-layer address option is exercised too.
		iface->sllao.if_hwaddr_len = 48;
		iface->sllao.if_prefix_len = 64;
		iface->sllao.if_maxmtu = 1500;
		memset(iface->sllao.if_hwaddr, 0x42, 6);

		build_packet(iface, NULL, 0);
		build_packet(iface, &unicast, 0);
		build_packet(iface, NULL, 1);
		update_iface_times(iface);
		build_packet(iface, NULL, 0);
	}

	// free_ifaces() does not release the 6LoWPAN context and ABRO lists.
	for (struct Interface *iface = ifaces; iface; iface = iface->next) {
		while (iface->AdvLowpanCoList) {
			struct AdvLowpanCo *next = iface->AdvLowpanCoList->next;
			free(iface->AdvLowpanCoList);
			iface->AdvLowpanCoList = next;
		}
		while (iface->AdvAbroList) {
			struct AdvAbro *next = iface->AdvAbroList->next;
			free(iface->AdvAbroList);
			iface->AdvAbroList = next;
		}
	}

	free_ifaces(ifaces);
	return 0;
}
