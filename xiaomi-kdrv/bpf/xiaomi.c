// BPF_PROG_TYPE_LIRC_MODE2 decoder for the Xiaomi IR protocol.
// clang -target bpf -O2 -c xiaomi.c -o xiaomi.o
#include <linux/lirc.h>
#include <linux/bpf.h>
#include "xiaomi_core.h"

#define SEC(NAME) __attribute__((section(NAME), used))

static void *(*bpf_map_lookup_elem)(void *map, void *key) =
	(void *)BPF_FUNC_map_lookup_elem;
static unsigned long long (*bpf_ktime_get_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;
static int (*bpf_rc_keydown)(void *ctx, unsigned int protocol,
			     unsigned long long scancode, unsigned int toggle) =
	(void *)BPF_FUNC_rc_keydown;

struct bpf_map_def {
	unsigned int type;
	unsigned int key_size;
	unsigned int value_size;
	unsigned int max_entries;
	unsigned int map_flags;
};

struct bpf_map_def SEC("maps") xiaomi_state_map = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(unsigned int),
	.value_size = sizeof(struct xiaomi_state),
	.max_entries = 1,
};

SEC("lirc_mode2/xiaomi")
int xiaomi_decoder(unsigned int *sample)
{
	unsigned int key = 0;
	struct xiaomi_state *s = bpf_map_lookup_elem(&xiaomi_state_map, &key);
	if (!s)
		return 0;

	unsigned int scancode;
	if (xiaomi_step(s, *sample, &scancode) &&
	    xiaomi_accept(s, scancode, bpf_ktime_get_ns() / 1000000))
		bpf_rc_keydown(sample, RC_PROTO_OTHER, scancode, 0);
	return 0;
}

char _license[] SEC("license") = "GPL";
