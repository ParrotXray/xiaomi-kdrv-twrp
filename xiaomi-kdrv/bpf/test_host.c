// Host test: runs the decoder core on recorded dumps (`cat /dev/lirc0 | od -tx4`)
// and on synthetic frames with interference. Exits non-zero on any failure.
//   usage: test_host [dump scancode frames]...
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "xiaomi_core.h"

#define PULSE(us) (X_MODE2_PULSE | (us))
#define SPACE(us) (X_MODE2_SPACE | (us))
#define FRAME_LEN 23	/* header (2), 10 symbols (20), trailing pulse */
#define GAP_US 12000
#define OK_KEY 0x860du
#define MAX_GLITCH_US 150	/* must be survived; independent of X_GLITCH_US on purpose */

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; \
	printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* decoder plus a clock driven by the sample durations */
struct rx {
	struct xiaomi_state st;
	unsigned long long us;
	int frames, keys;		/* valid frames / reported keys */
	unsigned int key;
	int other;			/* frames that were not `expect` */
	unsigned int expect;
};

static void feed(struct rx *r, unsigned int sample)
{
	unsigned int sc;

	r->us += sample & X_VALUE_MASK;
	if (!xiaomi_step(&r->st, sample, &sc))
		return;
	r->frames++;
	if (sc != r->expect)
		r->other++;
	if (xiaomi_accept(&r->st, sc, r->us / 1000)) {
		r->keys++;
		r->key = sc;
	}
}

static void feed_all(struct rx *r, const unsigned int *v, int n)
{
	for (int i = 0; i < n; i++)
		feed(r, v[i]);
}

static unsigned int with_checksum(unsigned int sc)
{
	return sc << 4 | (((sc >> 12) ^ (sc >> 8) ^ (sc >> 4) ^ sc) & 0xF);
}

static void make_frame(unsigned int *v, unsigned int bits)
{
	*v++ = PULSE(1030);
	*v++ = SPACE(560);
	for (int i = 9; i >= 0; i--) {
		*v++ = PULSE(620);
		*v++ = SPACE(540 + 290 * ((bits >> (2 * i)) & 3));
	}
	*v = PULSE(620);
}

/* replace interval i by three: a glitch of the opposite level in the middle */
static int split(unsigned int *out, const unsigned int *v, int i, unsigned int glitch)
{
	unsigned int kind = v[i] & X_MODE2_MASK, d = v[i] & X_VALUE_MASK, a = (d - glitch) / 2;

	memcpy(out, v, i * sizeof *v);
	out[i] = kind | a;
	out[i + 1] = (kind ^ X_MODE2_PULSE) | glitch;
	out[i + 2] = kind | (d - glitch - a);
	memcpy(out + i + 3, v + i + 1, (FRAME_LEN - i - 1) * sizeof *v);
	return FRAME_LEN + 2;
}

static void test_dump(const char *path, unsigned int scancode, int frames)
{
	struct rx r = { .expect = scancode };
	char line[1024], *p;
	FILE *f = fopen(path, "r");

	if (!f) {
		perror(path);
		exit(1);
	}
	while (fgets(line, sizeof line, f)) {
		p = strtok(line, " \t\r\n");
		if (!p || strlen(p) != 7 || strspn(p, "0123456789") != 7)
			continue;
		while ((p = strtok(NULL, " \t\r\n")))
			feed(&r, strtoul(p, NULL, 16));
	}
	fclose(f);
	printf("%s: %d frames, %d reported, scancode 0x%04x\n", path, r.frames, r.keys, r.key);
	CHECK(r.frames == frames && !r.other, "%s: expected %d frames of 0x%04x, %d differ",
	      path, frames, scancode, r.other);
	CHECK(r.keys > 0 && r.key == scancode, "%s: key not reported", path);
}

static void test_all_codes(void)
{
	unsigned int v[FRAME_LEN];

	for (unsigned int sc = 0; sc < 0x10000; sc++) {
		struct rx r = { .expect = sc };
		make_frame(v, with_checksum(sc));
		feed_all(&r, v, FRAME_LEN);
		CHECK(r.frames == 1 && !r.other, "scancode 0x%04x not decoded", sc);
		for (unsigned int x = 1; x < 16; x++) {
			struct rx bad = { .expect = sc };
			make_frame(v, with_checksum(sc) ^ x);
			feed_all(&bad, v, FRAME_LEN);
			CHECK(bad.frames == 0, "0x%04x accepted with a bad checksum", sc);
		}
	}
}

static void test_glitches(void)
{
	unsigned int v[FRAME_LEN], g[FRAME_LEN + 2];

	make_frame(v, with_checksum(OK_KEY));
	for (int i = 0; i < FRAME_LEN; i++)
		for (unsigned int us = 10; us <= MAX_GLITCH_US; us += 10) {
			struct rx r = { .expect = OK_KEY };
			feed_all(&r, g, split(g, v, i, us));
			CHECK(r.frames == 1 && !r.other, "%uus glitch in interval %d", us, i);
		}
}

static void test_recovery(void)
{
	unsigned int v[FRAME_LEN];

	make_frame(v, with_checksum(OK_KEY));
	/* a frame cut off anywhere must not cost the frame right after it */
	for (int cut = 1; cut < FRAME_LEN; cut++) {
		struct rx r = { .expect = OK_KEY };
		feed_all(&r, v, cut);
		if (cut & 1)	/* ended on a pulse */
			feed(&r, SPACE(GAP_US));
		feed_all(&r, v, FRAME_LEN);
		CHECK(r.frames == 1 && !r.other, "no recovery after a frame cut at %d", cut);
	}
	/* samples were lost: the frame around an overflow or timeout is void */
	for (int i = 1; i < FRAME_LEN; i++) {
		struct rx r = { .expect = OK_KEY };
		feed_all(&r, v, i);
		feed(&r, i & 1 ? X_MODE2_OVERFLOW : X_MODE2_TIMEOUT);
		feed_all(&r, v + i, FRAME_LEN - i);
		CHECK(r.frames == 0, "frame accepted across lost samples at %d", i);
	}
}

static void test_confirmation(void)
{
	unsigned int a[FRAME_LEN], b[FRAME_LEN];
	struct rx r = { .expect = OK_KEY };

	make_frame(a, with_checksum(OK_KEY));
	make_frame(b, with_checksum(0x3ccc));
	feed_all(&r, a, FRAME_LEN);
	CHECK(r.keys == 0, "reported after a single frame");
	feed(&r, SPACE(GAP_US));
	feed_all(&r, a, FRAME_LEN);
	CHECK(r.keys == 1 && r.key == OK_KEY, "not reported after two frames");
	feed(&r, SPACE(GAP_US));
	feed_all(&r, b, FRAME_LEN);
	CHECK(r.keys == 1, "single different frame during a hold was reported");
	feed(&r, SPACE((X_CONFIRM_MS + 50) * 1000));
	feed_all(&r, b, FRAME_LEN);
	CHECK(r.keys == 1, "confirmed by a frame that is too old");
}

static void test_noise(void)
{
	struct rx r = { .expect = ~0u };
	unsigned int seed = 1;

	/* ~5 h of uninterrupted noise shaped like frame timing */
	for (int i = 0; i < 20000000; i++) {
		seed = seed * 1103515245u + 12345u;
		unsigned int d = 300 + (seed >> 16) % 1200;
		feed(&r, i & 1 ? PULSE(d) : SPACE(d));
	}
	CHECK(r.keys == 0, "noise produced %d keys", r.keys);
}

int main(int argc, char **argv)
{
	for (int a = 1; a + 2 < argc; a += 3)
		test_dump(argv[a], strtoul(argv[a + 1], NULL, 16), atoi(argv[a + 2]));
	test_all_codes();
	test_glitches();
	test_recovery();
	test_confirmation();
	test_noise();
	printf("%s (%d failures)\n", failures ? "FAILED" : "all checks passed", failures);
	return failures != 0;
}
