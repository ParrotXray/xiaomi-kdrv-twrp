/* Xiaomi IR protocol decoder core (pure C, no helpers) - shared by the BPF
 * program and the host test.
 *
 * Frame: header pulse (~1000us), header space (~580us),
 *        10 x (pulse ~580us, space 580/870/1160/1450us)  -> 2 bits each, MSB first
 *        trailing pulse (~580us)
 * 20 bits = D:8 F:8 C:4,  C = D_hi ^ D_lo ^ F_hi ^ F_lo
 * The receiver stretches pulses and shrinks spaces by tens of microseconds, so a
 * symbol is classified by pulse+space (1160/1450/1740/2030 nominal).
 *
 * Interference handling, in the order a sample passes through it:
 *  1. xiaomi_step():   intervals shorter than X_GLITCH_US (a spike inside a space
 *                      or a dropout inside a pulse) are merged into the interval
 *                      around them.
 *  2. xiaomi_symbol(): a header pulse always starts a new frame, also in the
 *                      middle of a broken one.
 *  3. xiaomi_accept(): a new scancode is reported only after two matching frames.
 *                      The remote repeats the frame every ~31ms while a key is
 *                      down, so this delays the first report by one frame.
 */
#ifndef XIAOMI_CORE_H
#define XIAOMI_CORE_H

#define X_MODE2_MASK     0xFF000000u
#define X_MODE2_SPACE    0x00000000u
#define X_MODE2_PULSE    0x01000000u
#define X_MODE2_TIMEOUT  0x03000000u
#define X_MODE2_OVERFLOW 0x04000000u
#define X_VALUE_MASK     0x00FFFFFFu

/* Must stay below a third of the shortest genuine interval (~510us), otherwise a
 * glitch in the middle of it leaves pieces that look like glitches themselves. */
#define X_GLITCH_US  160u
#define X_CONFIRM_MS 150u	/* matching frames must be at most this far apart */

enum { X_INACTIVE = 0, X_HEADER_SPACE, X_SYM_PULSE, X_SYM_SPACE, X_TRAILER };

struct xiaomi_state {
	unsigned int state;
	unsigned int bits;
	unsigned int count;
	unsigned int pulse;
	/* interval still being collected (glitch filter) */
	unsigned int pend_pulse;
	unsigned int pend_us;		/* 0 = none */
	/* last valid frame (confirmation) */
	unsigned int last_scancode;
	unsigned int last_ms;
	unsigned int last_valid;
};

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

static __always_inline int x_is_symbol_pulse(unsigned int d)
{
	return d >= 450 && d <= 850;
}

/* feed one complete, filtered interval (everything but the trailing pulse) */
static __always_inline void xiaomi_symbol(struct xiaomi_state *s, int pulse, unsigned int d)
{
	unsigned int next = X_INACTIVE;

	switch (s->state) {
	case X_HEADER_SPACE:
		if (!pulse && d >= 400 && d <= 800)
			next = X_SYM_PULSE;
		break;
	case X_SYM_PULSE:
		if (pulse && x_is_symbol_pulse(d)) {
			s->pulse = d;
			next = X_SYM_SPACE;
		}
		break;
	case X_SYM_SPACE: {
		unsigned int sum = s->pulse + d;
		unsigned int sym;

		if (pulse || sum < 900 || sum > 2300)
			break;
		if (sum < 1305)
			sym = 0;
		else if (sum < 1595)
			sym = 1;
		else if (sum < 1885)
			sym = 2;
		else
			sym = 3;
		s->bits = (s->bits << 2) | sym;
		s->count++;
		next = (s->count >= 10) ? X_TRAILER : X_SYM_PULSE;
		break;
	}
	}

	if (next == X_INACTIVE && pulse && d >= 800 && d <= 1300) {
		next = X_HEADER_SPACE;
		s->bits = 0;
		s->count = 0;
	}
	s->state = next;
}

/* returns 1 and sets *scancode (D<<8|F) when a valid frame was completed */
static __always_inline int xiaomi_step(struct xiaomi_state *s, unsigned int sample,
				       unsigned int *scancode)
{
	unsigned int kind = sample & X_MODE2_MASK;
	unsigned int d = sample & X_VALUE_MASK;

	if (kind == X_MODE2_TIMEOUT || kind == X_MODE2_OVERFLOW) {
		s->state = X_INACTIVE;
		s->pend_us = 0;
		return 0;
	}
	if (kind != X_MODE2_PULSE && kind != X_MODE2_SPACE)
		return 0;

	unsigned int pulse = (kind == X_MODE2_PULSE);

	if (s->pend_us && (pulse == s->pend_pulse || d < X_GLITCH_US)) {
		/* same level, or too short to be real: extend the interval */
		d += s->pend_us;
		s->pend_us = d > X_VALUE_MASK ? X_VALUE_MASK : d;
	} else {
		if (s->pend_us)
			xiaomi_symbol(s, s->pend_pulse, s->pend_us);
		s->pend_pulse = pulse;
		s->pend_us = d;
	}

	/* The trailing pulse is not followed by another edge, so do not wait for one. */
	if (s->state != X_TRAILER || !s->pend_pulse || !x_is_symbol_pulse(s->pend_us))
		return 0;
	s->state = X_INACTIVE;

	unsigned int b = s->bits & 0xFFFFF;
	unsigned int dev = (b >> 12) & 0xFF;
	unsigned int fn = (b >> 4) & 0xFF;
	unsigned int want = (dev >> 4) ^ (dev & 0xF) ^ (fn >> 4) ^ (fn & 0xF);

	if ((b & 0xF) != want)
		return 0;
	*scancode = (dev << 8) | fn;
	return 1;
}

/* returns 1 when the frame repeats the previous valid one and may be reported */
static __always_inline int xiaomi_accept(struct xiaomi_state *s, unsigned int scancode,
					 unsigned int now_ms)
{
	int ok = s->last_valid && s->last_scancode == scancode &&
		 now_ms - s->last_ms <= X_CONFIRM_MS;

	s->last_valid = 1;
	s->last_scancode = scancode;
	s->last_ms = now_ms;
	return ok;
}

#endif
