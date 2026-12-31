/* Xiaomi IR protocol decoder core (pure C, no helpers) - shared by the BPF
 * program and the host test.
 *
 * Frame: header pulse (~1000us), header space (~580us),
 *        10 x (pulse ~580us, space 580/870/1160/1450us)  -> 2 bits each, MSB first
 *        trailing pulse (~580us)
 * 20 bits = D:8 F:8 C:4,  C = D_hi ^ D_lo ^ F_hi ^ F_lo
 * The receiver stretches pulses and shrinks spaces by tens of microseconds, so a
 * symbol is classified by pulse+space (1160/1450/1740/2030 nominal).
 */
#ifndef XIAOMI_CORE_H
#define XIAOMI_CORE_H

#define X_MODE2_MASK    0xFF000000u
#define X_MODE2_SPACE   0x00000000u
#define X_MODE2_PULSE   0x01000000u
#define X_MODE2_TIMEOUT 0x03000000u
#define X_VALUE_MASK    0x00FFFFFFu

enum { X_INACTIVE = 0, X_HEADER_SPACE, X_SYM_PULSE, X_SYM_SPACE, X_TRAILER };

struct xiaomi_state {
	unsigned int state;
	unsigned int bits;
	unsigned int count;
	unsigned int pulse;
};

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

/* returns 1 and sets *scancode (D<<8|F) when a valid frame was completed */
static __always_inline int xiaomi_step(struct xiaomi_state *s, unsigned int sample,
				       unsigned int *scancode)
{
	unsigned int kind = sample & X_MODE2_MASK;
	unsigned int d = sample & X_VALUE_MASK;

	if (kind == X_MODE2_TIMEOUT) {
		s->state = X_INACTIVE;
		return 0;
	}
	if (kind != X_MODE2_PULSE && kind != X_MODE2_SPACE)
		return 0;

	int pulse = (kind == X_MODE2_PULSE);

	switch (s->state) {
	case X_INACTIVE:
		if (pulse && d >= 800 && d <= 1300) {
			s->state = X_HEADER_SPACE;
			s->bits = 0;
			s->count = 0;
		}
		break;
	case X_HEADER_SPACE:
		s->state = (!pulse && d >= 400 && d <= 800) ? X_SYM_PULSE : X_INACTIVE;
		break;
	case X_SYM_PULSE:
		if (pulse && d >= 450 && d <= 850) {
			s->pulse = d;
			s->state = X_SYM_SPACE;
		} else {
			s->state = X_INACTIVE;
		}
		break;
	case X_SYM_SPACE: {
		if (pulse) {
			s->state = X_INACTIVE;
			break;
		}
		unsigned int sum = s->pulse + d;
		unsigned int sym;
		if (sum >= 900 && sum < 1305)
			sym = 0;
		else if (sum >= 1305 && sum < 1595)
			sym = 1;
		else if (sum >= 1595 && sum < 1885)
			sym = 2;
		else if (sum >= 1885 && sum <= 2300)
			sym = 3;
		else {
			s->state = X_INACTIVE;
			break;
		}
		s->bits = (s->bits << 2) | sym;
		s->count++;
		s->state = (s->count >= 10) ? X_TRAILER : X_SYM_PULSE;
		break;
	}
	case X_TRAILER:
		s->state = X_INACTIVE;
		if (pulse && d >= 450 && d <= 850) {
			unsigned int b = s->bits & 0xFFFFF;
			unsigned int dev = (b >> 12) & 0xFF;
			unsigned int fn = (b >> 4) & 0xFF;
			unsigned int c = b & 0xF;
			unsigned int want = (dev >> 4) ^ (dev & 0xF) ^ (fn >> 4) ^ (fn & 0xF);
			if (c == want) {
				*scancode = (dev << 8) | fn;
				return 1;
			}
		}
		break;
	default:
		s->state = X_INACTIVE;
	}
	return 0;
}

#endif
