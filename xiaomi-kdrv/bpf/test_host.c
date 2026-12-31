// Host test: replay `cat /dev/lirc0 | od -tx4` dumps through the same core.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "xiaomi_core.h"
int main(int argc, char **argv)
{
	for (int a = 1; a < argc; a++) {
		FILE *f = fopen(argv[a], "r");
		if (!f) { perror(argv[a]); return 1; }
		struct xiaomi_state st; memset(&st, 0, sizeof st);
		char line[1024]; int n = 0; unsigned last = 0;
		while (fgets(line, sizeof line, f)) {
			char *p = strtok(line, " \t\r\n");
			if (!p || strlen(p) != 7) continue;
			int ok = 1; for (char *q = p; *q; q++) if (!isdigit((unsigned char)*q)) ok = 0;
			if (!ok) continue;
			while ((p = strtok(NULL, " \t\r\n"))) {
				unsigned v = strtoul(p, NULL, 16), sc;
				if (xiaomi_step(&st, v, &sc)) { n++; last = sc; }
			}
		}
		printf("%s: %d frames, last scancode 0x%04x\n", argv[a], n, last);
		fclose(f);
	}
	return 0;
}
