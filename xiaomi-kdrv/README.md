# xiaomi-kdrv — Xiaomi IR remote decoded inside the kernel (BPF)

`xiaomi-kdrv` loads a small BPF decoder (BPF_PROG_TYPE_LIRC_MODE2) for the Xiaomi
IR protocol and attaches it to /dev/lirc0, then exits. It decodes only: the
scancode -> key map is not part of it (use /boot/rc_keymap.txt natively). From then on rc-core decodes the remote like a built-in
driver; no daemon stays running.

Pieces
  bpf/xiaomi_core.h   decoder state machine (pure C, shared with the host test)
  bpf/xiaomi.c        BPF program (clang -target bpf)
  bpf/xiaomi.o        compiled program (architecture independent)
  gen_prog.py         turns xiaomi.o into src/prog.rs (embedded bytecode)
  src/main.rs         zero-dependency loader (map, program, attach)

Host test of the decoder (replays `cat /dev/lirc0 | od -tx4` dumps):
  clang -O2 -o /tmp/t bpf/test_host.c
  /tmp/t tests/power.txt 0x3ccc 12 tests/ok.txt 0x860d 84    # dump, scancode, frames

Rebuild the BPF object (required after changing bpf/; CI compares src/prog.rs
with a clang 18 build):
  clang-18 -target bpf -O2 -D__linux__ -fno-stack-protector \
        -idirafter /usr/include/x86_64-linux-gnu -c bpf/xiaomi.c -o bpf/xiaomi.o
  python3 gen_prog.py bpf/xiaomi.o src/prog.rs

Build the loader for the Pi (WSL):
  rustup target add aarch64-unknown-linux-musl
  cargo zigbuild --release --target aarch64-unknown-linux-musl

On the Pi (root shell):
  killall xiaomi-ir                      # old userspace daemon, avoid double keys
  /data/local/tmp/xiaomi-kdrv --verify -v   # does the kernel verifier accept it?
  /data/local/tmp/xiaomi-kdrv -v            # attach the decoder
  ir-keytable -t                            # press keys: scancode 0x860d = OK
  /data/local/tmp/xiaomi-kdrv --detach      # remove the decoder again

The rc device is looked up from the lirc device (HDMI-CEC registers rc devices
too, so it is not always rc0); --rc overrides it. Only programs named "xiaomi"
are replaced or detached. --kmsg also logs to the kernel log (used at boot).

Interference handling (details and limits in bpf/xiaomi_core.h)
  - spikes and dropouts shorter than 160us are filtered out
  - a header pulse restarts the decoder, so a broken frame does not cost the next
  - a key is reported after two matching frames within 150ms, which adds about
    31ms to the first report and stops most misread frames from becoming keys

Scancode = (device << 8) | function. Power 0x3ccc; device 0x86: Menu 04, Up 05,
Down 06, Back 07, Home 08, Left 0b, Right 0c, OK 0d, Vol+ 0e, Vol- 0f.
Key codes are set in /boot/rc_keymap.txt (no recompiling).
