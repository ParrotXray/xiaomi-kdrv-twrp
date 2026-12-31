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
  src/main.rs         zero-dependency loader (map, program, attach, keymap)

Host test of the decoder (replays `cat /dev/lirc0 | od -tx4` dumps):
  clang -O2 -o /tmp/t bpf/test_host.c && /tmp/t power.txt ok.txt

Rebuild the BPF object (optional):
  clang -target bpf -O2 -D__linux__ -fno-stack-protector \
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

Scancode = (device << 8) | function. Power 0x3ccc; device 0x86: Menu 04, Up 05,
Down 06, Back 07, Home 08, Left 0b, Right 0c, OK 0d, Vol+ 0e, Vol- 0f.
Key codes are set in /boot/rc_keymap.txt (no recompiling).
