# xiaomi-ir

Xiaomi IR remote on a Raspberry Pi 5 running KonstaKANG LineageOS/AOSP.
The kernel decodes the remote through a BPF decoder; the loader attaches it at boot.

- `xiaomi-kdrv/`  BPF decoder (`bpf/`), loader (`src/`), decoder tests (`tests/`)
- `xiaomi-twrp/`  TWRP flashable add-on (installs the loader and an init service)
- `xiaomi-twrp/rc_keymap.txt`  scancode -> key map, goes to `/boot/rc_keymap.txt`

CI (`.github/workflows/ci.yml`) tests the decoder, compiles the BPF object, builds the
aarch64 loader with cargo-zigbuild and packages `xiaomi-kdrv-twrp.zip`.
Push a tag `vX.Y.Z` to publish the zip as a GitHub release.
