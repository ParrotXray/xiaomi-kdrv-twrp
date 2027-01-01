# xiaomi-kdrv TWRP add-on

Modelled on KonstaKANG-rpi-widevine-17.zip: same update-binary (AOSP edify),
mounts /vendor, extracts vendor/ into it, sets SELinux labels.

Installs
  /vendor/bin/xiaomi-kdrv               loader (aarch64, static)
  /vendor/etc/init/xiaomi-kdrv.rc       init service, started on sys.boot_completed=1

Build:   ./build.sh /path/to/xiaomi-kdrv      (aarch64 binary built with cargo zigbuild)
Flash:   TWRP -> Install -> xiaomi-kdrv-twrp.zip  (signature verification off), reboot
Re-flash after every OTA update (OTA replaces /vendor).
Check:   adb shell 'su 0 dmesg | grep xiaomi-kdrv' ; ir-keytable -t
The service runs as u:r:init:s0, which relies on SELinux being permissive (as in the Pi
builds; check with getenforce). An enforcing build needs its own sepolicy domain.

## Key map (native)
The loader only decodes; scancodes are filled in the native way via
/boot/rc_keymap.txt (see rc_keymap.txt in this kit; plain ir-keytable format,
no recompiling needed to change keys). "type: other, lirc" keeps the raw lirc
receiver enabled, which the BPF decoder needs. The KonstaKANG FAQ says manual
changes to /boot/rc_keymap.txt survive OTA updates.
Test without rebooting:  ir-keytable -c -w /boot/rc_keymap.txt
Scancode = (device << 8) | function.  Press a key with `ir-keytable -t` to read it.
