//! xiaomi-kdrv: load a BPF (BPF_PROG_TYPE_LIRC_MODE2) decoder for the Xiaomi IR
//! protocol into the kernel and attach it to /dev/lirc0. The process exits
//! afterwards: decoding then happens entirely inside the kernel (rc-core).
//!
//! Decoding only: the scancode -> key map is NOT handled here; provide it the
//! native way (/boot/rc_keymap.txt, loaded with ir-keytable).
//!
//! Zero dependencies; the BPF bytecode is embedded (src/prog.rs, generated from
//! bpf/xiaomi.c by gen_prog.py).
//!
//! Usage: xiaomi-kdrv [--rc rcN] [--lirc /dev/lirc0] [--detach] [--verify] [--kmsg] [-v]

mod prog;

use std::ffi::{c_int, c_long, c_void};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

const USAGE: &str =
    "usage: xiaomi-kdrv [--rc rcN] [--lirc /dev/lirc0] [--detach] [--verify] [--kmsg] [-v]";

/// --kmsg: also write messages to the kernel log (init discards our stdout)
static KMSG: AtomicBool = AtomicBool::new(false);

fn kmsg(level: u8, msg: &str) {
    if KMSG.load(Ordering::Relaxed) {
        if let Ok(mut f) = OpenOptions::new().write(true).open("/dev/kmsg") {
            // one record per write; the kernel limits a record to about 1000 bytes
            for line in msg.lines().filter(|l| !l.is_empty()) {
                let line: String = line.chars().take(800).collect();
                let _ = f.write_all(format!("<{level}>xiaomi-kdrv: {line}\n").as_bytes());
            }
        }
    }
}
fn info(msg: &str) {
    println!("{msg}");
    kmsg(6, msg);
}
fn warn(msg: &str) {
    eprintln!("warning: {msg}");
    kmsg(4, msg);
}
fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    kmsg(3, msg);
    std::process::exit(1);
}
fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

extern "C" {
    fn syscall(num: c_long, ...) -> c_long;
    fn close(fd: c_int) -> c_int;
}

#[cfg(target_arch = "aarch64")]
const NR_BPF: c_long = 280;
#[cfg(target_arch = "x86_64")]
const NR_BPF: c_long = 321;

const BPF_MAP_CREATE: c_int = 0;
const BPF_PROG_LOAD: c_int = 5;
const BPF_PROG_ATTACH: c_int = 8;
const BPF_PROG_DETACH: c_int = 9;
const BPF_PROG_GET_FD_BY_ID: c_int = 13;
const BPF_OBJ_GET_INFO_BY_FD: c_int = 15;
const BPF_PROG_QUERY: c_int = 16;

const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_PROG_TYPE_LIRC_MODE2: u32 = 20;
const BPF_LIRC_MODE2: u32 = 16;
const BPF_PSEUDO_MAP_FD: u8 = 1;

/// program name; also how our own program is recognised when detaching
const PROG_NAME: &[u8] = b"xiaomi";

type Attr = [u8; 128];

fn put32(a: &mut Attr, off: usize, v: u32) {
    a[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(a: &mut Attr, off: usize, v: u64) {
    a[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn get32(a: &Attr, off: usize) -> u32 {
    u32::from_le_bytes([a[off], a[off + 1], a[off + 2], a[off + 3]])
}

fn bpf(cmd: c_int, attr: &mut Attr) -> Result<c_int, std::io::Error> {
    let r = unsafe { syscall(NR_BPF, cmd, attr.as_mut_ptr() as *mut c_void, attr.len() as u32) };
    if r < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(r as c_int)
    }
}

/// name of a loaded program (struct bpf_prog_info.name)
fn prog_name(fd: c_int) -> Result<Vec<u8>, std::io::Error> {
    let mut info = [0u8; 80]; // up to and including name[16] at offset 64
    let mut a: Attr = [0; 128];
    put32(&mut a, 0, fd as u32);
    put32(&mut a, 4, info.len() as u32);
    put64(&mut a, 8, info.as_mut_ptr() as u64);
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut a)?;
    Ok(info[64..].iter().copied().take_while(|&b| b != 0).collect())
}

fn prog_attach(cmd: c_int, lirc_fd: c_int, prog_fd: c_int) -> Result<c_int, std::io::Error> {
    let mut a: Attr = [0; 128];
    put32(&mut a, 0, lirc_fd as u32);
    put32(&mut a, 4, prog_fd as u32);
    put32(&mut a, 8, BPF_LIRC_MODE2);
    bpf(cmd, &mut a)
}

/// Detach our own decoder(s); other programs on the device are left alone.
/// Returns false if something could not be checked or detached.
fn detach_ours(lirc_fd: c_int, verbose: bool) -> bool {
    let mut ids = [0u32; 64];
    let mut a: Attr = [0; 128];
    put32(&mut a, 0, lirc_fd as u32);
    put32(&mut a, 4, BPF_LIRC_MODE2);
    put64(&mut a, 16, ids.as_mut_ptr() as u64);
    put32(&mut a, 24, ids.len() as u32);
    if let Err(e) = bpf(BPF_PROG_QUERY, &mut a) {
        warn(&format!("BPF_PROG_QUERY failed: {e}"));
        return false;
    }
    let cnt = (get32(&a, 24) as usize).min(ids.len());
    let mut ok = true;
    for &id in &ids[..cnt] {
        let mut g: Attr = [0; 128];
        put32(&mut g, 0, id);
        let fd = match bpf(BPF_PROG_GET_FD_BY_ID, &mut g) {
            Ok(fd) => fd,
            Err(e) => {
                warn(&format!("cannot open program {id}: {e}"));
                ok = false;
                continue;
            }
        };
        let result = prog_name(fd).and_then(|name| {
            if name != PROG_NAME {
                return Ok(false);
            }
            prog_attach(BPF_PROG_DETACH, lirc_fd, fd).map(|_| true)
        });
        match result {
            Ok(true) if verbose => println!("detached program {id}"),
            Ok(false) if verbose => println!("program {id} is not ours, left attached"),
            Ok(_) => {}
            Err(e) => {
                warn(&format!("detach {id} failed: {e}"));
                ok = false;
            }
        }
        unsafe { close(fd) };
    }
    ok
}

/// The rc device behind a lirc device. HDMI-CEC registers rc devices too, so the
/// IR receiver is not necessarily rc0.
fn rc_of_lirc(lirc: &str) -> Option<String> {
    let node = Path::new(lirc).file_name()?;
    let dev = fs::canonicalize(Path::new("/sys/class/lirc").join(node).join("device")).ok()?;
    let name = dev.file_name()?.to_str()?;
    name.starts_with("rc").then(|| name.to_string())
}

fn load_program(verbose: bool) -> Result<c_int, String> {
    // 1) the state map
    let mut m: Attr = [0; 128];
    put32(&mut m, 0, BPF_MAP_TYPE_ARRAY);
    put32(&mut m, 4, 4); // key size
    put32(&mut m, 8, prog::STATE_SIZE); // value size
    put32(&mut m, 12, 1); // max entries
    let map_fd = bpf(BPF_MAP_CREATE, &mut m).map_err(|e| format!("BPF_MAP_CREATE: {e}"))?;

    // 2) patch the LD_IMM64 map references
    let mut code = prog::PROG.to_vec();
    for &off in prog::MAP_RELOCS.iter() {
        code[off + 1] = (code[off + 1] & 0x0F) | (BPF_PSEUDO_MAP_FD << 4);
        code[off + 4..off + 8].copy_from_slice(&(map_fd as u32).to_le_bytes());
    }

    // 3) load
    let license = b"GPL\0";
    let mut log = vec![0u8; 1 << 16];
    let mut a: Attr = [0; 128];
    put32(&mut a, 0, BPF_PROG_TYPE_LIRC_MODE2);
    put32(&mut a, 4, (code.len() / 8) as u32);
    put64(&mut a, 8, code.as_ptr() as u64);
    put64(&mut a, 16, license.as_ptr() as u64);
    put32(&mut a, 24, 1); // log level
    put32(&mut a, 28, log.len() as u32);
    put64(&mut a, 32, log.as_mut_ptr() as u64);
    a[48..48 + PROG_NAME.len()].copy_from_slice(PROG_NAME);
    let r = bpf(BPF_PROG_LOAD, &mut a);
    unsafe { close(map_fd) }; // the program keeps its own reference
    match r {
        Ok(fd) => {
            if verbose {
                let end = log.iter().position(|&b| b == 0).unwrap_or(0);
                println!("verifier log ({end} bytes)\n{}", String::from_utf8_lossy(&log[..end]));
            }
            Ok(fd)
        }
        Err(e) => {
            let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
            Err(format!("BPF_PROG_LOAD: {e}\n{}", String::from_utf8_lossy(&log[..end])))
        }
    }
}

fn main() {
    let mut rc: Option<String> = None;
    let mut lirc = "/dev/lirc0".to_string();
    let mut detach_only = false;
    let mut verify_only = false;
    let mut verbose = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rc" => rc = Some(args.next().unwrap_or_else(|| usage())),
            "--lirc" => lirc = args.next().unwrap_or_else(|| usage()),
            "--detach" => detach_only = true,
            "--verify" => verify_only = true,
            "--kmsg" => KMSG.store(true, Ordering::Relaxed),
            "-v" => verbose = true,
            _ => usage(),
        }
    }

    if verify_only {
        // just load the program (kernel verifier check); nothing is attached
        match load_program(true) {
            Ok(_) => println!("verifier accepted the program"),
            Err(e) => die(&e),
        }
        return;
    }

    let lirc_file = match OpenOptions::new().read(true).write(true).open(&lirc) {
        Ok(f) => f,
        Err(e) => die(&format!("cannot open {lirc}: {e}")),
    };
    let lirc_fd = lirc_file.as_raw_fd();

    if detach_only {
        if !detach_ours(lirc_fd, verbose) {
            std::process::exit(1);
        }
        return;
    }

    // the lirc raw receiver must be enabled, or the BPF program is never run
    let rc = rc.or_else(|| rc_of_lirc(&lirc)).unwrap_or_else(|| {
        warn(&format!("cannot find the rc device of {lirc}, assuming rc0"));
        "rc0".to_string()
    });
    if let Err(e) = fs::write(format!("/sys/class/rc/{rc}/protocols"), "+lirc") {
        warn(&format!("could not enable lirc on {rc}: {e}"));
    }

    // load first: if the kernel rejects the new program, the old one stays attached
    let prog_fd = load_program(verbose).unwrap_or_else(|e| die(&e));
    detach_ours(lirc_fd, verbose);
    if let Err(e) = prog_attach(BPF_PROG_ATTACH, lirc_fd, prog_fd) {
        die(&format!("BPF_PROG_ATTACH: {e}"));
    }
    info(&format!("decoder attached to {lirc} ({rc})"));
}
