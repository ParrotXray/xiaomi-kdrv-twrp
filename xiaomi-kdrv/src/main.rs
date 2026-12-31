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
//! Usage: xiaomi-kdrv [--rc rc0] [--lirc /dev/lirc0] [--detach] [--verify] [-v]

mod prog;

use std::ffi::{c_int, c_long, c_void};
use std::fs::{self, OpenOptions};
use std::os::unix::io::AsRawFd;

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
const BPF_PROG_QUERY: c_int = 16;

const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_PROG_TYPE_LIRC_MODE2: u32 = 20;
const BPF_LIRC_MODE2: u32 = 16;
const BPF_PSEUDO_MAP_FD: u8 = 1;

/// sizeof(struct xiaomi_state) in bpf/xiaomi_core.h
const STATE_SIZE: u32 = 16;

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

fn detach_all(lirc_fd: c_int, verbose: bool) {
    let mut ids = [0u32; 64];
    let mut a: Attr = [0; 128];
    put32(&mut a, 0, lirc_fd as u32);
    put32(&mut a, 4, BPF_LIRC_MODE2);
    put64(&mut a, 16, ids.as_mut_ptr() as u64);
    put32(&mut a, 24, ids.len() as u32);
    if let Err(e) = bpf(BPF_PROG_QUERY, &mut a) {
        eprintln!("warning: BPF_PROG_QUERY failed: {e}");
        return;
    }
    let cnt = (get32(&a, 24) as usize).min(ids.len());
    for &id in &ids[..cnt] {
        let mut g: Attr = [0; 128];
        put32(&mut g, 0, id);
        match bpf(BPF_PROG_GET_FD_BY_ID, &mut g) {
            Ok(fd) => {
                let mut d: Attr = [0; 128];
                put32(&mut d, 0, lirc_fd as u32);
                put32(&mut d, 4, fd as u32);
                put32(&mut d, 8, BPF_LIRC_MODE2);
                match bpf(BPF_PROG_DETACH, &mut d) {
                    Ok(_) if verbose => println!("detached program {id}"),
                    Ok(_) => {}
                    Err(e) => eprintln!("warning: detach {id} failed: {e}"),
                }
                unsafe { close(fd) };
            }
            Err(e) => eprintln!("warning: cannot open program {id}: {e}"),
        }
    }
}

fn load_program(verbose: bool) -> Result<c_int, String> {
    // 1) the state map
    let mut m: Attr = [0; 128];
    put32(&mut m, 0, BPF_MAP_TYPE_ARRAY);
    put32(&mut m, 4, 4); // key size
    put32(&mut m, 8, STATE_SIZE); // value size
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
    a[48..48 + 6].copy_from_slice(b"xiaomi");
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
    let args: Vec<String> = std::env::args().collect();
    let mut rc = "rc0".to_string();
    let mut lirc = "/dev/lirc0".to_string();
    let mut detach_only = false;
    let mut verify_only = false;
    let mut verbose = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--rc" => {
                i += 1;
                rc = args.get(i).cloned().unwrap_or(rc);
            }
            "--lirc" => {
                i += 1;
                lirc = args.get(i).cloned().unwrap_or(lirc);
            }
            "--detach" => detach_only = true,
            "--verify" => verify_only = true,
            "-v" => verbose = true,
            _ => {
                eprintln!("usage: xiaomi-kdrv [--rc rc0] [--lirc /dev/lirc0] [--detach] [--verify] [-v]");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if verify_only {
        // just load the program (kernel verifier check); nothing is attached
        match load_program(true) {
            Ok(_) => println!("verifier accepted the program"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return;
    }

    // the lirc raw receiver must be enabled, or the BPF program is never run
    if let Err(e) = fs::write(format!("/sys/class/rc/{rc}/protocols"), "+lirc") {
        eprintln!("warning: could not enable lirc on {rc}: {e}");
    }

    let lirc_file = match OpenOptions::new().read(true).write(true).open(&lirc) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cannot open {lirc}: {e}");
            std::process::exit(1);
        }
    };
    let lirc_fd = lirc_file.as_raw_fd();

    detach_all(lirc_fd, verbose);
    if detach_only {
        return;
    }

    let prog_fd = match load_program(verbose) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    let mut a: Attr = [0; 128];
    put32(&mut a, 0, lirc_fd as u32);
    put32(&mut a, 4, prog_fd as u32);
    put32(&mut a, 8, BPF_LIRC_MODE2);
    if let Err(e) = bpf(BPF_PROG_ATTACH, &mut a) {
        eprintln!("BPF_PROG_ATTACH: {e}");
        std::process::exit(1);
    }
    println!("xiaomi decoder attached to {lirc}");

}
