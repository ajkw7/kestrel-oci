//! The program that holds a pod's shared PID namespace: PID 1, which nothing in the pod can kill
//! and which adopts orphans. It is built from a few instructions, so that nodes need no image or
//! extra binary for it, and so that a container that looks into it finds nothing of the runtime's.
#![allow(unsafe_code)]

// `sigaction(SIGCHLD, SIG_IGN)`, which makes the kernel reap orphans, then wait forever.
#[cfg(target_arch = "x86_64")]
std::arch::global_asm!(
    ".pushsection .rodata.kestrel_pause, \"a\"",
    ".balign 8",
    "kestrel_pause_start:",
    "mov edi, 17",
    "lea rsi, [rip + 3f]",
    "xor edx, edx",
    "mov r10d, 8",
    "mov eax, 13", // rt_sigaction
    "syscall",
    "2:",
    "mov eax, 34", // pause
    "syscall",
    "jmp 2b",
    ".balign 8",
    "3:",
    ".quad 1, 0, 0, 0", // SIG_IGN, no flags, no restorer, empty mask
    "kestrel_pause_end:",
    ".popsection",
);

#[cfg(target_arch = "aarch64")]
std::arch::global_asm!(
    ".pushsection .rodata.kestrel_pause, \"a\"",
    ".balign 8",
    "kestrel_pause_start:",
    "mov x0, #17",
    "adr x1, 3f",
    "mov x2, #0",
    "mov x3, #8",
    "mov x8, #134", // rt_sigaction
    "svc #0",
    "2:",
    "mov x0, #0",
    "mov x1, #0",
    "mov x2, #0",
    "mov x3, #0",
    "mov x4, #0",
    "mov x8, #73", // ppoll of nothing: there is no pause
    "svc #0",
    "b 2b",
    ".balign 8",
    "3:",
    ".quad 1, 0, 0, 0",
    "kestrel_pause_end:",
    ".popsection",
);

/// The program as a static ELF executable, or `None` on other architectures.
pub fn program() -> Option<Vec<u8>> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        extern "C" {
            static kestrel_pause_start: u8;
            static kestrel_pause_end: u8;
        }
        // SAFETY: the symbols enclose the bytes assembled above, which nothing changes.
        let code = unsafe {
            let start = &raw const kestrel_pause_start;
            let length = (&raw const kestrel_pause_end).offset_from(start) as usize;
            std::slice::from_raw_parts(start, length)
        };
        let machine = if cfg!(target_arch = "aarch64") {
            libc::EM_AARCH64
        } else {
            libc::EM_X86_64
        };
        Some(executable(machine, code))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    None
}

/// Wrap position-independent code in an ELF file with a single segment.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn executable(machine: u16, code: &[u8]) -> Vec<u8> {
    const HEADERS: u64 = 64 + 56;
    const ADDRESS: u64 = 0x40_0000;
    let size = HEADERS + code.len() as u64;
    let mut file = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
    for half in [libc::ET_EXEC, machine] {
        file.extend(half.to_le_bytes());
    }
    file.extend(1u32.to_le_bytes());
    // Entry point, and offsets of the program and section headers.
    for wide in [ADDRESS + HEADERS, 64, 0] {
        file.extend(wide.to_le_bytes());
    }
    file.extend(0u32.to_le_bytes());
    // Sizes and numbers of headers.
    for half in [64u16, 56, 1, 0, 0, 0] {
        file.extend(half.to_le_bytes());
    }
    // The segment is the whole file, readable and executable.
    for word in [libc::PT_LOAD, libc::PF_R | libc::PF_X] {
        file.extend(word.to_le_bytes());
    }
    for wide in [0, ADDRESS, ADDRESS, size, size, 0x1_0000] {
        file.extend(wide.to_le_bytes());
    }
    file.extend(code);
    file
}
