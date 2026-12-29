//! Which devices a container may use. Cgroup v2 has no file for this, but asks an eBPF program
//! that is attached to the cgroup (`BPF_PROG_TYPE_CGROUP_DEVICE`).

use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceKind {
    Block,
    Char,
}

/// What a rule applies to. `None` stands for any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRule {
    pub allow: bool,
    pub kind: Option<DeviceKind>,
    pub major: Option<u32>,
    pub minor: Option<u32>,
    pub access: DeviceAccess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAccess {
    pub read: bool,
    pub write: bool,
    pub mknod: bool,
}

impl DeviceAccess {
    pub const ALL: Self = Self {
        read: true,
        write: true,
        mknod: true,
    };
    pub const MKNOD: Self = Self {
        read: false,
        write: false,
        mknod: true,
    };

    /// Read a combination of the letters `r`, `w` and `m`.
    pub fn parse(letters: &str) -> Option<Self> {
        let mut access = Self {
            read: false,
            write: false,
            mknod: false,
        };
        for letter in letters.chars() {
            match letter {
                'r' => access.read = true,
                'w' => access.write = true,
                'm' => access.mknod = true,
                _ => return None,
            }
        }
        Some(access)
    }

    /// As in `BPF_DEVCG_ACC_*`.
    fn bits(self) -> i32 {
        i32::from(self.mknod) | i32::from(self.read) << 1 | i32::from(self.write) << 2
    }
}

/// Rules to allow a device of the host, or all below a directory.
#[cfg(target_os = "linux")]
pub fn rules_for_host_device(path: &Path, access: DeviceAccess) -> io::Result<Vec<DeviceRule>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let mut rules = Vec::new();
    // Like a mount, this follows a link that is given, but not those in a directory.
    let mut found = vec![(path.to_path_buf(), fs::metadata(path)?)];
    while let Some((path, metadata)) = found.pop() {
        let file_type = metadata.file_type();
        if file_type.is_dir() {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                found.push((entry.path(), entry.metadata()?));
            }
            continue;
        }
        let kind = if file_type.is_block_device() {
            DeviceKind::Block
        } else if file_type.is_char_device() {
            DeviceKind::Char
        } else {
            continue;
        };
        // How the C library packs both numbers.
        let number = metadata.rdev();
        let major = (number >> 8 & 0xfff) | (number >> 32 & 0xffff_f000);
        let minor = (number & 0xff) | (number >> 12 & 0xffff_ff00);
        rules.push(DeviceRule {
            allow: true,
            kind: Some(kind),
            major: Some(major as u32),
            minor: Some(minor as u32),
            access,
        });
    }
    if rules.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a device"));
    }
    Ok(rules)
}

/// Elsewhere, containers are only simulated.
#[cfg(not(target_os = "linux"))]
pub fn rules_for_host_device(_: &Path, _: DeviceAccess) -> io::Result<Vec<DeviceRule>> {
    Ok(Vec::new())
}

/// The devices that every container may use: those in its `/dev`, and terminals. It may create any
/// device node, if it has the capability, but not open it. The same as in runc.
pub fn default_device_rules() -> Vec<DeviceRule> {
    let allow = |kind, major, minor, access| DeviceRule {
        allow: true,
        kind: Some(kind),
        major,
        minor,
        access,
    };
    let mut rules = vec![
        allow(DeviceKind::Char, None, None, DeviceAccess::MKNOD),
        allow(DeviceKind::Block, None, None, DeviceAccess::MKNOD),
    ];
    let usable = [
        (1, Some(3)), // null
        (1, Some(5)), // zero
        (1, Some(7)), // full
        (1, Some(8)), // random
        (1, Some(9)), // urandom
        (5, Some(0)), // tty
        (5, Some(2)), // ptmx
        (136, None),  // pts
    ];
    rules.extend(
        usable.map(|(major, minor)| allow(DeviceKind::Char, Some(major), minor, DeviceAccess::ALL)),
    );
    rules
}

/// Whether `rules` allow everything, as those of a privileged container do, so that nothing is lost
/// without a filter.
pub fn allows_all_devices(rules: &[DeviceRule]) -> bool {
    let mut allowed = 0;
    for rule in rules.iter().rev() {
        if !rule.allow {
            return false;
        }
        if (rule.kind, rule.major, rule.minor) == (None, None, None) {
            allowed |= rule.access.bits();
        }
        if allowed == DeviceAccess::ALL.bits() {
            return true;
        }
    }
    false
}

/// An eBPF instruction, as `struct bpf_insn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Instruction {
    pub code: u8,
    /// The target register in the lower four bits, and the source register in the upper ones.
    pub registers: u8,
    pub offset: i16,
    pub immediate: i32,
}

/// `LDX | MEM | W`: load 32 bits.
const LOAD: u8 = 0x61;
const AND: u8 = 0x54;
const SHIFT_RIGHT: u8 = 0x74;
const SET: u8 = 0xb4;
const JUMP_IF_NOT_EQUAL: u8 = 0x55;
const JUMP_IF_EQUAL: u8 = 0x15;
const COPY: u8 = 0xbc;
const EXIT: u8 = 0x95;

/// Holds the result when the program ends: 1 allows the access, 0 denies it.
const RESULT: u8 = 0;
/// Holds the address of `struct bpf_cgroup_dev_ctx` at the start.
const CONTEXT: u8 = 1;
const KIND: u8 = 2;
/// The kinds of access that no rule has allowed yet.
const WANTED: u8 = 3;
const MAJOR: u8 = 4;
const MINOR: u8 = 5;

fn instruction(code: u8, target: u8, source: u8, offset: i16, immediate: i32) -> Instruction {
    Instruction {
        code,
        registers: source << 4 | target,
        offset,
        immediate,
    }
}

/// Write the program for `rules`. For each kind of access, the last rule that applies decides.
/// Without one, it is denied.
pub fn device_program(rules: &[DeviceRule]) -> Vec<Instruction> {
    let mut program = vec![
        // The first field has the kind of device in its lower half, and the access in the upper.
        instruction(LOAD, KIND, CONTEXT, 0, 0),
        instruction(COPY, WANTED, KIND, 0, 0),
        instruction(AND, KIND, 0, 0, 0xffff),
        instruction(SHIFT_RIGHT, WANTED, 0, 0, 16),
        instruction(LOAD, MAJOR, CONTEXT, 4, 0),
        instruction(LOAD, MINOR, CONTEXT, 8, 0),
    ];
    for rule in rules.iter().rev() {
        let kind = rule.kind.map(|kind| match kind {
            DeviceKind::Block => 1,
            DeviceKind::Char => 2,
        });
        let number = |number: Option<u32>| match number.map(i32::try_from) {
            None => Ok(None),
            Some(Ok(number)) => Ok(Some(number)),
            Some(Err(_)) => Err(()),
        };
        // The kernel has no such large numbers.
        let (Ok(major), Ok(minor)) = (number(rule.major), number(rule.minor)) else {
            continue;
        };
        let conditions: Vec<(u8, i32)> = [(KIND, kind), (MAJOR, major), (MINOR, minor)]
            .into_iter()
            .filter_map(|(register, value)| Some((register, value?)))
            .collect();

        let access = rule.access.bits();
        let action = if rule.allow {
            vec![
                instruction(AND, WANTED, 0, 0, !access),
                instruction(JUMP_IF_NOT_EQUAL, WANTED, 0, 2, 0),
                instruction(SET, RESULT, 0, 0, 1),
                instruction(EXIT, 0, 0, 0, 0),
            ]
        } else {
            vec![
                instruction(COPY, RESULT, WANTED, 0, 0),
                instruction(AND, RESULT, 0, 0, access),
                instruction(JUMP_IF_EQUAL, RESULT, 0, 2, 0),
                instruction(SET, RESULT, 0, 0, 0),
                instruction(EXIT, 0, 0, 0, 0),
            ]
        };
        // Where a condition does not hold, the next rule follows.
        let length = conditions.len() + action.len();
        for (position, (register, value)) in conditions.into_iter().enumerate() {
            let rest = (length - position - 1) as i16;
            program.push(instruction(JUMP_IF_NOT_EQUAL, register, 0, rest, value));
        }
        program.extend(action);
    }
    program.push(instruction(SET, RESULT, 0, 0, 0));
    program.push(instruction(EXIT, 0, 0, 0, 0));
    program
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOCK: u32 = 1;
    const CHAR: u32 = 2;

    /// Run a program as the kernel would, for the instructions that are used here. Fails like the
    /// kernel's verifier if it reads a register that was never set, or runs past the end.
    fn run(
        program: &[Instruction],
        kind: u32,
        major: u32,
        minor: u32,
        access: &str,
    ) -> Option<bool> {
        let access = DeviceAccess::parse(access)?.bits() as u32;
        let context = [access << 16 | kind, major, minor];
        let mut registers: [Option<u64>; 11] = [None; 11];
        let mut at = 0usize;
        loop {
            let i = program.get(at)?;
            let (target, source) = (usize::from(i.registers & 15), usize::from(i.registers >> 4));
            // Comparisons extend the sign to 64 bits, and calculations are done with 32.
            let immediate = i64::from(i.immediate) as u64;
            let mut jump = false;
            match i.code {
                LOAD => {
                    assert_eq!((source, i.offset % 4), (usize::from(CONTEXT), 0));
                    registers[target] = Some(u64::from(*context.get(i.offset as usize / 4)?));
                }
                AND => registers[target] = Some(registers[target]? & u64::from(i.immediate as u32)),
                SHIFT_RIGHT => registers[target] = Some(registers[target]? >> i.immediate),
                SET => registers[target] = Some(u64::from(i.immediate as u32)),
                COPY => registers[target] = Some(registers[source]?),
                JUMP_IF_NOT_EQUAL => jump = registers[target]? != immediate,
                JUMP_IF_EQUAL => jump = registers[target]? == immediate,
                EXIT => return registers[0].map(|result| result == 1),
                _ => return None,
            }
            at += 1 + if jump {
                usize::try_from(i.offset).ok()?
            } else {
                0
            };
        }
    }

    /// What the rules mean, without a program.
    fn expected(rules: &[DeviceRule], kind: u32, major: u32, minor: u32, access: &str) -> bool {
        access.chars().all(|letter| {
            let rule = rules.iter().rfind(|rule| {
                let has_letter = match letter {
                    'r' => rule.access.read,
                    'w' => rule.access.write,
                    _ => rule.access.mknod,
                };
                has_letter
                    && rule
                        .kind
                        .is_none_or(|k| (k == DeviceKind::Block) == (kind == BLOCK))
                    && rule.major.is_none_or(|m| m == major)
                    && rule.minor.is_none_or(|m| m == minor)
            });
            rule.is_some_and(|rule| rule.allow)
        })
    }

    #[test]
    fn only_rules_without_exceptions_allow_all_devices() {
        let rule = |allow, major, access| DeviceRule {
            allow,
            kind: None,
            major,
            minor: None,
            access,
        };
        let all = rule(true, None, DeviceAccess::ALL);
        let nothing = rule(false, None, DeviceAccess::ALL);
        let one = rule(true, Some(1), DeviceAccess::ALL);
        let mknod = rule(true, None, DeviceAccess::MKNOD);
        assert!(allows_all_devices(&[
            nothing.clone(),
            all.clone(),
            one.clone()
        ]));
        for rules in [
            vec![],
            vec![nothing.clone(), one, mknod],
            vec![all.clone(), rule(false, Some(8), DeviceAccess::MKNOD)],
            vec![all, nothing],
            default_device_rules(),
        ] {
            assert!(!allows_all_devices(&rules), "{rules:?}");
        }
    }

    #[test]
    fn containers_can_use_the_usual_devices_only() {
        let program = device_program(&default_device_rules());
        let may = |kind, major, minor, access| run(&program, kind, major, minor, access);
        for minor in [3, 5, 7, 8, 9] {
            assert_eq!(may(CHAR, 1, minor, "rw"), Some(true), "{minor}");
        }
        assert_eq!(may(CHAR, 5, 0, "rw"), Some(true));
        assert_eq!(may(CHAR, 5, 2, "rwm"), Some(true));
        assert_eq!(may(CHAR, 136, 77, "w"), Some(true));
        // The host's memory, kernel log, console and disks.
        for (kind, major, minor) in [
            (CHAR, 1, 1),
            (CHAR, 1, 11),
            (CHAR, 5, 1),
            (BLOCK, 8, 0),
            (BLOCK, 1, 3),
        ] {
            for access in ["r", "w", "rw", "rm"] {
                assert_eq!(
                    may(kind, major, minor, access),
                    Some(false),
                    "{major}:{minor} {access}"
                );
            }
            assert_eq!(may(kind, major, minor, "m"), Some(true));
        }
    }

    #[test]
    fn the_last_rule_that_applies_decides() {
        let rule = |allow, kind, major, minor, access: &str| DeviceRule {
            allow,
            kind,
            major,
            minor,
            access: DeviceAccess::parse(access).unwrap_or(DeviceAccess::ALL),
        };
        let (block, char) = (Some(DeviceKind::Block), Some(DeviceKind::Char));
        let lists = [
            vec![],
            vec![rule(true, None, None, None, "rwm")],
            vec![
                rule(true, None, None, None, "rwm"),
                rule(false, block, Some(8), None, "w"),
            ],
            vec![
                rule(false, None, None, None, "rwm"),
                rule(true, char, Some(10), Some(200), "rw"),
            ],
            // Several rules can allow one access together.
            vec![
                rule(true, char, None, None, "r"),
                rule(true, None, Some(10), None, "w"),
            ],
            vec![
                rule(true, char, Some(10), None, "rw"),
                rule(false, char, Some(10), Some(200), "w"),
                rule(true, None, None, Some(200), "m"),
            ],
            vec![
                rule(true, None, None, None, "rwm"),
                rule(false, None, None, None, "rwm"),
            ],
            vec![rule(true, None, None, None, "")],
            vec![rule(true, None, Some(u32::MAX), None, "rwm")],
        ];
        for rules in lists {
            let program = device_program(&rules);
            for kind in [BLOCK, CHAR] {
                for major in [0, 8, 10] {
                    for minor in [0, 200] {
                        for access in ["r", "w", "m", "rw", "rm", "wm", "rwm"] {
                            assert_eq!(
                                run(&program, kind, major, minor, access),
                                Some(expected(&rules, kind, major, minor, access)),
                                "{kind} {major}:{minor} {access} with {rules:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn devices_of_the_host_are_allowed_by_number() -> io::Result<()> {
        let read = DeviceAccess {
            read: true,
            write: false,
            mknod: false,
        };
        let null = DeviceRule {
            allow: true,
            kind: Some(DeviceKind::Char),
            major: Some(1),
            minor: Some(3),
            access: read,
        };
        assert_eq!(
            rules_for_host_device(Path::new("/dev/null"), read)?,
            std::slice::from_ref(&null)
        );
        for path in ["/etc/passwd", "/etc/ssl", "/dev/does-not-exist"] {
            assert!(
                rules_for_host_device(Path::new(path), read).is_err(),
                "{path}"
            );
        }
        Ok(())
    }

    #[test]
    fn instructions_have_the_size_that_the_kernel_reads() {
        assert_eq!(std::mem::size_of::<Instruction>(), 8);
        assert_eq!(DeviceAccess::parse("rx"), None);
    }
}
