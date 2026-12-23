//! Compiles seccomp profiles to the BPF programs that the kernel runs at every system call.
#![allow(unsafe_code)]

use std::collections::BTreeMap;
use std::io;

use serde::{Deserialize, Serialize};

use super::syscall_table;
use crate::seccomp::{SeccompAction, SeccompArg, SeccompOperator, SeccompProfile, SeccompRule};
use crate::RuntimeError;

/// `AUDIT_ARCH_*` of the architecture this was built for. `None` where its system call numbers
/// are not known, so that no profile can be enforced.
const NATIVE_ARCH: Option<u32> = if cfg!(target_arch = "x86_64") {
    Some(0xc000_003e)
} else if cfg!(target_arch = "aarch64") {
    Some(0xc000_00b7)
} else {
    None
};

/// On x86-64, set in the numbers of the x32 ABI, which are otherwise the same.
const X32_BIT: u32 = 0x4000_0000;

// Offsets in `struct seccomp_data`. The arguments are 64 bits wide, low half first.
const NR: u32 = 0;
const ARCH: u32 = 4;
const ARGS: u32 = 16;

const LOAD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const AND: u16 = (libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16;
const JUMP: u16 = (libc::BPF_JMP | libc::BPF_JA) as u16;
const IF_EQUAL: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const IF_GREATER: u16 = (libc::BPF_JMP | libc::BPF_JGT | libc::BPF_K) as u16;
const IF_NOT_LESS: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
const RETURN: u16 = (libc::BPF_RET | libc::BPF_K) as u16;

/// The kernel's limit on the length of a program.
const MAX_INSTRUCTIONS: usize = 4096;

fn invalid(problem: impl std::fmt::Display) -> RuntimeError {
    RuntimeError::InvalidConfig(format!("seccomp profile: {problem}"))
}

/// A compiled profile.
#[derive(Clone, Serialize, Deserialize)]
pub struct SeccompFilter {
    #[serde(with = "instructions")]
    program: Vec<libc::sock_filter>,
    flags: libc::c_ulong,
}

/// Passes a program on to the helper.
mod instructions {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        program: &[libc::sock_filter],
        to: S,
    ) -> Result<S::Ok, S::Error> {
        to.collect_seq(program.iter().map(|i| (i.code, i.jt, i.jf, i.k)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        from: D,
    ) -> Result<Vec<libc::sock_filter>, D::Error> {
        let program = Vec::<(u16, u8, u8, u32)>::deserialize(from)?;
        Ok(program
            .into_iter()
            .map(|(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k })
            .collect())
    }
}

/// Rules for one system call: conditions with what they lead to, and what happens otherwise.
#[derive(Default)]
struct Decision<'a> {
    conditional: Vec<(Vec<&'a SeccompArg>, u32)>,
    otherwise: Option<u32>,
}

impl SeccompFilter {
    /// Fails if the profile asks for something that would not be enforced.
    pub fn compile(profile: &SeccompProfile) -> Result<Self, RuntimeError> {
        let arch =
            NATIVE_ARCH.ok_or_else(|| invalid("seccomp is not supported on this architecture"))?;
        let mut flags = 0;
        for flag in profile.flags.iter().flatten() {
            flags |= match flag.as_str() {
                "SECCOMP_FILTER_FLAG_TSYNC" => libc::SECCOMP_FILTER_FLAG_TSYNC,
                "SECCOMP_FILTER_FLAG_LOG" => libc::SECCOMP_FILTER_FLAG_LOG,
                "SECCOMP_FILTER_FLAG_SPEC_ALLOW" => libc::SECCOMP_FILTER_FLAG_SPEC_ALLOW,
                _ => return Err(invalid(format!("unsupported flag {flag}"))),
            };
        }
        let default = return_value(profile.default_action, profile.default_errno_ret)?;

        let mut newest = None;
        let mut decisions = BTreeMap::new();
        for rule in profile.syscalls.iter().flatten() {
            newest = newest.max(add_rule(
                &mut decisions,
                rule,
                profile.default_action,
                default,
            )?);
        }

        let mut program = vec![
            load(ARCH),
            branch(IF_EQUAL, arch, 1, 0),
            // Other architectures have other numbers. Not even `architectures` lets them in.
            give(libc::SECCOMP_RET_KILL_PROCESS),
            load(NR),
        ];
        if cfg!(target_arch = "x86_64") {
            program.push(branch(IF_NOT_LESS, X32_BIT, 0, 1));
            program.push(give(libc::SECCOMP_RET_KILL_PROCESS));
        }
        if let (SeccompAction::Errno, Some(newest)) = (profile.default_action, newest) {
            // The profile's author did not know of newer calls. Programs try something else if a
            // call does not exist, but often give up if it is forbidden.
            program.push(branch(IF_GREATER, newest, 0, 1));
            program.push(give(libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
        }
        for (number, decision) in &decisions {
            let mut block = Vec::new();
            for (args, value) in &decision.conditional {
                block.extend(check_args(args, *value));
            }
            block.push(give(decision.otherwise.unwrap_or(default)));
            // Conditional jumps reach only 255 instructions far.
            match u8::try_from(block.len()) {
                Ok(length) => program.push(branch(IF_EQUAL, *number, 0, length)),
                Err(_) => {
                    program.push(branch(IF_EQUAL, *number, 1, 0));
                    program.push(instruction(JUMP, block.len() as u32, 0, 0));
                }
            }
            program.append(&mut block);
        }
        program.push(give(default));
        if program.len() > MAX_INSTRUCTIONS {
            return Err(invalid("too many rules"));
        }
        Ok(Self { program, flags })
    }

    /// Apply the filter to the calling thread and to what it executes. Without `CAP_SYS_ADMIN`
    /// this needs `no_new_privs`.
    pub fn install(&self) -> Result<(), RuntimeError> {
        let program = libc::sock_fprog {
            len: self.program.len() as libc::c_ushort,
            filter: self.program.as_ptr().cast_mut(),
        };
        // SAFETY: `program` describes a live array, which the kernel only reads.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                self.flags,
                &program as *const libc::sock_fprog,
            )
        };
        if rc != 0 {
            return Err(RuntimeError::Syscall {
                op: "seccomp".to_string(),
                source: io::Error::last_os_error(),
            });
        }
        Ok(())
    }
}

/// Add `rule` to the decisions about its system calls. Returns the highest of their numbers.
fn add_rule<'a>(
    decisions: &mut BTreeMap<u32, Decision<'a>>,
    rule: &'a SeccompRule,
    default_action: SeccompAction,
    default: u32,
) -> Result<Option<u32>, RuntimeError> {
    let value = return_value(rule.action, rule.errno_ret)?;
    let args = rule.args.as_deref().unwrap_or_default();
    if let Some(arg) = args.iter().find(|arg| arg.index > 5) {
        return Err(invalid(format!(
            "system calls have no argument {}",
            arg.index
        )));
    }
    let lenient = |action| matches!(action, SeccompAction::Allow | SeccompAction::Log);
    let mut newest = None;
    for name in &rule.names {
        let Some(number) = syscall_table::number(name) else {
            // Fine if the kernel has no such call, or if it is not going to be allowed.
            if !syscall_table::exists(name) && lenient(default_action) && !lenient(rule.action) {
                return Err(invalid(format!(
                    "cannot restrict unknown system call '{name}'"
                )));
            }
            tracing::debug!("seccomp profile names system call '{name}', which is unknown here");
            continue;
        };
        newest = newest.max(Some(number));
        if value == default {
            continue;
        }
        let decision: &mut Decision = decisions.entry(number).or_default();
        if args.is_empty() {
            if decision.otherwise.is_some_and(|other| other != value) {
                return Err(invalid(format!("contradictory rules for '{name}'")));
            }
            decision.otherwise = Some(value);
            continue;
        }
        // As in runc: conditions on different arguments must all apply, but if there are several
        // on one argument, any of them will do.
        let repeated = args
            .iter()
            .enumerate()
            .any(|(i, arg)| args[..i].iter().any(|earlier| earlier.index == arg.index));
        if repeated {
            decision
                .conditional
                .extend(args.iter().map(|arg| (vec![arg], value)));
        } else {
            decision.conditional.push((args.iter().collect(), value));
        }
    }
    Ok(newest)
}

/// What a filter returns to the kernel for an action.
fn return_value(action: SeccompAction, data: Option<u32>) -> Result<u32, RuntimeError> {
    let takes_data = matches!(action, SeccompAction::Errno | SeccompAction::Trace);
    if data.is_some() && !takes_data {
        return Err(invalid(
            "only SCMP_ACT_ERRNO and SCMP_ACT_TRACE take an errnoRet",
        ));
    }
    let data = data.unwrap_or(libc::EPERM as u32);
    if data > libc::SECCOMP_RET_DATA {
        return Err(invalid(format!("errnoRet {data} is too large")));
    }
    Ok(match action {
        SeccompAction::KillThread => libc::SECCOMP_RET_KILL_THREAD,
        SeccompAction::KillProcess => libc::SECCOMP_RET_KILL_PROCESS,
        SeccompAction::Trap => libc::SECCOMP_RET_TRAP,
        SeccompAction::Errno => libc::SECCOMP_RET_ERRNO | data,
        SeccompAction::Trace => libc::SECCOMP_RET_TRACE | data,
        SeccompAction::Allow => libc::SECCOMP_RET_ALLOW,
        SeccompAction::Log => libc::SECCOMP_RET_LOG,
        SeccompAction::Notify => return Err(invalid("SCMP_ACT_NOTIFY is not supported")),
    })
}

fn instruction(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

fn load(offset: u32) -> libc::sock_filter {
    instruction(LOAD, offset, 0, 0)
}

fn give(value: u32) -> libc::sock_filter {
    instruction(RETURN, value, 0, 0)
}

/// Compare the loaded value with `k` and skip `yes` or `no` instructions.
fn branch(code: u16, k: u32, yes: u8, no: u8) -> libc::sock_filter {
    instruction(code, k, yes, no)
}

/// Where a comparison leads: to the next instruction, or to the outcome of the condition.
#[derive(Clone, Copy, PartialEq)]
enum Then {
    Next,
    Holds,
    Fails,
}

/// Instructions that return `value` if all of `args` apply, and run on past their end if not.
fn check_args(args: &[&SeccompArg], value: u32) -> Vec<libc::sock_filter> {
    use Then::{Fails, Holds, Next};
    let mut code = Vec::new();
    // Backwards, as the distance to the end must be known.
    code.push(give(value));
    for arg in args.iter().rev() {
        let (low, high) = (arg.value as u32, (arg.value >> 32) as u32);
        let at = ARGS + 8 * arg.index;
        let mut steps = Vec::new();
        // Halves can only be compared one at a time.
        match arg.op {
            SeccompOperator::Equal => {
                steps.push((load(at + 4), None));
                steps.push((branch(IF_EQUAL, high, 0, 0), Some((Next, Fails))));
                steps.push((load(at), None));
                steps.push((branch(IF_EQUAL, low, 0, 0), Some((Holds, Fails))));
            }
            SeccompOperator::NotEqual => {
                steps.push((load(at + 4), None));
                steps.push((branch(IF_EQUAL, high, 0, 0), Some((Next, Holds))));
                steps.push((load(at), None));
                steps.push((branch(IF_EQUAL, low, 0, 0), Some((Fails, Holds))));
            }
            SeccompOperator::MaskedEqual => {
                let (low_bits, high_bits) = (arg.value_two as u32, (arg.value_two >> 32) as u32);
                steps.push((load(at + 4), None));
                steps.push((instruction(AND, high, 0, 0), None));
                steps.push((branch(IF_EQUAL, high_bits, 0, 0), Some((Next, Fails))));
                steps.push((load(at), None));
                steps.push((instruction(AND, low, 0, 0), None));
                steps.push((branch(IF_EQUAL, low_bits, 0, 0), Some((Holds, Fails))));
            }
            SeccompOperator::Greater
            | SeccompOperator::GreaterOrEqual
            | SeccompOperator::Less
            | SeccompOperator::LessOrEqual => {
                let above = matches!(
                    arg.op,
                    SeccompOperator::Greater | SeccompOperator::GreaterOrEqual
                );
                let (if_above, if_below) = if above {
                    (Holds, Fails)
                } else {
                    (Fails, Holds)
                };
                // `<` is the opposite of `>=`, and `<=` that of `>`.
                let last = match arg.op {
                    SeccompOperator::Greater | SeccompOperator::LessOrEqual => IF_GREATER,
                    _ => IF_NOT_LESS,
                };
                steps.push((load(at + 4), None));
                steps.push((branch(IF_GREATER, high, 0, 0), Some((if_above, Next))));
                steps.push((branch(IF_EQUAL, high, 0, 0), Some((Next, if_below))));
                steps.push((load(at), None));
                steps.push((branch(last, low, 0, 0), Some((if_above, if_below))));
            }
        }
        // `code` holds what comes after this condition, so its length is the way to the end.
        let rest = code.len();
        let count = steps.len();
        let mut checked: Vec<_> = steps
            .into_iter()
            .enumerate()
            .map(|(i, (mut instruction, outcome))| {
                let left = count - i - 1;
                // At most 6 conditions of 6 instructions each: this always fits.
                let distance = |then| match then {
                    Next => 0,
                    Holds => left as u8,
                    Fails => (left + rest) as u8,
                };
                if let Some((yes, no)) = outcome {
                    instruction.jt = distance(yes);
                    instruction.jf = distance(no);
                }
                instruction
            })
            .collect();
        checked.append(&mut code);
        code = checked;
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    /// Run a filter as the kernel does.
    fn run(filter: &SeccompFilter, arch: u32, nr: u32, args: [u64; 6]) -> Result<u32, String> {
        let mut accumulator = 0u32;
        let mut at = 0;
        loop {
            let step = filter.program.get(at).ok_or("ran past the end")?;
            at += 1;
            let mut jump =
                |condition: bool| at += usize::from(if condition { step.jt } else { step.jf });
            match step.code {
                LOAD => {
                    accumulator = match step.k {
                        NR => nr,
                        ARCH => arch,
                        offset => {
                            let arg = args[(offset - ARGS) as usize / 8];
                            (arg >> (8 * ((offset - ARGS) % 8))) as u32
                        }
                    }
                }
                AND => accumulator &= step.k,
                JUMP => at += step.k as usize,
                IF_EQUAL => jump(accumulator == step.k),
                IF_GREATER => jump(accumulator > step.k),
                IF_NOT_LESS => jump(accumulator >= step.k),
                RETURN => return Ok(step.k),
                other => return Err(format!("unknown instruction {other}")),
            }
        }
    }

    fn call(filter: &SeccompFilter, name: &str, args: [u64; 6]) -> Result<u32, Box<dyn Error>> {
        let number = syscall_table::number(name).ok_or("no such call")?;
        Ok(run(filter, NATIVE_ARCH.ok_or("no arch")?, number, args)?)
    }

    fn compile(json: &str) -> Result<SeccompFilter, Box<dyn Error>> {
        Ok(SeccompFilter::compile(&serde_json::from_str(json)?)?)
    }

    const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
    const KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;
    const EPERM: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    const ENOSYS: u32 = libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32;

    #[test]
    fn every_operator_compares_all_64_bits() -> Result<(), Box<dyn Error>> {
        let values = [
            0,
            1,
            5,
            6,
            1 << 32,
            (1 << 32) + 5,
            (1 << 32) + 6,
            (2 << 32) + 5,
            u64::MAX,
        ];
        type Check = fn(u64, u64) -> bool;
        let operators: [(&str, Check); 7] = [
            ("NE", |a, b| a != b),
            ("LT", |a, b| a < b),
            ("LE", |a, b| a <= b),
            ("EQ", |a, b| a == b),
            ("GE", |a, b| a >= b),
            ("GT", |a, b| a > b),
            ("MASKED_EQ", |a, b| a & b == 4),
        ];
        for (operator, check) in operators {
            for value in values {
                // A second condition, so that the outcome of the first is not at the end.
                let filter = compile(&format!(
                    r#"{{ "defaultAction": "SCMP_ACT_KILL_PROCESS", "syscalls": [{{
                        "names": ["read"], "action": "SCMP_ACT_ALLOW", "args": [
                            {{ "index": 3, "value": {value}, "valueTwo": 4, "op": "SCMP_CMP_{operator}" }},
                            {{ "index": 5, "value": 7, "op": "SCMP_CMP_EQ" }}] }}] }}"#
                ))?;
                for arg in values {
                    let expected = if check(arg, value) { ALLOW } else { KILL };
                    assert_eq!(
                        call(&filter, "read", [9, 9, 9, arg, 9, 7])?,
                        expected,
                        "{arg} {operator} {value}"
                    );
                    assert_eq!(call(&filter, "read", [9, 9, 9, arg, 9, 8])?, KILL);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn rules_are_combined_as_by_runc() -> Result<(), Box<dyn Error>> {
        let filter = compile(
            r#"{ "defaultAction": "SCMP_ACT_ERRNO", "defaultErrnoRet": 5, "syscalls": [
                { "names": ["read", "chown32", "from_the_future"], "action": "SCMP_ACT_ALLOW" },
                { "names": ["write"], "action": "SCMP_ACT_ERRNO", "errnoRet": 9 },
                { "names": ["write"], "action": "SCMP_ACT_ALLOW",
                  "args": [{ "index": 0, "value": 1, "op": "SCMP_CMP_EQ" },
                           { "index": 0, "value": 2, "op": "SCMP_CMP_EQ" }] },
                { "names": ["openat2"], "action": "SCMP_ACT_KILL_PROCESS" }] }"#,
        )?;
        let errno = |code| libc::SECCOMP_RET_ERRNO | code;
        assert_eq!(call(&filter, "read", [0; 6])?, ALLOW);
        assert_eq!(call(&filter, "write", [1, 0, 0, 0, 0, 0])?, ALLOW);
        assert_eq!(call(&filter, "write", [2, 0, 0, 0, 0, 0])?, ALLOW);
        assert_eq!(call(&filter, "write", [3, 0, 0, 0, 0, 0])?, errno(9));
        assert_eq!(call(&filter, "close", [0; 6])?, errno(5));
        assert_eq!(call(&filter, "openat2", [0; 6])?, KILL);
        // Newer than anything in the profile.
        assert_eq!(call(&filter, "faccessat2", [0; 6])?, ENOSYS);
        // Calls with other numbers must not pass as harmless ones.
        assert_eq!(run(&filter, 0x4000_0003, 3, [0; 6])?, KILL);
        if cfg!(target_arch = "x86_64") {
            assert_eq!(run(&filter, 0xc000_003e, X32_BIT, [0; 6])?, KILL);
        }
        Ok(())
    }

    #[test]
    fn long_blocks_are_skipped_whole() -> Result<(), Box<dyn Error>> {
        let conditions: Vec<String> = (10..110)
            .map(|value| {
                format!(
                    r#"{{ "names": ["read"], "action": "SCMP_ACT_ALLOW",
                         "args": [{{ "index": 0, "value": {value}, "op": "SCMP_CMP_EQ" }}] }}"#
                )
            })
            .collect();
        let filter = compile(&format!(
            r#"{{ "defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{},
                {{ "names": ["write", "openat2"], "action": "SCMP_ACT_ALLOW" }}] }}"#,
            conditions.join(",")
        ))?;
        assert_eq!(call(&filter, "read", [109, 0, 0, 0, 0, 0])?, ALLOW);
        assert_eq!(call(&filter, "read", [110, 0, 0, 0, 0, 0])?, EPERM);
        assert_eq!(call(&filter, "write", [0; 6])?, ALLOW);
        Ok(())
    }

    #[test]
    fn profiles_that_cannot_be_enforced_are_refused() {
        for (profile, named) in [
            (r#"{ "defaultAction": "SCMP_ACT_NOTIFY" }"#, "NOTIFY"),
            (
                r#"{ "defaultAction": "SCMP_ACT_ALLOW", "flags": ["SECCOMP_FILTER_FLAG_NEW"] }"#,
                "FLAG_NEW",
            ),
            (
                r#"{ "defaultAction": "SCMP_ACT_ALLOW",
                     "syscalls": [{ "names": ["from_the_future"], "action": "SCMP_ACT_ERRNO" }] }"#,
                "from_the_future",
            ),
            (
                r#"{ "defaultAction": "SCMP_ACT_ERRNO", "syscalls": [
                     { "names": ["read"], "action": "SCMP_ACT_ALLOW" },
                     { "names": ["read"], "action": "SCMP_ACT_KILL" }] }"#,
                "read",
            ),
            (r#"{ "defaultAction": "SCMP_ACT_TYPO" }"#, "SCMP_ACT_TYPO"),
        ] {
            let error = compile(profile)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(error.contains(named), "{profile}: {error:?}");
        }
        // It does not exist here, so nothing is left unrestricted.
        assert!(compile(
            r#"{ "defaultAction": "SCMP_ACT_ALLOW",
                 "syscalls": [{ "names": ["chown32"], "action": "SCMP_ACT_ERRNO" }] }"#
        )
        .is_ok());
    }

    #[test]
    fn the_default_profile_follows_the_capabilities() -> Result<(), Box<dyn Error>> {
        let filter = |capabilities: &[&str]| {
            let capabilities: Vec<String> = capabilities.iter().map(|c| (*c).to_string()).collect();
            SeccompFilter::compile(&SeccompProfile::runtime_default(&capabilities))
        };
        let plain = filter(&[])?;
        let clone_thread = [0x3d_0f00, 0, 0, 0, 0, 0];
        let clone_user_namespace = [0x1000_0000, 0, 0, 0, 0, 0];
        for (name, args, expected) in [
            ("execve", [0; 6], ALLOW),
            ("clone", clone_thread, ALLOW),
            ("clone", clone_user_namespace, EPERM),
            ("clone3", [0; 6], ENOSYS),
            ("unshare", [0; 6], EPERM),
            ("mount", [0; 6], EPERM),
            ("bpf", [0; 6], EPERM),
            ("keyctl", [0; 6], EPERM),
            ("io_uring_setup", [0; 6], EPERM),
            ("socket", [2, 0, 0, 0, 0, 0], ALLOW),
            ("socket", [40, 0, 0, 0, 0, 0], EPERM),
            ("personality", [0xffff_ffff, 0, 0, 0, 0, 0], ALLOW),
            ("personality", [0x4_0000, 0, 0, 0, 0, 0], EPERM),
        ] {
            assert_eq!(call(&plain, name, args)?, expected, "{name} {args:?}");
        }
        let admin = filter(&["CAP_SYS_ADMIN"])?;
        for name in ["mount", "unshare", "clone3"] {
            assert_eq!(call(&admin, name, [0; 6])?, ALLOW, "{name}");
        }
        assert_eq!(call(&admin, "clone", clone_user_namespace)?, ALLOW);
        assert_eq!(call(&admin, "reboot", [0; 6])?, EPERM);
        Ok(())
    }
}
