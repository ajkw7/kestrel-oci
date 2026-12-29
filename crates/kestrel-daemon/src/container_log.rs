//! Copies a container's output into the log file that kubelet reads.
//!
//! The runtime appends stdout and stderr to a file each, also while the daemon is not running. The
//! CRI wants one file with a time, stream and tag in front of every line.

use chrono::{SecondsFormat, Utc};
use kestrel_runtime::log_files::{free_start, skip_hole};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Longer lines are split into several entries, as containerd does.
const MAX_LINE: usize = 16 * 1024;
/// How much of each stream is copied at once.
const MAX_READ: u64 = 1024 * 1024;
/// How much of what has been copied stays in the runtime's files, for clients that attach.
const KEEP: u64 = 16 * 1024 * 1024;
/// Space is freed in steps of this size, a multiple of any block size.
const FREE_STEP: u64 = 1024 * 1024;

/// How far the runtime's files have been copied.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Position {
    stdout: u64,
    stderr: u64,
}

pub(crate) struct LogCopier {
    pub stdout: PathBuf,
    pub stderr: PathBuf,
    /// The log file for kubelet. Opened anew each time, so it may be rotated.
    pub target: PathBuf,
    /// Remembers the position across restarts of the daemon.
    pub position: PathBuf,
}

impl LogCopier {
    /// Copy what is new. An unfinished last line waits for its end, unless the container has
    /// `finished`. Returns whether there is more to copy right away.
    pub fn copy(&self, finished: bool) -> io::Result<bool> {
        let mut position = match fs::read(&self.position) {
            Ok(raw) => serde_json::from_slice(&raw)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Position::default(),
            Err(err) => return Err(err),
        };
        let time = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);
        let mut entries = Vec::new();
        let mut more = false;
        let mut freeable = Vec::new();
        for (path, name, offset) in [
            (&self.stdout, "stdout", &mut position.stdout),
            (&self.stderr, "stderr", &mut position.stderr),
        ] {
            let copied_before = *offset;
            let data = read_from(path, offset)?;
            let full = data.len() as u64 == MAX_READ;
            more |= full;
            let prefix = format!("{time} {name}");
            *offset += append_entries(&mut entries, &prefix, &data, finished && !full) as u64;
            freeable.extend(newly_freeable(copied_before, *offset).map(|end| (path, end)));
        }
        if !entries.is_empty() {
            self.open_target()?.write_all(&entries)?;
            // Written last: after a crash in between, lines are repeated rather than lost.
            let tmp = self.position.with_extension("tmp");
            if let Some(dir) = self.position.parent() {
                fs::create_dir_all(dir)?;
            }
            fs::write(&tmp, serde_json::to_vec(&position)?)?;
            fs::rename(&tmp, &self.position)?;
        }
        for (path, end) in freeable {
            // Not possible everywhere, and then the files keep growing.
            if let Err(err) = free_start(path, end) {
                tracing::debug!("cannot free the start of {}: {err}", path.display());
            }
        }
        Ok(more)
    }

    /// Open the log file for appending, creating it if needed.
    pub fn open_target(&self) -> io::Result<File> {
        if let Some(dir) = self.target.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o640);
        options.open(&self.target)
    }
}

/// Up to where the space of a file can be freed now that it has been copied up to `after`. `None` if that
/// is no more than when it was copied up to `before`.
fn newly_freeable(before: u64, after: u64) -> Option<u64> {
    let end = |copied: u64| copied.saturating_sub(KEEP) / FREE_STEP * FREE_STEP;
    Some(end(after)).filter(|new| *new > end(before))
}

/// Read what follows `offset`, which moves on if that has been freed.
fn read_from(path: &Path, offset: &mut u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    match File::open(path) {
        Ok(mut file) => {
            *offset = skip_hole(&file, *offset);
            file.seek(SeekFrom::Start(*offset))?;
            file.take(MAX_READ).read_to_end(&mut data)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    Ok(data)
}

/// Append `data` to `entries` as `<prefix> F|P <line>`, where P marks a line that goes on in the next
/// entry. Returns how many bytes of `data` that covers.
fn append_entries(entries: &mut Vec<u8>, prefix: &str, data: &[u8], at_end: bool) -> usize {
    let mut rest = data;
    while !rest.is_empty() {
        let window = &rest[..rest.len().min(MAX_LINE + 1)];
        let (tag, line, used) = match window.iter().position(|b| *b == b'\n') {
            Some(end) => ('F', &rest[..end], end + 1),
            None if rest.len() > MAX_LINE => ('P', &rest[..MAX_LINE], MAX_LINE),
            None if at_end => ('F', rest, rest.len()),
            None => break,
        };
        entries.extend_from_slice(format!("{prefix} {tag} ").as_bytes());
        entries.extend_from_slice(line);
        entries.push(b'\n');
        rest = &rest[used..];
    }
    data.len() - rest.len()
}

#[cfg(test)]
mod tests {
    use super::{append_entries, newly_freeable, LogCopier, FREE_STEP, KEEP, MAX_LINE};
    use std::error::Error;
    use std::fs;
    use std::io::Write;

    fn entries(data: &[u8], at_end: bool) -> (String, usize) {
        let mut out = Vec::new();
        let used = append_entries(&mut out, "T stdout", data, at_end);
        (String::from_utf8_lossy(&out).into_owned(), used)
    }

    #[test]
    fn formats_lines_for_kubelet() {
        assert_eq!(
            entries(b"a\n\nb", false),
            ("T stdout F a\nT stdout F \n".to_string(), 3)
        );
        assert_eq!(entries(b"b", true), ("T stdout F b\n".to_string(), 1));

        let long = [vec![b'x'; MAX_LINE + 1], b"\n".to_vec()].concat();
        let x = "x".repeat(MAX_LINE);
        assert_eq!(
            entries(&long, false),
            (format!("T stdout P {x}\nT stdout F x\n"), MAX_LINE + 2)
        );
        // Exactly at the limit nothing is split.
        assert_eq!(
            entries(&long[1..], false),
            (format!("T stdout F {x}\n"), MAX_LINE + 1)
        );
        assert_eq!(entries(&long[..MAX_LINE], false), (String::new(), 0));
    }

    #[test]
    fn only_what_was_copied_long_ago_is_freed() {
        assert_eq!(newly_freeable(0, KEEP + FREE_STEP - 1), None);
        assert_eq!(newly_freeable(0, KEEP + FREE_STEP), Some(FREE_STEP));
        // The end is a multiple of the step, and each one is freed once.
        assert_eq!(
            newly_freeable(KEEP, KEEP + 3 * FREE_STEP + 5),
            Some(3 * FREE_STEP)
        );
        let copied = KEEP + 3 * FREE_STEP;
        assert_eq!(newly_freeable(copied, copied + FREE_STEP - 1), None);
        assert_eq!(newly_freeable(copied, copied), None);
    }

    #[test]
    fn a_long_log_is_copied_completely() -> Result<(), Box<dyn Error>> {
        let tmp = tempfile::TempDir::new()?;
        let copier = LogCopier {
            stdout: tmp.path().join("out"),
            stderr: tmp.path().join("err"),
            target: tmp.path().join("0.log"),
            position: tmp.path().join("position.json"),
        };
        let line = [vec![b'x'; 9999], b"\n".to_vec()].concat();
        let lines = (KEEP + 4 * FREE_STEP) as usize / line.len();
        fs::write(&copier.stdout, line.repeat(lines))?;
        while copier.copy(false)? {}
        let copied = fs::read_to_string(&copier.target)?;
        assert_eq!(copied.lines().count(), lines);
        assert!(copied
            .lines()
            .all(|l| l.ends_with('x') && !l.contains('\0')));
        let size = (lines * line.len()) as u64;
        assert_eq!(fs::metadata(&copier.stdout)?.len(), size);

        // Without a position, it starts with what is left.
        fs::remove_file(&copier.position)?;
        fs::remove_file(&copier.target)?;
        while copier.copy(false)? {}
        let copied = fs::read(&copier.target)?;
        assert!(!copied.contains(&0));
        assert!(copied.len() as u64 > KEEP);
        Ok(())
    }

    #[test]
    fn copies_each_line_once_and_survives_rotation() -> Result<(), Box<dyn Error>> {
        let tmp = tempfile::TempDir::new()?;
        let new_copier = || LogCopier {
            stdout: tmp.path().join("out"),
            stderr: tmp.path().join("err"),
            target: tmp.path().join("pod/app/0.log"),
            position: tmp.path().join("cri-logs/c.json"),
        };
        // The times differ from run to run.
        let read = |name: &str| -> std::io::Result<Vec<String>> {
            let log = fs::read_to_string(tmp.path().join("pod/app").join(name))?;
            Ok(log
                .lines()
                .filter_map(|l| l.split_once(' '))
                .map(|(_, l)| l.to_string())
                .collect())
        };
        let copier = new_copier();
        assert!(!copier.copy(false)?);
        assert!(!copier.target.exists());

        let mut out = fs::File::create(&copier.stdout)?;
        out.write_all(b"one\ntw")?;
        fs::write(&copier.stderr, "oops\n")?;
        copier.copy(false)?;
        copier.copy(false)?;
        assert_eq!(read("0.log")?, ["stdout F one", "stderr F oops"]);

        fs::rename(&copier.target, tmp.path().join("pod/app/0.log.old"))?;
        out.write_all(b"o\nthree")?;
        // A new daemon goes on where the last one stopped.
        let copier = new_copier();
        copier.copy(false)?;
        assert_eq!(read("0.log")?, ["stdout F two"]);
        copier.copy(true)?;
        copier.copy(true)?;
        assert_eq!(read("0.log")?, ["stdout F two", "stdout F three"]);
        assert_eq!(read("0.log.old")?.len(), 2);
        Ok(())
    }
}
