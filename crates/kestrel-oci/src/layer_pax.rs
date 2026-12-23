//! PAX headers of layer entries, which carry extended attributes as binary values.
//!
//! The `tar` crate splits these headers at every newline, and so loses values that contain one,
//! such as the capability set `cap_dac_override,cap_fowner`. The headers are therefore kept as they
//! are read and parsed here, by the length of each record.

use std::cell::RefCell;
use std::io::{self, Read};
use std::rc::Rc;
use tar::Archive;

const BLOCK: u64 = 512;

/// Keys and values, in the order of the archive.
pub(crate) type PaxRecords = Vec<(Vec<u8>, Vec<u8>)>;

/// The bytes read from an archive since the last `restart`.
#[derive(Debug, Clone, Default)]
pub(crate) struct HeaderLog(Rc<RefCell<Log>>);

#[derive(Debug, Default)]
struct Log {
    /// Where in the archive `bytes` starts, and how far it has been read.
    start: u64,
    position: u64,
    bytes: Option<Vec<u8>>,
}

impl HeaderLog {
    pub fn wrap<R: Read>(&self, inner: R) -> LoggedReader<R> {
        LoggedReader {
            inner,
            log: self.clone(),
        }
    }

    /// Start again. The content of the entry before must have been read to its end.
    pub fn restart(&self) {
        let mut log = self.0.borrow_mut();
        log.start = log.position;
        log.bytes = Some(Vec::new());
    }

    /// Return the PAX records for the entry whose header is at `header_position`, and stop logging.
    pub fn take_records(&self, header_position: u64) -> io::Result<PaxRecords> {
        let (start, bytes) = {
            let mut log = self.0.borrow_mut();
            (log.start, log.bytes.take().unwrap_or_default())
        };
        // Entries are padded to whole blocks.
        let padding = start.next_multiple_of(BLOCK) - start;
        let headers = usize::try_from(padding)
            .ok()
            .zip(
                header_position
                    .checked_sub(start)
                    .and_then(|end| usize::try_from(end).ok()),
            )
            .and_then(|(from, to)| bytes.get(from..to))
            .ok_or_else(|| io::Error::other("lost track of the archive's headers"))?;
        for entry in Archive::new(headers).entries()?.raw(true) {
            let mut entry = entry?;
            if entry.header().entry_type().is_pax_local_extensions() {
                let mut data = Vec::new();
                entry.read_to_end(&mut data)?;
                return parse_records(&data)
                    .ok_or_else(|| io::Error::other("malformed PAX header"));
            }
        }
        Ok(Vec::new())
    }
}

pub(crate) struct LoggedReader<R> {
    inner: R,
    log: HeaderLog,
}

impl<R: Read> Read for LoggedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let mut log = self.log.0.borrow_mut();
        log.position += n as u64;
        if let Some(ref mut bytes) = log.bytes {
            bytes.extend_from_slice(&buf[..n]);
        }
        Ok(n)
    }
}

/// Split into key and value of each `<length> <key>=<value>\n`, where the length is that of the
/// whole record.
fn parse_records(mut data: &[u8]) -> Option<PaxRecords> {
    let mut records = Vec::new();
    while !data.is_empty() {
        let space = data.iter().position(|b| *b == b' ')?;
        let length: usize = std::str::from_utf8(&data[..space]).ok()?.parse().ok()?;
        let record = data.get(space + 1..length)?.strip_suffix(b"\n")?;
        let equals = record.iter().position(|b| *b == b'=')?;
        records.push((record[..equals].to_vec(), record[equals + 1..].to_vec()));
        data = &data[length..];
    }
    Some(records)
}

#[cfg(test)]
mod tests {
    use super::parse_records;

    #[test]
    fn records_are_split_by_their_length() {
        let record = |key: &str, value: &str| (key.as_bytes().to_vec(), value.as_bytes().to_vec());
        assert_eq!(
            parse_records(b"10 a=x\n\ny\n6 b==\n5 c=\n"),
            Some(vec![
                record("a", "x\n\ny"),
                record("b", "="),
                record("c", "")
            ])
        );
        assert_eq!(parse_records(b""), Some(Vec::new()));
        for bad in [
            "6 a=x",
            "7 a=x\n",
            "0 a=x\n",
            "2 a=x\n",
            "6 abx\n",
            "99999999999999999999 a=x\n",
            "x",
        ] {
            assert_eq!(parse_records(bad.as_bytes()), None, "{bad:?}");
        }
    }
}
