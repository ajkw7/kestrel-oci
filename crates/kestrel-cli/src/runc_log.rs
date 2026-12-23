//! The log file of `--log`, in the format of runc, where containerd looks for the reason of a
//! failure: it takes the `msg` of the last JSON line whose `level` is `error`.

use chrono::{Local, SecondsFormat};
use serde_json::{Map, Value};
use std::fmt::{self, Debug};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

impl LogFormat {
    /// Parse `--log-format`. Empty means the default, as in runc.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "" | "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => Err(format!("invalid log-format: {other}")),
        }
    }

    /// One line of the log.
    fn line(self, level: &str, message: &str, fields: &Map<String, Value>) -> String {
        let time = Local::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let own = [("time", time.as_str()), ("level", level), ("msg", message)];
        // As in runc, a field with the name of one of these is renamed.
        let fields = fields.iter().map(|(name, value)| {
            let clashes = own.iter().any(|(reserved, _)| reserved == name);
            (
                if clashes {
                    format!("fields.{name}")
                } else {
                    name.clone()
                },
                value,
            )
        });
        match self {
            Self::Json => {
                let mut line: Map<String, Value> = own
                    .iter()
                    .map(|(name, value)| ((*name).to_string(), Value::from(*value)))
                    .collect();
                line.extend(fields.map(|(name, value)| (name, value.clone())));
                format!("{}\n", Value::Object(line))
            }
            Self::Text => {
                let mut parts: Vec<String> = own
                    .iter()
                    .map(|(name, value)| format!("{name}={}", quote(value)))
                    .collect();
                parts.extend(fields.map(|(name, value)| {
                    let text = value
                        .as_str()
                        .map_or_else(|| value.to_string(), String::from);
                    format!("{name}={}", quote(&text))
                }));
                format!("{}\n", parts.join(" "))
            }
        }
    }
}

/// Quote a value as Go does, unless it consists of harmless characters.
fn quote(value: &str) -> String {
    if value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-._/@^+".contains(c))
    {
        return value.to_string();
    }
    let mut quoted = String::from("\"");
    for c in value.chars() {
        match c {
            '"' | '\\' => quoted.extend(['\\', c]),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            c if c.is_ascii_control() => quoted.push_str(&format!("\\x{:02x}", c as u32)),
            c if c.is_control() => quoted.push_str(&format!("\\u{:04x}", c as u32)),
            c => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

pub struct RuncLog {
    file: File,
    format: LogFormat,
}

impl RuncLog {
    pub fn open(path: &Path, format: LogFormat) -> Result<Self, String> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|err| format!("open log {}: {err}", path.display()))?;
        Ok(Self { file, format })
    }

    /// Send warnings and the like to the log as well, instead of to stderr, which `create` shares
    /// with the container.
    pub fn collect_events(&self, filter: tracing_subscriber::EnvFilter) -> std::io::Result<()> {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .event_format(RuncEvents(self.format))
            .with_writer(std::sync::Arc::new(self.file.try_clone()?))
            .try_init();
        Ok(())
    }

    pub fn error(&self, message: &str) {
        let line = self.format.line("error", message, &Map::new());
        // One write, as others may append to the same file.
        if let Err(err) = (&self.file).write_all(line.as_bytes()) {
            eprintln!("kestrel-runc: cannot write to the log: {err}");
        }
    }
}

struct RuncEvents(LogFormat);

#[derive(Default)]
struct Fields {
    message: String,
    others: Map<String, Value>,
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.others
                .insert(field.name().to_string(), Value::from(value));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.record_str(field, &format!("{value:?}"));
    }
}

impl<S, N> FormatEvent<S, N> for RuncEvents
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _context: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let level = match *event.metadata().level() {
            Level::ERROR => "error",
            Level::WARN => "warning",
            Level::INFO => "info",
            Level::DEBUG => "debug",
            Level::TRACE => "trace",
        };
        writer.write_str(&self.0.line(level, &fields.message, &fields.others))
    }
}

#[cfg(test)]
mod tests {
    use super::{LogFormat, Map, Value};

    #[test]
    fn lines_look_like_those_of_runc() -> Result<(), Box<dyn std::error::Error>> {
        let fields = Map::from_iter([
            ("container".to_string(), Value::from("c1")),
            ("level".to_string(), Value::from("x y")),
        ]);
        let line = LogFormat::Json.line("error", "exec \"a\"\nfailed", &fields);
        assert_eq!(line.matches('\n').count(), 1);
        let json: Value = serde_json::from_str(&line)?;
        assert_eq!(
            (&json["level"], &json["msg"]),
            (&"error".into(), &"exec \"a\"\nfailed".into())
        );
        assert_eq!(
            (&json["container"], &json["fields.level"]),
            (&"c1".into(), &"x y".into())
        );
        // containerd gives up on the whole file if a time is not RFC 3339.
        chrono::DateTime::parse_from_rfc3339(json["time"].as_str().ok_or("no time")?)?;

        let line = LogFormat::Text.line("warning", "exec \"a\"\nfailed", &fields);
        let (time, rest) = line.split_once(' ').ok_or("one word")?;
        let time = time
            .strip_prefix("time=\"")
            .and_then(|t| t.strip_suffix('"'))
            .ok_or("no time")?;
        chrono::DateTime::parse_from_rfc3339(time)?;
        assert_eq!(
            rest,
            "level=warning msg=\"exec \\\"a\\\"\\nfailed\" container=c1 fields.level=\"x y\"\n"
        );
        assert_eq!(LogFormat::parse(""), Ok(LogFormat::Text));
        assert!(LogFormat::parse("xml").is_err());
        Ok(())
    }
}
