use crate::CgroupError;

/// Default cgroup v2 CFS period in microseconds (100 ms).
pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;

/// Parse a Kubernetes CPU quantity string into millicores.
///
/// Supported forms:
/// - `"500m"` -> `500`
/// - `"1"` -> `1000`
/// - `"1.5"` -> `1500`
/// - `"0.25"` -> `250`
pub fn parse_cpu_millis(raw: &str) -> Result<u64, CgroupError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(CgroupError::InvalidCpuQuantity(
            raw.to_string(),
            "empty string".to_string(),
        ));
    }

    if let Some(millis_str) = s.strip_suffix('m') {
        if millis_str.is_empty() || !millis_str.chars().all(|c| c.is_ascii_digit()) {
            return Err(CgroupError::InvalidCpuQuantity(
                raw.to_string(),
                "expected unsigned integer before 'm'".to_string(),
            ));
        }
        let millis = millis_str
            .parse::<u64>()
            .map_err(|_| CgroupError::Overflow(raw.to_string()))?;
        if millis == 0 {
            return Err(CgroupError::InvalidCpuQuantity(
                raw.to_string(),
                "CPU quantity must be greater than zero".to_string(),
            ));
        }
        return Ok(millis);
    }

    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };

    if int_part.is_empty() || !int_part.chars().all(|c| c.is_ascii_digit()) {
        return Err(CgroupError::InvalidCpuQuantity(
            raw.to_string(),
            "invalid integer component".to_string(),
        ));
    }

    let whole = int_part
        .parse::<u64>()
        .map_err(|_| CgroupError::Overflow(raw.to_string()))?;
    let whole_millis = whole
        .checked_mul(1000)
        .ok_or_else(|| CgroupError::Overflow(raw.to_string()))?;

    let frac_millis = if let Some(frac) = frac_part {
        if frac.is_empty() || !frac.chars().all(|c| c.is_ascii_digit()) {
            return Err(CgroupError::InvalidCpuQuantity(
                raw.to_string(),
                "invalid fractional component".to_string(),
            ));
        }
        let digits = frac.len().min(3);
        let prefix = &frac[..digits];
        let val = prefix
            .parse::<u64>()
            .map_err(|_| CgroupError::Overflow(raw.to_string()))?;
        let scale = match digits {
            1 => 100,
            2 => 10,
            _ => 1,
        };
        val.checked_mul(scale)
            .ok_or_else(|| CgroupError::Overflow(raw.to_string()))?
    } else {
        0
    };

    let total = whole_millis
        .checked_add(frac_millis)
        .ok_or_else(|| CgroupError::Overflow(raw.to_string()))?;
    if total == 0 {
        return Err(CgroupError::InvalidCpuQuantity(
            raw.to_string(),
            "CPU quantity must be greater than zero".to_string(),
        ));
    }
    Ok(total)
}

/// Convert millicores into `(quota_us, period_us)` for cgroup v2 `cpu.max`.
pub fn cpu_millis_to_quota(millis: u64, period_us: u64) -> Result<(u64, u64), CgroupError> {
    if period_us == 0 {
        return Err(CgroupError::InvalidCpuPeriod(period_us));
    }
    let numerator = millis
        .checked_mul(period_us)
        .ok_or_else(|| CgroupError::Overflow(format!("{millis}m")))?;
    let quota_us = (numerator / 1000).max(1);
    Ok((quota_us, period_us))
}

/// Parse a Kubernetes/OCI memory quantity string into bytes.
///
/// Supports decimal suffixes (`K`, `M`, `G`, `T`), binary IEC suffixes
/// (`Ki`, `Mi`, `Gi`, `Ti`), and plain byte counts.
pub fn parse_memory_bytes(raw: &str) -> Result<u64, CgroupError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(CgroupError::InvalidMemoryQuantity(
            raw.to_string(),
            "empty string".to_string(),
        ));
    }

    let split_idx = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    let (num_str, suffix) = s.split_at(split_idx);

    if num_str.is_empty() {
        return Err(CgroupError::InvalidMemoryQuantity(
            raw.to_string(),
            "missing numeric value".to_string(),
        ));
    }

    let value = num_str
        .parse::<u64>()
        .map_err(|_| CgroupError::Overflow(raw.to_string()))?;

    let multiplier: u64 = match suffix {
        "" => 1,
        "Ki" => 1024,
        "Mi" => 1024 * 1024,
        "Gi" => 1024 * 1024 * 1024,
        "Ti" => 1024u64 * 1024 * 1024 * 1024,
        "K" | "k" => 1000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        _ => {
            return Err(CgroupError::InvalidMemoryQuantity(
                raw.to_string(),
                format!("unsupported suffix '{suffix}'"),
            ));
        }
    };

    value
        .checked_mul(multiplier)
        .ok_or_else(|| CgroupError::Overflow(raw.to_string()))
}
