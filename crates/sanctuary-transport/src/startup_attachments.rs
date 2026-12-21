use crate::seat_files::open_regular;
use sanctuary_wire::{
    MAX_STARTUP_ATTACHMENTS_BYTES, StartupAttachments, StartupAttachmentsError, sanitize_startup_attachments,
    validate_startup_attachments,
};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::Path,
    time::SystemTime,
};

const MAX_TAIL_BYTES: u64 = 64 * 1024;
pub(crate) type LogStamp = (SystemTime, u64);
pub(crate) type LogIdentity = (u64, u64, u64, SystemTime);

pub(crate) fn checked(
    mut summary: StartupAttachments,
) -> Result<StartupAttachments, StartupAttachmentsError> {
    sanitize_startup_attachments(&mut summary);
    validate_startup_attachments(&summary)?;
    Ok(summary)
}

fn refuse_env_keys(mut raw: &[u8]) -> Result<(), StartupAttachmentsError> {
    // Decode complete string tokens so escaped keys and keys in duplicate
    // objects are checked too.
    while let Some(quote) = raw.iter().position(|&byte| byte == b'"') {
        let mut token = serde_json::Deserializer::from_slice(&raw[quote..]).into_iter::<String>();
        let value = token
            .next()
            .and_then(Result::ok)
            .ok_or(StartupAttachmentsError)?;
        raw = &raw[quote + token.byte_offset()..];
        if value == "env" && raw.trim_ascii_start().starts_with(b":") {
            return Err(StartupAttachmentsError);
        }
    }
    Ok(())
}

fn parse(raw: &[u8]) -> Result<StartupAttachments, StartupAttachmentsError> {
    if !raw.trim_ascii_start().starts_with(b"{") {
        return Err(StartupAttachmentsError);
    }
    checked(serde_json::from_slice(raw).map_err(|_| StartupAttachmentsError)?)
}

fn parse_explicit(raw: &[u8]) -> Result<StartupAttachments, StartupAttachmentsError> {
    if raw.len() > MAX_STARTUP_ATTACHMENTS_BYTES {
        return Err(StartupAttachmentsError);
    }
    refuse_env_keys(raw)?;
    parse(raw)
}

fn tail(mut file: File, len: u64) -> io::Result<Vec<u8>> {
    let start = len.saturating_sub(MAX_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut raw = Vec::new();
    file.take(len - start).read_to_end(&mut raw)?;
    // The first line is potentially cut through a JSON or UTF-8 sequence.
    if start != 0 {
        let end = raw
            .iter()
            .position(|&b| b == b'\n')
            .map_or(raw.len(), |i| i + 1);
        raw.drain(..end);
    }
    Ok(raw)
}

/// Decodes an explicit inline summary or the last record in a regular file.
/// Raw environment data is never part of a startup summary.
pub fn parse_startup_attachments(
    input: &str,
) -> Result<StartupAttachments, StartupAttachmentsError> {
    if input.trim_start().starts_with('{') {
        return parse_explicit(input.as_bytes());
    }
    let file = open_regular(Path::new(input)).map_err(|_| StartupAttachmentsError)?;
    let len = file.metadata().map_err(|_| StartupAttachmentsError)?.len();
    let raw = tail(file, len).map_err(|_| StartupAttachmentsError)?;
    // Select the document or final JSONL record before checking its fields.
    // Treating a refused document as a log could hide the refusal.
    let record = if len <= MAX_TAIL_BYTES
        && serde_json::from_slice::<serde::de::IgnoredAny>(&raw).is_ok()
    {
        let end = raw.iter().rposition(|&b| b != b'\r' && b != b'\n').map_or(0, |i| i + 1);
        &raw[..end]
    } else {
        raw
            .rsplit(|&b| b == b'\n')
            .find(|line| !line.trim_ascii().is_empty())
            .ok_or(StartupAttachmentsError)?
    };
    parse_explicit(record.strip_suffix(b"\r").unwrap_or(record))
}

pub(crate) fn log_stamp(dir: &Path) -> Option<LogStamp> {
    stamp(&open_regular(&dir.join("startup.log")).ok()?)
}

pub(crate) fn log_identity(dir: &Path) -> Option<LogIdentity> {
    let meta = open_regular(&dir.join("startup.log")).ok()?.metadata().ok()?;
    Some((meta.dev(), meta.ino(), meta.len(), meta.modified().ok()?))
}

fn stamp(file: &File) -> Option<LogStamp> {
    let meta = file.metadata().ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

fn read_region_tail(mut file: File, start_offset: u64, len: u64) -> io::Result<Vec<u8>> {
    if len <= start_offset {
        return Ok(Vec::new());
    }
    let read_start = len.saturating_sub(MAX_TAIL_BYTES).max(start_offset);
    file.seek(SeekFrom::Start(read_start))?;
    let mut raw = Vec::new();
    file.take(len - read_start).read_to_end(&mut raw)?;
    if read_start > start_offset {
        let end = raw
            .iter()
            .position(|&b| b == b'\n')
            .map_or(raw.len(), |i| i + 1);
        raw.drain(..end);
    }
    Ok(raw)
}

/// Reads ONLY newly written bytes in `startup.log` since `prior` (handling both
/// in-place append and inode rotation) and returns the final freshly written
/// record iff it is valid for `seat` and confirms a `required: true`
/// `unavailable` attachment. Never falls back to historical records written
/// prior to `prior`.
pub(crate) fn read_fresh_required_log(
    dir: &Path,
    seat: &str,
    prior: Option<LogIdentity>,
) -> Option<StartupAttachments> {
    let file = open_regular(&dir.join("startup.log")).ok()?;
    let meta = file.metadata().ok()?;
    let current: LogIdentity = (meta.dev(), meta.ino(), meta.len(), meta.modified().ok()?);
    let start_offset = match prior {
        Some(prev) if prev == current => return None,
        Some((p_dev, p_ino, p_len, _))
            if p_dev == current.0 && p_ino == current.1 && current.2 > p_len =>
        {
            p_len
        }
        _ => 0,
    };
    let raw = read_region_tail(file, start_offset, current.2).ok()?;
    let trimmed_end = raw
        .iter()
        .rposition(|&b| !b.is_ascii_whitespace())
        .map_or(0, |i| i + 1);
    let active = &raw[..trimmed_end];
    if active.is_empty() {
        return None;
    }
    let final_record = if active.len() <= usize::try_from(MAX_TAIL_BYTES).unwrap_or(usize::MAX)
        && serde_json::from_slice::<serde::de::IgnoredAny>(active).is_ok()
    {
        active
    } else {
        active
            .rsplit(|&b| b == b'\n')
            .find(|line| !line.trim_ascii().is_empty())?
    };
    let summary = parse(final_record.strip_suffix(b"\r").unwrap_or(final_record)).ok()?;
    if (!summary.seat.is_empty() && summary.seat != seat)
        || !summary
            .attachments
            .iter()
            .any(|a| a.required && a.status == "unavailable")
    {
        return None;
    }
    Some(summary)
}

/// Finds the newest valid record for this seat. The stamp comes from the
/// same file descriptor as the read, so rotation is picked up on a later poll.
pub(crate) fn read_log(
    dir: &Path,
    seat: &str,
    previous: Option<LogStamp>,
) -> Option<(LogStamp, Option<StartupAttachments>)> {
    let file = open_regular(&dir.join("startup.log")).ok()?;
    let stamp = stamp(&file)?;
    if previous == Some(stamp) {
        return None;
    }
    let raw = tail(file, stamp.1).ok()?;
    let summary = std::iter::once(raw.as_slice())
        .chain(raw.rsplit(|&b| b == b'\n'))
        .filter_map(|record| parse(record).ok())
        .find(|summary| summary.seat.is_empty() || summary.seat == seat);
    Some((stamp, summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn req_unavail_line(seat: &str, code: &str) -> String {
        format!(
            r#"{{"ts":"2026-12-21T23:21:09Z","seat":"{seat}","overall_status":"unavailable","attachments":[{{"slot":"comms","provider":"mock","required":true,"status":"unavailable","error":{{"code":"{code}","message":"down"}}}}]}}"#
        )
    }

    #[test]
    fn read_fresh_required_log_ignores_stale_records_and_handles_append_and_rotation()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("startup.log");

        // 1. Brand-new file written after None prior -> accepted.
        let before_create = log_identity(dir.path());
        assert!(before_create.is_none());
        std::fs::write(&path, format!("{}\n", req_unavail_line("s1", "stale_old")))?;
        let created = read_fresh_required_log(dir.path(), "s1", before_create)
            .ok_or("expected fresh created record")?;
        assert_eq!(created.attachments[0].error.as_ref().map(|e| e.code.as_str()), Some("stale_old"));

        // 2. Unchanged file -> None.
        let prior = log_identity(dir.path());
        assert!(read_fresh_required_log(dir.path(), "s1", prior).is_none());

        // 3. Malformed append after stale historical record -> MUST NOT resurrect stale record.
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&path)?;
            writeln!(f, "not-valid-json-at-all")?;
        }
        assert!(
            read_fresh_required_log(dir.path(), "s1", prior).is_none(),
            "stale historical record must not be resurrected on malformed append"
        );

        // 4. Unrelated ok append after stale historical record -> MUST NOT resurrect stale record.
        let prior_after_bad = log_identity(dir.path());
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&path)?;
            writeln!(
                f,
                r#"{{"ts":"2026-12-21T23:22:00Z","seat":"s1","overall_status":"ok","attachments":[{{"slot":"comms","provider":"mock","required":true,"status":"ok"}}]}}"#
            )?;
        }
        assert!(read_fresh_required_log(dir.path(), "s1", prior_after_bad).is_none());

        // 5. Fresh required-unavailable append -> accepted.
        let prior_before_append = log_identity(dir.path());
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&path)?;
            writeln!(f, "{}", req_unavail_line("s1", "fresh_append"))?;
        }
        let appended = read_fresh_required_log(dir.path(), "s1", prior_before_append)
            .ok_or("expected fresh appended record")?;
        assert_eq!(
            appended.attachments[0].error.as_ref().map(|e| e.code.as_str()),
            Some("fresh_append")
        );

        // 6. Rotation (new inode via atomic rename) -> accepted even when shorter than prior len.
        let prior_before_rotate = log_identity(dir.path());
        let rotated = dir.path().join("startup.log.new");
        std::fs::write(&rotated, format!("{}\n", req_unavail_line("s1", "rotated")))?;
        std::fs::rename(&rotated, &path)?;
        let got_rotated = read_fresh_required_log(dir.path(), "s1", prior_before_rotate)
            .ok_or("expected rotated fresh record")?;
        assert_eq!(
            got_rotated.attachments[0].error.as_ref().map(|e| e.code.as_str()),
            Some("rotated")
        );
        Ok(())
    }
}
