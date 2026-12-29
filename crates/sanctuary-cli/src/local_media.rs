#![forbid(unsafe_code)]
//! Client-side local image loading, strict path/file/magic validation, and
//! detached bounded OS-thread loading for ACP TUI image attachments (`SPEC-013`
//! `HS-ACP-013`, `DIR-294` `CHG-014`).
//!
//! Security boundary:
//! - Parent directory components may traverse existing OS directory symlinks
//!   (e.g. macOS `/tmp -> /private/tmp`), while the leaf MUST open with
//!   `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, refusing leaf symlinks,
//!   FIFOs, devices, sockets, and directories via `fstat` (`S_IFREG`).
//! - Enforces `initial_len` in `1..=MAX_ACP_IMAGE_BYTES` AND remaining composer
//!   capacity BEFORE allocating, reads strictly `take(MAX_ACP_IMAGE_BYTES + 1)`,
//!   and requires `actual_read_len == initial_len` (catching both growth and
//!   truncation during read).
//! - Runs on a single bounded detached OS thread (`std::thread::Builder`, NEVER
//!   `tokio::task::spawn_blocking`) so a wedged FUSE/NFS mount NEVER blocks
//!   Tokio runtime teardown on detach.

use sanctuary_wire::{
    MAX_ACP_IMAGE_BYTES, base64_encode, sanitize_acp_attachment_name, sha256_hex, sniff_image_mime,
};
use std::{
    fs::OpenOptions,
    io::{ErrorKind, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::oneshot;

/// Bounded per-file local image read timeout inside the TUI event loop (`HS-ACP-013`).
pub const LOCAL_IMAGE_LOAD_TIMEOUT: Duration = Duration::from_secs(5);

/// Immutable client-staged image bytes held in composer memory until Enter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedLocalImage {
    pub name: String,
    pub mime_type: String,
    pub byte_len: u32,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

impl StagedLocalImage {
    /// Returns base64-encoded chunk slice `[offset..end]` for Stop-and-Wait upload.
    pub fn chunk_base64(&self, offset: usize, len: usize) -> String {
        let end = offset.saturating_add(len).min(self.bytes.len());
        if offset >= end {
            return String::new();
        }
        base64_encode(&self.bytes[offset..end])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalImageError {
    pub code: &'static str,
    pub detail: String,
}

impl LocalImageError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

/// Parses a path argument from `/attach <path>` or terminal drag-and-drop paste,
/// unquoting single/double quotes and unescaping backslash-escaped shell chars.
pub fn parse_attach_path_arg(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].to_owned();
    }
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\'
                && let Some(next) = chars.next()
            {
                match next {
                    '"' | '\\' | '$' | '`' => out.push(next),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(next) = chars.next()
        {
            out.push(next);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Expands a leading `~/` (or exact `~`) using `HOME` if present.
pub fn expand_home_path(raw: &str) -> PathBuf {
    if raw == "~"
        && let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home);
    }
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

fn has_supported_image_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".webp")
        || lower.ends_with(".gif")
}

/// Purely lexical heuristic detector for single-line bracketed-paste / drag-and-drop
/// image paths (`HS-ACP-013` Gate-2 P1-7).
///
/// Performs ZERO filesystem syscalls on the TUI input thread so a wedged FUSE/NFS
/// path can never stall input or `Ctrl-] d` detach processing. Filesystem lookup
/// runs inside the detached `LocalImageLoader` under its bounded 5s timeout, and
/// `AcpTuiState` falls back cleanly to plain draft text on correlated `NotFound`.
pub fn detect_pasted_image_path(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }
    let parsed = parse_attach_path_arg(trimmed);
    if parsed.is_empty() || parsed.contains('\0') {
        return None;
    }
    if !(parsed.starts_with('/') || parsed.starts_with("~/")) {
        return None;
    }
    if !has_supported_image_extension(&parsed) {
        return None;
    }
    Some(parsed)
}

/// Synchronously opens, validates, reads, magic-sniffs, and hashes a local image
/// file under strict `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and size-stability
/// invariants (`HS-ACP-013`).
pub fn load_local_image_sync(
    raw_path: &str,
    max_remaining_bytes: usize,
) -> std::result::Result<StagedLocalImage, LocalImageError> {
    load_local_image_sync_inner(raw_path, max_remaining_bytes, None)
}

fn load_local_image_sync_inner(
    raw_path: &str,
    max_remaining_bytes: usize,
    after_stat_hook: Option<&dyn Fn(&Path)>,
) -> std::result::Result<StagedLocalImage, LocalImageError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(LocalImageError::new(
            "invalid_attachment",
            "usage: /attach <path>",
        ));
    }
    if trimmed.contains('\0') {
        return Err(LocalImageError::new(
            "invalid_attachment",
            "image path contains NUL byte",
        ));
    }
    let expanded = expand_home_path(trimmed);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(&expanded)
        .map_err(|err| {
            if err.raw_os_error() == Some(nix::libc::ELOOP) {
                LocalImageError::new("invalid_attachment", "refusing symlink image path")
            } else if err.kind() == ErrorKind::NotFound {
                LocalImageError::new("attachment_not_found", "image file not found")
            } else {
                LocalImageError::new(
                    "invalid_attachment",
                    format!("cannot open image file: {err}"),
                )
            }
        })?;

    let meta = file.metadata().map_err(|err| {
        LocalImageError::new(
            "invalid_attachment",
            format!("cannot stat opened image file: {err}"),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(LocalImageError::new(
            "invalid_attachment",
            "image path must be a regular file",
        ));
    }
    let initial_len = meta.len();
    if initial_len == 0 {
        return Err(LocalImageError::new(
            "invalid_image_magic",
            "image file is empty",
        ));
    }
    if initial_len > MAX_ACP_IMAGE_BYTES as u64 {
        return Err(LocalImageError::new(
            "attachment_too_large",
            format!("image exceeds {} B per-image limit", MAX_ACP_IMAGE_BYTES),
        ));
    }
    let expected_len = initial_len as usize;
    if expected_len > max_remaining_bytes {
        return Err(LocalImageError::new(
            "attachment_too_large",
            format!(
                "image ({expected_len} B) exceeds remaining turn attachment budget ({max_remaining_bytes} B)"
            ),
        ));
    }

    if let Some(hook) = after_stat_hook {
        hook(&expanded);
    }

    // Read strictly `expected_len` bytes (already verified `<= max_remaining_bytes.min(MAX_ACP_IMAGE_BYTES)`)
    // into a bounded buffer, then probe 1 additional byte separately to detect
    // concurrent growth without ever allocating beyond remaining capacity (`R3 P2-3`).
    let mut bytes = Vec::with_capacity(expected_len);
    (&file)
        .take(expected_len as u64)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            LocalImageError::new(
                "invalid_attachment",
                format!("failed reading image file: {err}"),
            )
        })?;
    if bytes.len() != expected_len {
        return Err(LocalImageError::new(
            "invalid_attachment",
            "image file changed during read",
        ));
    }
    let mut extra = [0u8; 1];
    match (&file).read(&mut extra) {
        Ok(0) => {}
        Ok(_) => {
            return Err(LocalImageError::new(
                "invalid_attachment",
                "image file grew during read",
            ));
        }
        Err(err) => {
            return Err(LocalImageError::new(
                "invalid_attachment",
                format!("failed verifying image EOF: {err}"),
            ));
        }
    }

    let Some(mime_type) = sniff_image_mime(&bytes) else {
        return Err(LocalImageError::new(
            "invalid_image_magic",
            "unsupported or invalid image format (allowed: PNG, JPEG, WebP, GIF)",
        ));
    };

    let sha256 = sha256_hex(&bytes);
    let name = sanitize_acp_attachment_name(&expanded.to_string_lossy());
    Ok(StagedLocalImage {
        name,
        mime_type: mime_type.to_owned(),
        byte_len: bytes.len() as u32,
        sha256,
        bytes,
    })
}

pub type LocalImageResult = (u64, std::result::Result<StagedLocalImage, LocalImageError>);

/// Single bounded detached OS-thread loader for client-side local image reads
/// (`HS-ACP-013`). NEVER uses `tokio::task::spawn_blocking`, so a hung network
/// or FUSE filesystem cannot block Tokio runtime teardown on detach.
pub struct LocalImageLoader {
    rx: Option<oneshot::Receiver<LocalImageResult>>,
    inflight_gen: Option<u64>,
    deadline: Option<tokio::time::Instant>,
    poisoned: bool,
}

impl Default for LocalImageLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalImageLoader {
    pub fn new() -> Self {
        Self {
            rx: None,
            inflight_gen: None,
            deadline: None,
            poisoned: false,
        }
    }

    pub fn is_active(&self) -> bool {
        self.rx.is_some()
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    pub fn deadline(&self) -> Option<tokio::time::Instant> {
        self.deadline
    }

    pub fn start(
        &mut self,
        load_gen: u64,
        raw_path: String,
        max_remaining_bytes: usize,
        timeout: Duration,
    ) -> std::result::Result<(), LocalImageError> {
        self.start_with_fn(load_gen, timeout, move || {
            load_local_image_sync(&raw_path, max_remaining_bytes)
        })
    }

    pub fn start_with_fn<F>(
        &mut self,
        load_gen: u64,
        timeout: Duration,
        work: F,
    ) -> std::result::Result<(), LocalImageError>
    where
        F: FnOnce() -> std::result::Result<StagedLocalImage, LocalImageError> + Send + 'static,
    {
        if self.poisoned {
            return Err(LocalImageError::new(
                "invalid_attachment",
                "local image loader unavailable after prior filesystem timeout; reattach to retry",
            ));
        }
        if self.rx.is_some() {
            return Err(LocalImageError::new(
                "request_in_progress",
                "waiting for previous local image load to finish",
            ));
        }
        let (tx, rx) = oneshot::channel();
        std::thread::Builder::new()
            .name("curator-host-image-load".to_owned())
            .spawn(move || {
                let res = work();
                let _ = tx.send((load_gen, res));
            })
            .map_err(|err| {
                LocalImageError::new(
                    "invalid_attachment",
                    format!("cannot spawn local image loader thread: {err}"),
                )
            })?;
        self.rx = Some(rx);
        self.inflight_gen = Some(load_gen);
        self.deadline = Some(tokio::time::Instant::now() + timeout);
        Ok(())
    }

    /// Awaits the in-flight detached load result. Cancel-safe because the receiver
    /// is polled via `&mut` without taking ownership until completion.
    pub async fn recv(&mut self) -> LocalImageResult {
        match self.rx.as_mut() {
            Some(rx) => {
                let res = rx.await;
                let load_gen = self.inflight_gen.take().unwrap_or(0);
                self.rx = None;
                self.deadline = None;
                match res {
                    Ok(pair) => pair,
                    Err(_) => (
                        load_gen,
                        Err(LocalImageError::new(
                            "invalid_attachment",
                            "local image loader terminated unexpectedly",
                        )),
                    ),
                }
            }
            None => std::future::pending().await,
        }
    }

    /// Invoked when `deadline()` expires: abandons the receiver, latches
    /// `poisoned = true` so no second blocked OS thread can be spawned, and
    /// returns the timed-out generation ID without blocking Tokio teardown.
    pub fn expire_timeout(&mut self) -> Option<u64> {
        let load_gen = self.inflight_gen.take()?;
        self.rx = None;
        self.deadline = None;
        self.poisoned = true;
        Some(load_gen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn valid_png_bytes() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        b.extend_from_slice(b"\x00\x00\x00\x0dIHDR");
        b.extend_from_slice(&[0u8; 16]);
        b
    }

    fn valid_jpeg_bytes() -> Vec<u8> {
        vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F']
    }

    fn valid_webp_bytes() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"RIFF");
        b.extend_from_slice(&12u32.to_le_bytes());
        b.extend_from_slice(b"WEBPVP8 ");
        b.extend_from_slice(&[0u8; 8]);
        b
    }

    fn valid_gif_bytes() -> Vec<u8> {
        let mut b = b"GIF89a".to_vec();
        b.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0]);
        b
    }

    #[test]
    fn parse_attach_path_handles_quotes_and_drag_drop_escapes() {
        assert_eq!(
            parse_attach_path_arg(r"/tmp/Screen\ Shot\ 2026\ \(1\).png"),
            "/tmp/Screen Shot 2026 (1).png"
        );
        assert_eq!(
            parse_attach_path_arg("'/tmp/my photo.png'"),
            "/tmp/my photo.png"
        );
        assert_eq!(
            parse_attach_path_arg(r#""/tmp/my \"quoted\" photo.jpg""#),
            r#"/tmp/my "quoted" photo.jpg"#
        );
    }

    #[test]
    fn load_local_image_accepts_all_four_formats_and_extensionless_png() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let cases: [(&str, Vec<u8>, &str); 5] = [
            ("a.png", valid_png_bytes(), "image/png"),
            ("b.jpg", valid_jpeg_bytes(), "image/jpeg"),
            ("c.webp", valid_webp_bytes(), "image/webp"),
            ("d.gif", valid_gif_bytes(), "image/gif"),
            ("extensionless_payload", valid_png_bytes(), "image/png"),
        ];
        for (fname, data, expected_mime) in cases {
            let p = dir.path().join(fname);
            std::fs::write(&p, &data)?;
            let loaded = load_local_image_sync(&p.to_string_lossy(), MAX_ACP_IMAGE_BYTES)
                .map_err(|e| std::io::Error::other(format!("{}: {}", e.code, e.detail)))?;
            assert_eq!(loaded.mime_type, expected_mime);
            assert_eq!(loaded.byte_len as usize, data.len());
            assert_eq!(loaded.sha256, sha256_hex(&data));
            assert_eq!(loaded.bytes, data);
            assert_eq!(loaded.name, fname);
        }
        Ok(())
    }

    #[test]
    fn load_local_image_rejects_symlink_dir_fifo_devnull_and_spoofed_magic() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let real = dir.path().join("real.png");
        std::fs::write(&real, valid_png_bytes())?;

        // Leaf symlink MUST fail closed (`O_NOFOLLOW`)
        let link = dir.path().join("link.png");
        symlink(&real, &link)?;
        let err = load_local_image_sync(&link.to_string_lossy(), MAX_ACP_IMAGE_BYTES)
            .err()
            .ok_or_else(|| std::io::Error::other("expected symlink refusal"))?;
        assert_eq!(err.code, "invalid_attachment");

        // Parent directory symlink is explicitly permitted (`macOS /tmp -> /private/tmp`)
        let parent_link = dir.path().join("p_link");
        symlink(dir.path(), &parent_link)?;
        let through_parent = parent_link.join("real.png");
        assert!(load_local_image_sync(&through_parent.to_string_lossy(), MAX_ACP_IMAGE_BYTES).is_ok());

        // Directory refusal
        let err = load_local_image_sync(&dir.path().to_string_lossy(), MAX_ACP_IMAGE_BYTES)
            .err()
            .ok_or_else(|| std::io::Error::other("expected dir refusal"))?;
        assert_eq!(err.code, "invalid_attachment");

        // Character device `/dev/null` refusal
        let err = load_local_image_sync("/dev/null", MAX_ACP_IMAGE_BYTES)
            .err()
            .ok_or_else(|| std::io::Error::other("expected devnull refusal"))?;
        assert_eq!(err.code, "invalid_attachment");

        // FIFO refusal (must never block thanks to O_NONBLOCK!)
        let fifo = dir.path().join("pipe.png");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600))
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let err = load_local_image_sync(&fifo.to_string_lossy(), MAX_ACP_IMAGE_BYTES)
            .err()
            .ok_or_else(|| std::io::Error::other("expected fifo refusal"))?;
        assert_eq!(err.code, "invalid_attachment");

        // Spoofed `.png` containing plain text or truncated 8-byte PNG header
        let spoof = dir.path().join("spoof.png");
        std::fs::write(&spoof, b"not a real png")?;
        let err = load_local_image_sync(&spoof.to_string_lossy(), MAX_ACP_IMAGE_BYTES)
            .err()
            .ok_or_else(|| std::io::Error::other("expected magic refusal"))?;
        assert_eq!(err.code, "invalid_image_magic");

        let trunc = dir.path().join("trunc.png");
        std::fs::write(&trunc, b"\x89PNG\r\n\x1a\n")?;
        let err = load_local_image_sync(&trunc.to_string_lossy(), MAX_ACP_IMAGE_BYTES)
            .err()
            .ok_or_else(|| std::io::Error::other("expected truncated PNG refusal"))?;
        assert_eq!(err.code, "invalid_image_magic");

        // Remaining capacity refusal before allocation
        let err = load_local_image_sync(&real.to_string_lossy(), 8)
            .err()
            .ok_or_else(|| std::io::Error::other("expected remaining-budget refusal"))?;
        assert_eq!(err.code, "attachment_too_large");

        Ok(())
    }

    #[test]
    fn load_local_image_rejects_within_limit_growth_and_truncation() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("mutating.png");
        let base = valid_png_bytes();
        std::fs::write(&p, &base)?;

        // Within-limit growth between fstat and read_to_end
        let grow_err = load_local_image_sync_inner(
            &p.to_string_lossy(),
            MAX_ACP_IMAGE_BYTES,
            Some(&|path| {
                let mut grown = base.clone();
                grown.extend_from_slice(&[1, 2, 3, 4]);
                let _ = std::fs::write(path, grown);
            }),
        )
        .err()
        .ok_or_else(|| std::io::Error::other("expected growth refusal"))?;
        assert_eq!(grow_err.code, "invalid_attachment");

        // Within-limit truncation between fstat and read_to_end
        std::fs::write(&p, &base)?;
        let shrink_err = load_local_image_sync_inner(
            &p.to_string_lossy(),
            MAX_ACP_IMAGE_BYTES,
            Some(&|path| {
                let _ = std::fs::write(path, &base[..base.len() - 4]);
            }),
        )
        .err()
        .ok_or_else(|| std::io::Error::other("expected truncation refusal"))?;
        assert_eq!(shrink_err.code, "invalid_attachment");

        // Growth far past remaining capacity (`1 KiB` budget -> file grows to `2 MiB` after stat):
        // MUST reject cleanly via 1-byte EOF probe without reading `2 MiB` (`R3 P2-3`)!
        let mut one_kib = valid_png_bytes();
        one_kib.resize(1024, 0x42);
        std::fs::write(&p, &one_kib)?;
        let cap_grow_err = load_local_image_sync_inner(
            &p.to_string_lossy(),
            1024,
            Some(&|path| {
                let mut huge = one_kib.clone();
                huge.resize(2 * 1024 * 1024, 0x55);
                let _ = std::fs::write(path, huge);
            }),
        )
        .err()
        .ok_or_else(|| std::io::Error::other("expected bounded growth refusal"))?;
        assert_eq!(cap_grow_err.code, "invalid_attachment");

        Ok(())
    }

    #[test]
    fn detect_pasted_image_path_is_purely_lexical_without_fs_probes() -> std::io::Result<()> {
        // Non-existent path STILL matches lexically (ZERO blocking fs lookup on input thread!);
        // `NotFound` fallback happens asynchronously via `LocalImageLoader` (`Gate-2 P1-7`).
        assert_eq!(
            detect_pasted_image_path("/nonexistent/fictional/does-not-exist.png"),
            Some("/nonexistent/fictional/does-not-exist.png".to_owned())
        );
        assert_eq!(
            detect_pasted_image_path(r"/tmp/shot\ 1.PNG"),
            Some("/tmp/shot 1.PNG".to_owned())
        );
        assert_eq!(
            detect_pasted_image_path("'/tmp/my photo.jpg'"),
            Some("/tmp/my photo.jpg".to_owned())
        );
        assert_eq!(
            detect_pasted_image_path("~/Desktop/clip.webp"),
            Some("~/Desktop/clip.webp".to_owned())
        );

        // Multi-line, relative paths, non-image extensions, or URLs never hijack paste
        assert_eq!(
            detect_pasted_image_path("https://example.com/a.png"),
            None
        );
        assert_eq!(detect_pasted_image_path("relative/shot.png"), None);
        assert_eq!(detect_pasted_image_path("/tmp/notes.txt"), None);
        assert_eq!(
            detect_pasted_image_path("/tmp/shot.png\nsecond line"),
            None
        );
        Ok(())
    }

    #[test]
    fn detached_loader_timeout_poisons_and_never_blocks_tokio_runtime_drop() -> std::io::Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let started = std::time::Instant::now();
        rt.block_on(async {
            let mut loader = LocalImageLoader::new();
            let res = loader.start_with_fn(7, Duration::from_millis(40), || {
                // Simulate a wedged FUSE mount outliving the runtime
                std::thread::sleep(Duration::from_secs(3));
                Err(LocalImageError::new("invalid_attachment", "late"))
            });
            assert!(res.is_ok());
            if let Some(deadline) = loader.deadline() {
                tokio::time::sleep_until(deadline).await;
            }
            assert_eq!(loader.expire_timeout(), Some(7));
            assert!(loader.is_poisoned());
            let second = loader.start_with_fn(8, Duration::from_millis(40), || {
                Err(LocalImageError::new("invalid_attachment", "never"))
            });
            assert!(second.is_err());
        });
        drop(rt);
        // Runtime drop completed immediately (well under the 3s wedged OS thread!)
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "Tokio runtime drop waited for wedged loader thread!"
        );
        Ok(())
    }
}
