use super::*;
struct Metrics {
    bytes: u64,
    guide: f64,
    features: f64,
    p50: f64,
    p99: f64,
    rss: u64,
}
fn elapsed_ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}
fn measure(binary: &Path) -> Result<Metrics> {
    let fixture = Fixture::new()?;
    // Every sample launches a fresh CLI process, including config I/O, process
    // startup and exit. Median of 10 samples avoids one-off scheduler noise.
    let cold = |command: &[&str]| -> Result<f64> {
        let mut times = Vec::new();
        for _ in 0..10 {
            let mut args = command.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            args.extend(["--home".into(), path(&fixture.home)]);
            let now = Instant::now();
            let out = fixture.execute(binary, &args, SHORT)?;
            ensure!(
                out.status.success(),
                "cold-start benchmark failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            times.push(elapsed_ms(now));
        }
        times.sort_by(f64::total_cmp);
        Ok(times[5])
    };
    let guide = cold(&["guide"])?;
    let features = cold(&["features", "list"])?;
    let mut daemon = Daemon::start(&fixture, binary, "bench", &[])?;
    let mut times = Vec::with_capacity(100);
    for _ in 0..100 {
        let start = Instant::now();
        ensure!(daemon.status()?["code"] == "ok", "status benchmark failed");
        times.push(elapsed_ms(start));
    }
    times.sort_by(f64::total_cmp);
    let pid = daemon
        .child
        .as_ref()
        .context("benchmark host child missing")?
        .0
        .id();
    let output = fixture.execute(
        Path::new("/bin/ps"),
        &["-o".into(), "rss=".into(), "-p".into(), pid.to_string()],
        SHORT,
    )?;
    ensure!(output.status.success(), "ps failed");
    let rss = std::str::from_utf8(&output.stdout)?.trim().parse::<u64>()?;
    ensure!(rss > 0, "RSS is zero");
    daemon.stop()?;
    Ok(Metrics {
        bytes: fs::metadata(binary)?.len(),
        guide,
        features,
        p50: times[49],
        p99: times[98],
        rss,
    })
}
fn format_benchmark_lines(rust: &Metrics, go: Option<&Metrics>) -> Vec<String> {
    if let Some(go) = go {
        vec![
            "BENCHMARK [backend=live] mode=go_vs_rust".to_owned(),
            "BENCHMARK [backend=live] | Metric | Go | Rust |".to_owned(),
            "BENCHMARK [backend=live] |---|---:|---:|".to_owned(),
            format!(
                "BENCHMARK [backend=live] | Binary size (bytes) | {} | {} |",
                go.bytes, rust.bytes
            ),
            format!(
                "BENCHMARK [backend=live] | Cold start guide median (ms, 10 runs) | {:.3} | {:.3} |",
                go.guide, rust.guide
            ),
            format!(
                "BENCHMARK [backend=live] | Cold start features list median (ms, 10 runs) | {:.3} | {:.3} |",
                go.features, rust.features
            ),
            format!(
                "BENCHMARK [backend=live] | UDS status p50 (ms, 100 calls) | {:.3} | {:.3} |",
                go.p50, rust.p50
            ),
            format!(
                "BENCHMARK [backend=live] | UDS status p99 (ms, 100 calls) | {:.3} | {:.3} |",
                go.p99, rust.p99
            ),
            format!(
                "BENCHMARK [backend=live] | Daemon RSS (KiB) | {} | {} |",
                go.rss, rust.rss
            ),
        ]
    } else {
        vec![
            "BENCHMARK [backend=live] mode=rust_only".to_owned(),
            "BENCHMARK [backend=live] | Metric | Rust |".to_owned(),
            "BENCHMARK [backend=live] |---|---:|".to_owned(),
            format!(
                "BENCHMARK [backend=live] | Binary size (bytes) | {} |",
                rust.bytes
            ),
            format!(
                "BENCHMARK [backend=live] | Cold start guide median (ms, 10 runs) | {:.3} |",
                rust.guide
            ),
            format!(
                "BENCHMARK [backend=live] | Cold start features list median (ms, 10 runs) | {:.3} |",
                rust.features
            ),
            format!(
                "BENCHMARK [backend=live] | UDS status p50 (ms, 100 calls) | {:.3} |",
                rust.p50
            ),
            format!(
                "BENCHMARK [backend=live] | UDS status p99 (ms, 100 calls) | {:.3} |",
                rust.p99
            ),
            format!(
                "BENCHMARK [backend=live] | Daemon RSS (KiB) | {} |",
                rust.rss
            ),
        ]
    }
}

pub fn benchmark(go: Option<&Path>, rust: Option<&Path>) -> Result<()> {
    crate::harness::require_live(true, go, rust)?;
    crate::harness::distinct_binaries(go, rust)?;
    let rust = measure(rust.context("--rust-bin required")?)?;
    let go = go.map(measure).transpose()?;
    for line in format_benchmark_lines(&rust, go.as_ref()) {
        println!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_lines_tag_every_line_in_both_modes() {
        let rust = Metrics {
            bytes: 1_000,
            guide: 12.345,
            features: 9.876,
            p50: 0.420,
            p99: 1.234,
            rss: 8192,
        };
        let go = Metrics {
            bytes: 2_000,
            guide: 20.000,
            features: 15.000,
            p50: 0.800,
            p99: 2.500,
            rss: 16384,
        };
        for (mode, lines) in [
            ("mode=rust_only", format_benchmark_lines(&rust, None)),
            ("mode=go_vs_rust", format_benchmark_lines(&rust, Some(&go))),
        ] {
            assert_eq!(lines.len(), 9, "expected exact 9 benchmark lines for {mode}");
            assert!(
                lines[0].contains(mode),
                "heading missing {mode}: {}",
                lines[0]
            );
            for line in &lines {
                assert!(!line.is_empty(), "blank untagged line emitted for {mode}");
                assert!(
                    line.starts_with("BENCHMARK [backend=live] "),
                    "benchmark line missing [backend=live] prefix: {line}"
                );
                assert!(
                    !line.contains("[backend=mock]"),
                    "benchmark line unexpectedly tagged mock: {line}"
                );
            }
        }
    }
}
