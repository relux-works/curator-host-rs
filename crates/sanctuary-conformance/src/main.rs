#![forbid(unsafe_code)]
use anyhow::Result;
use sanctuary_conformance::{core_vectors, harness::*, live, shell};
fn main() -> std::process::ExitCode {
    match run() {
        Ok(failed) => std::process::ExitCode::from(u8::from(failed)),
        Err(e) => {
            eprintln!("{e:#}");
            std::process::ExitCode::from(1)
        }
    }
}
fn run() -> Result<bool> {
    let opts = Options::parse(std::env::args().skip(1))?;
    let shell_selected = opts.suite != "core";
    if shell_selected
        || opts.bench
        || std::env::var("SANCTUARY_REQUIRE_LIVE").ok().as_deref() == Some("1")
    {
        require_live(
            std::env::var("SANCTUARY_REQUIRE_LIVE").ok().as_deref() == Some("1") || opts.bench,
            opts.go.as_deref(),
            opts.rust.as_deref(),
        )?;
    }
    let dir = resolve_vectors(opts.vectors.as_deref())?;
    let mut counts = [[0usize; 3]; 2];
    if opts.suite != "shell" {
        for v in load_suite(
            &dir, "CONF-006", "CONF-006-core-fsm.json", core_vectors::VECTOR_COUNT, "CORE",
        )?
        .vectors
        {
            report(
                &v.id,
                Backend::Live,
                core_vectors::check(&v).map(|()| String::new()),
                &mut counts,
            );
        }
    }
    if shell_selected {
        let vectors = load_suite(
            &dir,
            "CONF-007",
            "CONF-007-rust-shell-interop.json",
            12,
            "SHELL",
        )?
        .vectors;
        // `SHELL-V06` intentionally opens a non-CLOEXEC pipe FD in this process
        // to test inherited-FD scrubbing; run it sequentially before spawning
        // the remaining live vectors in parallel so sibling children can never
        // inherit its write FD.
        let mut v06_result: Option<Result<String>> = None;
        if executable(opts.rust.as_deref()) && vectors.iter().any(|v| v.id == "SHELL-V06") {
            v06_result = Some(live::run_vector(
                "SHELL-V06",
                opts.rust.as_deref(),
                opts.go.as_deref(),
            ));
        }
        let outcomes: Vec<(&str, Option<Result<String>>)> = std::thread::scope(|scope| {
            let mut v06_slot = v06_result;
            let handles: Vec<_> = vectors
                .iter()
                .map(|v| {
                    let id = v.id.as_str();
                    if id == "SHELL-V01" || id == "SHELL-V02" {
                        let res = if id == "SHELL-V01" {
                            shell::wire_parity().map(|()| String::new())
                        } else {
                            shell::store_durability().map(|()| String::new())
                        };
                        (id, None, Some(res))
                    } else if id == "SHELL-V06" {
                        (id, None, v06_slot.take())
                    } else if executable(opts.rust.as_deref())
                        && (id != "SHELL-V10"
                            || opts.go.is_none()
                            || executable(opts.go.as_deref()))
                    {
                        let rust = opts.rust.as_deref();
                        let go = opts.go.as_deref();
                        let h = scope.spawn(move || live::run_vector(id, rust, go));
                        (id, Some(h), None)
                    } else {
                        (id, None, None)
                    }
                })
                .collect();
            handles
                .into_iter()
                .map(|(id, handle, inline)| match (handle, inline) {
                    (Some(h), _) => match h.join() {
                        Ok(res) => (id, Some(res)),
                        Err(_) => (id, Some(Err(anyhow::anyhow!("vector thread panicked")))),
                    },
                    (None, Some(res)) => (id, Some(res)),
                    (None, None) => (id, None),
                })
                .collect()
        });
        for (id, outcome) in outcomes {
            match outcome {
                Some(result) => report(id, Backend::Live, result, &mut counts),
                None => {
                    println!(
                        "{}",
                        vector_line(
                            id,
                            Backend::Mock,
                            "SKIP",
                            "live binaries unavailable; no mock assertion executed"
                        )
                    );
                    counts[1][2] += 1;
                }
            }
        }
    }
    for (i, b) in [Backend::Live, Backend::Mock].into_iter().enumerate() {
        if counts[i].iter().sum::<usize>() > 0 {
            println!(
                "{}",
                summary_line(b, counts[i][0], counts[i][1], counts[i][2])
            );
        }
    }
    if opts.bench {
        live::benchmark(opts.go.as_deref(), opts.rust.as_deref())?;
    }
    Ok(counts
        .iter()
        .any(|c| c[1] > 0 || (!opts.allow_skip && c[2] > 0)))
}
fn report(id: &str, backend: Backend, result: Result<String>, counts: &mut [[usize; 3]; 2]) {
    let i = usize::from(backend == Backend::Mock);
    match result {
        Ok(detail) => {
            counts[i][0] += 1;
            println!("{}", vector_line(id, backend, "PASS", &detail));
        }
        Err(e) => {
            counts[i][1] += 1;
            println!("{}", vector_line(id, backend, "FAIL", &format!("{e:#}")));
        }
    }
}
