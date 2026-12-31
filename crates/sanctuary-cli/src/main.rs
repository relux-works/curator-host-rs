#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    // Non-UTF-8 argv (for example a `--haligward-bin` path) fails closed
    // with exit 2 instead of panicking inside `std::env::args`.
    let raw: Vec<_> = std::env::args_os().skip(1).collect();
    let args = match sanctuary_cli::args::utf8_args(raw.iter().cloned()) {
        Ok(args) => args,
        Err(error) => {
            if let Ok(Some(exit)) = sanctuary_cli::up_utf8_error(&raw, &error) {
                return std::process::ExitCode::from(exit);
            }
            eprintln!("{}", error.message);
            return std::process::ExitCode::from(error.exit);
        }
    };
    let result = sanctuary_cli::bootstrap(&args).and_then(|()| sanctuary_cli::run_in_runtime(&args));
    match result {
        Ok(code) => std::process::ExitCode::from(code),
        Err(error) => {
            eprintln!("{}", error.message);
            std::process::ExitCode::from(error.exit)
        }
    }
}
