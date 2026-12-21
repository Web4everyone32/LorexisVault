use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match (args.next().map(|arg| arg.into_string()), args.next()) {
        (None, None) => {
            print_help();
            ExitCode::SUCCESS
        }
        (Some(Ok(arg)), None) if arg == "-h" || arg == "--help" => {
            print_help();
            ExitCode::SUCCESS
        }
        (Some(Ok(arg)), None) if arg == "-V" || arg == "--version" => {
            println!("lvault {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Unsupported arguments. Run lvault --help for usage.");
            ExitCode::from(2)
        }
    }
}

fn print_help() {
    println!(
        "LorexisVault development scaffold\n\nUsage: lvault [--help | --version]\n\n  -h, --help     Print help\n  -V, --version  Print version"
    );
}
