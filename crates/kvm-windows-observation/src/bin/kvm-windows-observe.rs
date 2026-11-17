#![cfg(not(test))]
#![deny(unsafe_code)]

use std::process::ExitCode;

use kvm_windows_observation::Mode;

fn main() -> ExitCode {
    let Some(mode) = Mode::parse(std::env::args_os().skip(1)) else {
        println!("mode=Invalid stop=InvalidArguments");
        return ExitCode::from(2);
    };

    // The default hook can print a payload before a callback catches it.
    std::panic::set_hook(Box::new(|_| ()));

    #[cfg(windows)]
    let report = kvm_windows_observation::run_once(mode);
    #[cfg(not(windows))]
    let report = kvm_windows_observation::Report::unsupported(mode);

    println!("{report}");
    if report.exit_success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
