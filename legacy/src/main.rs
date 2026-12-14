#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod discovery;
#[cfg(windows)]
mod frame;
#[cfg(windows)]
mod output;
#[cfg(windows)]
mod layout;
#[cfg(windows)]
mod pointer;
#[cfg(windows)]
mod secure;
#[cfg(windows)]
mod session;
#[cfg(windows)]
mod style;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod widget;

#[cfg(windows)]
fn main() {
    widget::run();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("On macOS run macos/build.sh and open target/release/Switchboard.app. Linux is not yet supported.");
    std::process::exit(1);
}
