#![cfg_attr(windows, windows_subsystem = "windows")]

mod core;
mod platform;
mod ui;

fn main() -> eframe::Result {
    core::requests::begin_launch();
    ui::run()
}
