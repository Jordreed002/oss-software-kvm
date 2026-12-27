//! Start Switchboard when the user logs in. The OS entry is the only record,
//! so the checkbox always shows what will really happen at the next login.
//! The entry starts the installed copy when there is one, minimised.

use std::{io, path::PathBuf};

/// Passed by the login entry: start minimised instead of in front.
pub const MINIMIZED: &str = "--minimized";

pub fn enabled() -> bool {
    os::enabled()
}

pub fn set(on: bool) -> io::Result<()> {
    if on {
        os::enable(&target()?)
    } else {
        os::disable()
    }
}

/// The installed copy if the updater put one in place, else this program.
fn target() -> io::Result<PathBuf> {
    if let Some(installed) = os::installed().filter(|p| p.exists()) {
        return Ok(installed);
    }
    let exe = std::env::current_exe()?;
    Ok(os::bundle(exe))
}

#[cfg(windows)]
mod os {
    use std::{io, os::windows::process::CommandExt, path::PathBuf, process::Command};

    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const NAME: &str = "Switchboard";
    const NO_WINDOW: u32 = 0x0800_0000;

    fn reg(args: &[&str]) -> io::Result<bool> {
        let status = Command::new("reg")
            .args(args)
            .creation_flags(NO_WINDOW)
            .output()?
            .status;
        Ok(status.success())
    }

    pub fn installed() -> Option<PathBuf> {
        std::env::var_os("LOCALAPPDATA")
            .map(|d| PathBuf::from(d).join(r"Switchboard\app\switchboard.exe"))
    }

    pub fn bundle(exe: PathBuf) -> PathBuf {
        exe
    }

    pub fn enabled() -> bool {
        reg(&["query", KEY, "/v", NAME]).unwrap_or(false)
    }

    pub fn enable(target: &std::path::Path) -> io::Result<()> {
        let value = format!("\"{}\" {}", target.display(), super::MINIMIZED);
        match reg(&["add", KEY, "/v", NAME, "/t", "REG_SZ", "/d", &value, "/f"])? {
            true => Ok(()),
            false => Err(io::Error::other("reg add failed")),
        }
    }

    pub fn disable() -> io::Result<()> {
        if enabled() && !reg(&["delete", KEY, "/v", NAME, "/f"])? {
            return Err(io::Error::other("reg delete failed"));
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod os {
    use std::{fs, io, path::PathBuf};

    fn plist() -> Option<PathBuf> {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join("Library/LaunchAgents/com.switchboard.login.plist"))
    }

    pub fn installed() -> Option<PathBuf> {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Applications/Switchboard.app"))
    }

    /// `.../Switchboard.app/Contents/MacOS/switchboard` -> `.../Switchboard.app`.
    pub fn bundle(exe: PathBuf) -> PathBuf {
        exe.ancestors()
            .find(|p| p.extension().is_some_and(|e| e == "app"))
            .map(PathBuf::from)
            .unwrap_or(exe)
    }

    pub fn enabled() -> bool {
        plist().is_some_and(|p| p.exists())
    }

    pub fn enable(target: &std::path::Path) -> io::Result<()> {
        let path = plist().ok_or_else(|| io::Error::other("no home folder"))?;
        let target = target.display().to_string();
        let escape = |s: &str| {
            s.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        };
        let args = if target.ends_with(".app") {
            format!(
                "<string>/usr/bin/open</string><string>-g</string><string>-a</string><string>{}</string><string>--args</string><string>{}</string>",
                escape(&target),
                super::MINIMIZED
            )
        } else {
            format!(
                "<string>{}</string><string>{}</string>",
                escape(&target),
                super::MINIMIZED
            )
        };
        let text = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict>\
             <key>Label</key><string>com.switchboard.login</string>\
             <key>ProgramArguments</key><array>{args}</array>\
             <key>RunAtLoad</key><true/>\
             </dict></plist>\n"
        );
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(path, text)
    }

    pub fn disable() -> io::Result<()> {
        match plist().map(fs::remove_file) {
            Some(Err(e)) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(target_os = "linux")]
mod os {
    use std::{fs, io, path::PathBuf};

    fn entry() -> Option<PathBuf> {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(config.join("autostart/switchboard.desktop"))
    }

    pub fn installed() -> Option<PathBuf> {
        None
    }

    pub fn bundle(exe: PathBuf) -> PathBuf {
        exe
    }

    pub fn enabled() -> bool {
        entry().is_some_and(|p| p.exists())
    }

    pub fn enable(target: &std::path::Path) -> io::Result<()> {
        let path = entry().ok_or_else(|| io::Error::other("no home folder"))?;
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let exec = format!(
            "\"{}\"",
            target
                .display()
                .to_string()
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
        );
        fs::write(
            path,
            format!(
                "[Desktop Entry]\nType=Application\nName=Switchboard\nExec={exec} {}\n",
                super::MINIMIZED
            ),
        )
    }

    pub fn disable() -> io::Result<()> {
        match entry().map(fs::remove_file) {
            Some(Err(e)) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}
