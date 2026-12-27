//! Requests from the updater: an empty file named `<verb>.<pid>` in the
//! Switchboard folder. The engine accepts one by deleting it, and the updater
//! withdraws one the same way, so exactly one of them wins. Because the engine
//! thread also starts every handoff, quitting and sharing cannot overlap.

use super::trust;
use std::{
    fs,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

const POLL: Duration = Duration::from_millis(500);
/// Older requests were left behind by an updater that stopped halfway.
const STALE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Answer to show that the engine works.
    Check,
    /// Quit, unless input is being shared.
    Quit,
    /// Quit even while input is being shared.
    QuitNow,
}

const ALL: [Request; 3] = [Request::Check, Request::Quit, Request::QuitNow];

impl Request {
    fn path(self, dir: &Path) -> PathBuf {
        let verb = match self {
            Request::Check => "check",
            Request::Quit => "quit",
            Request::QuitNow => "quitnow",
        };
        dir.join(format!("{verb}.{}", std::process::id()))
    }

    /// Claims the request. False if it was withdrawn or left behind.
    pub fn accept(self) -> bool {
        trust::dir().is_ok_and(|dir| self.accept_in(&dir))
    }

    fn accept_in(self, dir: &Path) -> bool {
        let path = self.path(dir);
        let age = fs::metadata(&path)
            .and_then(|m| m.modified())
            .map(|t| t.elapsed());
        let stale = matches!(age, Ok(Ok(age)) if age > STALE);
        fs::remove_file(path).is_ok() && !stale
    }
}

/// The updater leaves `alive.<pid>` beside a new version it is watching. Gone
/// means that the user quit; still there means that the app crashed.
pub fn clean_exit() {
    if let Ok(dir) = trust::dir() {
        let _ = fs::remove_file(dir.join(format!("alive.{}", std::process::id())));
    }
}

/// Discard old requests for a reused PID before starting the UI. Doing this
/// in the watcher after a slow startup could acknowledge a fresh health probe
/// without the engine or UI ever seeing it.
pub fn begin_launch() {
    if let Ok(dir) = trust::dir() {
        for r in ALL {
            let _ = fs::remove_file(r.path(&dir));
        }
    }
}

/// Passes requests on until the process ends. A request the engine does not
/// accept yet is passed on again.
pub fn watch(send: impl Fn(Request) + Send + 'static) {
    let _ = thread::Builder::new()
        .name("requests".into())
        .spawn(move || {
            let Ok(dir) = trust::dir() else { return };
            loop {
                thread::sleep(POLL);
                for r in ALL {
                    if r.path(&dir).exists() {
                        send(r);
                    }
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    #[test]
    fn only_one_side_wins_and_stale_requests_are_dropped() {
        let dir = std::env::temp_dir().join(format!("switchboard-requests-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = Request::Quit.path(&dir);

        fs::write(&path, "").unwrap();
        assert!(!Request::QuitNow.accept_in(&dir));
        assert!(Request::Quit.accept_in(&dir));
        assert!(
            fs::remove_file(&path).is_err(),
            "the updater can no longer withdraw it"
        );
        assert!(!Request::Quit.accept_in(&dir));

        let file = fs::File::create(&path).unwrap();
        file.set_modified(SystemTime::now() - STALE * 2).unwrap();
        drop(file);
        assert!(!Request::Quit.accept_in(&dir));
        assert!(!path.exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
