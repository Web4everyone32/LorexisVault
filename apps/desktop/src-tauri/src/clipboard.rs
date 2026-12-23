//! Puts values on the system clipboard and removes them again.
//!
//! The clipboard is cleared only while it still holds a value written here.
//! To know that, [`Keeper`] keeps a keyed hash of the value, not the value.

use std::hash::{BuildHasher, RandomState};
use std::time::{Duration, SystemTime};

use serde::Serialize;
use vault_app::Clock;
use zeroize::Zeroizing;

/// The clipboard refused an operation, for example because another program
/// holds it open. Trying again may work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unavailable;

/// The operating system clipboard. Tests supply their own.
pub trait Board: Send {
    fn set(&mut self, text: &str) -> Result<(), Unavailable>;
    /// The current text, or `None` if the clipboard holds something else.
    fn text(&mut self) -> Result<Option<Zeroizing<String>>, Unavailable>;
    fn clear(&mut self) -> Result<(), Unavailable>;
}

/// What an attempt to clear found.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Cleared {
    /// Nothing of ours was waiting to be cleared.
    Nothing,
    /// Our value was there and is gone.
    Removed,
    /// Our value was not found: the clipboard is empty, holds something else
    /// or cannot be read as text.
    Replaced,
    /// The clipboard could not be used. The value stays due.
    Failed,
}

struct Pending {
    /// Hashes of the values that may be on the clipboard. There is more than
    /// one only after a failed copy.
    prints: Vec<u64>,
    since: (Duration, SystemTime),
    limit: Duration,
}

pub struct Keeper {
    board: Box<dyn Board>,
    clock: Box<dyn Clock>,
    keys: RandomState,
    pending: Option<Pending>,
}

impl Keeper {
    pub fn new(board: Box<dyn Board>, clock: Box<dyn Clock>) -> Self {
        Self {
            board,
            clock,
            keys: RandomState::new(),
            pending: None,
        }
    }

    /// Copy `text` and clear it after `limit`. A newer copy restarts the time.
    pub fn copy(&mut self, text: &str, limit: Duration) -> Result<(), Unavailable> {
        let print = self.print(text);
        let result = self.board.set(text);
        let mut prints = vec![print];
        if result.is_err() {
            // The text may have been placed before the failure, and an older
            // value may still be there. Remove whichever it is.
            prints.extend(self.pending.take().into_iter().flat_map(|old| old.prints));
        }
        self.pending = Some(Pending {
            prints,
            since: self.now(),
            limit,
        });
        if result.is_err() {
            self.clear();
        }
        result
    }

    /// Clear the clipboard if the limit has passed. Call about once a second.
    pub fn tick(&mut self) -> Cleared {
        let due = self.pending.as_ref().is_some_and(|pending| {
            let (monotonic, wall) = self.now();
            let awake = monotonic.saturating_sub(pending.since.0);
            // Counts time asleep, which the monotonic clock may not.
            let elapsed = wall.duration_since(pending.since.1).unwrap_or_default();
            awake.max(elapsed) >= pending.limit
        });
        if due { self.clear() } else { Cleared::Nothing }
    }

    /// Clear the clipboard now if it still holds a value written here. The
    /// check and the clearing are separate steps for the system, so a program
    /// that writes between them loses its text.
    pub fn clear(&mut self) -> Cleared {
        let Some(mut pending) = self.pending.take() else {
            return Cleared::Nothing;
        };
        let outcome = match self.board.text() {
            Ok(Some(text)) if pending.prints.contains(&self.print(&text)) => {
                match self.board.clear() {
                    Ok(()) => Cleared::Removed,
                    Err(Unavailable) => Cleared::Failed,
                }
            }
            Ok(_) => Cleared::Replaced,
            Err(Unavailable) => Cleared::Failed,
        };
        if outcome == Cleared::Failed {
            pending.limit = Duration::ZERO;
            self.pending = Some(pending);
        }
        outcome
    }

    fn now(&self) -> (Duration, SystemTime) {
        (self.clock.monotonic(), self.clock.wall())
    }

    /// Windows ends clipboard text at the first NUL, so only the part before
    /// it can be compared.
    fn print(&self, text: &str) -> u64 {
        self.keys.hash_one(text.split('\0').next())
    }
}

/// The real clipboard, opened on first use. It then lives as long as the
/// process: on Linux this object serves the contents to other programs, and
/// dropping it would offer them to a clipboard manager.
#[derive(Default)]
pub struct SystemBoard(Option<arboard::Clipboard>);

impl SystemBoard {
    fn open(&mut self) -> Result<&mut arboard::Clipboard, Unavailable> {
        if self.0.is_none() {
            self.0 = Some(arboard::Clipboard::new().map_err(|_| Unavailable)?);
        }
        self.0.as_mut().ok_or(Unavailable)
    }
}

impl Board for SystemBoard {
    fn set(&mut self, text: &str) -> Result<(), Unavailable> {
        private(self.open()?.set())
            .text(text)
            .map_err(|_| Unavailable)
    }

    fn text(&mut self) -> Result<Option<Zeroizing<String>>, Unavailable> {
        match self.open()?.get_text() {
            Ok(text) => Ok(Some(Zeroizing::new(text))),
            Err(arboard::Error::ContentNotAvailable | arboard::Error::ConversionFailure) => {
                Ok(None)
            }
            Err(_) => Err(Unavailable),
        }
    }

    fn clear(&mut self) -> Result<(), Unavailable> {
        self.open()?.clear().map_err(|_| Unavailable)
    }
}

/// Ask clipboard history, cloud sync and monitors to skip the value.
#[cfg(windows)]
fn private(set: arboard::Set<'_>) -> arboard::Set<'_> {
    use arboard::SetExtWindows;
    set.exclude_from_monitoring()
        .exclude_from_cloud()
        .exclude_from_history()
}

/// Mark the value as concealed for clipboard managers.
#[cfg(target_os = "macos")]
fn private(set: arboard::Set<'_>) -> arboard::Set<'_> {
    use arboard::SetExtApple;
    set.exclude_from_history()
}

/// Add the password manager hint that clipboard managers look for.
#[cfg(all(unix, not(target_os = "macos")))]
fn private(set: arboard::Set<'_>) -> arboard::Set<'_> {
    use arboard::SetExtLinux;
    set.exclude_from_history()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A clipboard and clock that tests control through a shared handle.
    #[derive(Clone, Default)]
    pub(crate) struct Fake {
        state: Arc<Mutex<State>>,
        before_set: Arc<Mutex<Option<SetHook>>>,
        when_read: Arc<Mutex<Option<ClockHook>>>,
    }

    type SetHook = Box<dyn FnOnce() + Send>;

    /// Seconds that pass once, at the first reading for which this holds.
    type ClockHook = (Box<dyn Fn() -> bool + Send>, u64);

    #[derive(Default)]
    pub(crate) struct State {
        pub text: Option<String>,
        /// Refuse everything.
        pub refuse: bool,
        /// Place the text, then report a failure, as arboard can on Windows.
        pub fail_after_set: bool,
        pub reads: usize,
        pub monotonic: u64,
        pub wall: u64,
    }

    impl Fake {
        pub fn with<T>(&self, run: impl FnOnce(&mut State) -> T) -> T {
            run(&mut self.state.lock().unwrap())
        }

        /// Run `hook` when the next text is about to be placed.
        pub fn before_set(&self, hook: impl FnOnce() + Send + 'static) {
            *self.before_set.lock().unwrap() = Some(Box::new(hook));
        }

        /// Let `seconds` pass at the first reading of the clock when `ready`.
        pub fn when_read(&self, ready: impl Fn() -> bool + Send + 'static, seconds: u64) {
            *self.when_read.lock().unwrap() = Some((Box::new(ready), seconds));
        }

        pub fn keeper(&self) -> Keeper {
            Keeper::new(Box::new(self.clone()), Box::new(self.clone()))
        }

        pub fn wait(&self, seconds: u64) {
            self.with(|state| {
                state.monotonic += seconds;
                state.wall += seconds;
            });
        }

        fn holds(&self, text: &str) -> bool {
            self.with(|state| state.text.as_deref() == Some(text))
        }
    }

    impl Board for Fake {
        fn set(&mut self, text: &str) -> Result<(), Unavailable> {
            let hook = self.before_set.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
            self.with(|state| {
                if state.refuse {
                    return Err(Unavailable);
                }
                state.text = Some(text.to_owned());
                if state.fail_after_set {
                    Err(Unavailable)
                } else {
                    Ok(())
                }
            })
        }

        fn text(&mut self) -> Result<Option<Zeroizing<String>>, Unavailable> {
            self.with(|state| {
                state.reads += 1;
                if state.refuse {
                    return Err(Unavailable);
                }
                Ok(state.text.clone().map(Zeroizing::new))
            })
        }

        fn clear(&mut self) -> Result<(), Unavailable> {
            self.with(|state| {
                if state.refuse {
                    return Err(Unavailable);
                }
                state.text = None;
                Ok(())
            })
        }
    }

    impl Clock for Fake {
        fn monotonic(&self) -> Duration {
            Duration::from_secs(self.with(|state| state.monotonic))
        }

        fn wall(&self) -> SystemTime {
            let mut slot = self.when_read.lock().unwrap();
            if let Some((_, seconds)) = slot.take_if(|(ready, _)| ready()) {
                self.wait(seconds);
            }
            drop(slot);
            SystemTime::UNIX_EPOCH + Duration::from_secs(self.with(|state| state.wall))
        }
    }

    const LIMIT: Duration = Duration::from_secs(30);

    #[test]
    fn clears_after_the_limit() {
        let fake = Fake::default();
        let mut keeper = fake.keeper();
        keeper.copy("synthetic", LIMIT).unwrap();
        fake.wait(29);
        assert_eq!(keeper.tick(), Cleared::Nothing);
        assert!(fake.holds("synthetic"));
        fake.wait(1);
        assert_eq!(keeper.tick(), Cleared::Removed);
        assert!(fake.with(|state| state.text.is_none()));
        assert_eq!(keeper.tick(), Cleared::Nothing);
    }

    #[test]
    fn a_newer_copy_restarts_the_time() {
        let fake = Fake::default();
        let mut keeper = fake.keeper();
        keeper.copy("first", LIMIT).unwrap();
        fake.wait(20);
        keeper.copy("second", LIMIT).unwrap();
        fake.wait(20);
        assert_eq!(keeper.tick(), Cleared::Nothing);
        fake.wait(10);
        assert_eq!(keeper.tick(), Cleared::Removed);
    }

    #[test]
    fn leaves_another_programs_contents_alone() {
        let fake = Fake::default();
        let mut keeper = fake.keeper();
        keeper.copy("synthetic", LIMIT).unwrap();
        fake.with(|state| state.text = Some("someone else".into()));
        fake.wait(30);
        assert_eq!(keeper.tick(), Cleared::Replaced);
        assert!(fake.holds("someone else"));
        // An image or an empty clipboard has no text.
        keeper.copy("synthetic", LIMIT).unwrap();
        fake.with(|state| state.text = None);
        assert_eq!(keeper.clear(), Cleared::Replaced);
    }

    #[test]
    fn never_reads_the_clipboard_without_a_copy() {
        let fake = Fake::default();
        fake.with(|state| state.text = Some("someone else".into()));
        let mut keeper = fake.keeper();
        fake.wait(1000);
        assert_eq!(keeper.tick(), Cleared::Nothing);
        assert_eq!(keeper.clear(), Cleared::Nothing);
        assert_eq!(fake.with(|state| state.reads), 0);
        assert!(fake.holds("someone else"));
    }

    #[test]
    fn time_asleep_counts() {
        let fake = Fake::default();
        let mut keeper = fake.keeper();
        keeper.copy("synthetic", LIMIT).unwrap();
        fake.with(|state| state.wall += 3600);
        assert_eq!(keeper.tick(), Cleared::Removed);
        // Setting the clock back does not extend the limit.
        keeper.copy("synthetic", LIMIT).unwrap();
        fake.with(|state| {
            state.wall = 0;
            state.monotonic += 30;
        });
        assert_eq!(keeper.tick(), Cleared::Removed);
    }

    #[test]
    fn retries_while_the_clipboard_is_held() {
        let fake = Fake::default();
        let mut keeper = fake.keeper();
        keeper.copy("synthetic", LIMIT).unwrap();
        fake.with(|state| state.refuse = true);
        assert_eq!(keeper.clear(), Cleared::Failed);
        assert_eq!(keeper.tick(), Cleared::Failed);
        fake.with(|state| state.refuse = false);
        assert_eq!(keeper.tick(), Cleared::Removed);
    }

    #[test]
    fn a_failed_copy_leaves_nothing_behind() {
        let fake = Fake::default();
        let mut keeper = fake.keeper();
        fake.with(|state| state.fail_after_set = true);
        assert_eq!(keeper.copy("synthetic", LIMIT), Err(Unavailable));
        assert!(fake.with(|state| state.text.is_none()));
    }

    #[test]
    fn a_refused_copy_still_clears_the_older_one() {
        let fake = Fake::default();
        let mut keeper = fake.keeper();
        keeper.copy("first", LIMIT).unwrap();
        fake.with(|state| state.refuse = true);
        assert_eq!(keeper.copy("second", LIMIT), Err(Unavailable));
        assert!(fake.holds("first"));
        fake.with(|state| state.refuse = false);
        assert_eq!(keeper.tick(), Cleared::Removed);
    }

    #[test]
    fn recognises_text_cut_at_a_nul() {
        let fake = Fake::default();
        let mut keeper = fake.keeper();
        keeper.copy("before\0after", LIMIT).unwrap();
        fake.with(|state| state.text = Some("before".into()));
        assert_eq!(keeper.clear(), Cleared::Removed);
    }
}
