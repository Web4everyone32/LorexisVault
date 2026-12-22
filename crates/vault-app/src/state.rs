//! The part of the service that is guarded by one short-lived mutex.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use vault_core::UnlockedVault;
use vault_format::v1::VaultSnapshot;

use crate::{Clock, LockReason, SessionPhase, SessionView, Settings, VaultRef};

/// An unlocked vault and the exact rows it authenticated. Shared by the
/// operations that are using it; the key is wiped when the last one ends.
pub(crate) struct Open {
    pub(crate) path: PathBuf,
    pub(crate) vault: UnlockedVault,
    pub(crate) snapshot: VaultSnapshot,
}

pub(crate) struct State {
    /// Changes whenever a session ends or must not begin: on lock, idle lock
    /// and every change of vault. Work that started under another epoch must
    /// not install a session.
    pub(crate) epoch: u64,
    /// Changes when another vault is selected or the vault is closed.
    pub(crate) selection: u64,
    pub(crate) selected: Option<PathBuf>,
    pub(crate) open: Option<Arc<Open>>,
    pub(crate) settings: Settings,
    idle: Idle,
    /// A lock nobody asked for that [`crate::Service::poll`] has not reported
    /// yet.
    pub(crate) unreported: Option<LockReason>,
}

impl State {
    pub(crate) fn new(selected: Option<PathBuf>, settings: Settings, clock: &dyn Clock) -> Self {
        Self {
            epoch: 0,
            selection: 0,
            selected,
            open: None,
            settings,
            idle: Idle::start(clock),
            unreported: None,
        }
    }

    /// End the session and refuse one that is being opened. The caller drops
    /// the result after releasing the mutex.
    pub(crate) fn end(&mut self) -> Option<Arc<Open>> {
        self.epoch = self.epoch.wrapping_add(1);
        self.open.take()
    }

    /// Select another vault, or none, locked.
    pub(crate) fn select(&mut self, path: Option<PathBuf>) -> Option<Arc<Open>> {
        self.selection = self.selection.wrapping_add(1);
        self.selected = path;
        self.unreported = None;
        self.end()
    }

    /// Install the session of the selected vault and restart the idle timer.
    pub(crate) fn begin(&mut self, open: Arc<Open>, clock: &dyn Clock) -> Option<Arc<Open>> {
        self.idle = Idle::start(clock);
        self.unreported = None;
        self.open.replace(open)
    }

    /// End the session if the idle limit has passed.
    pub(crate) fn expire(&mut self, clock: &dyn Clock) -> Option<Arc<Open>> {
        self.open.as_ref()?;
        self.idle.advance(clock);
        let limit = Duration::from_secs(60 * u64::from(self.settings.auto_lock_minutes.0));
        if self.idle.elapsed < limit {
            return None;
        }
        self.unreported = Some(if self.idle.awake >= limit {
            LockReason::Idle
        } else {
            LockReason::Sleep
        });
        self.end()
    }

    pub(crate) fn touch(&mut self, clock: &dyn Clock) {
        self.idle = Idle::start(clock);
    }

    pub(crate) fn view(&self) -> SessionView {
        SessionView {
            phase: match (&self.selected, &self.open) {
                (None, _) => SessionPhase::NoVault,
                (Some(_), None) => SessionPhase::Locked,
                (Some(_), Some(_)) => SessionPhase::Unlocked,
            },
            vault: self.selected.as_deref().map(VaultRef::of),
        }
    }
}

/// Time since the last activity, added up over the steps between readings.
/// Each step counts as the larger of the two clocks' advances, so a wall
/// clock that is set back neither lowers the total nor hides a later sleep.
struct Idle {
    monotonic: Duration,
    wall: SystemTime,
    elapsed: Duration,
    /// The part the monotonic clock saw.
    awake: Duration,
}

impl Idle {
    fn start(clock: &dyn Clock) -> Self {
        Self {
            monotonic: clock.monotonic(),
            wall: clock.wall(),
            elapsed: Duration::ZERO,
            awake: Duration::ZERO,
        }
    }

    fn advance(&mut self, clock: &dyn Clock) {
        let (monotonic, wall) = (clock.monotonic(), clock.wall());
        let awake = monotonic.saturating_sub(self.monotonic);
        let civil = wall.duration_since(self.wall).unwrap_or_default();
        self.awake = self.awake.saturating_add(awake);
        self.elapsed = self.elapsed.saturating_add(awake.max(civil));
        self.monotonic = monotonic;
        self.wall = wall;
    }
}
