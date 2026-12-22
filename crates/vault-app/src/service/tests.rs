//! Interleavings of operations with locking and vault switches. Each test
//! acts from inside an operation, at a named stage, so nothing depends on
//! timing. A call that waited for the operation would deadlock the test.
//! All secrets are synthetic.

use std::path::PathBuf;
use std::sync::Weak;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;

use zeroize::Zeroizing;

use super::*;
use crate::{EntryKind, SecretEdit, SessionPhase};

const PASSPHRASE: &str = "synthetic passphrase one";
const NEXT: &str = "synthetic passphrase two";
const RECOVERY: &str = "synthetic recovery phrase";

#[derive(Clone)]
struct FakeClock(Arc<Mutex<(Duration, SystemTime)>>);

impl FakeClock {
    fn new() -> Self {
        Self(Arc::new(Mutex::new((
            Duration::from_secs(50),
            UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        ))))
    }

    fn pass(&self, time: Duration) {
        let mut now = self.0.lock().unwrap();
        now.0 += time;
        now.1 += time;
    }
}

impl Clock for FakeClock {
    fn monotonic(&self) -> Duration {
        self.0.lock().unwrap().0
    }

    fn wall(&self) -> SystemTime {
        self.0.lock().unwrap().1
    }
}

struct Fixture {
    service: Arc<Service>,
    clock: FakeClock,
    dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    /// A service with the vault `a.lvault` open and `b.lvault` next to it.
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "lorexis-app-unit-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let clock = FakeClock::new();
        let service = Arc::new(Service::with_profile(
            &dir.join("config"),
            Box::new(clock.clone()),
            KdfProfile::V1_MINIMUM,
        ));
        let fixture = Self {
            service,
            clock,
            dir,
        };
        for name in ["b.lvault", "a.lvault"] {
            let view = fixture
                .service
                .create_vault(&fixture.path(name), secret(PASSPHRASE))
                .unwrap();
            assert_eq!(view.phase, SessionPhase::Unlocked);
        }
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Run `action` once, when an operation first reaches `stage`.
    fn at(&self, stage: Stage, action: impl Fn(&Service) + Send + Sync + 'static) {
        let done = Mutex::new(false);
        let hook: Hook = Arc::new(move |service, reached| {
            if reached == stage && !std::mem::replace(&mut *done.lock().unwrap(), true) {
                action(service);
            }
        });
        *self.service.hook.lock().unwrap() = Some(hook);
    }

    fn open_session(&self) -> Option<Weak<Open>> {
        let state = self.service.state.lock().unwrap();
        state.open.as_ref().map(Arc::downgrade)
    }

    fn unlock(&self, passphrase: &str) -> Result<SessionView, AppError> {
        self.service.unlock(secret(passphrase))
    }

    fn titles(&self) -> Vec<String> {
        let list = self.service.list(&ListQuery::default()).unwrap();
        list.entries.into_iter().map(|entry| entry.title).collect()
    }
}

fn secret(text: &str) -> SecretText {
    SecretText::new(Zeroizing::new(text.to_owned()))
}

fn draft(title: &str) -> EntryDraft {
    EntryDraft {
        id: None,
        revision: None,
        kind: EntryKind::Login,
        title: title.to_owned(),
        username: "synthetic-user".to_owned(),
        url: String::new(),
        category: None,
        tags: Vec::new(),
        favorite: false,
        password: SecretEdit::Set {
            value: secret("synthetic password"),
        },
        notes: SecretEdit::Keep,
        custom_fields: Vec::new(),
    }
}

fn locked<T: std::fmt::Debug>(result: Result<T, AppError>) {
    assert_eq!(result.unwrap_err(), LOCKED);
}

#[test]
fn lock_during_an_unlock_discards_it() {
    let fixture = Fixture::new();
    for stage in [Stage::Queued, Stage::Opened] {
        assert!(fixture.service.lock() || stage == Stage::Opened);
        // The vault is already locked, and the lock must still count.
        fixture.at(stage, |service| {
            assert_eq!(service.session().phase, SessionPhase::Locked);
            assert_eq!(service.poll(), None);
            assert!(!service.lock());
        });
        assert_eq!(
            fixture.unlock(PASSPHRASE).unwrap().phase,
            SessionPhase::Locked
        );
        assert!(fixture.open_session().is_none());
        locked(fixture.service.overview());
    }
    assert_eq!(
        fixture.unlock(PASSPHRASE).unwrap().phase,
        SessionPhase::Unlocked
    );
}

#[test]
fn a_vault_switch_during_an_unlock_discards_it() {
    let fixture = Fixture::new();
    fixture.service.lock();
    let other = fixture.path("b.lvault");
    fixture.at(Stage::Opened, move |service| {
        service.select_vault(&other).unwrap();
    });
    let view = fixture.unlock(PASSPHRASE).unwrap();
    assert_eq!(view.phase, SessionPhase::Locked);
    assert_eq!(view.vault.unwrap().name, "b");

    fixture.at(Stage::Opened, |service| {
        service.close_vault().unwrap();
    });
    assert_eq!(
        fixture.unlock(PASSPHRASE).unwrap().phase,
        SessionPhase::NoVault
    );
    assert!(fixture.open_session().is_none());
}

#[test]
fn a_save_completes_after_a_lock_and_drops_its_key() {
    let fixture = Fixture::new();
    for (stage, title) in [(Stage::Staged, "first"), (Stage::Committed, "second")] {
        let before = fixture.open_session().unwrap();
        let during = before.clone();
        fixture.at(stage, move |service| {
            assert!(service.lock());
            // The running save still holds the key it writes with.
            assert!(during.upgrade().is_some());
        });
        fixture.service.save(draft(title)).unwrap();
        assert!(before.upgrade().is_none());
        assert!(fixture.open_session().is_none());
        assert_eq!(fixture.service.session().phase, SessionPhase::Locked);
        fixture.unlock(PASSPHRASE).unwrap();
    }
    assert_eq!(fixture.titles(), ["first", "second"]);
}

#[test]
fn a_passphrase_change_completes_after_a_lock() {
    let fixture = Fixture::new();
    fixture.service.save(draft("kept")).unwrap();
    let before = fixture.open_session().unwrap();
    fixture.at(Stage::Staged, |service| {
        assert!(service.lock());
        assert_eq!(service.session().phase, SessionPhase::Locked);
        assert_eq!(service.poll(), None);
    });
    fixture
        .service
        .change_passphrase(secret(PASSPHRASE), secret(NEXT))
        .unwrap();
    assert!(fixture.open_session().is_none());
    assert!(before.upgrade().is_none());
    assert_eq!(
        fixture.unlock(PASSPHRASE).unwrap_err().code,
        ErrorCode::WrongPassphrase
    );
    fixture.unlock(NEXT).unwrap();
    assert_eq!(fixture.titles(), ["kept"]);
}

#[test]
fn a_rotation_completes_in_its_own_vault_after_a_switch() {
    let fixture = Fixture::new();
    fixture.service.save(draft("kept")).unwrap();
    let other = fixture.path("b.lvault");
    fixture.at(Stage::Staged, move |service| {
        service.select_vault(&other).unwrap();
    });
    fixture.service.rotate_key(secret(PASSPHRASE)).unwrap();
    let view = fixture.service.session();
    assert_eq!(view.phase, SessionPhase::Locked);
    assert_eq!(view.vault.unwrap().name, "b");
    fixture.unlock(PASSPHRASE).unwrap();
    assert!(fixture.titles().is_empty());
    fixture
        .service
        .select_vault(&fixture.path("a.lvault"))
        .unwrap();
    fixture.unlock(PASSPHRASE).unwrap();
    assert_eq!(fixture.titles(), ["kept"]);
}

#[test]
fn a_queued_save_does_not_continue_in_a_later_session() {
    let fixture = Fixture::new();
    // The same vault, unlocked again while the save waits.
    fixture.at(Stage::Queued, |service| {
        service.lock();
        service.unlock(secret(PASSPHRASE)).unwrap();
    });
    locked(fixture.service.save(draft("lost")));
    assert!(fixture.titles().is_empty());
    // Another vault.
    let other = fixture.path("b.lvault");
    fixture.at(Stage::Queued, move |service| {
        service.select_vault(&other).unwrap();
        service.unlock(secret(PASSPHRASE)).unwrap();
    });
    locked(fixture.service.save(draft("misplaced")));
    assert_eq!(fixture.service.session().vault.unwrap().name, "b");
    assert!(fixture.titles().is_empty());
}

#[test]
fn a_save_that_waits_for_a_rotation_uses_the_new_key() {
    let fixture = Fixture::new();
    let (result, saved) = mpsc::channel();
    let (arrived, queued) = mpsc::channel();
    let service = Arc::clone(&fixture.service);
    let queued = Mutex::new(queued);
    let rotating = Mutex::new(false);
    let hook: Hook = Arc::new(move |_, stage| match stage {
        Stage::Staged if !std::mem::replace(&mut *rotating.lock().unwrap(), true) => {
            let (service, result) = (Arc::clone(&service), result.clone());
            std::thread::spawn(move || result.send(service.save(draft("after"))).unwrap());
            // Go on only when the save has started under the old key.
            queued.lock().unwrap().recv().unwrap();
        }
        Stage::Queued if *rotating.lock().unwrap() => arrived.send(()).unwrap(),
        _ => {}
    });
    *fixture.service.hook.lock().unwrap() = Some(hook);
    fixture.service.rotate_key(secret(PASSPHRASE)).unwrap();
    saved.recv().unwrap().unwrap();
    *fixture.service.hook.lock().unwrap() = None;
    assert_eq!(fixture.titles(), ["after"]);
    fixture.service.lock();
    fixture.unlock(PASSPHRASE).unwrap();
    assert_eq!(fixture.titles(), ["after"]);
}

#[test]
fn concurrent_saves_are_all_kept() {
    let fixture = Fixture::new();
    std::thread::scope(|scope| {
        for number in 0..8 {
            let service = &fixture.service;
            scope.spawn(move || service.save(draft(&format!("entry {number}"))).unwrap());
        }
    });
    assert_eq!(fixture.titles().len(), 8);
}

#[test]
fn a_value_read_while_locking_is_withheld() {
    let fixture = Fixture::new();
    let id = fixture.service.save(draft("one")).unwrap().id;
    fixture.at(Stage::Read, |service| {
        service.lock();
    });
    locked(fixture.service.reveal(&id, &FieldRef::Password));
    // A lock and an unlock in between end the read as well.
    fixture.unlock(PASSPHRASE).unwrap();
    fixture.at(Stage::Read, |service| {
        service.lock();
        service.unlock(secret(PASSPHRASE)).unwrap();
    });
    locked(fixture.service.list(&ListQuery::default()));
}

#[test]
fn an_idle_lock_during_a_save_is_kept_and_reported() {
    let fixture = Fixture::new();
    let clock = fixture.clock.clone();
    fixture.at(Stage::Staged, move |_| {
        clock.pass(Duration::from_secs(5 * 60));
    });
    fixture.service.save(draft("one")).unwrap();
    assert_eq!(fixture.service.session().phase, SessionPhase::Locked);
    assert_eq!(fixture.service.poll(), Some(LockReason::Idle));
    assert_eq!(fixture.service.poll(), None);
}

#[test]
fn a_lock_during_creation_leaves_the_new_vault_locked() {
    let fixture = Fixture::new();
    fixture.at(Stage::Opened, |service| {
        assert!(service.lock());
    });
    let view = fixture
        .service
        .create_vault(&fixture.path("c.lvault"), secret(PASSPHRASE))
        .unwrap();
    assert_eq!(view.phase, SessionPhase::Locked);
    assert_eq!(view.vault.unwrap().name, "c");
    assert!(fixture.open_session().is_none());
}

#[test]
fn a_later_selection_wins_over_a_creation_and_a_restore() {
    let fixture = Fixture::new();
    let other = fixture.path("b.lvault");
    let choose = other.clone();
    fixture.at(Stage::Opened, move |service| {
        service.select_vault(&choose).unwrap();
    });
    let view = fixture
        .service
        .create_vault(&fixture.path("c.lvault"), secret(PASSPHRASE))
        .unwrap();
    assert_eq!(view.phase, SessionPhase::Locked);
    assert_eq!(view.vault.unwrap().name, "b");
    assert!(fixture.path("c.lvault").exists());

    fixture.unlock(PASSPHRASE).unwrap();
    let package = fixture.path("b.lvault-recovery");
    fixture
        .service
        .export_recovery(&package, secret(PASSPHRASE), secret(RECOVERY))
        .unwrap();
    fixture.at(Stage::Restored, move |service| {
        service.select_vault(&other).unwrap();
    });
    fixture
        .service
        .restore_recovery(
            &package,
            secret(RECOVERY),
            secret(PASSPHRASE),
            &fixture.path("d.lvault"),
        )
        .unwrap();
    assert_eq!(fixture.service.session().vault.unwrap().name, "b");
    assert!(fixture.path("d.lvault").exists());
}

#[test]
fn a_backup_that_fails_verification_is_removed() {
    let fixture = Fixture::new();
    fixture.service.save(draft("one")).unwrap();
    let copy = fixture.path("copy.lvault");
    let damaged = copy.clone();
    fixture.at(Stage::Copied, move |service| {
        // Locking does not wait for the backup.
        assert!(service.lock());
        let mut bytes = std::fs::read(&damaged).unwrap();
        let last = bytes.len() / 2;
        bytes.truncate(last);
        std::fs::write(&damaged, bytes).unwrap();
    });
    fixture
        .service
        .back_up(&copy, secret(PASSPHRASE))
        .unwrap_err();
    assert!(!copy.exists());
}

#[test]
fn a_panic_while_a_mutex_is_held_does_not_disable_the_service() {
    let fixture = Fixture::new();
    fixture.at(Stage::Staged, |service| {
        let _state = service.state.lock().unwrap();
        panic!("synthetic panic");
    });
    let service = Arc::clone(&fixture.service);
    std::thread::spawn(move || service.save(draft("one")))
        .join()
        .unwrap_err();
    assert!(fixture.service.ops.is_poisoned() && fixture.service.state.is_poisoned());
    fixture.service.save(draft("two")).unwrap();
    assert!(fixture.service.lock());
    assert_eq!(
        fixture.unlock(PASSPHRASE).unwrap().phase,
        SessionPhase::Unlocked
    );
}
