//! Optimistic concurrency between stores that share one vault file.
//! All passphrases and contents are synthetic.

mod common;

use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use common::{TestDir, contents, fixture};
use vault_storage::{StorageError, VaultStore};

#[test]
fn second_writer_from_the_same_base_conflicts() {
    let dir = TestDir::new("conflict");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    drop(VaultStore::create(&path, &fixture.snapshot).unwrap());

    let mut first = VaultStore::open(&path).unwrap();
    let mut second = VaultStore::open(&path).unwrap();
    let base = first.load().unwrap();
    assert_eq!(second.load().unwrap(), base);

    let a = fixture
        .session
        .put_record(&base, &fixture.first, &contents("writer a"))
        .unwrap()
        .snapshot;
    let b = fixture
        .session
        .put_record(&base, &fixture.first, &contents("writer b"))
        .unwrap()
        .snapshot;
    first.commit(&base, &a).unwrap();
    assert_eq!(
        second.commit(&base, &b).unwrap_err(),
        StorageError::Conflict
    );

    let stored = VaultStore::open(&path).unwrap().load().unwrap();
    assert_eq!(stored, first.load().unwrap());
    assert_eq!(stored, second.load().unwrap());
    let mut expected = a.records.clone();
    expected.sort_by_key(|row| row.record_id);
    assert_eq!(stored.records, expected);
    assert_eq!(stored.header, a.header);
}

#[test]
fn exactly_one_concurrent_writer_wins() {
    const WRITERS: usize = 4;
    let dir = TestDir::new("threads");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    drop(VaultStore::create(&path, &fixture.snapshot).unwrap());
    let base = VaultStore::open(&path).unwrap().load().unwrap();

    let barrier = Arc::new(Barrier::new(WRITERS));
    let handles: Vec<_> = (0..WRITERS)
        .map(|writer| {
            let next = fixture
                .session
                .put_record(
                    &base,
                    &fixture.second,
                    &contents(&format!("writer {writer}")),
                )
                .unwrap()
                .snapshot;
            let mut store = VaultStore::open(&path).unwrap();
            let base = base.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                let result = store.commit(&base, &next);
                (result, next)
            })
        })
        .collect();
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();

    let winners: Vec<_> = results
        .iter()
        .filter(|(result, _)| result.is_ok())
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "{:?}",
        results.iter().map(|r| r.0).collect::<Vec<_>>()
    );
    for (result, _) in &results {
        if let Err(error) = result {
            assert_eq!(*error, StorageError::Conflict);
        }
    }
    let stored = VaultStore::open(&path).unwrap().load().unwrap();
    let mut expected = winners[0].1.clone();
    expected.records.sort_by_key(|row| row.record_id);
    assert_eq!(stored, expected);
    assert_eq!(dir.files(), ["vault.lvault"]);
}

#[test]
fn held_write_lock_reports_busy_and_keeps_base() {
    let dir = TestDir::new("busy");
    let path = dir.join("vault.lvault");
    let fixture = fixture();
    let mut store = VaultStore::create(&path, &fixture.snapshot).unwrap();
    let base = store.load().unwrap();
    let next = fixture
        .session
        .remove_record(&base, &fixture.first)
        .unwrap()
        .snapshot;

    let holder = rusqlite::Connection::open(&path).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    let started = Instant::now();
    assert_eq!(store.commit(&base, &next).unwrap_err(), StorageError::Busy);
    assert!(started.elapsed() >= Duration::from_secs(4));
    holder.execute_batch("ROLLBACK").unwrap();
    drop(holder);

    assert_eq!(store.load().unwrap(), base);
    store.commit(&base, &next).unwrap();
    assert_eq!(store.load().unwrap().records.len(), 1);
}
