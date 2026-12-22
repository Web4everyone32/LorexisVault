//! Sealing, denial on every failure, and the disable request, in one process.

mod common;

use std::fs;

use common::*;
use vault_agent_auth::{AdminError, ApprovalState, Capability, Decision, Limits, ReasonCode};
use vault_agent_store::{AdminStore, AgentStore, CallError, StoreError, request_disable};
use vault_core::{KdfProfile, UnlockedVault};
use vault_crypto::SecretKey;
use vault_format::v1::VaultId;
use vault_storage::{AgentStateFile, AgentStateRow, StorageError};

fn deny_reason(store: &AgentStore) -> Option<ReasonCode> {
    store.decide(&status()).unwrap().decision.deny_reason()
}

#[test]
fn decisions_persist_across_stores() {
    let dir = TestDir::new("persist");
    let path = dir.state();
    let limits = Limits {
        max_result_items: 7,
        ..Limits::default()
    };
    let admin = admin(&path, limits, fixed(0));
    let id = grant(&admin, Capability::VaultStatus, hour().with_max_uses(2));

    let first = server(&path, fixed(1));
    assert_eq!(*first.limits(), limits, "limits come from the file");
    let outcome = first.decide(&status()).unwrap();
    assert_eq!(outcome.grant.as_ref().unwrap().id(), id);
    let call = outcome.decision.into_call().unwrap();
    assert_eq!(first.revalidate(&call), Ok(()));

    let second = server(&path, fixed(2));
    assert_eq!(
        second.revalidate(&call),
        Err(CallError::Denied(ReasonCode::CallUnknown)),
        "a token belongs to the store that issued it"
    );
    let other = second
        .decide(&status())
        .unwrap()
        .decision
        .into_call()
        .unwrap();
    assert_eq!(deny_reason(&first), Some(ReasonCode::UsesExhausted));
    first.finish_call(call).unwrap();
    second.finish_call(other).unwrap();
    admin
        .update(|policy, _| {
            assert_eq!(policy.in_flight(&agent()), 0);
            assert_eq!(policy.grant(id).unwrap().uses(), 2);
            Ok(())
        })
        .unwrap();
}

#[test]
fn approval_goes_through_the_administrator_store() {
    let dir = TestDir::new("approval");
    let path = dir.state();
    let admin = admin(&path, Limits::default(), fixed(0));
    grant(
        &admin,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let server = server(&path, fixed(1));
    let Decision::ApprovalRequired { approval, .. } = server.decide(&trash()).unwrap().decision
    else {
        panic!("expected an approval request");
    };
    // The administrator sees what the server asked for, and approves it.
    admin
        .update(|policy, now| {
            let record = policy.approval(approval).unwrap();
            assert_eq!(record.description().as_str(), DESCRIPTION);
            assert_eq!(record.state(), ApprovalState::Pending);
            policy.approve(approval, &digest(), now)
        })
        .unwrap();
    assert!(server.decide(&trash()).unwrap().decision.is_allow());
    assert!(!server.decide(&trash()).unwrap().decision.is_allow());
}

#[test]
fn a_refused_change_stores_none_of_its_steps() {
    let dir = TestDir::new("refused");
    let admin = admin(&dir.state(), Limits::default(), fixed(0));
    let id = grant(&admin, Capability::VaultStatus, hour());
    let result = admin.update(|policy, _| {
        policy.set_kill_switch(true);
        policy.revoke_grant(id)?;
        policy.revoke_grant(vault_agent_auth::GrantId::from_u64(99))
    });
    assert_eq!(result, Err(StoreError::Admin(AdminError::UnknownGrant)));
    admin
        .update(|policy, _| {
            assert!(!policy.kill_switch());
            assert!(!policy.grant(id).unwrap().is_revoked());
            Ok(())
        })
        .unwrap();
}

#[test]
fn denials_move_the_stored_clock() {
    let dir = TestDir::new("clock");
    let path = dir.state();
    let hand = Hand::new(0);
    let admin = admin(&path, Limits::default(), hand.clock());
    grant(&admin, Capability::VaultStatus, hour());
    // Expired, as seen by one store; then the clock goes back for another.
    hand.set(3_600_000);
    assert_eq!(
        deny_reason(&server(&path, hand.clock())),
        Some(ReasonCode::GrantExpired)
    );
    hand.set(5);
    assert_eq!(
        deny_reason(&server(&path, hand.clock())),
        Some(ReasonCode::GrantExpired)
    );
    // Even a refused administrator change leaves the clock where it was seen.
    hand.set(4_000_000);
    assert!(
        admin
            .update(|policy, _| policy.revoke_grant(vault_agent_auth::GrantId::from_u64(99)))
            .is_err()
    );
    hand.set(5);
    admin
        .update(|policy, now| {
            assert_eq!(policy.clock(), at(4_000_000));
            policy.reset_clock(now);
            Ok(())
        })
        .unwrap();
    assert_eq!(deny_reason(&server(&path, hand.clock())), None);
}

#[test]
fn disabling_needs_no_key_and_interrupts_calls() {
    let dir = TestDir::new("disable");
    let path = dir.state();
    let admin = admin(&path, Limits::default(), fixed(0));
    grant(&admin, Capability::VaultStatus, hour());
    grant(
        &admin,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let server = server(&path, fixed(1));
    let call = server
        .decide(&status())
        .unwrap()
        .decision
        .into_call()
        .unwrap();
    assert!(
        server
            .decide(&trash())
            .unwrap()
            .decision
            .approval()
            .is_some()
    );

    request_disable(&path).unwrap();
    assert_eq!(
        server.revalidate(&call),
        Err(CallError::Denied(ReasonCode::KillSwitchEngaged))
    );
    assert_eq!(deny_reason(&server), Some(ReasonCode::KillSwitchEngaged));

    // Requested and cleared again before the server looks: still interrupted.
    let enable = || {
        admin
            .update(|policy, _| {
                assert!(policy.kill_switch(), "the request is applied first");
                assert_eq!(policy.approvals().count(), 0);
                policy.set_kill_switch(false);
                Ok(())
            })
            .unwrap();
    };
    enable();
    let call_two = server
        .decide(&status())
        .unwrap()
        .decision
        .into_call()
        .unwrap();
    request_disable(&path).unwrap();
    enable();
    for call in [call, call_two] {
        assert_eq!(
            server.revalidate(&call),
            Err(CallError::Denied(ReasonCode::CallInterrupted))
        );
        server.finish_call(call).unwrap();
    }
}

#[test]
fn a_call_past_its_lease_reports_a_timeout() {
    let dir = TestDir::new("lease");
    let path = dir.state();
    let hand = Hand::new(0);
    let admin = admin(&path, Limits::default(), hand.clock());
    grant(&admin, Capability::VaultStatus, hour());
    let server = server(&path, hand.clock());
    let call = server
        .decide(&status())
        .unwrap()
        .decision
        .into_call()
        .unwrap();
    hand.set(9_999);
    assert_eq!(server.revalidate(&call), Ok(()));
    hand.set(10_000);
    let expired = CallError::Denied(ReasonCode::CallExpired);
    assert_eq!(server.revalidate(&call), Err(expired));
    assert_eq!(server.revalidate(&call), Err(expired));
    assert_eq!(expired.to_string(), "limit_exceeded");
    server.finish_call(call).unwrap();
}

#[test]
fn a_disable_request_survives_a_refused_change() {
    let dir = TestDir::new("disable-refused");
    let path = dir.state();
    let admin = admin(&path, Limits::default(), fixed(0));
    request_disable(&path).unwrap();
    assert!(
        admin
            .update(|policy, _| {
                policy.set_kill_switch(false);
                policy.revoke_grant(vault_agent_auth::GrantId::from_u64(99))
            })
            .is_err()
    );
    admin
        .update(|policy, _| {
            assert!(policy.kill_switch());
            Ok(())
        })
        .unwrap();
}

#[test]
fn wrong_keys_vaults_and_altered_bytes_are_denied() {
    let dir = TestDir::new("tamper");
    let path = dir.state();
    let admin = admin(&path, Limits::default(), fixed(0));
    grant(&admin, Capability::VaultStatus, hour());
    let store = server(&path, fixed(1));

    let open = |vault, key| AgentStore::open(&path, vault, key, agent(), fixed(1)).err();
    assert_eq!(
        open(vault(), SecretKey::from_bytes([0x43; 32])),
        Some(StoreError::Unauthenticated)
    );
    assert_eq!(
        open(VaultId::new([0x12; 16]).unwrap(), key()),
        Some(StoreError::WrongVault)
    );

    let file = AgentStateFile::at(&path);
    let row = file
        .update(|row| Ok::<_, StorageError>((None, row.clone())))
        .unwrap();
    // One flipped bit anywhere in the sealed object, sampled across it.
    for index in (0..row.sealed_state.len()).step_by(29) {
        let mut altered = row.sealed_state.clone();
        altered[index] ^= 0x10;
        file.update(|_| Ok::<_, StorageError>((Some(altered), ())))
            .unwrap();
        assert_eq!(
            store.decide(&status()),
            Err(StoreError::Unauthenticated),
            "byte {index}"
        );
    }
    file.update(|_| Ok::<_, StorageError>((Some(row.sealed_state.clone()), ())))
        .unwrap();
    assert!(store.decide(&status()).unwrap().decision.is_allow());

    // The same bytes under another state identifier do not authenticate.
    fs::remove_file(&path).unwrap();
    file.create(&AgentStateRow {
        state_id: vault_format::v1::AgentStateId::new([9; 16]).unwrap(),
        ..row
    })
    .unwrap();
    assert_eq!(open(vault(), key()), Some(StoreError::Unauthenticated));
}

#[test]
fn missing_and_replaced_files_are_denied() {
    let dir = TestDir::new("replaced");
    let path = dir.state();
    let first = admin(&path, Limits::default(), fixed(0));
    grant(&first, Capability::VaultStatus, hour());
    let server = server(&path, fixed(1));
    let call = server
        .decide(&status())
        .unwrap()
        .decision
        .into_call()
        .unwrap();

    fs::remove_file(&path).unwrap();
    let missing = StoreError::Storage(StorageError::NotFound);
    assert_eq!(server.decide(&status()), Err(missing));
    assert_eq!(server.revalidate(&call), Err(CallError::Store(missing)));
    assert!(!path.exists(), "state is never created implicitly");

    let second = admin(&path, Limits::default(), fixed(0));
    grant(&second, Capability::VaultStatus, hour());
    assert_eq!(server.decide(&status()), Err(StoreError::Replaced));
    assert_eq!(server.finish_call(call), Err(StoreError::Replaced));
    assert_eq!(
        AdminStore::create(&path, vault(), key(), Limits::default(), fixed(0)).err(),
        Some(StoreError::Storage(StorageError::AlreadyExists))
    );
}

#[test]
fn unusable_limits_are_refused_at_creation() {
    let dir = TestDir::new("limits");
    for limits in [
        Limits {
            max_concurrent_calls: 0,
            ..Limits::default()
        },
        Limits {
            call_timeout: std::time::Duration::from_micros(1_500),
            ..Limits::default()
        },
    ] {
        assert_eq!(
            AdminStore::create(&dir.state(), vault(), key(), limits, fixed(0)).err(),
            Some(StoreError::InvalidLimits)
        );
        assert!(!dir.state().exists());
    }
}

#[test]
fn the_file_shows_no_plaintext() {
    let dir = TestDir::new("plaintext");
    let path = dir.state();
    let admin = admin(&path, Limits::default(), fixed(0));
    grant(
        &admin,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let _ = server(&path, fixed(1)).decide(&trash()).unwrap();
    let bytes = fs::read(&path).unwrap();
    for needle in [DESCRIPTION, "Synthetic agent", "entries.trash", "rec1"] {
        assert!(
            !bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes()),
            "{needle}"
        );
    }
}

#[test]
fn vault_key_rotation_denies_until_the_state_is_resealed() {
    let dir = TestDir::new("rotation");
    let path = dir.state();
    let passphrase = b"synthetic agent store passphrase";
    let staged = UnlockedVault::create(passphrase, KdfProfile::V1_MINIMUM).unwrap();
    let vault_id = *staged.session.vault_id();
    let old = || staged.session.agent_state_key().unwrap();
    let mut admin =
        AdminStore::create(&path, vault_id, old(), Limits::default(), fixed(0)).unwrap();
    let old_server = AgentStore::open(&path, vault_id, old(), agent(), fixed(0)).unwrap();

    let rotated = staged.session.rotate(&staged.snapshot, passphrase).unwrap();
    let new = || rotated.session.agent_state_key().unwrap();
    let open = |key| AgentStore::open(&path, vault_id, key, agent(), fixed(0)).map(drop);
    assert_eq!(open(new()), Err(StoreError::Unauthenticated));

    // A disable request made before resealing is not lost.
    request_disable(&path).unwrap();
    admin.reseal(new()).unwrap();
    assert_eq!(open(new()), Ok(()));
    assert_eq!(open(old()), Err(StoreError::Unauthenticated));
    assert_eq!(
        old_server.decide(&status()),
        Err(StoreError::Unauthenticated)
    );
    admin
        .update(|policy, _| {
            assert!(policy.kill_switch());
            Ok(())
        })
        .unwrap();
}

/// A documented limitation, not a feature: an older valid copy is accepted.
#[test]
fn rollback_to_an_older_copy_is_not_detected() {
    let dir = TestDir::new("rollback");
    let path = dir.state();
    let admin = admin(&path, Limits::default(), fixed(0));
    grant(&admin, Capability::VaultStatus, hour().with_max_uses(1));
    let old = fs::read(&path).unwrap();
    let server = server(&path, fixed(1));
    assert!(server.decide(&status()).unwrap().decision.is_allow());
    assert_eq!(deny_reason(&server), Some(ReasonCode::UsesExhausted));
    fs::write(&path, old).unwrap();
    assert!(server.decide(&status()).unwrap().decision.is_allow());
}

#[test]
fn a_full_state_keeps_working_and_can_be_emptied() {
    use vault_agent_auth::{Constraints, EntryRef};
    let dir = TestDir::new("full");
    let path = dir.state();
    let hand = Hand::new(0);
    let admin = admin(&path, Limits::default(), hand.clock());
    grant(&admin, Capability::VaultStatus, hour());
    let filler = || {
        let entries = (0..256).map(|i| EntryRef::new(&format!("{i:0>128}")).unwrap());
        Constraints::new(at(1_000)).with_entries(entries)
    };
    let mut added = 0;
    let refused = loop {
        match admin
            .update(|policy, now| policy.add_grant(agent(), Capability::EntriesList, filler(), now))
        {
            Ok(_) => added += 1,
            Err(error) => break error,
        }
    };
    assert_eq!(refused, StoreError::TooLarge);
    assert!(added > 10, "{added}");

    // Agents still have room, and the user can still act.
    let server = server(&path, hand.clock());
    assert_eq!(deny_reason(&server), None);
    hand.set(1_000);
    let removed = admin
        .update(|policy, now| Ok(policy.remove_ended_grants(now)))
        .unwrap();
    assert_eq!(removed, added);
    grant(&admin, Capability::EntriesList, hour());
}
