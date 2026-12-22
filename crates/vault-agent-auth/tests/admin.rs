//! Administrator-surface validation: identities and grants.

mod common;

use std::time::Duration;

use common::*;
use vault_agent_auth::{
    AdminError, Capability, Constraints, DisplayName, EntryField, Identity, IdentityError, Limits,
    Policy, Timestamp,
};

fn bare() -> Policy {
    empty_with(Limits::default())
}

fn add(p: &mut Policy, capability: Capability, c: Constraints) -> Result<u64, AdminError> {
    p.add_grant(agent(1), capability, c, at(0))
        .map(vault_agent_auth::GrantId::as_u64)
}

#[test]
fn grants_need_a_future_expiry_within_the_maximum_lifetime() {
    let mut p = policy();
    assert_eq!(
        add(&mut p, Capability::VaultStatus, Constraints::new(at(0))),
        Err(AdminError::ExpiryNotInFuture)
    );
    assert_eq!(
        add(
            &mut p,
            Capability::VaultStatus,
            Constraints::new(Timestamp::from_unix_millis(T0 - 1))
        ),
        Err(AdminError::ExpiryNotInFuture)
    );
    let day = Duration::from_secs(24 * 3600);
    assert_eq!(
        add(
            &mut p,
            Capability::VaultStatus,
            Constraints::new(at(0).saturating_add(day))
        ),
        Ok(1)
    );
    assert_eq!(
        add(
            &mut p,
            Capability::VaultStatus,
            Constraints::new(at(1).saturating_add(day))
        ),
        Err(AdminError::LifetimeTooLong)
    );
    assert_eq!(
        add(
            &mut p,
            Capability::VaultStatus,
            Constraints::new(Timestamp::MAX)
        ),
        Err(AdminError::LifetimeTooLong)
    );

    let limits = Limits {
        max_grant_lifetime: Duration::from_secs(60),
        ..Limits::default()
    };
    let mut short = empty_with(limits);
    short.add_identity(identity(1, None)).unwrap();
    assert_eq!(
        add(&mut short, Capability::VaultStatus, hour()),
        Err(AdminError::LifetimeTooLong)
    );
    assert_eq!(
        add(
            &mut short,
            Capability::VaultStatus,
            Constraints::new(at(60_000))
        ),
        Ok(1)
    );
}

#[test]
fn malformed_constraints_are_rejected_not_ignored() {
    let mut p = policy();
    assert_eq!(
        add(&mut p, Capability::VaultStatus, hour().with_max_uses(0)),
        Err(AdminError::ZeroMaxUses)
    );
    for c in [
        hour().with_entries([]),
        hour().with_tags([]),
        hour().with_categories([]),
    ] {
        assert_eq!(
            add(&mut p, Capability::EntriesList, c),
            Err(AdminError::EmptySelector)
        );
    }
    assert_eq!(
        add(
            &mut p,
            Capability::CredentialUse,
            hour().with_destinations([])
        ),
        Err(AdminError::EmptySelector)
    );
    assert_eq!(
        add(&mut p, Capability::CredentialUse, hour()),
        Err(AdminError::DestinationsRequired)
    );
    assert_eq!(
        add(
            &mut p,
            Capability::EntriesList,
            hour().with_destinations([dest("https://api.example.com")])
        ),
        Err(AdminError::ConstraintNotApplicable)
    );
    assert_eq!(
        add(
            &mut p,
            Capability::VaultStatus,
            hour().with_tags([tag("work")])
        ),
        Err(AdminError::ConstraintNotApplicable)
    );
    for capability in [
        Capability::EntriesCreate,
        Capability::EntriesUpdate,
        Capability::EntriesTrash,
        Capability::GeneratePassword,
        Capability::VaultStatus,
    ] {
        assert_eq!(
            add(&mut p, capability, hour().with_fields([EntryField::Host])),
            Err(AdminError::ConstraintNotApplicable),
            "{capability}"
        );
    }
    assert_eq!(p.grants().count(), 0, "nothing invalid was stored");
    assert!(
        add(
            &mut p,
            Capability::CredentialUse,
            hour().with_destinations([dest("https://api.example.com")])
        )
        .is_ok()
    );
}

#[test]
fn unknown_capability_strings_are_rejected() {
    for text in ["entries.read", "Entries.List", "credential.*", ""] {
        assert!(text.parse::<Capability>().is_err(), "{text}");
    }
    let parsed: Capability = "entries.inspect".parse().unwrap();
    let mut p = policy();
    assert!(add(&mut p, parsed, hour()).is_ok());
}

#[test]
fn grants_need_a_current_identity() {
    let mut p = bare();
    assert_eq!(
        add(&mut p, Capability::VaultStatus, hour()),
        Err(AdminError::UnknownIdentity)
    );
    p.add_identity(identity(1, Some(at(10)))).unwrap();
    assert_eq!(
        p.add_grant(agent(1), Capability::VaultStatus, hour(), at(10)),
        Err(AdminError::IdentityNotCurrent)
    );
    p.revoke_identity(&agent(1)).unwrap();
    assert_eq!(
        add(&mut p, Capability::VaultStatus, hour()),
        Err(AdminError::IdentityRevoked)
    );
}

#[test]
fn identities_are_validated() {
    assert!(DisplayName::new("").is_err());
    assert!(DisplayName::new("name\u{202E}").is_err());
    assert_eq!(
        Identity::new(
            agent(1),
            DisplayName::new("Synthetic").unwrap(),
            at(5),
            Some(at(5))
        ),
        Err(IdentityError::ExpiryNotAfterCreation)
    );
    assert!(vault_agent_auth::AgentId::from_bytes([0; 16]).is_err());
    let mut p = bare();
    p.add_identity(identity(1, None)).unwrap();
    assert_eq!(
        p.add_identity(identity(1, None)),
        Err(AdminError::IdentityExists)
    );
    assert_eq!(
        p.revoke_identity(&agent(3)),
        Err(AdminError::UnknownIdentity)
    );
    assert_eq!(p.identities().count(), 1);
}

#[test]
fn grant_ids_increase_and_revocation_of_unknown_grants_fails() {
    let mut p = policy();
    let a = add(&mut p, Capability::VaultStatus, hour()).unwrap();
    let b = add(&mut p, Capability::VaultStatus, hour()).unwrap();
    assert_eq!((a, b), (1, 2));
    let first = p.grants().next().unwrap().id();
    p.revoke_grant(first).unwrap();
    assert!(p.grant(first).unwrap().is_revoked());
    let missing = {
        let mut q = policy();
        for _ in 0..5 {
            add(&mut q, Capability::VaultStatus, hour()).unwrap();
        }
        q.grants().last().unwrap().id()
    };
    assert_eq!(p.revoke_grant(missing), Err(AdminError::UnknownGrant));
}

#[test]
fn update_grants_that_retag_must_require_approval() {
    let mut p = policy();
    for name in ["tags", "category"] {
        assert_eq!(
            add(
                &mut p,
                Capability::EntriesUpdate,
                hour().with_parameters([param("title"), param(name)])
            ),
            Err(AdminError::RetagRequiresApproval),
            "{name}"
        );
        assert!(
            add(
                &mut p,
                Capability::EntriesUpdate,
                hour().with_parameters([param(name)]).requiring_approval()
            )
            .is_ok()
        );
    }
    // Other capabilities may name the parameters freely.
    assert!(
        add(
            &mut p,
            Capability::EntriesCreate,
            hour().with_parameters([param("tags")])
        )
        .is_ok()
    );
}

#[test]
fn administrator_calls_advance_the_clock() {
    let mut p = policy();
    p.add_grant(agent(1), Capability::VaultStatus, hour(), at(500))
        .unwrap();
    assert_eq!(p.clock(), at(500));
    // A grant expiring before the high-water mark cannot be added.
    assert_eq!(
        p.add_grant(
            agent(1),
            Capability::VaultStatus,
            Constraints::new(at(400)),
            at(0)
        ),
        Err(AdminError::ExpiryNotInFuture)
    );
}

#[test]
fn ended_grants_are_removed_unless_in_use() {
    let mut p = policy();
    let status = req(Capability::VaultStatus);
    let live = grant(&mut p, 1, Capability::VaultStatus, hour());
    let expired = grant(&mut p, 1, Capability::EntriesList, Constraints::new(at(50)));
    let revoked = grant(&mut p, 2, Capability::EntriesList, hour());
    p.revoke_grant(revoked).unwrap();
    let in_use = grant(&mut p, 2, Capability::VaultStatus, hour());
    let call = start(&mut p, 2, &status, at(1));
    p.revoke_grant(in_use).unwrap();

    assert_eq!(p.remove_ended_grants(at(49)), 1);
    assert!(p.grant(revoked).is_none() && p.grant(expired).is_some());
    assert_eq!(p.remove_ended_grants(at(50)), 1);
    let left: Vec<_> = p.grants().map(vault_agent_auth::Grant::id).collect();
    assert_eq!(left, [live, in_use]);
    assert_eq!(
        p.gate(agent(2)).revalidate(&call, at(51)),
        Err(vault_agent_auth::ReasonCode::GrantRevoked)
    );
    finish(&mut p, 2, call);
    assert_eq!(p.remove_ended_grants(at(51)), 1);
    // Identifiers are not reused.
    assert!(grant(&mut p, 1, Capability::VaultStatus, hour()) > in_use);
}

#[test]
fn set_sizes_are_bounded() {
    use vault_agent_auth::{AdminError, MAX_REQUEST_SET_MEMBERS, MAX_SELECTOR_MEMBERS, ReasonCode};
    let mut p = policy();
    let tags = |n: usize| (0..n).map(|i| tag(&format!("t{i}"))).collect::<Vec<_>>();
    let mut add = |n| {
        p.add_grant(
            agent(1),
            Capability::EntriesInspect,
            hour().with_tags(tags(n)),
            at(0),
        )
    };
    assert!(add(MAX_SELECTOR_MEMBERS).is_ok());
    assert_eq!(
        add(MAX_SELECTOR_MEMBERS + 1),
        Err(AdminError::SelectorTooLarge)
    );
    let request =
        |n| req(Capability::EntriesInspect).with_entry(existing("rec1").with_tags(tags(n)));
    assert!(matches!(
        check(&mut p, 1, &request(MAX_REQUEST_SET_MEMBERS), at(0)),
        Allow(_)
    ));
    assert_eq!(
        check(&mut p, 1, &request(MAX_REQUEST_SET_MEMBERS + 1), at(0)),
        Deny(ReasonCode::InvalidRequest)
    );
}
