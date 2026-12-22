//! Exhaustive check over a small state space against an independently
//! written oracle: `decide` allows if and only if a current, matching grant
//! exists (and, where required, an approval for the exact digest), and asks
//! for approval if and only if only the approval is missing.

mod common;

use common::*;
use vault_agent_auth::{
    AgentId, Capability, Constraints, Decision, EntryFacts, Identity, Policy, Request, Timestamp,
};

const NOW: u64 = 5_000;

#[derive(Clone, Copy, Debug)]
enum IdentityState {
    Active,
    Revoked,
    Expired,
    Missing,
    KillSwitch,
}

#[derive(Clone, Copy, Debug)]
struct GrantSpec {
    capability: Capability,
    owned: bool,
    revoked: bool,
    expired: bool,
    max_one_use: bool,
    entry_selector: bool,
    tag_selector: bool,
    approval: bool,
}

#[derive(Clone, Copy, Debug)]
enum EntrySpec {
    None,
    Selected,
    Other,
    New,
}

#[derive(Clone, Copy, Debug)]
enum DestSpec {
    None,
    Allowed,
    Other,
}

#[derive(Clone, Copy, Debug)]
struct RequestSpec {
    capability: Capability,
    entry: EntrySpec,
    destination: DestSpec,
    filter: bool,
    context: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Allow,
    Deny,
    Approval,
}

const CAPS: [Capability; 3] = [
    Capability::EntriesList,
    Capability::EntriesInspect,
    Capability::CredentialUse,
];

fn bools() -> [bool; 2] {
    [false, true]
}

fn grant_specs() -> Vec<Option<GrantSpec>> {
    let mut out = vec![None];
    for capability in CAPS {
        for owned in bools() {
            for revoked in bools() {
                for expired in bools() {
                    for max_one_use in bools() {
                        for entry_selector in bools() {
                            for tag_selector in bools() {
                                for approval in bools() {
                                    out.push(Some(GrantSpec {
                                        capability,
                                        owned,
                                        revoked,
                                        expired,
                                        max_one_use,
                                        entry_selector,
                                        tag_selector,
                                        approval,
                                    }));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn request_specs() -> Vec<RequestSpec> {
    let mut out = Vec::new();
    for capability in CAPS {
        for entry in [
            EntrySpec::None,
            EntrySpec::Selected,
            EntrySpec::Other,
            EntrySpec::New,
        ] {
            for destination in [DestSpec::None, DestSpec::Allowed, DestSpec::Other] {
                for filter in bools() {
                    for context in bools() {
                        out.push(RequestSpec {
                            capability,
                            entry,
                            destination,
                            filter,
                            context,
                        });
                    }
                }
            }
        }
    }
    out
}

fn stranger() -> AgentId {
    AgentId::from_bytes([0x77; 16]).unwrap()
}

fn build(state: IdentityState, spec: Option<GrantSpec>) -> Policy {
    let mut p = Policy::default();
    let expires = matches!(state, IdentityState::Expired).then(|| at(NOW));
    p.add_identity(
        Identity::new(
            agent(1),
            identity(1, None).display_name().clone(),
            at(0),
            expires,
        )
        .unwrap(),
    )
    .unwrap();
    p.add_identity(identity(2, None)).unwrap();
    if let Some(spec) = spec {
        let mut c = Constraints::new(if spec.expired { at(NOW) } else { at(3_600_000) });
        if spec.max_one_use {
            c = c.with_max_uses(1);
        }
        if spec.entry_selector {
            c = c.with_entries([entry_ref("selected")]);
        }
        if spec.tag_selector {
            c = c.with_tags([tag("work")]);
        }
        if spec.capability == Capability::CredentialUse {
            c = c.with_destinations([dest("https://allowed.example")]);
        }
        if spec.approval {
            c = c.requiring_approval();
        }
        let owner = if spec.owned { agent(1) } else { agent(2) };
        let id = p.add_grant(owner, spec.capability, c, at(0)).unwrap();
        if spec.revoked {
            p.revoke_grant(id).unwrap();
        }
    }
    match state {
        IdentityState::Revoked => p.revoke_identity(&agent(1)).unwrap(),
        IdentityState::KillSwitch => p.set_kill_switch(true),
        _ => {}
    }
    p
}

fn request(state: IdentityState, spec: RequestSpec) -> Request {
    let who = if matches!(state, IdentityState::Missing) {
        stranger()
    } else {
        agent(1)
    };
    let mut r = Request::new(who, spec.capability);
    match spec.entry {
        EntrySpec::None => {}
        EntrySpec::Selected => {
            r = r.with_entry(EntryFacts::existing(entry_ref("selected")).with_tags([tag("work")]));
        }
        EntrySpec::Other => r = r.with_entry(EntryFacts::existing(entry_ref("other"))),
        EntrySpec::New => r = r.with_entry(EntryFacts::new_entry()),
    }
    match spec.destination {
        DestSpec::None => {}
        DestSpec::Allowed => r = r.with_destination(dest("https://allowed.example")),
        DestSpec::Other => r = r.with_destination(dest("https://other.example")),
    }
    if spec.filter {
        r = r.with_result_filter();
    }
    if spec.context {
        r = r.with_approval_context(context(1));
    }
    r
}

/// Everything except uses and approval, written without reference to the
/// engine's code.
fn oracle_base(state: IdentityState, grant: Option<GrantSpec>, req: RequestSpec) -> bool {
    if !matches!(state, IdentityState::Active) {
        return false;
    }
    let Some(g) = grant else { return false };
    if !g.owned || g.revoked || g.expired || g.capability != req.capability {
        return false;
    }
    let single_entry = matches!(
        req.capability,
        Capability::EntriesInspect | Capability::CredentialUse
    );
    let selectors = g.entry_selector || g.tag_selector;
    let is_list = req.capability == Capability::EntriesList;
    // A list under selectors needs the filter promise in every case.
    let promise_ok = !(is_list && selectors && !req.filter);
    let entry_ok = promise_ok
        && match req.entry {
            EntrySpec::None => !single_entry && (!selectors || (is_list && req.filter)),
            // The selected entry has reference "selected" and tag "work".
            EntrySpec::Selected => true,
            // The other entry has reference "other" and no tags.
            EntrySpec::Other => !selectors,
            // A new entry has no reference and no tags, and single-entry
            // capabilities need an existing entry.
            EntrySpec::New => !single_entry && !selectors,
        };
    let destination_ok = match req.destination {
        DestSpec::None => req.capability != Capability::CredentialUse,
        DestSpec::Allowed => g.capability == Capability::CredentialUse,
        DestSpec::Other => false,
    };
    entry_ok && destination_ok
}

struct Oracle {
    uses: u32,
    approved: bool,
}

impl Oracle {
    fn step(&mut self, base: bool, g: Option<GrantSpec>, req: RequestSpec) -> Kind {
        let Some(g) = g.filter(|_| base) else {
            return Kind::Deny;
        };
        if g.max_one_use && self.uses >= 1 {
            return Kind::Deny;
        }
        if !g.approval {
            self.uses += 1;
            return Kind::Allow;
        }
        if !req.context {
            return Kind::Deny;
        }
        if self.approved {
            self.approved = false;
            self.uses += 1;
            return Kind::Allow;
        }
        Kind::Approval
    }
}

fn kind(decision: Decision) -> Kind {
    match decision {
        Decision::Allow { .. } => Kind::Allow,
        Decision::Deny { .. } => Kind::Deny,
        Decision::ApprovalRequired { .. } => Kind::Approval,
    }
}

#[test]
fn decide_matches_the_oracle_exhaustively() {
    let now = Timestamp::from_unix_millis(T0 + NOW);
    let grants = grant_specs();
    let requests = request_specs();
    let mut checked = 0u32;
    let mut allowed = 0u32;
    let mut approvals = 0u32;
    for state in [
        IdentityState::Active,
        IdentityState::Revoked,
        IdentityState::Expired,
        IdentityState::Missing,
        IdentityState::KillSwitch,
    ] {
        for g in &grants {
            let approve_choices: &[bool] = if g.is_some_and(|g| g.approval) {
                &[false, true]
            } else {
                &[false]
            };
            for req_spec in &requests {
                let base = oracle_base(state, *g, *req_spec);
                for &approve in approve_choices {
                    let mut p = build(state, *g);
                    let req = request(state, *req_spec);
                    let mut oracle = Oracle {
                        uses: 0,
                        approved: false,
                    };
                    let first = p.decide(&req, now);
                    let expected = oracle.step(base, *g, *req_spec);
                    assert_eq!(
                        kind(first),
                        expected,
                        "first: {state:?} {g:?} {req_spec:?} approve={approve}"
                    );
                    if let Decision::Allow { grant } = first {
                        let record = p.grant(grant).unwrap();
                        assert_eq!(record.agent(), req.agent());
                        assert_eq!(record.capability(), req.capability());
                        assert!(!record.is_revoked());
                        assert!(record.constraints().expires() > now);
                        allowed += 1;
                        p.finish_call(&req.agent());
                    }
                    if let Decision::ApprovalRequired { approval, .. } = first {
                        approvals += 1;
                        if approve {
                            p.approve(approval, now).unwrap();
                            oracle.approved = true;
                        }
                    }
                    let second = p.decide(&req, now);
                    let expected = oracle.step(base, *g, *req_spec);
                    assert_eq!(
                        kind(second),
                        expected,
                        "second: {state:?} {g:?} {req_spec:?} approve={approve}"
                    );
                    checked += 1;
                }
            }
        }
    }
    // The space includes allows and approvals, so the test cannot pass on an
    // engine that always denies.
    assert!(allowed > 100, "{allowed}");
    assert!(approvals > 100, "{approvals}");
    assert!(checked > 100_000, "{checked}");
}
