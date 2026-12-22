//! Exhaustive check over a small state space against an independently
//! written oracle: `decide` allows if and only if a current, matching grant
//! exists (and, where required, an approval for the exact operation), and
//! asks for approval if and only if only the approval is missing.

mod common;

use common::*;
use vault_agent_auth::{
    AgentId, Capability, Constraints, Decision, EntryFacts, Identity, Limits, Policy, Request,
    Timestamp,
};

const NOW: u64 = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IdentityState {
    Active,
    Revoked,
    Expired,
    Missing,
    KillSwitch,
    OtherOwner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Params {
    Any,
    Title,
    TitleTags,
}

#[derive(Clone, Copy, Debug)]
struct GrantSpec {
    capability: Capability,
    revoked: bool,
    expired: bool,
    max_one_use: bool,
    entry_selector: bool,
    tag_selector: bool,
    approval: bool,
    params: Params,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntrySpec {
    None,
    Selected,
    Other,
    New,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DestSpec {
    None,
    Allowed,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Resulting {
    None,
    Same,
    Retagged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReqParams {
    None,
    Title,
    Tags,
}

#[derive(Clone, Copy, Debug)]
struct RequestSpec {
    capability: Capability,
    entry: EntrySpec,
    destination: DestSpec,
    filter: bool,
    context: bool,
    resulting: Resulting,
    params: ReqParams,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Allow,
    Deny,
    Approval,
}

const CAPS: [Capability; 4] = [
    Capability::EntriesList,
    Capability::EntriesInspect,
    Capability::CredentialUse,
    Capability::EntriesUpdate,
];

const B: [bool; 2] = [false, true];

fn grant_specs(capability: Capability) -> Vec<GrantSpec> {
    let params: &[Params] = if capability == Capability::EntriesUpdate {
        &[Params::Any, Params::Title, Params::TitleTags]
    } else {
        &[Params::Any]
    };
    let mut out = Vec::new();
    for revoked in B {
        for expired in B {
            for max_one_use in B {
                for entry_selector in B {
                    for tag_selector in B {
                        for approval in B {
                            for &params in params {
                                out.push(GrantSpec {
                                    capability,
                                    revoked,
                                    expired,
                                    max_one_use,
                                    entry_selector,
                                    tag_selector,
                                    approval,
                                    params,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn request_specs(capability: Capability) -> Vec<RequestSpec> {
    let update = capability == Capability::EntriesUpdate;
    let resultings: &[Resulting] = if update {
        &[Resulting::None, Resulting::Same, Resulting::Retagged]
    } else {
        &[Resulting::None]
    };
    let params: &[ReqParams] = if update {
        &[ReqParams::None, ReqParams::Title, ReqParams::Tags]
    } else {
        &[ReqParams::None]
    };
    let dests: &[DestSpec] = if update {
        &[DestSpec::None, DestSpec::Allowed]
    } else {
        &[DestSpec::None, DestSpec::Allowed, DestSpec::Other]
    };
    let filters: &[bool] = if update { &[false] } else { &B };
    let mut out = Vec::new();
    for entry in [
        EntrySpec::None,
        EntrySpec::Selected,
        EntrySpec::Other,
        EntrySpec::New,
    ] {
        for &destination in dests {
            for &filter in filters {
                for context in B {
                    for &resulting in resultings {
                        for &params in params {
                            out.push(RequestSpec {
                                capability,
                                entry,
                                destination,
                                filter,
                                context,
                                resulting,
                                params,
                            });
                        }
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

/// Builds the policy, or `None` if `add_grant` rejects the grant.
fn build(state: IdentityState, spec: GrantSpec) -> Option<Policy> {
    let mut p = Policy::new(Limits::default(), false, instance(1)).unwrap();
    let expires = (state == IdentityState::Expired).then(|| at(NOW));
    let name = identity(1, None).display_name().clone();
    p.add_identity(Identity::new(agent(1), name, at(0), expires).unwrap())
        .unwrap();
    p.add_identity(identity(2, None)).unwrap();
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
    match spec.params {
        Params::Any => {}
        Params::Title => c = c.with_parameters([param("title")]),
        Params::TitleTags => c = c.with_parameters([param("title"), param("tags")]),
    }
    let owner = if state == IdentityState::OtherOwner {
        agent(2)
    } else {
        agent(1)
    };
    let added = p.add_grant(owner, spec.capability, c, at(0));
    let oracle_valid = !(spec.params == Params::TitleTags && !spec.approval);
    assert_eq!(added.is_ok(), oracle_valid, "{spec:?}");
    let id = added.ok()?;
    if spec.revoked {
        p.revoke_grant(id).unwrap();
    }
    match state {
        IdentityState::Revoked => p.revoke_identity(&agent(1)).unwrap(),
        IdentityState::KillSwitch => p.set_kill_switch(true),
        _ => {}
    }
    Some(p)
}

fn facts(entry: EntrySpec) -> Option<EntryFacts> {
    match entry {
        EntrySpec::None => None,
        EntrySpec::Selected => {
            Some(EntryFacts::existing(entry_ref("selected")).with_tags([tag("work")]))
        }
        EntrySpec::Other => Some(EntryFacts::existing(entry_ref("other"))),
        EntrySpec::New => Some(EntryFacts::new_entry()),
    }
}

fn request(spec: RequestSpec) -> Request {
    let mut r = Request::new(spec.capability);
    let stored = facts(spec.entry);
    if let Some(stored) = &stored {
        r = r.with_entry(stored.clone());
    }
    match (spec.resulting, &stored) {
        (Resulting::Same, Some(stored)) => r = r.with_resulting_entry(stored.clone()),
        (Resulting::Retagged, Some(stored)) => {
            let mut retagged = EntryFacts::new_entry();
            if let Some(reference) = stored.reference() {
                retagged = EntryFacts::existing(reference.clone());
            }
            r = r.with_resulting_entry(retagged.with_tags([tag("moved")]));
        }
        (Resulting::Same | Resulting::Retagged, None) => {
            r = r.with_resulting_entry(EntryFacts::existing(entry_ref("selected")));
        }
        (Resulting::None, _) => {}
    }
    match spec.destination {
        DestSpec::None => {}
        DestSpec::Allowed => r = r.with_destination(dest("https://allowed.example")),
        DestSpec::Other => r = r.with_destination(dest("https://other.example")),
    }
    if spec.filter {
        r = r.with_result_filter();
    }
    match spec.params {
        ReqParams::None => {}
        ReqParams::Title => r = r.with_parameters([param("title")]),
        ReqParams::Tags => r = r.with_parameters([param("tags")]),
    }
    if spec.context {
        r = r.with_approval_context(context(1));
    }
    r
}

/// Selector coverage of facts, from the oracle's own description of the
/// fixtures: "selected" has tag "work"; "other" and new entries have no tags;
/// retagged facts carry only "moved".
fn covered(g: GrantSpec, reference: Option<&str>, has_work_tag: bool) -> bool {
    (!g.entry_selector || reference == Some("selected")) && (!g.tag_selector || has_work_tag)
}

/// Everything except uses and approval, written without reference to the
/// engine's code.
fn oracle_base(state: IdentityState, g: GrantSpec, r: RequestSpec) -> bool {
    if state != IdentityState::Active || g.revoked || g.expired || g.capability != r.capability {
        return false;
    }
    let cap = r.capability;
    let single_entry = matches!(
        cap,
        Capability::EntriesInspect | Capability::CredentialUse | Capability::EntriesUpdate
    );
    let list = cap == Capability::EntriesList;
    let selectors = g.entry_selector || g.tag_selector;
    if list && selectors && !r.filter {
        return false;
    }
    let (reference, work) = match r.entry {
        EntrySpec::None => (None, false),
        EntrySpec::Selected => (Some("selected"), true),
        EntrySpec::Other => (Some("other"), false),
        EntrySpec::New => (None, false),
    };
    let entry_ok = match r.entry {
        EntrySpec::None => !single_entry && (!selectors || (list && r.filter)),
        EntrySpec::New => !single_entry && covered(g, None, false),
        _ => covered(g, reference, work),
    };
    if !entry_ok {
        return false;
    }
    if cap == Capability::EntriesUpdate {
        // Update: resulting facts for the same entry, covered too; tags may
        // change or be named only under an explicit, approval-requiring grant.
        let (changed, resulting_tagged_work) = match r.resulting {
            Resulting::None => return false,
            Resulting::Same => (false, work),
            Resulting::Retagged => (true, false),
        };
        if !covered(g, reference, resulting_tagged_work) {
            return false;
        }
        let names_tags = r.params == ReqParams::Tags;
        if (changed || names_tags) && !(names_tags && g.params == Params::TitleTags && g.approval) {
            return false;
        }
        let params_ok = match (g.params, r.params) {
            (Params::Any, _) | (_, ReqParams::None) => true,
            (Params::Title, ReqParams::Title) => true,
            (Params::Title, ReqParams::Tags) => false,
            (Params::TitleTags, _) => true,
        };
        if !params_ok {
            return false;
        }
    }
    match r.destination {
        DestSpec::None => cap != Capability::CredentialUse,
        DestSpec::Allowed => cap == Capability::CredentialUse,
        DestSpec::Other => false,
    }
}

struct Oracle {
    uses: u32,
    approved: bool,
}

impl Oracle {
    fn step(&mut self, base: bool, g: GrantSpec, r: RequestSpec) -> Kind {
        if !base || (g.max_one_use && self.uses >= 1) {
            return Kind::Deny;
        }
        if !g.approval {
            self.uses += 1;
            return Kind::Allow;
        }
        if !r.context {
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

struct Counts {
    checked: u32,
    allowed: u32,
    approvals: u32,
}

/// Runs two decisions (with an optional approval between) and compares both
/// with the oracle.
fn run(
    state: IdentityState,
    g: GrantSpec,
    r: RequestSpec,
    approve: bool,
    counts: &mut Counts,
) -> bool {
    let now = Timestamp::from_unix_millis(T0 + NOW);
    let Some(mut p) = build(state, g) else {
        return false;
    };
    let who = if state == IdentityState::Missing {
        stranger()
    } else {
        agent(1)
    };
    let request = request(r);
    let base = oracle_base(state, g, r);
    let mut oracle = Oracle {
        uses: 0,
        approved: false,
    };
    for step in 0..2 {
        let expected = oracle.step(base, g, r);
        let decision = p.gate(who).decide(&request, now);
        let kind = match &decision {
            Decision::Allow { .. } => Kind::Allow,
            Decision::Deny { .. } => Kind::Deny,
            Decision::ApprovalRequired { .. } => Kind::Approval,
        };
        assert_eq!(
            kind, expected,
            "step {step}: {state:?} {g:?} {r:?} approve={approve}"
        );
        match decision {
            Decision::Allow { grant, call } => {
                let record = p.grant(grant).unwrap();
                assert_eq!(record.agent(), who);
                assert_eq!(record.capability(), request.capability());
                assert!(!record.is_revoked());
                counts.allowed += 1;
                p.gate(who).finish_call(call);
            }
            Decision::ApprovalRequired { approval, digest } => {
                counts.approvals += 1;
                if approve && step == 0 {
                    p.approve(approval, &digest, now).unwrap();
                    oracle.approved = true;
                }
            }
            Decision::Deny { .. } => {}
        }
    }
    counts.checked += 1;
    base
}

#[test]
fn decide_matches_the_oracle_exhaustively() {
    let mut counts = Counts {
        checked: 0,
        allowed: 0,
        approvals: 0,
    };
    let mut interesting = Vec::new();
    for capability in CAPS {
        let requests = request_specs(capability);
        for g in grant_specs(capability) {
            let approves: &[bool] = if g.approval { &B } else { &[false] };
            for r in &requests {
                for &approve in approves {
                    if run(IdentityState::Active, g, *r, approve, &mut counts) {
                        interesting.push((g, *r, approve));
                    }
                }
            }
            // A sample of requests for every other capability is denied.
            for other in CAPS.into_iter().filter(|c| *c != capability) {
                let r = RequestSpec {
                    capability: other,
                    entry: EntrySpec::Selected,
                    destination: DestSpec::Allowed,
                    filter: true,
                    context: true,
                    resulting: Resulting::Same,
                    params: ReqParams::None,
                };
                run(IdentityState::Active, g, r, false, &mut counts);
            }
        }
    }
    // Every request that the active identity could make is denied in every
    // other identity state.
    for state in [
        IdentityState::Revoked,
        IdentityState::Expired,
        IdentityState::Missing,
        IdentityState::KillSwitch,
        IdentityState::OtherOwner,
    ] {
        for (g, r, approve) in &interesting {
            assert!(!run(state, *g, *r, *approve, &mut counts));
        }
    }
    // The space includes allows and approvals, so the test cannot pass on an
    // engine that always denies.
    assert!(counts.allowed > 300, "{}", counts.allowed);
    assert!(counts.approvals > 300, "{}", counts.approvals);
    assert!(counts.checked > 10_000, "{}", counts.checked);
}
