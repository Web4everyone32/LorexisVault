//! The versioned plaintext encoding of limits and policy state.
//!
//! Everything is a positional CBOR array of fixed length, so there are no
//! names to ignore. Decoding rebuilds each value through the engine's
//! validating constructors and then requires the input to equal its own
//! re-encoding, which rejects trailing bytes, other integer widths, and
//! duplicate or misordered set members. Records must be in strictly ascending
//! order of their identifiers.

use std::collections::BTreeSet;
use std::time::Duration;

use coset::cbor::Value;
use vault_agent_auth::{
    AgentId, ApprovalId, ApprovalRecord, ApprovalState, CallRecord, Capability, Category,
    Constraints, Destination, DisplayName, EntryFacts, EntryField, EntryRef, GrantId, GrantRecord,
    IdentityRecord, InstanceId, Limits, OperationDescription, OperationDigest, ParameterName,
    PolicyState, Request, Tag, Timestamp,
};

/// Version of the encoding.
const STATE_VERSION: u64 = 1;

/// The bytes are not a supported canonical state encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CodecError {
    UnsupportedVersion,
    Malformed,
}

type Decoded<T> = Result<T, CodecError>;

// ----- Encoding ------------------------------------------------------------

pub(crate) fn encode(limits: &Limits, state: &PolicyState) -> Decoded<Vec<u8>> {
    let value = array([
        STATE_VERSION.into(),
        encode_limits(limits)?,
        encode_state(state),
    ]);
    let mut output = Vec::new();
    coset::cbor::ser::into_writer(&value, &mut output).map_err(|_| CodecError::Malformed)?;
    Ok(output)
}

fn array<const N: usize>(items: [Value; N]) -> Value {
    Value::Array(items.into())
}

fn list<T>(items: impl IntoIterator<Item = T>, encode: impl Fn(T) -> Value) -> Value {
    Value::Array(items.into_iter().map(encode).collect())
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}

fn time(value: Timestamp) -> Value {
    value.as_unix_millis().into()
}

fn optional<T>(value: Option<T>, encode: impl Fn(T) -> Value) -> Value {
    value.map_or(Value::Null, encode)
}

fn millis(value: Duration) -> Decoded<Value> {
    // A duration the encoding cannot hold exactly is refused, not rounded.
    let millis = u64::try_from(value.as_millis()).map_err(|_| CodecError::Malformed)?;
    if Duration::from_millis(millis) != value {
        return Err(CodecError::Malformed);
    }
    Ok(millis.into())
}

fn size(value: usize) -> Decoded<Value> {
    Ok(u64::try_from(value)
        .map_err(|_| CodecError::Malformed)?
        .into())
}

fn encode_limits(limits: &Limits) -> Decoded<Value> {
    Ok(array([
        limits.max_concurrent_calls.into(),
        limits.max_calls_per_window.into(),
        millis(limits.rate_window)?,
        millis(limits.call_timeout)?,
        size(limits.max_result_items)?,
        size(limits.max_result_bytes)?,
        millis(limits.approval_ttl)?,
        millis(limits.max_grant_lifetime)?,
        limits.max_pending_approvals.into(),
    ]))
}

fn encode_state(state: &PolicyState) -> Value {
    array([
        state.kill_switch.into(),
        state.epoch.into(),
        time(state.clock),
        state.next_grant.into(),
        state.next_approval.into(),
        state.next_call.into(),
        list(&state.identities, encode_identity),
        list(&state.grants, encode_grant),
        list(&state.approvals, encode_approval),
        list(&state.calls, encode_call),
        list(&state.rate_logs, |(agent, log)| {
            array([bytes(agent.as_bytes()), list(log, |t| time(*t))])
        }),
    ])
}

fn encode_identity(identity: &IdentityRecord) -> Value {
    array([
        bytes(identity.id.as_bytes()),
        text(identity.display_name.as_str()),
        time(identity.created),
        optional(identity.expires, time),
        identity.revoked.into(),
    ])
}

fn encode_grant(grant: &GrantRecord) -> Value {
    array([
        grant.id.as_u64().into(),
        bytes(grant.agent.as_bytes()),
        text(grant.capability.as_str()),
        encode_constraints(&grant.constraints),
        time(grant.created),
        grant.uses.into(),
        grant.revoked.into(),
    ])
}

fn encode_constraints(constraints: &Constraints) -> Value {
    array([
        time(constraints.expires()),
        optional(constraints.entries(), |set| list(set, |e| text(e.as_str()))),
        optional(constraints.tags(), |set| list(set, |t| text(t.as_str()))),
        optional(constraints.categories(), |set| {
            list(set, |c| text(c.as_str()))
        }),
        optional(constraints.destinations(), |set| {
            list(set, |d| text(&d.to_origin()))
        }),
        optional(constraints.parameters(), |set| {
            list(set, |p| text(p.as_str()))
        }),
        encode_fields(constraints.fields()),
        optional(constraints.max_uses(), Value::from),
        constraints.requires_approval().into(),
    ])
}

fn encode_fields(fields: &BTreeSet<EntryField>) -> Value {
    list(fields, |field| text(field.as_str()))
}

fn encode_facts(facts: &EntryFacts) -> Value {
    array([
        optional(facts.reference(), |r| text(r.as_str())),
        list(facts.tags(), |t| text(t.as_str())),
        optional(facts.category(), |c| text(c.as_str())),
    ])
}

/// The operation, without an approval context: the engine stores none.
fn encode_request(request: &Request) -> Value {
    array([
        text(request.capability().as_str()),
        optional(request.entry(), encode_facts),
        optional(request.resulting_entry(), encode_facts),
        request.has_result_filter().into(),
        optional(request.destination(), |d| text(&d.to_origin())),
        list(request.parameters(), |p| text(p.as_str())),
        encode_fields(request.fields()),
        encode_fields(request.searched_fields()),
    ])
}

const fn approval_state_code(state: ApprovalState) -> u64 {
    match state {
        ApprovalState::Pending => 0,
        ApprovalState::Approved => 1,
        ApprovalState::Denied => 2,
    }
}

fn encode_approval(approval: &ApprovalRecord) -> Value {
    array([
        bytes(approval.id.instance().as_bytes()),
        approval.id.seq().into(),
        bytes(approval.agent.as_bytes()),
        approval.grant.as_u64().into(),
        bytes(approval.digest.as_bytes()),
        encode_request(&approval.operation),
        text(approval.description.as_str()),
        time(approval.requested),
        time(approval.expires),
        approval_state_code(approval.state).into(),
    ])
}

fn encode_call(call: &CallRecord) -> Value {
    array([
        call.seq.into(),
        bytes(call.instance.as_bytes()),
        bytes(call.agent.as_bytes()),
        call.grant.as_u64().into(),
        time(call.expires),
        call.interrupted.into(),
    ])
}

// ----- Decoding ------------------------------------------------------------

/// Decodes authenticated plaintext. The caller has bounded its size.
pub(crate) fn decode(input: &[u8]) -> Decoded<(Limits, PolicyState)> {
    let value: Value = coset::cbor::de::from_reader(input).map_err(|_| CodecError::Malformed)?;
    // Report another version before judging the rest of its layout.
    match &value {
        Value::Array(items) => match items.first() {
            Some(Value::Integer(version)) if *version == STATE_VERSION.into() => {}
            Some(Value::Integer(_)) => return Err(CodecError::UnsupportedVersion),
            _ => return Err(CodecError::Malformed),
        },
        _ => return Err(CodecError::Malformed),
    }
    let [_, limits, state] = fields(value)?;
    let limits = decode_limits(limits)?;
    let state = decode_state(state)?;
    let ordered = ascending(&state.identities, |r| r.id)
        && ascending(&state.grants, |r| r.id)
        && ascending(&state.approvals, |r| r.id)
        && ascending(&state.calls, |r| r.seq)
        && ascending(&state.rate_logs, |r| r.0);
    if !ordered || encode(&limits, &state)? != input {
        return Err(CodecError::Malformed);
    }
    Ok((limits, state))
}

fn ascending<T, K: Ord>(records: &[T], id: impl Fn(&T) -> K) -> bool {
    records.is_sorted_by(|a, b| id(a) < id(b))
}

fn items(value: Value) -> Decoded<Vec<Value>> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(CodecError::Malformed),
    }
}

/// An array of exactly `N` items.
fn fields<const N: usize>(value: Value) -> Decoded<[Value; N]> {
    <[Value; N]>::try_from(items(value)?).map_err(|_| CodecError::Malformed)
}

fn many<T, C: FromIterator<T>>(value: Value, decode: impl Fn(Value) -> Decoded<T>) -> Decoded<C> {
    items(value)?.into_iter().map(decode).collect()
}

fn maybe<T>(value: Value, decode: impl FnOnce(Value) -> Decoded<T>) -> Decoded<Option<T>> {
    match value {
        Value::Null => Ok(None),
        value => decode(value).map(Some),
    }
}

fn uint<T: TryFrom<u64>>(value: Value) -> Decoded<T> {
    let Value::Integer(value) = value else {
        return Err(CodecError::Malformed);
    };
    u64::try_from(value)
        .ok()
        .and_then(|value| T::try_from(value).ok())
        .ok_or(CodecError::Malformed)
}

fn boolean(value: Value) -> Decoded<bool> {
    match value {
        Value::Bool(value) => Ok(value),
        _ => Err(CodecError::Malformed),
    }
}

/// A text item, rebuilt by a validating constructor.
fn parsed<T, E>(value: Value, parse: impl FnOnce(&str) -> Result<T, E>) -> Decoded<T> {
    match value {
        Value::Text(value) => parse(&value).map_err(|_| CodecError::Malformed),
        _ => Err(CodecError::Malformed),
    }
}

fn fixed<const N: usize>(value: Value) -> Decoded<[u8; N]> {
    match value {
        Value::Bytes(value) => <[u8; N]>::try_from(value).map_err(|_| CodecError::Malformed),
        _ => Err(CodecError::Malformed),
    }
}

fn timestamp(value: Value) -> Decoded<Timestamp> {
    uint(value).map(Timestamp::from_unix_millis)
}

fn duration(value: Value) -> Decoded<Duration> {
    uint(value).map(Duration::from_millis)
}

fn agent_id(value: Value) -> Decoded<AgentId> {
    AgentId::from_bytes(fixed(value)?).map_err(|_| CodecError::Malformed)
}

fn instance_id(value: Value) -> Decoded<InstanceId> {
    InstanceId::from_bytes(fixed(value)?).map_err(|_| CodecError::Malformed)
}

fn grant_id(value: Value) -> Decoded<GrantId> {
    uint(value).map(GrantId::from_u64)
}

fn capability(value: Value) -> Decoded<Capability> {
    parsed(value, str::parse)
}

fn entry_field(value: Value) -> Decoded<EntryField> {
    parsed(value, str::parse)
}

fn decode_limits(value: Value) -> Decoded<Limits> {
    let [
        concurrent,
        per_window,
        window,
        timeout,
        result_items,
        result_bytes,
        approval_ttl,
        grant_lifetime,
        pending,
    ] = fields(value)?;
    Ok(Limits {
        max_concurrent_calls: uint(concurrent)?,
        max_calls_per_window: uint(per_window)?,
        rate_window: duration(window)?,
        call_timeout: duration(timeout)?,
        max_result_items: uint(result_items)?,
        max_result_bytes: uint(result_bytes)?,
        approval_ttl: duration(approval_ttl)?,
        max_grant_lifetime: duration(grant_lifetime)?,
        max_pending_approvals: uint(pending)?,
    })
}

fn decode_state(value: Value) -> Decoded<PolicyState> {
    let [
        kill_switch,
        epoch,
        clock,
        next_grant,
        next_approval,
        next_call,
        identities,
        grants,
        approvals,
        calls,
        rate_logs,
    ] = fields(value)?;
    Ok(PolicyState {
        kill_switch: boolean(kill_switch)?,
        epoch: uint(epoch)?,
        clock: timestamp(clock)?,
        next_grant: uint(next_grant)?,
        next_approval: uint(next_approval)?,
        next_call: uint(next_call)?,
        identities: many(identities, decode_identity)?,
        grants: many(grants, decode_grant)?,
        approvals: many(approvals, decode_approval)?,
        calls: many(calls, decode_call)?,
        rate_logs: many(rate_logs, |value| {
            let [agent, log] = fields(value)?;
            Ok((agent_id(agent)?, many(log, timestamp)?))
        })?,
    })
}

fn decode_identity(value: Value) -> Decoded<IdentityRecord> {
    let [id, name, created, expires, revoked] = fields(value)?;
    Ok(IdentityRecord {
        id: agent_id(id)?,
        display_name: parsed(name, DisplayName::new)?,
        created: timestamp(created)?,
        expires: maybe(expires, timestamp)?,
        revoked: boolean(revoked)?,
    })
}

fn decode_grant(value: Value) -> Decoded<GrantRecord> {
    let [id, agent, name, constraints, created, uses, revoked] = fields(value)?;
    Ok(GrantRecord {
        id: grant_id(id)?,
        agent: agent_id(agent)?,
        capability: capability(name)?,
        constraints: decode_constraints(constraints)?,
        created: timestamp(created)?,
        uses: uint(uses)?,
        revoked: boolean(revoked)?,
    })
}

fn decode_constraints(value: Value) -> Decoded<Constraints> {
    let [
        expires,
        entries,
        tags,
        categories,
        destinations,
        parameters,
        extra_fields,
        max_uses,
        requires_approval,
    ] = fields(value)?;
    let mut constraints = Constraints::new(timestamp(expires)?)
        .with_fields(many::<_, Vec<_>>(extra_fields, entry_field)?);
    if let Some(set) = maybe(entries, |v| {
        many::<_, Vec<_>>(v, |v| parsed(v, EntryRef::new))
    })? {
        constraints = constraints.with_entries(set);
    }
    if let Some(set) = maybe(tags, |v| many::<_, Vec<_>>(v, |v| parsed(v, Tag::new)))? {
        constraints = constraints.with_tags(set);
    }
    if let Some(set) = maybe(categories, |v| {
        many::<_, Vec<_>>(v, |v| parsed(v, Category::new))
    })? {
        constraints = constraints.with_categories(set);
    }
    if let Some(set) = maybe(destinations, |v| {
        many::<_, Vec<_>>(v, |v| parsed(v, Destination::parse))
    })? {
        constraints = constraints.with_destinations(set);
    }
    if let Some(set) = maybe(parameters, |v| {
        many::<_, Vec<_>>(v, |v| parsed(v, ParameterName::new))
    })? {
        constraints = constraints.with_parameters(set);
    }
    if let Some(max_uses) = maybe(max_uses, uint)? {
        constraints = constraints.with_max_uses(max_uses);
    }
    if boolean(requires_approval)? {
        constraints = constraints.requiring_approval();
    }
    Ok(constraints)
}

fn decode_facts(value: Value) -> Decoded<EntryFacts> {
    let [reference, tags, category] = fields(value)?;
    let mut facts = match maybe(reference, |v| parsed(v, EntryRef::new))? {
        Some(reference) => EntryFacts::existing(reference),
        None => EntryFacts::new_entry(),
    }
    .with_tags(many::<_, Vec<_>>(tags, |v| parsed(v, Tag::new))?);
    if let Some(category) = maybe(category, |v| parsed(v, Category::new))? {
        facts = facts.with_category(category);
    }
    Ok(facts)
}

fn decode_request(value: Value) -> Decoded<Request> {
    let [
        name,
        entry,
        resulting,
        result_filter,
        destination,
        parameters,
        extra_fields,
        searched,
    ] = fields(value)?;
    let mut request = Request::new(capability(name)?)
        .with_parameters(many::<_, Vec<_>>(parameters, |v| {
            parsed(v, ParameterName::new)
        })?)
        .with_fields(many::<_, Vec<_>>(extra_fields, entry_field)?)
        .with_searched_fields(many::<_, Vec<_>>(searched, entry_field)?);
    if let Some(facts) = maybe(entry, decode_facts)? {
        request = request.with_entry(facts);
    }
    if let Some(facts) = maybe(resulting, decode_facts)? {
        request = request.with_resulting_entry(facts);
    }
    if boolean(result_filter)? {
        request = request.with_result_filter();
    }
    if let Some(destination) = maybe(destination, |v| parsed(v, Destination::parse))? {
        request = request.with_destination(destination);
    }
    Ok(request)
}

fn decode_approval(value: Value) -> Decoded<ApprovalRecord> {
    let [
        instance,
        seq,
        agent,
        grant,
        digest,
        operation,
        description,
        requested,
        expires,
        state,
    ] = fields(value)?;
    Ok(ApprovalRecord {
        id: ApprovalId::new(instance_id(instance)?, uint(seq)?),
        agent: agent_id(agent)?,
        grant: grant_id(grant)?,
        digest: OperationDigest::from_bytes(fixed(digest)?),
        operation: decode_request(operation)?,
        description: parsed(description, OperationDescription::new)?,
        requested: timestamp(requested)?,
        expires: timestamp(expires)?,
        state: match uint::<u64>(state)? {
            0 => ApprovalState::Pending,
            1 => ApprovalState::Approved,
            2 => ApprovalState::Denied,
            _ => return Err(CodecError::Malformed),
        },
    })
}

fn decode_call(value: Value) -> Decoded<CallRecord> {
    let [seq, instance, agent, grant, expires, interrupted] = fields(value)?;
    Ok(CallRecord {
        seq: uint(seq)?,
        instance: instance_id(instance)?,
        agent: agent_id(agent)?,
        grant: grant_id(grant)?,
        expires: timestamp(expires)?,
        interrupted: boolean(interrupted)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(millis: u64) -> Timestamp {
        Timestamp::from_unix_millis(millis)
    }

    /// Synthetic state that uses every field of every record.
    fn full_state() -> PolicyState {
        let agent = AgentId::from_bytes([7; 16]).unwrap();
        let instance = InstanceId::from_bytes([9; 16]).unwrap();
        let tag = |value| Tag::new(value).unwrap();
        let category = |value| Category::new(value).unwrap();
        let entry = |value| EntryRef::new(value).unwrap();
        let param = |value| ParameterName::new(value).unwrap();
        let destination = Destination::parse("https://api.example.test:8443").unwrap();
        let facts = EntryFacts::existing(entry("rec1"))
            .with_tags([tag("work"), tag("api")])
            .with_category(category("Login"));
        let constraints = Constraints::new(at(90_000))
            .with_entries([entry("rec2"), entry("rec1")])
            .with_tags([tag("work")])
            .with_categories([category("Login")])
            .with_destinations([destination.clone()])
            .with_parameters([param("method")])
            .with_max_uses(300)
            .requiring_approval();
        let operation = Request::new(Capability::CredentialUse)
            .with_entry(facts.clone())
            .with_resulting_entry(facts)
            .with_destination(destination)
            .with_parameters([param("method")])
            .with_fields([EntryField::Host])
            .with_searched_fields([EntryField::Tags])
            .with_result_filter();
        PolicyState {
            kill_switch: true,
            epoch: u64::MAX,
            clock: at(50_000),
            next_grant: 5,
            next_approval: 6,
            next_call: 7,
            identities: vec![IdentityRecord {
                id: agent,
                display_name: DisplayName::new("Synthetic agent").unwrap(),
                created: at(1),
                expires: Some(at(99_000)),
                revoked: true,
            }],
            grants: vec![
                GrantRecord {
                    id: GrantId::from_u64(1),
                    agent,
                    capability: Capability::CredentialUse,
                    constraints,
                    created: at(2),
                    uses: 299,
                    revoked: true,
                },
                GrantRecord {
                    id: GrantId::from_u64(2),
                    agent,
                    capability: Capability::EntriesList,
                    constraints: Constraints::new(at(80_000))
                        .with_parameters([])
                        .with_fields(EntryField::ALL),
                    created: at(3),
                    uses: 0,
                    revoked: false,
                },
            ],
            approvals: [
                ApprovalState::Pending,
                ApprovalState::Approved,
                ApprovalState::Denied,
            ]
            .into_iter()
            .zip(1..)
            .map(|(state, seq)| ApprovalRecord {
                id: ApprovalId::new(instance, seq),
                agent,
                grant: GrantId::from_u64(1),
                digest: OperationDigest::from_bytes([3; 32]),
                operation: operation.clone(),
                description: OperationDescription::new("Use rec1").unwrap(),
                requested: at(40_000),
                expires: at(70_000),
                state,
            })
            .collect(),
            calls: vec![CallRecord {
                seq: 6,
                instance,
                agent,
                grant: GrantId::from_u64(2),
                expires: at(55_000),
                interrupted: true,
            }],
            rate_logs: vec![(agent, vec![at(49_000), at(50_000)])],
        }
    }

    fn encoded() -> Vec<u8> {
        encode(&Limits::default(), &full_state()).unwrap()
    }

    fn tree() -> Value {
        coset::cbor::de::from_reader(&encoded()[..]).unwrap()
    }

    fn decode_tree(value: &Value) -> Decoded<(Limits, PolicyState)> {
        let mut output = Vec::new();
        coset::cbor::ser::into_writer(value, &mut output).unwrap();
        decode(&output)
    }

    fn at_path<'a>(value: &'a mut Value, path: &[usize]) -> &'a mut Value {
        path.iter().fold(value, |value, index| {
            &mut value.as_array_mut().unwrap()[*index]
        })
    }

    #[test]
    fn every_field_round_trips() {
        let limits = Limits {
            max_result_items: 3,
            call_timeout: Duration::from_millis(1234),
            ..Limits::default()
        };
        let state = full_state();
        let bytes = encode(&limits, &state).unwrap();
        assert_eq!(decode(&bytes), Ok((limits, state)));
    }

    #[test]
    fn inexact_durations_are_refused() {
        for duration in [Duration::from_micros(1_500), Duration::MAX] {
            let limits = Limits {
                rate_window: duration,
                ..Limits::default()
            };
            assert_eq!(
                encode(&limits, &full_state()),
                Err(CodecError::Malformed),
                "{duration:?}"
            );
        }
    }

    #[test]
    fn unknown_names_and_values_are_errors() {
        // Paths into [version, limits, state].
        let grant = [2, 7, 0];
        let cases: [(Vec<usize>, Value); 7] = [
            ([&grant[..], &[2]].concat(), text("entries.everything")),
            ([&grant[..], &[2]].concat(), text("Entries.List")),
            (vec![2, 7, 1, 3, 6, 0], text("password")),
            (
                [&grant[..], &[3, 4, 0]].concat(),
                text("https://*.example.test:443"),
            ),
            (vec![2, 8, 0, 9], 3.into()),
            (vec![2, 0], 1.into()),
            (vec![2, 6, 0, 0], bytes(&[0; 16])),
        ];
        for (path, replacement) in cases {
            let mut value = tree();
            *at_path(&mut value, &path) = replacement;
            assert_eq!(decode_tree(&value), Err(CodecError::Malformed), "{path:?}");
        }
    }

    #[test]
    fn every_array_length_is_exact() {
        fn paths(value: &Value, path: &mut Vec<usize>, found: &mut Vec<Vec<usize>>) {
            if let Value::Array(items) = value {
                found.push(path.clone());
                for (index, item) in items.iter().enumerate() {
                    path.push(index);
                    paths(item, path, found);
                    path.pop();
                }
            }
        }
        let mut found = Vec::new();
        paths(&tree(), &mut Vec::new(), &mut found);
        assert!(found.len() > 40);
        for path in found {
            // Null is not a member of any list or a value of any extra field.
            let mut value = tree();
            let target = at_path(&mut value, &path).as_array_mut().unwrap();
            target.push(Value::Null);
            assert!(decode_tree(&value).is_err(), "extra item at {path:?}");
        }
    }

    #[test]
    fn versions_and_non_canonical_bytes_are_rejected() {
        let good = encoded();
        assert!(decode(&good).is_ok());

        let mut value = tree();
        *at_path(&mut value, &[0]) = 2.into();
        assert_eq!(decode_tree(&value), Err(CodecError::UnsupportedVersion));

        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(decode(&trailing), Err(CodecError::Malformed));

        // The version written as a two-byte integer.
        assert_eq!(good[..2], [0x83, 0x01]);
        let mut wide = vec![0x83, 0x18, 0x01];
        wide.extend_from_slice(&good[2..]);
        assert_eq!(decode(&wide), Err(CodecError::Malformed));

        // A set with a duplicate member, and one out of order.
        let selector = [2, 7, 0, 3, 1];
        let mut value = tree();
        at_path(&mut value, &selector)
            .as_array_mut()
            .unwrap()
            .push(text("rec2"));
        assert_eq!(decode_tree(&value), Err(CodecError::Malformed));
        let mut value = tree();
        at_path(&mut value, &selector)
            .as_array_mut()
            .unwrap()
            .reverse();
        assert_eq!(decode_tree(&value), Err(CodecError::Malformed));
    }

    #[test]
    fn records_must_be_in_strict_order() {
        for list in [7, 8] {
            let mut value = tree();
            at_path(&mut value, &[2, list])
                .as_array_mut()
                .unwrap()
                .swap(0, 1);
            assert_eq!(decode_tree(&value), Err(CodecError::Malformed), "{list}");
            let mut value = tree();
            let records = at_path(&mut value, &[2, list]).as_array_mut().unwrap();
            records.insert(0, records[0].clone());
            assert_eq!(decode_tree(&value), Err(CodecError::Malformed), "{list}");
        }
    }

    #[test]
    fn truncated_and_altered_bytes_never_panic_or_decode_differently() {
        let good = encoded();
        for len in 0..good.len() {
            assert!(decode(&good[..len]).is_err(), "{len}");
        }
        for index in 0..good.len() {
            for bit in 0..8 {
                let mut bytes = good.clone();
                bytes[index] ^= 1 << bit;
                if let Ok((limits, state)) = decode(&bytes) {
                    assert_eq!(encode(&limits, &state).unwrap(), bytes);
                }
            }
        }
    }
}
