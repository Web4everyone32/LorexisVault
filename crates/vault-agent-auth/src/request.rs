use std::collections::BTreeSet;
use std::fmt;

use crate::capability::{Capability, EntryField};
use crate::destination::Destination;
use crate::ids::{AgentId, OperationDigest};
use crate::text::{Category, EntryRef, OperationDescription, ParameterName, Tag};

/// Server-side facts about the entry an operation touches.
///
/// The server reads these from the vault, never from the agent's arguments.
/// For an update they describe the entry as stored before the change; a
/// server that lets an update change tags or category should also check the
/// resulting facts with [`Grant::covers_entry`](crate::Grant::covers_entry).
/// For a create they describe the entry to be created and have no reference.
#[derive(Clone, PartialEq, Eq)]
pub struct EntryFacts {
    pub(crate) reference: Option<EntryRef>,
    pub(crate) tags: BTreeSet<Tag>,
    pub(crate) category: Option<Category>,
}

impl EntryFacts {
    /// Facts about an existing entry with this stable reference.
    #[must_use]
    pub const fn existing(reference: EntryRef) -> Self {
        Self {
            reference: Some(reference),
            tags: BTreeSet::new(),
            category: None,
        }
    }

    /// Facts about an entry that does not exist yet. It matches no
    /// entry-reference selector, and capabilities that act on an existing
    /// entry deny it with
    /// [`ReasonCode::EntryRequired`](crate::ReasonCode::EntryRequired).
    #[must_use]
    pub const fn new_entry() -> Self {
        Self {
            reference: None,
            tags: BTreeSet::new(),
            category: None,
        }
    }

    /// Sets the entry's tags.
    #[must_use]
    pub fn with_tags(mut self, tags: impl IntoIterator<Item = Tag>) -> Self {
        self.tags = tags.into_iter().collect();
        self
    }

    /// Sets the entry's category.
    #[must_use]
    pub fn with_category(mut self, category: Category) -> Self {
        self.category = Some(category);
        self
    }

    /// The stable reference, absent for an entry not yet created.
    #[must_use]
    pub const fn reference(&self) -> Option<&EntryRef> {
        self.reference.as_ref()
    }

    /// The tags.
    #[must_use]
    pub const fn tags(&self) -> &BTreeSet<Tag> {
        &self.tags
    }

    /// The category, if any.
    #[must_use]
    pub const fn category(&self) -> Option<&Category> {
        self.category.as_ref()
    }
}

impl fmt::Debug for EntryFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryFacts")
            .field("existing", &self.reference.is_some())
            .field("tags", &self.tags.len())
            .field("category", &self.category.is_some())
            .finish()
    }
}

/// What an approval is bound to: a digest of the exact operation and the
/// description the approval surface shows.
///
/// The server computes both from the validated operation. The digest must
/// cover everything that makes the operation what it is (capability, entry,
/// destination, parameter values), so that approving one operation never
/// approves another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalContext {
    pub(crate) digest: OperationDigest,
    pub(crate) description: OperationDescription,
}

impl ApprovalContext {
    /// Binds a digest to its description.
    #[must_use]
    pub const fn new(digest: OperationDigest, description: OperationDescription) -> Self {
        Self {
            digest,
            description,
        }
    }

    /// The digest.
    #[must_use]
    pub const fn digest(&self) -> OperationDigest {
        self.digest
    }

    /// The description.
    #[must_use]
    pub const fn description(&self) -> &OperationDescription {
        &self.description
    }
}

/// One call to be authorized.
///
/// The MCP server builds it after authenticating its identity and after schema
/// validation and server-side checks (destination parsing, entry existence,
/// size limits). Nothing in it comes unvalidated from the agent. `Debug`
/// shows the capability and the shape of the request, never entry facts or
/// destinations.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub(crate) agent: AgentId,
    pub(crate) capability: Capability,
    pub(crate) entry: Option<EntryFacts>,
    pub(crate) result_filter: bool,
    pub(crate) destination: Option<Destination>,
    pub(crate) parameters: BTreeSet<ParameterName>,
    pub(crate) fields: BTreeSet<EntryField>,
    pub(crate) approval: Option<ApprovalContext>,
}

impl Request {
    /// A request by `agent` for `capability` with no parameters.
    #[must_use]
    pub const fn new(agent: AgentId, capability: Capability) -> Self {
        Self {
            agent,
            capability,
            entry: None,
            result_filter: false,
            destination: None,
            parameters: BTreeSet::new(),
            fields: BTreeSet::new(),
            approval: None,
        }
    }

    /// Names the entry the operation touches.
    #[must_use]
    pub fn with_entry(mut self, entry: EntryFacts) -> Self {
        self.entry = Some(entry);
        self
    }

    /// Declares that the server will pass every result of this list or search
    /// through [`Grant::covers_entry`](crate::Grant::covers_entry) of the
    /// allowing grant and drop the entries it rejects.
    ///
    /// Without this, a list or search under a grant with entry selectors is
    /// denied, even if the request also names an entry, with [`ReasonCode::EntryRequired`](crate::ReasonCode::EntryRequired),
    /// because the engine cannot see the results. It has no effect on other
    /// capabilities.
    #[must_use]
    pub const fn with_result_filter(mut self) -> Self {
        self.result_filter = true;
        self
    }

    /// Names the destination of a `credential.use` operation.
    #[must_use]
    pub fn with_destination(mut self, destination: Destination) -> Self {
        self.destination = Some(destination);
        self
    }

    /// Names the parameters the call supplies.
    #[must_use]
    pub fn with_parameters(mut self, parameters: impl IntoIterator<Item = ParameterName>) -> Self {
        self.parameters.extend(parameters);
        self
    }

    /// Names the extra entry fields the call asks to receive.
    #[must_use]
    pub fn with_fields(mut self, fields: impl IntoIterator<Item = EntryField>) -> Self {
        self.fields.extend(fields);
        self
    }

    /// Supplies the approval binding. Required when the matching grant needs
    /// approval; ignored otherwise.
    #[must_use]
    pub fn with_approval_context(mut self, approval: ApprovalContext) -> Self {
        self.approval = Some(approval);
        self
    }

    /// The identity making the request.
    #[must_use]
    pub const fn agent(&self) -> AgentId {
        self.agent
    }

    /// The requested capability.
    #[must_use]
    pub const fn capability(&self) -> Capability {
        self.capability
    }

    /// The entry facts, if any.
    #[must_use]
    pub const fn entry(&self) -> Option<&EntryFacts> {
        self.entry.as_ref()
    }

    /// The destination, if any.
    #[must_use]
    pub const fn destination(&self) -> Option<&Destination> {
        self.destination.as_ref()
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("agent", &self.agent)
            .field("capability", &self.capability)
            .field("entry", &self.entry)
            .field("result_filter", &self.result_filter)
            .field("destination", &self.destination.is_some())
            .field("parameters", &self.parameters.len())
            .field("fields", &self.fields)
            .field("approval", &self.approval.is_some())
            .finish()
    }
}
