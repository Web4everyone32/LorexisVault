use std::fmt;

/// The 128-bit identifier of an agent identity.
///
/// The administrator surface generates it from a cryptographically secure
/// random source and passes the bytes in; the engine has no random source.
/// The all-zero value is rejected because it is what an uninitialized buffer
/// holds.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AgentId([u8; 16]);

/// The all-zero agent identifier was supplied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentIdError;

impl fmt::Display for AgentIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("agent identifier must not be all zero")
    }
}

impl std::error::Error for AgentIdError {}

impl AgentId {
    /// Wraps caller-supplied random bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AgentIdError`] if every byte is zero.
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, AgentIdError> {
        if bytes.iter().all(|byte| *byte == 0) {
            Err(AgentIdError)
        } else {
            Ok(Self(bytes))
        }
    }

    /// The identifier's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for AgentId {
    /// Lowercase hexadecimal, 32 digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.0)
    }
}

impl fmt::Debug for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgentId(")?;
        write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

/// A grant identifier, assigned by [`Policy`](crate::Policy) in increasing
/// order starting at 1. Identifiers are not secrets and grant nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantId(pub(crate) u64);

impl GrantId {
    /// Wraps a stored identifier, for example when building a
    /// [`PolicyState`](crate::PolicyState) to restore.
    #[must_use]
    pub const fn from_u64(id: u64) -> Self {
        Self(id)
    }

    /// The identifier as a number.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A random 128-bit value that distinguishes one [`Policy`](crate::Policy)
/// instance, normally one server process run, from every other.
///
/// The caller generates it from a cryptographically secure random source each
/// time it creates or restores a policy. It is part of every
/// [`ApprovalId`] and [`CallToken`](crate::CallToken) the instance issues, so
/// identifiers from another process or an earlier run never match. The
/// all-zero value is rejected.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstanceId([u8; 16]);

/// The all-zero instance value was supplied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstanceIdError;

impl fmt::Display for InstanceIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("instance value must not be all zero")
    }
}

impl std::error::Error for InstanceIdError {}

impl InstanceId {
    /// Wraps caller-supplied random bytes.
    ///
    /// # Errors
    ///
    /// Returns [`InstanceIdError`] if every byte is zero.
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, InstanceIdError> {
        if bytes.iter().all(|byte| *byte == 0) {
            Err(InstanceIdError)
        } else {
            Ok(Self(bytes))
        }
    }

    /// The value's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstanceId(")?;
        write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

/// A pending-approval identifier: the issuing instance and a sequence number
/// that is unique across every instance sharing one state.
///
/// It is shown to the user in the approval surface as
/// `<32 hex digits>-<sequence>` and parsed back with [`str::parse`]. It is not
/// a secret: knowing it does not let anyone approve, because approval happens
/// only through the administrator surface, which must also present the
/// operation digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApprovalId {
    pub(crate) instance: InstanceId,
    pub(crate) seq: u64,
}

impl ApprovalId {
    /// Builds an identifier from its parts, for example when restoring state.
    #[must_use]
    pub const fn new(instance: InstanceId, seq: u64) -> Self {
        Self { instance, seq }
    }

    /// The issuing instance.
    #[must_use]
    pub const fn instance(self) -> InstanceId {
        self.instance
    }

    /// The sequence number.
    #[must_use]
    pub const fn seq(self) -> u64 {
        self.seq
    }
}

impl fmt::Display for ApprovalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.instance.0)?;
        write!(f, "-{}", self.seq)
    }
}

/// The text is not an approval identifier. Carries no part of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseApprovalIdError;

impl fmt::Display for ParseApprovalIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid approval identifier")
    }
}

impl std::error::Error for ParseApprovalIdError {}

impl std::str::FromStr for ApprovalId {
    type Err = ParseApprovalIdError;

    /// Parses exactly 32 lowercase hexadecimal digits, `-`, and a decimal
    /// sequence number with no sign or leading zero.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (hex, seq) = value.split_once('-').ok_or(ParseApprovalIdError)?;
        if hex.len() != 32
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ParseApprovalIdError);
        }
        if seq.is_empty() || !seq.bytes().all(|b| b.is_ascii_digit()) || seq.starts_with('0') {
            return Err(ParseApprovalIdError);
        }
        let mut bytes = [0u8; 16];
        for (byte, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks(2)) {
            let text = std::str::from_utf8(pair).map_err(|_| ParseApprovalIdError)?;
            *byte = u8::from_str_radix(text, 16).map_err(|_| ParseApprovalIdError)?;
        }
        let instance = InstanceId::from_bytes(bytes).map_err(|_| ParseApprovalIdError)?;
        let seq = seq.parse::<u64>().map_err(|_| ParseApprovalIdError)?;
        Ok(Self { instance, seq })
    }
}

/// A caller-computed 32-byte digest of the canonical description of one
/// operation.
///
/// The engine cannot verify it; it only binds an approval to it. The MCP
/// server must compute it from the validated operation, never accept it from
/// the client.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationDigest([u8; 32]);

impl OperationDigest {
    /// Wraps a digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The digest's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for OperationDigest {
    /// Lowercase hexadecimal, 64 digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.0)
    }
}

impl fmt::Debug for OperationDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OperationDigest(")?;
        write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for byte in bytes {
        write!(f, "{byte:02x}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_agent_id_is_rejected() {
        assert_eq!(AgentId::from_bytes([0; 16]), Err(AgentIdError));
        let mut bytes = [0; 16];
        bytes[15] = 1;
        let id = AgentId::from_bytes(bytes).unwrap();
        assert_eq!(id.to_string(), "00000000000000000000000000000001");
        assert_eq!(id.as_bytes(), &bytes);
    }

    #[test]
    fn approval_ids_round_trip_and_parse_strictly() {
        assert_eq!(InstanceId::from_bytes([0; 16]), Err(InstanceIdError));
        let instance = InstanceId::from_bytes([0xa1; 16]).unwrap();
        let id = ApprovalId::new(instance, 42);
        let text = id.to_string();
        assert_eq!(text, format!("{}-42", "a1".repeat(16)));
        assert_eq!(text.parse(), Ok(id));
        for bad in [
            "",
            "-1",
            &format!("{}-1", "A1".repeat(16)),
            &format!("{}-01", "a1".repeat(16)),
            &format!("{}-+1", "a1".repeat(16)),
            &format!("{}-", "a1".repeat(16)),
            &format!("{}-1", "a1".repeat(15)),
            &format!("{}-1", "00".repeat(16)),
            &format!("{}-99999999999999999999", "a1".repeat(16)),
        ] {
            assert_eq!(
                bad.parse::<ApprovalId>(),
                Err(ParseApprovalIdError),
                "{bad}"
            );
        }
    }

    #[test]
    fn digest_formats_as_hex() {
        let digest = OperationDigest::from_bytes([0xab; 32]);
        assert_eq!(digest.to_string(), "ab".repeat(32));
        assert!(format!("{digest:?}").starts_with("OperationDigest(abab"));
    }
}
