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
/// order starting at 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantId(pub(crate) u64);

impl GrantId {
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

/// A pending-approval identifier, assigned by [`Policy`](crate::Policy) in
/// increasing order starting at 1.
///
/// The identifier is shown to the user in the approval surface. It is not a
/// secret: knowing it does not let anyone approve, because approval happens
/// only through the administrator surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApprovalId(pub(crate) u64);

impl ApprovalId {
    /// The identifier as a number.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ApprovalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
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
    fn digest_formats_as_hex() {
        let digest = OperationDigest::from_bytes([0xab; 32]);
        assert_eq!(digest.to_string(), "ab".repeat(32));
        assert!(format!("{digest:?}").starts_with("OperationDigest(abab"));
    }
}
