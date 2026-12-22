//! Authorization decisions for AI agents, as specified in
//! `docs/security/AGENT_AUTHORIZATION.md`.
//!
//! The engine is a pure library: it performs no I/O, reads no clock, and has
//! no MCP dependency. Callers supply the time, identifiers, and validated
//! parameters, so every decision is reproducible.
