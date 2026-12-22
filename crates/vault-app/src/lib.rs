//! The interactive vault service behind the desktop application.
//!
//! [`Service`] owns the unlocked session, the idle timer and the settings. It
//! has no user interface types and never returns a secret except from
//! [`Service::reveal`], which returns one field for one explicit request.
//! ADR 0011 holds the rules this crate implements.

mod config;
mod entries;
mod error;
mod map;
mod model;
mod service;
mod state;

pub use error::{AppError, ErrorCode};
pub use model::{
    AutoLock, ClipboardClear, CustomFieldDraft, CustomFieldView, EntryDetail, EntryDraft,
    EntryKind, EntryList, EntrySummary, FieldRef, GeneratorOptions, HistoryView, ListQuery,
    LockReason, NamedCount, Overview, PackageInfo, ReusedGroup, SecretEdit, SecretText,
    SessionPhase, SessionView, Settings, Theme, VaultRef, View,
};
pub use service::{Clock, Service, SystemClock};
