//! Platform-independent core: protocol, pairing, discovery, session,
//! arrangement model and the handoff engine.

pub mod arrangement;
pub mod clipboard;
pub mod discovery;
pub mod engine;
// Each platform uses only its own tables.
#[allow(dead_code)]
pub mod keymap;
pub mod proto;
pub mod requests;
pub mod secure;
pub mod session;
pub mod settings;
pub mod trust;
