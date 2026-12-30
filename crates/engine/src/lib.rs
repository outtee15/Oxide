//! Oxide engine. Everything that touches the system lives here; the UI only
//! ever refers to apps and leftovers by id, never by raw path.

pub mod backup;
pub mod fingerprint;
pub mod guard;
pub mod hunter;
pub mod icons;
pub mod inventory;
pub mod junk;
pub mod model;
pub mod reg;
pub mod remove;
pub mod restore_point;
pub mod scan;
pub mod startup;
pub mod store;
pub mod store_apps;
pub mod uninstall;
pub mod util;
