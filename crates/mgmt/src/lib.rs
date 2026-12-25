//! Standard protocols to manage Iris: NETCONF (RFC 6241) and RESTCONF (RFC 8040).
//!
//! Both are separate processes that talk to `irisd` through its control socket. Neither has
//! encryption or users of its own: NETCONF is a subsystem of the SSH server, RESTCONF belongs
//! behind a web server.

mod filter;
mod model;
pub mod netconf;
pub mod restconf;
mod store;
#[cfg(test)]
mod tests;
mod xml;

pub use store::{Lock, LockError, Store};
