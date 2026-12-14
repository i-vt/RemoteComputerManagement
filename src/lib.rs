// Raised for the A5 sysinfo_ex json! literal: 16 expression keys exceed the
// default 128-deep json_internal recursion at compile time.
#![recursion_limit = "256"]
// ./src/lib.rs
#[macro_use]
extern crate litcrypt;

// Generate the secret key for this compilation unit
use_litcrypt!();

// Re-export the macro so submodules can use `use crate::lc;`
pub use litcrypt::lc;

pub mod common;
pub mod config;
pub mod config_consts;
pub mod utils;
pub mod logging;
pub mod database;
pub mod pki;
pub mod menu;
pub mod file_transfer;
pub mod streaming_zip;
pub mod socks;
pub mod api;
pub mod agent;
pub mod server;
pub mod transport;
pub mod wsstream;
pub mod enroll;
pub mod traffic;
/// Encrypted UDP fast channel shared protocol (STUN/RTP-shaped).
pub mod fastchan;
pub mod topology;
pub mod rdi_stub;
pub mod pe_stub;
pub mod shellcode;
pub mod pipeline;
pub mod build_validate;
pub mod builds_registry;
pub mod rcm;
pub mod strcrypt_rt;