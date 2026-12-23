//! cs2afk3 — Rust rewrite of cs2afk.
//!
//! Accept CS2 match prompts from a phone on the LAN. Single static binary:
//! Win32 capture + template/gate detection, an HTTP/1.1 + SSE server with
//! TLS 1.3 (rustls), device enrollment tokens, and a persistent state dir.

pub mod backend;
pub mod detect;
pub mod server;
pub mod spa;
pub mod store;
pub mod webhook;

pub use backend::{Backend, Frame, Rect};
pub use detect::{ActiveAlert, Gate};
pub use store::{Config, Device, Store, Template};