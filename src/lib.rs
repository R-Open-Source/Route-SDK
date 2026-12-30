// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Safe asynchronous bindings for the Route v1 C ABI.
//! The prebuilt runtime owns transport, framing, cryptography and connection state.
//! No Rust object, trait object, allocator or future crosses the ABI.
mod abi;
pub mod address;
mod callbacks;
mod config;
mod model;
mod transport;
pub use async_trait::async_trait;
pub use bytes::Bytes;
pub use config::*;
pub use model::*;
pub use rustls_pki_types::{CertificateDer, PrivateKeyDer};
pub use tokio_util::sync::CancellationToken;
pub use transport::*;
pub fn abi_version() -> u32 {
    abi::version()
}
