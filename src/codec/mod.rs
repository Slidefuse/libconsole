//! Video codecs used by BMC KVM implementations.

pub mod ast;
#[rustfmt::skip]
mod ast_tables;

pub use ast::{AstDecoder, Flavor as AstFlavor, FrameParams as AstFrameParams};
