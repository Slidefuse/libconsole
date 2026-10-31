//! Video codecs used by BMC KVM implementations.

pub mod ast;
mod ast_tables;

pub use ast::{AstDecoder, FrameParams as AstFrameParams, Flavor as AstFlavor};
