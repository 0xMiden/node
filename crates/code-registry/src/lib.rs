//! Executable public procedures and their membership witnesses at the current code tree root.

mod registry;

pub use registry::{CodeRegistry, CodeRegistryError};

#[cfg(test)]
mod tests;
