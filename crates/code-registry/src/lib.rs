//! Executable public procedures and their membership witnesses at recent code tree roots.

mod history;
mod registry;

pub use registry::{CodeRegistry, CodeRegistryError};

#[cfg(test)]
mod tests;
