//! Proof-of-validation block-number types issued by the read snapshot.
//!
//! Tip-scoped database queries take these types instead of raw block numbers, so callers validate
//! the requested height against the snapshot paired with their read transaction.
//!
//! Chain tips are monotonic, so a value issued by an older snapshot remains valid for any later
//! state.

use std::ops::{Deref, RangeInclusive};

use miden_protocol::block::BlockNumber;

/// A block number proven to be at or below the issuing view's chain tip.
#[derive(Debug, Clone, Copy)]
pub struct ScopedBlockNum(BlockNumber);

impl ScopedBlockNum {
    /// Constructs a bound validated against the snapshot or startup tip.
    pub(crate) fn new(block_num: BlockNumber) -> Self {
        Self(block_num)
    }
}

/// The validated block number is read by dereferencing (`*scoped`); [`DerefMut`] is deliberately
/// not implemented, as mutating the inner value would invalidate the proof.
///
/// [`DerefMut`]: std::ops::DerefMut
impl Deref for ScopedBlockNum {
    type Target = BlockNumber;

    fn deref(&self) -> &BlockNumber {
        &self.0
    }
}

/// A block range whose upper bound is proven to be at or below the issuing view's chain tip.
#[derive(Debug, Clone)]
pub struct ScopedBlockRange(RangeInclusive<BlockNumber>);

impl ScopedBlockRange {
    /// Constructs a range validated against the snapshot tip.
    pub(crate) fn new(range: RangeInclusive<BlockNumber>) -> Self {
        Self(range)
    }

    /// Constructs a scoped range without validation for database tests.
    #[cfg(test)]
    pub(crate) fn new_unchecked(range: RangeInclusive<BlockNumber>) -> Self {
        Self(range)
    }

    /// Returns the start of the validated range.
    pub(crate) fn start(&self) -> BlockNumber {
        *self.0.start()
    }

    /// Returns the end of the validated range.
    pub(crate) fn end(&self) -> BlockNumber {
        *self.0.end()
    }

    /// Returns the end of the validated range as a scoped block number.
    ///
    /// Sound because the range's upper bound is exactly what its proof covers.
    pub(crate) fn scoped_end(&self) -> ScopedBlockNum {
        ScopedBlockNum(*self.0.end())
    }

    /// Returns the validated range.
    pub(crate) fn into_inner(self) -> RangeInclusive<BlockNumber> {
        self.0
    }
}
