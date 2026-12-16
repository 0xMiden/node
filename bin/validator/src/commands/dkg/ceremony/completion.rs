use std::fmt::Debug;

use anyhow::{bail, ensure};
use futures::future::try_join_all;
use golden_ehtdh1::Ehtdh1Material;
use golden_ehtdh1::wire::to_wire_bytes;
use miden_validator::DkgOutputCommitment;

use super::super::wire::WireCodec;
use super::dkg::StorageGroup;
use super::dkg::confirmation::DkgDealingsCommitment;
use super::session::SessionId;
use super::{DkgParticipants, Session};

/// Confirms persistence of a DKG bundle for the agreed dealings and public output.
///
/// Each validator holds a different secret share, so only the public output is committed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DkgCompletion {
    session_id: SessionId,
    dealings_commitment: DkgDealingsCommitment,
    output_commitment: DkgOutputCommitment,
}

impl DkgCompletion {
    pub fn new(
        participants: &DkgParticipants,
        dealings_commitment: DkgDealingsCommitment,
        output: &Ehtdh1Material<StorageGroup>,
    ) -> Self {
        let output_commitment = DkgOutputCommitment::new(
            &to_wire_bytes(&output.setup_context),
            &to_wire_bytes(&output.public_key_set),
        );
        Self {
            session_id: participants.session.id,
            dealings_commitment,
            output_commitment,
        }
    }

    pub const fn output_commitment(&self) -> DkgOutputCommitment {
        self.output_commitment
    }
}

impl WireCodec for DkgCompletion {
    fn encode(&self) -> Vec<u8> {
        encode_completion(
            self.session_id,
            self.dealings_commitment.as_bytes(),
            self.output_commitment.as_bytes(),
        )
    }

    fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        let (session_id, dealings, output) = decode_completion(bytes)?;
        Ok(Self {
            session_id,
            dealings_commitment: DkgDealingsCommitment::decode(&dealings)?,
            output_commitment: DkgOutputCommitment::from_bytes(output),
        })
    }
}

/// Confirms the accepted key and zero boards after recipients persist their reshared bundles.
///
/// Outgoing validators can confirm both boards without receiving a new share.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ReshareCompletion {
    pub(super) session_id: SessionId,
    pub(super) key_board_root: [u8; 32],
    pub(super) zero_board_root: [u8; 32],
}

impl WireCodec for ReshareCompletion {
    fn encode(&self) -> Vec<u8> {
        encode_completion(self.session_id, &self.key_board_root, &self.zero_board_root)
    }

    fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        let (session_id, key_board_root, zero_board_root) = decode_completion(bytes)?;
        Ok(Self {
            session_id,
            key_board_root,
            zero_board_root,
        })
    }
}

/// Both ceremonies send the session ID followed by two commitments in the agreed ceremony order.
fn encode_completion(session_id: SessionId, first: &[u8; 32], second: &[u8; 32]) -> Vec<u8> {
    let mut bytes = session_id.encode();
    bytes.extend_from_slice(first);
    bytes.extend_from_slice(second);
    bytes
}

fn decode_completion(bytes: &[u8]) -> anyhow::Result<(SessionId, [u8; 32], [u8; 32])> {
    let ([session, first, second], []) = bytes.as_chunks::<32>() else {
        bail!("completion message must contain 96 bytes");
    };
    Ok((SessionId::decode(session)?, *first, *second))
}

impl DkgParticipants {
    /// Announces local bundle persistence and waits for matching completion messages from every peer.
    ///
    /// Call this only after persistence succeeds. A missing or different peer completion must
    /// prevent the command from reporting ceremony success.
    pub async fn confirm_completion(&mut self, completion: DkgCompletion) -> anyhow::Result<()> {
        self.session.confirm_completion(&completion).await
    }
}

impl Session {
    pub(super) async fn confirm_completion<T: WireCodec + Eq + Debug>(
        &mut self,
        completion: &T,
    ) -> anyhow::Result<()> {
        try_join_all(self.authenticated_peers.iter_mut().map(|peer| async move {
            let peer_completion = peer.exchange_completion(completion).await?;
            ensure!(
                &peer_completion == completion,
                "validator {:?} reported a different ceremony completion: local {completion:?}, peer {peer_completion:?}",
                peer.validator_public_key(),
            );
            Ok::<_, anyhow::Error>(())
        }))
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_messages_preserve_the_ceremony_field_order() -> anyhow::Result<()> {
        let session_id = SessionId::decode(&[1; 32])?;
        let dkg = DkgCompletion {
            session_id,
            dealings_commitment: DkgDealingsCommitment::decode(&[2; 32])?,
            output_commitment: DkgOutputCommitment::from_bytes([3; 32]),
        };
        let expected = [[1; 32], [2; 32], [3; 32]].concat();
        assert_eq!(dkg.encode(), expected);
        assert_eq!(DkgCompletion::decode(&expected)?, dkg);

        let reshare = ReshareCompletion {
            session_id,
            key_board_root: [4; 32],
            zero_board_root: [5; 32],
        };
        let expected = [[1; 32], [4; 32], [5; 32]].concat();
        assert_eq!(reshare.encode(), expected);
        assert_eq!(ReshareCompletion::decode(&expected)?, reshare);
        Ok(())
    }

    #[rstest::rstest]
    #[case::short(95)]
    #[case::trailing_byte(97)]
    fn completion_requires_exactly_three_fields(#[case] len: usize) {
        let bytes = vec![0; len];
        assert!(DkgCompletion::decode(&bytes).is_err());
        assert!(ReshareCompletion::decode(&bytes).is_err());
    }
}
