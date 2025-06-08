//! Private Set Intersection based on Diffie-Hellman key exchange.
//!
//! ```rust
//! use psi_core::traits::PrivateSetIntersection;
//! use psi_core::dh::DiffieHellmanPrivateSetIntersection;
//!
//! let secret = DiffieHellmanPrivateSetIntersection::generate_secret().unwrap();
//! let private_set = vec![b"Hello".to_vec(), b"World".to_vec()];
//! let hidden = DiffieHellmanPrivateSetIntersection::convert_input(&private_set, &secret).unwrap();
//! ```

pub use p256;

use p256::{
    AffinePoint, NonZeroScalar, ProjectivePoint, U256,
    ecdh::{SharedSecret, diffie_hellman},
    elliptic_curve::rand_core::OsRng,
};
use psi_traits::PrivateSetIntersection;
use sha3::{Digest, Sha3_256};

pub struct DiffieHellmanPrivateSetIntersection;

impl PrivateSetIntersection for DiffieHellmanPrivateSetIntersection {
    type InputValues = Vec<Vec<u8>>;
    type Secret = NonZeroScalar;
    type HiddenInputValues = Vec<AffinePoint>;
    type SharedPrivateSet = Vec<SharedSecret>;
    type Error = DhPsiError;

    fn generate_secret() -> Result<Self::Secret, Self::Error> {
        Ok(NonZeroScalar::random(&mut OsRng))
    }

    /// Input: X = (x1, x2, x3, ...).
    /// Procedure:
    /// 1. Hash each input value and convert to group elements: A = (H(x1), H(x2), H(x3), ...).
    /// 2. Choose a secret scalar r.
    /// 3. Compute B = (r * A1, r * A2, r * A3, ...).
    fn convert_input(
        input: &Self::InputValues,
        secret: &Self::Secret,
    ) -> Result<Self::HiddenInputValues, Self::Error> {
        let generator = ProjectivePoint::GENERATOR;
        let private_base_value = generator * **secret;

        let private_set: Vec<AffinePoint> = input
            .iter()
            .map(|val| {
                let mut hasher = Sha3_256::new();
                hasher.update(val);
                let hash_bytes = hasher.finalize();
                let value = U256::from_le_slice(&hash_bytes);
                let x = NonZeroScalar::from_uint(value).unwrap();
                (private_base_value * *x).to_affine()
            })
            .collect();

        Ok(private_set)
    }

    fn compute_shared_private_set(
        secret: &Self::Secret,
        other_set: &Self::HiddenInputValues,
    ) -> Result<Self::SharedPrivateSet, Self::Error> {
        Ok(other_set
            .iter()
            .map(|val| diffie_hellman(secret, val))
            .collect())
    }

    fn intersection(
        local_set: &Self::SharedPrivateSet,
        other_set: &Self::SharedPrivateSet,
    ) -> Result<Vec<usize>, Self::Error> {
        Ok(local_set
            .iter()
            .enumerate()
            .filter(|(_, local_val)| {
                other_set.iter().any(|other_val| {
                    local_val
                        .raw_secret_bytes()
                        .eq(other_val.raw_secret_bytes())
                })
            })
            .map(|(i, _)| i)
            .collect())
    }
}

#[derive(Debug)]
pub enum DhPsiError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_correctness() {
        let alice_input = vec![b"A".to_vec(), b"B".to_vec(), b"C".to_vec()];
        let bob_input = vec![b"B".to_vec(), b"C".to_vec(), b"D".to_vec()];

        // Alice
        let alice_secret = DiffieHellmanPrivateSetIntersection::generate_secret().unwrap();
        let alice_private_set =
            DiffieHellmanPrivateSetIntersection::convert_input(&alice_input, &alice_secret)
                .unwrap();

        // Bob
        let bob_secret = DiffieHellmanPrivateSetIntersection::generate_secret().unwrap();
        let bob_private_set =
            DiffieHellmanPrivateSetIntersection::convert_input(&bob_input, &bob_secret).unwrap();

        // Alice computes her version of Bob's private set.
        let alice_shared_bob_private_set =
            DiffieHellmanPrivateSetIntersection::compute_shared_private_set(
                &alice_secret,
                &bob_private_set,
            )
            .unwrap();

        // Bob computes his version of Alice's private set.
        let bob_shared_alice_private_set =
            DiffieHellmanPrivateSetIntersection::compute_shared_private_set(
                &bob_secret,
                &alice_private_set,
            )
            .unwrap();

        assert_eq!(
            DiffieHellmanPrivateSetIntersection::intersection(
                &bob_shared_alice_private_set,
                &alice_shared_bob_private_set,
            )
            .unwrap(),
            vec![1, 2],
        );
        assert_eq!(
            DiffieHellmanPrivateSetIntersection::intersection(
                &alice_shared_bob_private_set,
                &bob_shared_alice_private_set,
            )
            .unwrap(),
            vec![0, 1],
        );
    }
}
