use std::{convert::TryFrom, iter::zip};

use base64::{prelude::BASE64_URL_SAFE, Engine};
use psi_core::{
    dh::{
        p256::{AffinePoint, EncodedPoint, FieldBytes, NonZeroScalar},
        DiffieHellmanPrivateSetIntersection,
    },
    traits::PrivateSetIntersection,
};
use wasm_bindgen::prelude::*;

use crate::error::PsionicError;

#[wasm_bindgen]
pub fn generate_secret() -> Result<String, PsionicError> {
    let secret = DiffieHellmanPrivateSetIntersection::generate_secret()?;
    let secret_bytes = secret.to_bytes();
    Ok(BASE64_URL_SAFE.encode(&secret_bytes))
}

#[wasm_bindgen]
pub fn hash_and_encrypt(secret: String, set: Vec<String>) -> Result<Vec<String>, PsionicError> {
    let secret = decode_secret(secret)?;
    let input_set = set
        .into_iter()
        .map(|item| item.as_bytes().to_owned())
        .collect();

    let points = DiffieHellmanPrivateSetIntersection::convert_input(&input_set, &secret)?;

    let encoded_points: Vec<String> = points
        .into_iter()
        .map(|point| {
            let encoded_point = EncodedPoint::from(point).compress();
            let encoded_point_bytes = encoded_point.as_bytes();
            BASE64_URL_SAFE.encode(encoded_point_bytes)
        })
        .collect();

    Ok(encoded_points)
}

#[wasm_bindgen]
pub fn reencrypt(secret: String, encoded_points: Vec<String>) -> Result<Vec<String>, PsionicError> {
    let secret = decode_secret(secret)?;

    let mut points = Vec::new();
    for encoded_point in encoded_points {
        let encoded_point_bytes = BASE64_URL_SAFE.decode(encoded_point)?;
        let encoded_point = EncodedPoint::from_bytes(&encoded_point_bytes).unwrap();
        points.push(AffinePoint::try_from(encoded_point)?);
    }

    let x = DiffieHellmanPrivateSetIntersection::compute_shared_private_set(&secret, &points)?;

    Ok(x.into_iter()
        .map(|v| BASE64_URL_SAFE.encode(v.raw_secret_bytes()))
        .collect())
}

#[wasm_bindgen]
pub fn find_intersection(
    own_encoded_points: Vec<String>,
    other_encoded_points: Vec<String>,
    own_input_set: Vec<String>,
) -> Result<Vec<String>, PsionicError> {
    if own_encoded_points.len() != own_input_set.len() {
        return Err(PsionicError::SetSizeMismatch);
    }

    Ok(zip(own_encoded_points, own_input_set)
        .filter(|(own_encoded_point, _)| other_encoded_points.contains(own_encoded_point))
        .map(|(_, value)| value)
        .collect())
}

fn decode_secret(secret: String) -> Result<NonZeroScalar, PsionicError> {
    let secret_bytes = BASE64_URL_SAFE.decode(secret)?;
    NonZeroScalar::from_repr(FieldBytes::clone_from_slice(&secret_bytes))
        .into_option()
        .ok_or(PsionicError::InvalidSecret)
}

mod error {
    use psi_core::dh::{p256, DhPsiError};
    use wasm_bindgen::JsValue;

    #[derive(Debug)]
    pub enum PsionicError {
        PsiError(DhPsiError),
        Base64DecodeError(base64::DecodeError),
        InvalidSecret,
        SetSizeMismatch,
        P256Error(p256::elliptic_curve::Error),
    }

    impl From<DhPsiError> for PsionicError {
        fn from(value: DhPsiError) -> Self {
            PsionicError::PsiError(value)
        }
    }

    impl From<base64::DecodeError> for PsionicError {
        fn from(value: base64::DecodeError) -> Self {
            PsionicError::Base64DecodeError(value)
        }
    }

    impl From<p256::elliptic_curve::Error> for PsionicError {
        fn from(value: p256::elliptic_curve::Error) -> Self {
            PsionicError::P256Error(value)
        }
    }

    impl From<PsionicError> for JsValue {
        fn from(value: PsionicError) -> Self {
            JsValue::from_str(&format!("{:?}", value))
        }
    }
}
