use super::CryptoError;
use ark_ec::pairing::Pairing;
use ark_ec::Group;
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use sha3::{Digest, Sha3_256};
use std::marker::PhantomData;

pub struct SignatureScheme<E: Pairing> {
    security_level: usize,
    _engine: PhantomData<E>,
}

#[derive(Clone, Debug)]
pub struct Signature<E: Pairing> {
    pub r: E::G1,
    pub s: E::ScalarField,
}

impl<E: Pairing> SignatureScheme<E> {
    pub fn new(security_level: usize) -> Result<Self, CryptoError> {
        if security_level < 128 {
            return Err(CryptoError::ParameterError(
                "Security level must be at least 128 bits".to_string(),
            ));
        }

        Ok(Self {
            security_level,
            _engine: PhantomData,
        })
    }

    pub fn security_level(&self) -> usize {
        self.security_level
    }

    pub fn sign(
        &self,
        message: &[u8],
        private_key: &E::ScalarField,
    ) -> Result<Signature<E>, CryptoError> {
        let k = self.generate_nonce(message, private_key)?;

        let g = E::G1::generator();
        let r = g.mul_bigint(k.into_bigint());

        let h = self.hash_message_and_point(message, &r)?;

        let s = k - (h * private_key);

        Ok(Signature { r, s })
    }

    pub fn verify(
        &self,
        message: &[u8],
        signature: &Signature<E>,
        public_key: &E::G1,
    ) -> Result<bool, CryptoError> {
        let h = self.hash_message_and_point(message, &signature.r)?;

        let g = E::G1::generator();
        let left = g.mul_bigint(signature.s.into_bigint());
        let right = signature.r - public_key.mul_bigint(h.into_bigint());

        Ok(left == right)
    }

    pub fn batch_sign(
        &self,
        messages: &[&[u8]],
        private_key: &E::ScalarField,
    ) -> Result<Vec<Signature<E>>, CryptoError> {
        messages
            .iter()
            .map(|msg| self.sign(msg, private_key))
            .collect()
    }

    pub fn batch_verify(
        &self,
        messages: &[&[u8]],
        signatures: &[Signature<E>],
        public_key: &E::G1,
    ) -> Result<bool, CryptoError> {
        if messages.len() != signatures.len() {
            return Err(CryptoError::SignatureError(
                "Number of messages and signatures must match".to_string(),
            ));
        }

        for (msg, sig) in messages.iter().zip(signatures) {
            if !self.verify(msg, sig, public_key)? {
                return Ok(false);
            }
        }

        Ok(true)
    }

    fn generate_nonce(
        &self,
        message: &[u8],
        private_key: &E::ScalarField,
    ) -> Result<E::ScalarField, CryptoError> {
        let mut hasher = Sha3_256::new();

        let pk_bytes = private_key.into_bigint().to_bytes_le();
        hasher.update(&pk_bytes);
        hasher.update(message);

        let hash = hasher.finalize();

        Ok(E::ScalarField::from_le_bytes_mod_order(&hash))
    }

    fn hash_message_and_point(
        &self,
        message: &[u8],
        point: &E::G1,
    ) -> Result<E::ScalarField, CryptoError> {
        let mut hasher = Sha3_256::new();

        let mut point_bytes = Vec::new();
        point
            .serialize_compressed(&mut point_bytes)
            .map_err(|e| CryptoError::SignatureError(format!("Serialization error: {}", e)))?;
        hasher.update(&point_bytes);
        hasher.update(message);

        let hash = hasher.finalize();

        Ok(E::ScalarField::from_le_bytes_mod_order(&hash))
    }
}

impl<E: Pairing> Signature<E> {
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut bytes = Vec::new();

        self.r
            .serialize_compressed(&mut bytes)
            .map_err(|e| CryptoError::SignatureError(format!("Failed to serialize R: {}", e)))?;

        self.s
            .serialize_compressed(&mut bytes)
            .map_err(|e| CryptoError::SignatureError(format!("Failed to serialize s: {}", e)))?;

        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut cursor: &[u8] = bytes;

        let r = E::G1::deserialize_compressed(&mut cursor)
            .map_err(|e| CryptoError::SignatureError(format!("Failed to deserialize R: {}", e)))?;

        let s = E::ScalarField::deserialize_compressed(&mut cursor)
            .map_err(|e| CryptoError::SignatureError(format!("Failed to deserialize s: {}", e)))?;

        Ok(Self { r, s })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::{Bls12_381, Fr};
    use ark_std::UniformRand;
    use rand::thread_rng;

    #[test]
    fn test_signature_scheme() {
        let scheme = SignatureScheme::<Bls12_381>::new(128).unwrap();
        let message = b"test message";

        let private_key = Fr::rand(&mut thread_rng());
        let g = <Bls12_381 as Pairing>::G1::generator();
        let public_key = g.mul_bigint(private_key.into_bigint());

        let signature = scheme.sign(message, &private_key).unwrap();
        let valid = scheme.verify(message, &signature, &public_key).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_batch_signature() {
        let scheme = SignatureScheme::<Bls12_381>::new(128).unwrap();
        let messages: Vec<&[u8]> = vec![b"message1", b"message2", b"message3"];

        let private_key = Fr::rand(&mut thread_rng());
        let g = <Bls12_381 as Pairing>::G1::generator();
        let public_key = g.mul_bigint(private_key.into_bigint());

        let signatures = scheme.batch_sign(&messages, &private_key).unwrap();
        let valid = scheme.batch_verify(&messages, &signatures, &public_key).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_signature_serialization() {
        let scheme = SignatureScheme::<Bls12_381>::new(128).unwrap();
        let message = b"test message";
        let private_key = Fr::rand(&mut thread_rng());

        let signature = scheme.sign(message, &private_key).unwrap();
        let bytes = signature.to_bytes().unwrap();
        let deserialized = Signature::<Bls12_381>::from_bytes(&bytes).unwrap();

        assert_eq!(signature.r, deserialized.r);
        assert_eq!(signature.s, deserialized.s);
    }
}
