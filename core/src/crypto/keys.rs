use super::CryptoError;
use ark_ec::pairing::Pairing;
use ark_ec::Group;
use ark_ff::PrimeField;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::UniformRand;
use rand::Rng;
use sha3::{Digest, Sha3_256};
use std::marker::PhantomData;

#[derive(Clone)]
pub struct KeyPair<E: Pairing> {
    pub secret_key: E::ScalarField,
    pub public_key: E::G1,
}

pub struct KeyManager<E: Pairing> {
    _engine: PhantomData<E>,
}

impl<E: Pairing> KeyManager<E> {
    pub fn new() -> Self {
        Self {
            _engine: PhantomData,
        }
    }

    pub fn generate_keypair<R: Rng>(&self, rng: &mut R) -> KeyPair<E> {
        let secret_key = E::ScalarField::rand(rng);
        let public_key = E::G1::generator().mul_bigint(secret_key.into_bigint());

        KeyPair {
            secret_key,
            public_key,
        }
    }

    pub fn derive_public_key(&self, secret_key: &E::ScalarField) -> E::G1 {
        E::G1::generator().mul_bigint(secret_key.into_bigint())
    }

    pub fn import_keypair(
        &self,
        secret_bytes: &[u8],
        public_bytes: &[u8],
    ) -> Result<KeyPair<E>, CryptoError> {
        let secret_key = E::ScalarField::deserialize_compressed(secret_bytes)
            .map_err(|e| CryptoError::KeyError(format!("Invalid secret key bytes: {}", e)))?;

        let public_key = E::G1::deserialize_compressed(public_bytes)
            .map_err(|e| CryptoError::KeyError(format!("Invalid public key bytes: {}", e)))?;

        Ok(KeyPair {
            secret_key,
            public_key,
        })
    }

    pub fn export_keypair(&self, keypair: &KeyPair<E>) -> (Vec<u8>, Vec<u8>) {
        let mut secret_bytes = Vec::new();
        keypair
            .secret_key
            .serialize_compressed(&mut secret_bytes)
            .expect("scalar serialization is infallible");

        let mut public_bytes = Vec::new();
        keypair
            .public_key
            .serialize_compressed(&mut public_bytes)
            .expect("group serialization is infallible");

        (secret_bytes, public_bytes)
    }

    pub fn verify_keypair(&self, keypair: &KeyPair<E>) -> bool {
        let derived_public = self.derive_public_key(&keypair.secret_key);
        derived_public == keypair.public_key
    }
}

impl<E: Pairing> Default for KeyManager<E> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct HDKeyDeriver<E: Pairing> {
    key_manager: KeyManager<E>,
}

impl<E: Pairing> HDKeyDeriver<E> {
    pub fn new() -> Self {
        Self {
            key_manager: KeyManager::new(),
        }
    }

    pub fn derive_child_key(
        &self,
        parent: &KeyPair<E>,
        index: u32,
    ) -> Result<KeyPair<E>, CryptoError> {
        let mut data = Vec::new();
        parent
            .public_key
            .serialize_compressed(&mut data)
            .map_err(|e| CryptoError::KeyError(format!("Serialization error: {}", e)))?;
        data.extend_from_slice(&index.to_le_bytes());

        let mut hasher = Sha3_256::new();
        hasher.update(&data);
        let hash = hasher.finalize();

        let child_scalar = E::ScalarField::from_le_bytes_mod_order(&hash);

        let child_secret = parent.secret_key + child_scalar;
        let child_public = self.key_manager.derive_public_key(&child_secret);

        Ok(KeyPair {
            secret_key: child_secret,
            public_key: child_public,
        })
    }
}

impl<E: Pairing> Default for HDKeyDeriver<E> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Bls12_381;
    use rand::thread_rng;

    #[test]
    fn test_keypair_generation() {
        let key_manager = KeyManager::<Bls12_381>::new();
        let mut rng = thread_rng();

        let keypair = key_manager.generate_keypair(&mut rng);
        assert!(key_manager.verify_keypair(&keypair));
    }

    #[test]
    fn test_key_export_import() {
        let key_manager = KeyManager::<Bls12_381>::new();
        let mut rng = thread_rng();

        let original_keypair = key_manager.generate_keypair(&mut rng);
        let (secret_bytes, public_bytes) = key_manager.export_keypair(&original_keypair);

        let imported_keypair = key_manager.import_keypair(&secret_bytes, &public_bytes).unwrap();
        assert_eq!(original_keypair.secret_key, imported_keypair.secret_key);
        assert_eq!(original_keypair.public_key, imported_keypair.public_key);
    }

    #[test]
    fn test_hd_key_derivation() {
        let hd_deriver = HDKeyDeriver::<Bls12_381>::new();
        let key_manager = KeyManager::<Bls12_381>::new();
        let mut rng = thread_rng();

        let parent = key_manager.generate_keypair(&mut rng);
        let child = hd_deriver.derive_child_key(&parent, 0).unwrap();

        assert!(key_manager.verify_keypair(&child));
        assert_ne!(parent.secret_key, child.secret_key);
    }
}
