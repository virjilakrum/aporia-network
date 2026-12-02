use super::StateError;
use crate::crypto::hash::{CryptoHash, HashConfig, HashFunction};
use ark_ec::pairing::Pairing;
use ark_ff::{BigInteger, PrimeField, Zero};
use sha3::Digest;
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct Node<E: Pairing> {
    hash: E::ScalarField,
    value: Option<Vec<u8>>,
    left: Option<Box<Node<E>>>,
    right: Option<Box<Node<E>>>,
}

impl<E: Pairing> Node<E> {
    fn empty() -> Self {
        Node {
            hash: E::ScalarField::zero(),
            value: None,
            left: None,
            right: None,
        }
    }
}

pub struct MerkleTree<E: Pairing> {
    root: Node<E>,
    depth: usize,
    hasher: CryptoHash,
    cache: HashMap<Vec<u8>, Node<E>>,
}

impl<E: Pairing> MerkleTree<E> {
    pub fn new(depth: usize) -> Self {
        let config = HashConfig::new(256);
        Self {
            root: Node::empty(),
            depth,
            hasher: CryptoHash::new(config),
            cache: HashMap::new(),
        }
    }

    pub fn root(&self) -> E::ScalarField {
        self.root.hash
    }

    pub fn update(&mut self, key: &[u8], value: &[u8]) -> Result<E::ScalarField, StateError> {
        let path = self.get_path(key);
        let mut root = std::mem::replace(&mut self.root, Node::empty());
        let result = self.update_leaf(&mut root, &path, 0, value);
        self.root = root;
        result
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let path = self.get_path(key);
        self.get_leaf(&self.root, &path, 0)
    }

    pub fn get_proof(&self, key: &[u8]) -> Result<MerkleProof<E>, StateError> {
        let path = self.get_path(key);
        let mut proof = Vec::new();
        self.build_proof(&self.root, &path, 0, &mut proof)?;
        Ok(MerkleProof { proof })
    }

    pub fn verify_proof(
        &self,
        key: &[u8],
        value: &[u8],
        proof: &MerkleProof<E>,
    ) -> Result<bool, StateError> {
        let path = self.get_path(key);
        let mut current_hash = self.hash_leaf(value)?;

        for (i, sibling) in proof.proof.iter().enumerate().rev() {
            let (left, right) = if path[i] {
                (sibling, &current_hash)
            } else {
                (&current_hash, sibling)
            };
            current_hash = self.hash_nodes(left, right)?;
        }

        Ok(current_hash == self.root.hash)
    }

    fn update_leaf(
        &self,
        node: &mut Node<E>,
        path: &[bool],
        depth: usize,
        value: &[u8],
    ) -> Result<E::ScalarField, StateError> {
        if depth == self.depth {
            node.value = Some(value.to_vec());
            node.hash = self.hash_leaf(value)?;
            return Ok(node.hash);
        }

        let child = if path[depth] {
            &mut node.right
        } else {
            &mut node.left
        };

        let child_hash = self.update_leaf(
            child.get_or_insert_with(|| Box::new(Node::empty())),
            path,
            depth + 1,
            value,
        )?;

        node.hash = if path[depth] {
            self.hash_nodes(&node.left.as_ref().map(|n| n.hash).unwrap_or_else(E::ScalarField::zero), &child_hash)?
        } else {
            self.hash_nodes(&child_hash, &node.right.as_ref().map(|n| n.hash).unwrap_or_else(E::ScalarField::zero))?
        };

        Ok(node.hash)
    }

    fn get_leaf(
        &self,
        node: &Node<E>,
        path: &[bool],
        depth: usize,
    ) -> Result<Option<Vec<u8>>, StateError> {
        if depth == self.depth {
            return Ok(node.value.clone());
        }

        let child = if path[depth] {
            node.right.as_ref()
        } else {
            node.left.as_ref()
        };

        match child {
            Some(child) => self.get_leaf(child, path, depth + 1),
            None => Ok(None),
        }
    }

    fn build_proof(
        &self,
        node: &Node<E>,
        path: &[bool],
        depth: usize,
        proof: &mut Vec<E::ScalarField>,
    ) -> Result<(), StateError> {
        if depth == self.depth {
            return Ok(());
        }

        proof.push(if path[depth] {
            node.left.as_ref().map(|n| n.hash).unwrap_or_else(E::ScalarField::zero)
        } else {
            node.right.as_ref().map(|n| n.hash).unwrap_or_else(E::ScalarField::zero)
        });

        let child = if path[depth] {
            node.right.as_ref()
        } else {
            node.left.as_ref()
        };

        match child {
            Some(child) => self.build_proof(child, path, depth + 1, proof),
            None => Ok(()),
        }
    }

    fn get_path(&self, key: &[u8]) -> Vec<bool> {
        let mut hasher = sha3::Sha3_256::new();
        hasher.update(key);
        let hash = hasher.finalize();

        hash.iter()
            .take(self.depth)
            .flat_map(|&byte| (0..8).map(move |i| (byte >> i) & 1 == 1))
            .collect()
    }

    fn hash_leaf(&self, value: &[u8]) -> Result<E::ScalarField, StateError> {
        self.hasher
            .hash_to_field(value)
            .map_err(|e| StateError::MerkleError(e.to_string()))
    }

    fn hash_nodes(
        &self,
        left: &E::ScalarField,
        right: &E::ScalarField,
    ) -> Result<E::ScalarField, StateError> {
        let mut data = Vec::new();
        data.extend_from_slice(&left.into_bigint().to_bytes_le());
        data.extend_from_slice(&right.into_bigint().to_bytes_le());

        self.hasher
            .hash_to_field(&data)
            .map_err(|e| StateError::MerkleError(e.to_string()))
    }
}

#[derive(Clone, Debug)]
pub struct MerkleProof<E: Pairing> {
    proof: Vec<E::ScalarField>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Bls12_381;

    #[test]
    fn test_merkle_tree() {
        let mut tree = MerkleTree::<Bls12_381>::new(8);

        let key = b"test_key";
        let value = b"test_value";

        let root = tree.update(key, value).unwrap();
        assert!(!root.is_zero());

        let retrieved = tree.get(key).unwrap().unwrap();
        assert_eq!(retrieved, value);
    }

    #[test]
    fn test_merkle_proof() {
        let mut tree = MerkleTree::<Bls12_381>::new(8);

        let key = b"test_key";
        let value = b"test_value";

        tree.update(key, value).unwrap();
        let proof = tree.get_proof(key).unwrap();

        assert!(tree.verify_proof(key, value, &proof).unwrap());
    }
}
