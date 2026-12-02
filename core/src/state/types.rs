use super::{Account, AccountId, StateError};
use crate::state::merkle_tree::{MerkleTree, MerkleProof};
use ark_ec::pairing::Pairing;
use ark_ff::Zero;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use std::collections::HashMap;

/// Global state structure
#[derive(Clone)]
pub struct State<E: Pairing> {
    /// Account states
    pub accounts: HashMap<AccountId, Account<E>>,
    
    /// State root
    pub root: E::ScalarField,
    
    /// State version
    pub version: u64,
    
    /// Block height
    pub block_height: u64,
    
    /// Timestamp
    pub timestamp: u64,
}

impl<E: Pairing> State<E> {
    /// Create new state
    pub fn new() -> Self {
        Self {
            accounts: HashMap::new(),
            root: E::ScalarField::zero(),
            version: 0,
            block_height: 0,
            timestamp: 0,
        }
    }

    pub fn initialize(&mut self) -> Result<(), StateError> {
        Ok(())
    }

    pub fn root(&self) -> E::ScalarField {
        self.root
    }

    /// Get account by ID
    pub fn get_account(&self, id: &AccountId) -> Option<Account<E>> {
        self.accounts.get(id).cloned()
    }

    /// Set account
    pub fn set_account(&mut self, account: Account<E>) {
        self.accounts.insert(account.id.clone(), account);
    }

    /// Remove account
    pub fn remove_account(&mut self, id: &AccountId) {
        self.accounts.remove(id);
    }

    /// Calculate state root
    pub fn calculate_root(
        &self,
        modified_accounts: &HashMap<AccountId, Account<E>>,
    ) -> Result<E::ScalarField, StateError> {
        let mut merkle_tree = MerkleTree::<E>::new(256);
        
        // Add all accounts to Merkle tree
        for (id, account) in self.accounts.iter() {
            // Check if account was modified
            let account = modified_accounts
                .get(id)
                .unwrap_or(account);
            
            let account_bytes = account.serialize()?;
            merkle_tree.update(&id.0, &account_bytes)?;
        }
        
        // Add new accounts that weren't in original state
        for (id, account) in modified_accounts {
            if !self.accounts.contains_key(id) {
                let account_bytes = account.serialize()?;
                merkle_tree.update(&id.0, &account_bytes)?;
            }
        }
        
        Ok(merkle_tree.root())
    }

    /// Update state with modified accounts
    pub fn apply_modifications(
        &mut self,
        modified_accounts: HashMap<AccountId, Account<E>>,
    ) -> Result<(), StateError> {
        // Calculate new root
        let new_root = self.calculate_root(&modified_accounts)?;
        
        // Update accounts
        self.accounts.extend(modified_accounts);
        
        // Update state metadata
        self.root = new_root;
        self.version += 1;
        
        Ok(())
    }

    /// Get state proof for account
    pub fn get_account_proof(
        &self,
        id: &AccountId,
    ) -> Result<StateProof<E>, StateError> {
        let mut merkle_tree = MerkleTree::<E>::new(256);

        // Add all accounts to Merkle tree
        for (acc_id, account) in &self.accounts {
            let account_bytes = account.serialize()?;
            merkle_tree.update(&acc_id.0, &account_bytes)?;
        }
        
        // Generate proof
        let proof = merkle_tree.get_proof(&id.0)?;
        
        Ok(StateProof {
            account_id: id.clone(),
            account: self.get_account(id),
            merkle_proof: proof,
            root: self.root,
        })
    }

    /// Verify state proof
    pub fn verify_proof(&self, proof: &StateProof<E>) -> Result<bool, StateError> {
        let merkle_tree = MerkleTree::<E>::new(256);

        if let Some(account) = &proof.account {
            let account_bytes = account.serialize()?;
            merkle_tree.verify_proof(
                &proof.account_id.0,
                &account_bytes,
                &proof.merkle_proof,
            )?;
        }
        
        Ok(proof.root == self.root)
    }

    /// Serialize state
    pub fn serialize(&self) -> Result<Vec<u8>, StateError> {
        let mut bytes = Vec::new();
        
        // Serialize metadata
        self.version.serialize_compressed(&mut bytes)
            .map_err(|e| StateError::SerializationError(e.to_string()))?;
        self.block_height.serialize_compressed(&mut bytes)
            .map_err(|e| StateError::SerializationError(e.to_string()))?;
        self.timestamp.serialize_compressed(&mut bytes)
            .map_err(|e| StateError::SerializationError(e.to_string()))?;
        self.root.serialize_compressed(&mut bytes)
            .map_err(|e| StateError::SerializationError(e.to_string()))?;
        
        // Serialize accounts
        (self.accounts.len() as u64).serialize_compressed(&mut bytes)
            .map_err(|e| StateError::SerializationError(e.to_string()))?;
        
        for (id, account) in &self.accounts {
            id.0.serialize_compressed(&mut bytes)
                .map_err(|e| StateError::SerializationError(e.to_string()))?;
            let account_bytes = account.serialize()?;
            (account_bytes.len() as u64).serialize_compressed(&mut bytes)
                .map_err(|e| StateError::SerializationError(e.to_string()))?;
            bytes.extend_from_slice(&account_bytes);
        }
        
        Ok(bytes)
    }

    /// Deserialize state
    pub fn deserialize(bytes: &[u8]) -> Result<Self, StateError> {
        let mut cursor: &[u8] = bytes;

        let version = u64::deserialize_compressed(&mut cursor)
            .map_err(|e| StateError::SerializationError(e.to_string()))?;
        let block_height = u64::deserialize_compressed(&mut cursor)
            .map_err(|e| StateError::SerializationError(e.to_string()))?;
        let timestamp = u64::deserialize_compressed(&mut cursor)
            .map_err(|e| StateError::SerializationError(e.to_string()))?;
        let root = E::ScalarField::deserialize_compressed(&mut cursor)
            .map_err(|e| StateError::SerializationError(e.to_string()))?;

        let account_count = u64::deserialize_compressed(&mut cursor)
            .map_err(|e| StateError::SerializationError(e.to_string()))?;

        let mut accounts = HashMap::new();
        for _ in 0..account_count {
            let id_bytes = Vec::<u8>::deserialize_compressed(&mut cursor)
                .map_err(|e| StateError::SerializationError(e.to_string()))?;
            let account_len = u64::deserialize_compressed(&mut cursor)
                .map_err(|e| StateError::SerializationError(e.to_string()))? as usize;
            if account_len > cursor.len() {
                return Err(StateError::SerializationError(
                    "Account length out of bounds".to_string(),
                ));
            }
            let (account_slice, rest) = cursor.split_at(account_len);
            let account = Account::deserialize(account_slice)?;
            cursor = rest;

            accounts.insert(AccountId(id_bytes), account);
        }

        Ok(Self {
            accounts,
            root,
            version,
            block_height,
            timestamp,
        })
    }
}

/// State update structure
#[derive(Clone, Debug)]
pub struct StateUpdate<E: Pairing> {
    /// Block height
    pub block_height: u64,
    
    /// Timestamp
    pub timestamp: u64,
    
    /// Modified accounts
    pub modified_accounts: HashMap<AccountId, Account<E>>,
    
    /// Previous state root
    pub previous_root: E::ScalarField,
    
    /// New state root
    pub new_root: E::ScalarField,
}

impl<E: Pairing> StateUpdate<E> {
    /// Create new state update
    pub fn new(
        block_height: u64,
        timestamp: u64,
        modified_accounts: HashMap<AccountId, Account<E>>,
        previous_root: E::ScalarField,
        new_root: E::ScalarField,
    ) -> Self {
        Self {
            block_height,
            timestamp,
            modified_accounts,
            previous_root,
            new_root,
        }
    }

    /// Verify update validity
    pub fn verify(&self, state: &State<E>) -> Result<bool, StateError> {
        // Verify previous root matches
        if self.previous_root != state.root {
            return Ok(false);
        }
        
        // Calculate expected new root
        let calculated_root = state.calculate_root(&self.modified_accounts)?;
        
        Ok(calculated_root == self.new_root)
    }
}

/// State proof structure
#[derive(Clone, Debug)]
pub struct StateProof<E: Pairing> {
    /// Account ID
    pub account_id: AccountId,
    
    /// Account data (if exists)
    pub account: Option<Account<E>>,
    
    /// Merkle proof
    pub merkle_proof: MerkleProof<E>,
    
    /// State root
    pub root: E::ScalarField,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Bls12_381;
    use ark_ec::Group;
    use ark_ff::Zero;

    #[test]
    fn test_state_creation() {
        let state = State::<Bls12_381>::new();
        assert_eq!(state.version, 0);
        assert_eq!(state.block_height, 0);
        assert!(state.accounts.is_empty());
    }

    #[test]
    fn test_account_management() {
        let mut state = State::<Bls12_381>::new();
        let id = AccountId(vec![1, 2, 3]);
        
        let account = Account::new(
            id.clone(),
            ark_bls12_381::G1Projective::generator(),
        );
        
        state.set_account(account.clone());
        assert_eq!(state.get_account(&id).unwrap().id, id);
        
        state.remove_account(&id);
        assert!(state.get_account(&id).is_none());
    }

    #[test]
    fn test_state_root_calculation() {
        let mut state = State::<Bls12_381>::new();
        let mut modified_accounts = HashMap::new();
        
        // Add some accounts
        for i in 0..3 {
            let id = AccountId(vec![i]);
            let account = Account::new(
                id.clone(),
                ark_bls12_381::G1Projective::generator(),
            );
            modified_accounts.insert(id, account);
        }
        
        let root = state.calculate_root(&modified_accounts).unwrap();
        assert!(!root.is_zero());
    }

    #[test]
    fn test_state_proof() {
        let mut state = State::<Bls12_381>::new();
        let id = AccountId(vec![1, 2, 3]);
        
        let account = Account::new(
            id.clone(),
            ark_bls12_381::G1Projective::generator(),
        );
        state.set_account(account);
        
        let proof = state.get_account_proof(&id).unwrap();
        assert!(state.verify_proof(&proof).unwrap());
    }

    #[test]
    fn test_state_serialization() {
        let mut state = State::<Bls12_381>::new();
        let id = AccountId(vec![1, 2, 3]);
        
        let account = Account::new(
            id.clone(),
            ark_bls12_381::G1Projective::generator(),
        );
        state.set_account(account);
        
        let bytes = state.serialize().unwrap();
        let deserialized = State::<Bls12_381>::deserialize(&bytes).unwrap();
        
        assert_eq!(state.version, deserialized.version);
        assert_eq!(state.root, deserialized.root);
        assert_eq!(state.accounts.len(), deserialized.accounts.len());
    }

    #[test]
    fn test_state_update() {
        let mut state = State::<Bls12_381>::new();
        let mut modified_accounts = HashMap::new();
        
        let id = AccountId(vec![1, 2, 3]);
        let account = Account::new(
            id.clone(),
            ark_bls12_381::G1Projective::generator(),
        );
        modified_accounts.insert(id, account);
        
        let previous_root = state.root;
        let new_root = state.calculate_root(&modified_accounts).unwrap();
        
        let update = StateUpdate::new(
            1,
            1000,
            modified_accounts.clone(),
            previous_root,
            new_root,
        );
        
        assert!(update.verify(&state).unwrap());
    }
}