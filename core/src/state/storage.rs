use super::{State, Account, AccountId, StateError};
use ark_ec::pairing::Pairing;
use ark_ff::Zero;
use std::collections::HashMap;

pub trait StateStorage<E: Pairing>: Send + Sync {
    fn load_state(&self) -> Result<State<E>, StateError>;

    fn save_state(&mut self, state: &State<E>) -> Result<(), StateError>;

    fn get_account(&self, id: &AccountId) -> Result<Option<Account<E>>, StateError>;

    fn save_account(&mut self, account: &Account<E>) -> Result<(), StateError>;

    fn delete_account(&mut self, id: &AccountId) -> Result<(), StateError>;

    fn get_storage_root(&self) -> Result<E::ScalarField, StateError>;

    fn clear(&mut self) -> Result<(), StateError>;
}

pub struct MemoryStorage<E: Pairing> {
    accounts: HashMap<AccountId, Account<E>>,
    root: E::ScalarField,
}

impl<E: Pairing> MemoryStorage<E> {
    pub fn new() -> Self {
        Self {
            accounts: HashMap::new(),
            root: E::ScalarField::zero(),
        }
    }
}

impl<E: Pairing> Default for MemoryStorage<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E: Pairing> StateStorage<E> for MemoryStorage<E> {
    fn load_state(&self) -> Result<State<E>, StateError> {
        Ok(State {
            accounts: self.accounts.clone(),
            root: self.root,
            version: 0,
            block_height: 0,
            timestamp: 0,
        })
    }

    fn save_state(&mut self, state: &State<E>) -> Result<(), StateError> {
        self.accounts = state.accounts.clone();
        self.root = state.root;
        Ok(())
    }

    fn get_account(&self, id: &AccountId) -> Result<Option<Account<E>>, StateError> {
        Ok(self.accounts.get(id).cloned())
    }

    fn save_account(&mut self, account: &Account<E>) -> Result<(), StateError> {
        self.accounts.insert(account.id.clone(), account.clone());
        Ok(())
    }

    fn delete_account(&mut self, id: &AccountId) -> Result<(), StateError> {
        self.accounts.remove(id);
        Ok(())
    }

    fn get_storage_root(&self) -> Result<E::ScalarField, StateError> {
        Ok(self.root)
    }

    fn clear(&mut self) -> Result<(), StateError> {
        self.accounts.clear();
        self.root = E::ScalarField::zero();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::{Bls12_381, G1Projective};
    use ark_ec::Group;

    #[test]
    fn test_memory_storage() {
        let mut storage = MemoryStorage::<Bls12_381>::new();

        let id = AccountId(vec![1, 2, 3]);
        let account = Account::new(id.clone(), G1Projective::generator());

        storage.save_account(&account).unwrap();
        let loaded = storage.get_account(&id).unwrap().unwrap();

        assert_eq!(account.id, loaded.id);
        assert_eq!(account.balance, loaded.balance);
    }
}
