use std::error::Error;
use std::fmt;

pub mod merkle_tree;
pub mod account;
pub mod transaction;
pub mod storage;
pub mod transition;
pub mod types;

pub use types::{State, StateUpdate, StateProof};
pub use account::{Account, AccountId};
pub use transaction::{Transaction, TransactionType};
pub use storage::{StateStorage, MemoryStorage};
pub use transition::StateTransition;

#[derive(Debug)]
pub enum StateError {
    StorageError(String),
    MerkleError(String),
    TransitionError(String),
    ValidationError(String),
    AccountError(String),
    SerializationError(String),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::StorageError(msg) => write!(f, "Storage error: {}", msg),
            StateError::MerkleError(msg) => write!(f, "Merkle tree error: {}", msg),
            StateError::TransitionError(msg) => write!(f, "Transition error: {}", msg),
            StateError::ValidationError(msg) => write!(f, "Validation error: {}", msg),
            StateError::AccountError(msg) => write!(f, "Account error: {}", msg),
            StateError::SerializationError(msg) => write!(f, "Serialization error: {}", msg),
        }
    }
}

impl Error for StateError {}
