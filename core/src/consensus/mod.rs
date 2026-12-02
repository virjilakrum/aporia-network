mod errors;
mod types;

pub use errors::ConsensusError;
pub use types::{ConsensusConfig, ConsensusState, ValidatorSet};

use crate::CoreConfig;
use ark_ec::pairing::Pairing;

pub struct Consensus<E: Pairing> {
    config: ConsensusConfig,
    state: ConsensusState<E>,
    validators: ValidatorSet<E>,
}

impl<E: Pairing> Consensus<E> {
    pub fn new() -> Self {
        Self {
            config: ConsensusConfig::default(),
            state: ConsensusState::new(),
            validators: ValidatorSet::new(),
        }
    }

    pub fn initialize(&mut self, config: &CoreConfig) -> Result<(), ConsensusError> {
        self.config.max_validators = config.max_validators;
        self.config.block_time = config.block_time;
        Ok(())
    }

    pub fn config(&self) -> &ConsensusConfig {
        &self.config
    }

    pub fn state(&self) -> &ConsensusState<E> {
        &self.state
    }

    pub fn validators(&self) -> &ValidatorSet<E> {
        &self.validators
    }
}

impl<E: Pairing> Default for Consensus<E> {
    fn default() -> Self {
        Self::new()
    }
}
