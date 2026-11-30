pub mod consensus;
pub mod crypto;
pub mod state;

use ark_ec::pairing::Pairing;

#[derive(Debug, Clone)]
pub struct CoreConfig {
    pub network_id: u64,
    pub consensus_threshold: f64,
    pub block_time: u64,
    pub max_validators: usize,
}

pub struct Protocol<E: Pairing> {
    config: CoreConfig,
    state: state::State<E>,
    consensus: consensus::Consensus<E>,
}

impl<E: Pairing> Protocol<E> {
    pub fn new(config: CoreConfig) -> Self {
        Self {
            state: state::State::new(),
            consensus: consensus::Consensus::new(),
            config,
        }
    }

    pub fn initialize(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        self.state.initialize()?;
        self.consensus.initialize(&self.config)?;
        Ok(())
    }

    pub fn config(&self) -> &CoreConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Bls12_381;

    #[test]
    fn test_protocol_initialization() {
        let config = CoreConfig {
            network_id: 1,
            consensus_threshold: 0.67,
            block_time: 6000,
            max_validators: 100,
        };

        let mut protocol = Protocol::<Bls12_381>::new(config);
        assert!(protocol.initialize().is_ok());
    }
}
