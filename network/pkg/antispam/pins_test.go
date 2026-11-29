package antispam

import "testing"

func TestPinMempoolMustConsultAdmissionController(t *testing.T) {
	t.Skip("requirement pin: mempool.TransactionPool.AddTransaction must authenticate the transaction (verify the signature binds it to a registered identity that paid the minting cost, and read the stake from the registry rather than from a sender claim) and then call antispam.Controller.Admit with those authenticated fields, rejecting on a non-Admit decision, replacing the always-zero calculateComputationCost and always-true verifyComputationProof stubs. The admission controller trusts Known and StakeFraction, so skipping authentication voids the spam cost argument (THEORY.md section 6.4). Blocked until the network module compiles (missing go.sum entries, the types.Transaction Hash field and Hash method collision, the missing zapcore import, and the missing pool Start method). See docs/THEORY.md sections 6.2 and 10 item 7.")
}

func TestPinBlockHashMustBindFullBlock(t *testing.T) {
	t.Skip("requirement pin: the consensus block hash must commit to parent, height, view, state root, and transaction root, and the Block type must carry a transaction root, so that a signature over the block hash authenticates the whole block. Today core block_producer.calculate_block_hash hashes only height and previous hash and the Block has no transactions, so blocks at one height collide. See docs/THEORY.md section 5.6.")
}

func TestPinShieldedSpendMustRejectDuplicateNullifier(t *testing.T) {
	t.Skip("requirement pin: a shielded spend must derive nf = PRF_sk(rho) inside the proof and the ledger must reject a second spend presenting an already-seen nullifier. Today there are no nullifiers and transactions carry sender, recipient, and value in cleartext. See docs/THEORY.md sections 7.2 and 7.3.")
}
