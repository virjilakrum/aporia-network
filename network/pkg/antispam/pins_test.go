package antispam

import "testing"

func TestPinMempoolMustConsultAdmissionController(t *testing.T) {
	t.Skip("requirement pin: the live submission path (network/cmd/main.go wires the API transaction submission to mempool.TransactionPool.AddTransaction) admits any transaction after only pool size, transaction size and duplicate checks, with no authentication and no controller call. Admission must authenticate a transparent lane transaction against state before it touches any budget: the signature binds it to an account whose balance covers what it locks or moves plus m_min, or it carries a valid personhood registration or slashing claim proof, and keys with neither are rejected by a state lookup. Balances, registration and stake are read from state rather than from a sender claim, antispam.Controller.Admit is called with those authenticated fields, a non-Admit decision is rejected, and registrations and claims draw from reserved shares. In v2 this path moves into CometBFT CheckTx. See docs/THEORY.md sections 6.1, 6.4 and 7.")
}

func TestPinShieldedLaneMustSkipPerAccountBucket(t *testing.T) {
	t.Skip("requirement pin: the controller must offer a shielded lane admission that applies the breaker and the lane and tier shares of the budget but never a per account bucket, because a bucket key would be a stable identifier that links shielded transactions. The budget is split per lane and per tier with reserved shares for the base tier and for slashing claims and staking, and while the breaker is tripped each tier is held to its reserved share instead of being shed by rank. The per member limit is enforced by RLN. See docs/THEORY.md section 7.")
}

func TestPinRLNRegistryMustDetectDoubleSignal(t *testing.T) {
	t.Skip("requirement pin: admission must peek (e, nf_rln) without recording; reject blacklisted or bad nullifiers; drop a rebroadcast (same x); on a different x verify once, emit slashing evidence, mark nf_rln bad and blacklist the recovered a0 = (x1*y2 - x2*y1) / (x1 - x2) mod p for epochs e-1, e and e+1; reject non canonical field elements and x = 0; check spend nullifiers and the tier share before verifying; and record the pending entry atomically with the token, keyed by (e, nf_rln) so re-randomized copies cost one token. Recheck must verify nothing, consume nothing, not treat the transaction's own entry as a duplicate, and release the entries of evicted transactions. Committed RLN nullifiers are bounded by 2 * C_block * H_e. See docs/THEORY.md sections 6.2 to 6.5.")
}

func TestPinSpendStatementMustBeBoundAndComplete(t *testing.T) {
	t.Skip("requirement pin: the shielded spend statement must constrain the transaction digest D (which covers every field except the proof, y and nf_rln, including recipients and ciphertext hashes), require each input to have v = 0 or a leaf under an accepted anchor root, bind the nullifier key through pk = H_pk(ak, nk), derive nf = H_nf(nk, rho, pos), and enforce nf_1 != nf_2, balance with the direction flag, and a [0, 2^64) range on every value and v_pub. Block execution must check each transaction against the working state including earlier transactions in the same block. Today there are no nullifiers and the 2024 transactions carry sender, recipient and value in cleartext. See docs/THEORY.md sections 6.4, 8.2 and 8.3.")
}
