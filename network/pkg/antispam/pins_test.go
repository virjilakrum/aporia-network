package antispam

import "testing"

func TestPinMempoolMustConsultAdmissionController(t *testing.T) {
	t.Skip("requirement pin: the live submission path (network/cmd/main.go wires the API transaction submission to mempool.TransactionPool.AddTransaction) admits any transaction after only pool size, transaction size and duplicate checks, with no authentication and no controller call. Admission must authenticate a transparent lane transaction against state before it touches any budget: the signature binds it to an account whose balance covers what it locks or moves plus m_min, or it carries a valid personhood registration or slashing claim proof, and keys with neither are rejected by a state lookup. Balances, registration and stake are read from state rather than from a sender claim, antispam.Controller.Admit is called with those authenticated fields, a non-Admit decision is rejected, and registrations and claims draw from reserved shares. Shielded transactions must run the pipeline of section 6.4 against rln.Registry and the controller: Peek, the spend nullifier lookup in state, CheckShielded, proof verification, then Commit with TakeShielded as the token, and Recheck or Release after each block and on eviction. In v2 this path moves into CometBFT CheckTx. See docs/THEORY.md sections 6.1, 6.4 and 7.")
}

func TestPinSpendStatementMustBeBoundAndComplete(t *testing.T) {
	t.Skip("requirement pin: the shielded spend statement must constrain the transaction digest D (which covers every field except the proof, y and nf_rln, including recipients and ciphertext hashes), require each input to have v = 0 or a leaf under an accepted anchor root, bind the nullifier key through pk = H_pk(ak, nk), derive nf = H_nf(nk, rho, pos), and enforce nf_1 != nf_2, balance with the direction flag, and a [0, 2^64) range on every value and v_pub. Block execution must check each transaction against the working state including earlier transactions in the same block. Today there are no nullifiers and the 2024 transactions carry sender, recipient and value in cleartext. See docs/THEORY.md sections 6.4, 8.2 and 8.3.")
}
