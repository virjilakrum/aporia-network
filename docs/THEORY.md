# Aporia Zero, protocol theory

Status: theory in revision. This document develops the Aporia Zero protocol from the claims in README.md into a specification with an explicit system model, threat model, consensus arguments, a fee free anti spam and incentive mechanism, a privacy definition with the exact statement the zero knowledge proofs establish, and a list of open problems. Where the current code (commit history through 8da4828) diverges from or falls short of this specification, the gap is named in section 10 with a concrete remediation.

Notation is ASCII on purpose. lambda is the security parameter. H is a collision resistant hash. PRF is a pseudorandom function. A fraction written beta means a fraction of total stake, not of validator count, unless stated. "Identity" means a registered participant identity, distinct from a validator.

## 1. Scope and what this document changes

README.md advertises three properties: zero fee transactions, identity based proof of stake for consensus, and zero knowledge privacy. Taken literally and together these are in tension. A fee of zero removes the price that normally rations block space and pays validators. Identity based weighting, if naive, either does nothing against Sybil attacks or reintroduces a trusted identity authority. Privacy at the transaction layer does not by itself hide the metadata that deanonymizes users in practice.

This document resolves those tensions with four design commitments.

1. Consensus weight is stake, and only stake. Splitting stake across many identities does not change total weight, so consensus is Sybil resistant by construction. Randomness for leader election comes from a verifiable random function, not from a hash of an identity commitment.
2. Identities are used only where scarcity is actually needed, which is admission control. An identity carries a cost to mint and a rate limited admission budget. This is what replaces the fee as the spam limiter.
3. Every resource and economic mechanism has a hard limit, a circuit breaker, and a fallback. Under attack the chain degrades to serving its secured set. It does not halt and it does not fork. Survival takes priority over throughput and over revenue.
4. Privacy is specified as a precise indistinguishability statement, and the leakage that the zero knowledge layer does not cover is stated plainly rather than hidden.

## 2. System model

Participants.
- Users hold accounts or shielded notes and submit transactions.
- Identities are registered participants. An identity is a public key bound to a minting cost (section 6.2). A user may control several identities, at a cost per identity.
- Validators lock stake and run consensus. A validator is identified by a stake bonded key. Validator weight is the bonded stake.

Network. Messages are gossiped. We assume partial synchrony: there is an unknown global stabilization time GST, after which message delay is bounded by a known Delta. Before GST delays are arbitrary. This is the standard setting for Byzantine fault tolerant finality and is strictly weaker than assuming synchrony.

Time. Progress is organized into slots of fixed duration (block time). A fixed number of slots forms an epoch. The validator committee and the per identity admission parameters are fixed for the duration of an epoch and recomputed at epoch boundaries.

Cryptographic assumptions.
- A collision resistant hash H.
- A signature scheme that is existentially unforgeable under chosen message attack. The current curve is BLS12-381, which also supports pairings used by the proof system.
- A verifiable random function VRF: given a secret key and an input, it outputs a pseudorandom value and a proof that the value is correct for the corresponding public key.
- A zero knowledge succinct non interactive argument of knowledge (zkSNARK) with a structured reference string. The reference string must be produced by a multi party ceremony (section 7.4). Groth16 as used today requires a per circuit trusted setup.
- A hiding and binding commitment scheme for note commitments (a Pedersen or Poseidon based commitment, not the affine map used in the current circuit).

## 3. Threat model

Consensus adversary. A Byzantine adversary controls validators holding a fraction beta of total bonded stake. It can equivocate, censor, reorder, and delay messages up to the network model. We require beta < 1/3 for safety and liveness. The adversary is adaptive across epochs but cannot retroactively change which committee was sampled for a past epoch once randomness is revealed.

Sybil adversary. An adversary may create unlimited keypairs at no protocol cost. It may register many identities, but each registration carries the minting cost of section 6.2. It may split stake across many validator keys.

Denial of service adversary. An adversary wants to exhaust validator resources (mempool memory, bandwidth, validation CPU, state growth) by flooding transactions. It controls many identities and many network endpoints. It does not need its transactions to be valid in the end, only to consume work on the way in.

Privacy adversary. A global passive adversary observes the ledger and the network. It wants to link senders to recipients, deanonymize amounts, or link an identity across transactions. A stronger active adversary also controls some peers and can probe timing.

Economic adversary. A rational validator wants to maximize reward and will deviate if deviation pays. Nothing at stake and long range attacks fall here.

Out of scope for this version. Fault tolerance above beta = 1/3, which is impossible for partially synchronous BFT. Full network level anonymity, which needs a separate transport layer (section 7.5). Hardware side channels on validators.

## 4. Identity layer

The purpose of the identity layer is admission control, not consensus weight. Separating these two roles is the central correction to the original design.

4.1 Why the original identity weight is unsound. The current selection code computes an identity weight as H(commitment) / 2^k, a value uniform in [0, 1), and multiplies it into the selection probability. This is a random number uncorrelated with any scarce resource. It does not raise the cost of a Sybil attack, because an attacker can grind commitments to obtain a favorable hash, and it distorts stake proportionality. It is removed from consensus entirely.

4.2 What an identity is. An identity is a public key id_pk accompanied by one of:
- a proof of personhood credential from an accepted issuer, rate limited to one active identity per credential, or
- a refundable identity bond: a stake amount B_id locked for the lifetime of the identity and slashable for provable abuse.

The protocol treats these uniformly as "an identity with minting cost C_id", where C_id is either the scarcity of the personhood credential or the opportunity cost of the locked bond B_id. The anti spam analysis in section 6 depends only on C_id being positive and non trivial, not on which mechanism provides it.

4.3 Sybil resistance statement. Consensus weight is a function of bonded stake only and is invariant under partitioning: for any split of a stake S into identities with stakes S_1 + ... + S_m = S, the total consensus weight is unchanged. Therefore creating identities cannot increase consensus influence. Admission budget (section 6) is a function of identity count and stake, but each identity costs C_id to mint, so admission influence grows only in proportion to cost paid. There is no free Sybil amplification in either subsystem.

## 5. Consensus: stake weighted Byzantine fault tolerant finality

The consensus goal is deterministic finality under beta < 1/3 in partial synchrony, with stake weighted participation and verifiable leader election. We refer to this as ZK-IPS, keeping the project name, but the "identity" in consensus is the stake bonded validator key, and the zero knowledge part is the optional privacy of the validator's identity commitment, not a source of weight.

5.1 Committee and leader selection.
- At each epoch boundary, a fresh randomness seed is produced (section 5.5). Using this seed, each validator evaluates its VRF. A validator is in the epoch committee if its VRF output, scaled by its stake fraction, crosses an inclusion threshold calibrated to yield an expected committee size of N_c. This is verifiable: anyone can check the VRF proof.
- For each slot, a leader is the committee member whose VRF output on (seed, slot) is lowest, weighted by stake. Ties and absent leaders are handled by the view change rule (5.4).

5.2 Block proposal and voting. A block commits to parent hash, height, view number, state root, and transaction root. The leader proposes. The committee runs a two phase vote:
- prepare: a committee member signs prepare for a proposed block if it extends the member's current highest finalized block and the proposal is well formed.
- commit: a member signs commit for a block once it has seen prepare signatures from more than 2/3 of committee stake.
A block is finalized when commit signatures from more than 2/3 of committee stake are collected. Finalization is deterministic and irreversible (5.3).

5.3 Safety. Claim: if Byzantine stake in the committee is below 1/3, no two conflicting blocks at the same height are both finalized.

Argument. Finalization of a block at a height requires commit signatures from a set of validators holding more than 2/3 of committee stake. Suppose two conflicting blocks b and b' at the same height are both finalized, by commit sets Q and Q'. Each of Q and Q' holds more than 2/3 of stake, so their intersection holds more than 1/3 of stake (since weight(Q) + weight(Q') > 4/3 implies weight(Q and Q') > 1/3). Because Byzantine stake is below 1/3, the intersection contains at least one honest validator. An honest validator signs commit for at most one block per height (it checks for a conflicting prepare it already signed and refuses to equivocate). This contradicts the honest validator having committed to both b and b'. Therefore no two conflicting blocks are finalized. This is the standard quorum intersection argument. The bound is tight in this sense: safety holds for Byzantine stake at most 1/3, and a violation needs Byzantine stake strictly above 1/3. With strict two thirds quorums the intersection is strictly above 1/3 of stake, so at exactly 1/3 the intersection still contains an honest validator and safety is preserved.

5.4 Liveness. Claim: after GST, the protocol finalizes a new block within a bounded number of views.

Argument. Views advance on a timeout: if a committee member does not see a finalized block within a view timeout T_view, it votes to change view and rotate the leader. Leaders are drawn by VRF in proportion to stake, so the probability that a given view has an honest leader is at least the honest stake fraction, which exceeds 2/3. After GST, an honest leader's well formed proposal reaches all honest members within Delta, and honest members (more than 2/3 of stake) complete prepare and commit within a bounded number of message delays, finalizing the block. The expected number of views until an honest leader is below 3/2, so finalization occurs in O(1) expected views, each of duration O(Delta). This requires the view timeout T_view to exceed the post GST round trip, on the order of a few times Delta, so that an honest leader is not timed out in the middle of a proposal; under a known Delta a fixed T_view above that bound suffices, and implementations that do not know Delta grow the timeout each view until progress resumes. Before GST liveness is not guaranteed, which is unavoidable under partial synchrony; safety still holds.

5.5 Randomness. The epoch seed must be unpredictable and unbiasable by the adversary. Hashing an identity commitment, as in the current code, is grindable and unsafe. The seed is instead derived from the aggregated VRF outputs of the previous epoch's committee, so no single party controls it and any attempt to withhold a contribution is detectable. A verifiable delay function over the aggregate is an optional hardening to remove last revealer bias.

5.6 Block binding. The current block hash commits only to height and previous hash, so two different blocks at the same height collide and the payload is uncommitted. The specification requires the block hash to commit to parent, height, view, state root, and transaction root, so that a signature over the block hash authenticates the entire block. This is a prerequisite for the safety argument to mean anything.

5.7 Replacing the stated fork bound. README.md states P(fork) <= (f/n)^c without a model. With deterministic finality there is no probabilistic fork of finalized blocks at all under beta < 1/3; a reversion requires more than 1/3 of stake to be provably slashed. The only probabilistic element is committee sampling: if the global Byzantine stake fraction is beta < 1/3, the probability that a sampled committee of expected size N_c has at least 1/3 Byzantine stake decays exponentially in N_c by a Chernoff bound, roughly exp(-N_c * D(1/3 || beta)) where D is the Kullback Leibler divergence. Choose N_c so this is below 2^-40 for the target beta. This bound treats committee inclusion as a sum of independent stake weighted draws. When stake is concentrated in a few large validators the effective number of independent samples is below N_c and the concentration is weaker, so N_c must be chosen with that concentration in mind, or stake must be capped per validator. This is the correct replacement for the README bound.

## 6. The fee free anti spam and incentive mechanism

This is the central contribution. A zero fee chain has removed the price that rations block space and the revenue that pays validators. Both must be replaced.

6.1 Why zero fee is dangerous by default. In a fee market, submitting a transaction costs the sender, so flooding is self limiting: an attacker pays per spam message. At zero fee the marginal cost of a transaction is zero, so a single machine can exhaust mempool memory, bandwidth, and validation CPU for free. The current code makes this worse: the "proof of computation" that was meant to be the limiter is two stub functions that return 0 and true, and they are not even wired into the mempool. There is no working limiter today.

6.2 The replacement: identity rate limited, stake weighted admission with hard caps. Rather than price block space, ration it. Every admitted transaction must come from a registered identity (section 4), and each identity has a token bucket admission budget.

For identity i with bonded or associated stake s_i and total stake S:
- sustained rate r_i = clamp(r_base + r_stake * (s_i / S), r_base, r_max) transactions per second.
- burst depth b_i = clamp(b_base + b_stake * (s_i / S), b_base, b_max) tokens.
A transaction from i is admitted only if i's bucket has a token; admission consumes one token; the bucket refills at r_i up to b_i.

Hard limits.
- r_base > 0 is a floor so that any honest identity, including a zero stake user, can always transact at a minimum rate. The chain is usable without stake.
- r_max is a ceiling so that no single identity, however large its stake, can monopolize admission. This bounds the influence of a whale and of a single compromised high stake identity.
- A global token bucket at rate R_global, set from sustainable throughput (block space per second divided by average transaction size), caps total admission. The sum of local admissions can never exceed global capacity; when the global bucket is empty, admission enters priority mode (6.3).

6.3 Circuit breaker and fallback. Survival over throughput.
- Trip condition: if mempool depth exceeds a high water mark H_hi, or the global bucket fill ratio stays below a threshold for a sustained window, the controller trips.
- Tripped behavior (priority mode): admit only transactions from identities above a stake percentile p_trip, serving the secured set first. Low stake identities are temporarily deprioritized, not censored permanently; their transactions are refused at admission with a retry signal, not silently dropped.
- Reset: the controller resets to normal only when depth falls below a low water mark H_lo, with H_lo < H_hi (hysteresis), to avoid oscillation.
- Fallback when the identity service is unavailable: fail closed. If the identity registry cannot be consulted, every requester is treated as the most conservative bucket (r_base, b_base), the breaker trip thresholds are tightened, and while tripped the secured set exception is withdrawn (a self claimed secured identity cannot be honored when the registry that would confirm it is down). The chain never fails open to unlimited admission.

Authentication precondition. The admission controller trusts the identity, the known flag, and the stake value it is handed. The component that calls it, the mempool admission path, must authenticate the transaction before calling admit: verify that the signature binds it to a registered identity that has paid the minting cost C_id, and set the stake input from the registry record, never from a value the sender asserts. The cost argument in 6.4 depends entirely on this. A caller that admits unauthenticated identities, or that trusts a sender claimed stake, lets an attacker obtain the r_max bucket or secured set priority for free, which voids the mechanism. Authentication is therefore a hard requirement of the integration and is pinned by the mempool integration test.

6.4 Spam cost argument. Assume the authentication precondition above holds. An attacker controlling k registered identities can sustain at most k * r_max admitted transactions per second and a one time burst of k * b_max. To sustain a flood of F transactions per second it needs at least F / r_max identities, each costing C_id to mint, for a total cost (F / r_max) * C_id, which is linear in the attack rate F. Choosing r_max modest and C_id non trivial makes a large sustained flood expensive, with no per transaction fee charged to honest users. Independently of k, the global bucket caps total admitted work at R_global, and the circuit breaker sheds low stake load (the mempool is ultimately bounded by its own maximum size, section 8), so the worst case outcome of any flood is temporary deprioritization of low stake identities, not chain halt, memory exhaustion, or a fork. The limiter and the damage bound are therefore both explicit.

6.5 Why not proof of work per transaction. A client side proof of work (a hashcash style puzzle per transaction) is a fee free limiter that needs no identity. It is retained as an optional second gate for zero stake or unregistered senders, priced so that honest interactive use is painless and sustained flooding is costly. It is a complement to the identity quota, not a replacement, because proof of work alone rations by hardware, which favors the attacker with a GPU farm over the honest phone user. The identity quota rations by a cost the protocol sets.

6.6 Incentive soundness without fees. Validators earn no per transaction fee by construction. They are paid by a fixed, capped emission schedule (block reward), split among the committee in proportion to on time participation (prepare and commit votes included on time). This funds security without a fee market.
- Hard cap: emission per block is fixed and the long run schedule is fixed in advance. There is no discretionary minting. Total supply is predictable.
- Slashing: equivocation (two conflicting signed votes in one view or height) is slashable with the two signatures as evidence. Sustained unavailability reduces reward and, past a threshold, removes the validator from the committee.
- Circuit breaker on emission: if a safety invariant is violated (for example evidence of a finality reversion attempt), emission can be paused by the same slashing governance that handles equivocation, so the protocol does not keep paying a compromised set.
- Nothing at stake: because finality is deterministic and equivocation is slashable, signing conflicting histories is punished, which removes the nothing at stake incentive that afflicts naive longest chain proof of stake.

6.7 Long range attacks and weak subjectivity. An adversary who acquires old validator keys could try to rewrite history from an old point. Deterministic finality plus periodic checkpoints give weak subjectivity: a new or long offline node must obtain a recent trusted finalized checkpoint (from the protocol's checkpoint set or a trusted source) and sync forward from it. Finalized blocks before the latest checkpoint are not reorganizable. This is the standard and accepted mitigation; it is stated as a requirement rather than left implicit.

## 7. Privacy

7.1 What the current code provides. Nothing usable. Transactions carry sender, recipient, and value in cleartext. There are no nullifiers. The zero knowledge circuits are toys (an affine map called a Pedersen commitment, a square root called a stake proof) and are not connected to transactions. The symmetric encryption is a single byte XOR and its authentication tag is computed over different data on encrypt and decrypt, so it cannot even round trip. None of the privacy claims hold today.

7.2 Target model: a shielded pool. Privacy is provided by a shielded note based pool in the style of a simplified Zcash Sapling. Value is held in notes. A note commitment cm is added to an append only Merkle tree when a note is created. Spending a note reveals a nullifier nf, deterministically derived from the note, which is recorded in a nullifier set; a second spend of the same note produces the same nf and is rejected. The link between the spent note and the nullifier is hidden by the proof.

7.3 The exact statement the zero knowledge proof proves. For a shielded transfer, the public inputs are the current Merkle root R, the nullifier nf, the output commitment cm_out, and any public value v_pub. The private witness is the input note (value v_in, owner secret sk, note randomness rho, blinding r_in), the Merkle authentication path from the input commitment to R, and the output note (value v_out, recipient public key pk_r, output randomness rho_out, blinding r_out). The proof establishes, in zero knowledge, that there exist witnesses such that all of the following hold.
1. Membership: cm_in = Commit(v_in, pk(sk), rho, r_in), and cm_in is a leaf whose authentication path leads to the public root R.
2. Nullifier correctness: nf = PRF_sk(rho). The derivation is deterministic in the note, so a double spend yields a repeated nf and is caught by the nullifier set, while the proof hides which leaf nf corresponds to.
3. Output well formedness: cm_out = Commit(v_out, pk_r, rho_out, r_out).
4. Balance and range: v_in = v_out + v_pub holds, and each of v_in, v_out, and v_pub is range checked to [0, 2^64). The range check on v_pub is essential: without it a prover could set v_pub to a value near the field modulus (on the order of 2^255) so that the equation holds modulo the field while v_out exceeds v_in, minting value by wraparound. Because every term is bounded to 2^64 and the field modulus is far larger, the sum cannot wrap, so the equation holds over the integers. A public deposit or withdrawal that moves value across the shielded boundary carries an explicit direction flag rather than a signed v_pub, so inflows and outflows are expressed without a field negative. This rules out value creation and negative balances.
5. Ownership: knowledge of sk such that pk(sk) is the owner recorded in cm_in, which authorizes the spend.
A verifier that accepts the proof learns only R, nf, cm_out, and v_pub. It does not learn v_in, v_out, the sender, the recipient, or which leaf was spent.

Two refinements make the statement precise. First, nullifier non collision across distinct notes requires the note randomness rho to be unique per note; binding rho to the note's position in the commitment tree, as Sapling does, guarantees this so that two different notes cannot derive the same nf. Without it a user could self collide and burn one of their own notes; there is no cross user attack because sk is secret. Second, the statement above is written for one input and one output for clarity. Under the fixed transaction shape of section 7.5 the balance and range constraints are taken over the sums of the fixed input and output sets, each input carries its own membership and nullifier constraints, and unused slots are filled with dummy notes of value zero.

7.4 Trusted setup. Groth16 needs a per circuit structured reference string. The current setup samples the toxic waste (tau, alpha, beta) with a local random generator and discards it, which means whoever runs setup can forge proofs. The specification requires a multi party computation ceremony so that the reference string is secure as long as at least one participant is honest and discards their contribution. A transparent proof system (for example a PLONK or STARK family argument) is an alternative that removes the per circuit ceremony and is noted as a design option.

7.5 Privacy definition and leakage. The target is ledger indistinguishability: for any two sequences of shielded transactions that produce the same public effects (same roots, same public values, same validity), no probabilistic polynomial time adversary observing the ledger can tell which sequence executed, beyond those public effects. This gives sender and recipient unlinkability and amount hiding at the ledger layer.

What the zero knowledge layer does not hide, stated plainly.
- The fact and timing of a shielded transaction, and the growth of the commitment tree and nullifier set.
- The number of inputs and outputs, unless transactions are padded to a fixed shape. The specification requires a fixed transaction shape (a fixed input and output count, padded with dummy notes) to avoid this leak.
- Any public value v_pub and any interaction with the transparent (non shielded) pool. Moving value in or out of the shielded pool is visible at the boundary.
- Network metadata: the IP address and timing of the node that first gossips a transaction. This is outside the zero knowledge layer entirely and requires a transport layer defense (a Dandelion style propagation or a mixnet). This is an open problem (section 9), and the privacy claim is explicitly limited to the ledger layer until it is addressed.

## 8. Resource and economic safety summary

Every mechanism that consumes a bounded resource or mints value has a limit, a breaker, and a fallback.

| Mechanism | Hard limit | Circuit breaker | Fallback |
|-----------|------------|-----------------|----------|
| Per identity admission | r_max rate, b_max burst | priority mode above mempool H_hi | r_base, b_base |
| Global admission | R_global from block capacity | priority mode on sustained low fill | reject with retry, never fail open |
| Identity minting | one per personhood credential, or bond B_id | rising bond under registration flood | fail closed if registry unreachable |
| Validator emission | fixed capped schedule | pausable on safety invariant breach | no discretionary minting |
| Committee sampling | expected size N_c with Chernoff margin | epoch halt if committee unformed | extend previous committee one epoch |
| Mempool | max size, per account cap, expiry | drop lowest priority first | bounded memory, never unbounded |

## 9. Open problems

1. Network level metadata privacy. The ledger layer does not hide who originated a transaction. A Dandelion style propagation or a mixnet transport is needed, with its own threat model. Unsolved here.
2. Transparent setup. Replacing Groth16 plus a ceremony with a transparent argument (PLONK with a universal setup, or a STARK) to remove per circuit toxic waste. A design option, not yet chosen.
3. Identity issuance decentralization. Proof of personhood without a trusted issuer is an open research area. The bond based identity is a fallback that does not need an issuer but ties admission to wealth.
4. Adaptive adversary and committee resampling. The Chernoff margin assumes the adversary cannot adaptively corrupt committee members after sampling within an epoch. Fast adaptive corruption needs either frequent resampling or forward secure signatures.
5. Fee free priority under contention. When demand exceeds R_global and all senders are honest, the quota deprioritizes low stake users. A fairer scheme than stake percentile (for example proof of work tie breaking among equal stake) is an open design question.
6. Cross shard and layer two. The README mentions sharding and layer two. Neither is modeled here. Deferred.

## 10. Gap remediation, mapped to the code

Each item is a concrete design that closes a gap named in the assessment. Items marked implemented are delivered in this change set. Items marked documented are specified here and pinned by a test where feasible.

1. Fee free anti spam. Documented in section 6 and implemented as network/pkg/antispam, a standalone admission controller with per identity and global token buckets, hard caps, a circuit breaker with hysteresis, and a fail closed fallback, with a regression test. This replaces the role of the calculateComputationCost and verifyComputationProof stubs. Integration into the non compiling mempool package is a follow up, pinned by a skipped test.
2. Identity weight in consensus. Documented in sections 4 and 5. Remediation: remove the random identity weight from selection, weight by stake, and draw randomness from aggregated VRF outputs rather than a grindable hash.
3. Block binding. Documented in section 5.6. Remediation: the block hash must commit to parent, height, view, state root, and transaction root, and the Block type must carry a transaction root.
4. Consensus safety and liveness. Documented in sections 5.3 and 5.4 with quorum intersection safety and post GST liveness. Remediation: implement two phase voting with real signature verification and equivocation slashing in place of the current non verifying quorum counter, and uncomment and complete the consensus module.
5. Privacy. Documented in section 7 with the exact zero knowledge statement, a shielded pool with nullifiers, a fixed transaction shape, and an honest leakage statement. Remediation: replace the toy commitment and stake circuits with a note commitment plus nullifier circuit, add a nullifier set, and replace the XOR encryption with an authenticated cipher.
6. Trusted setup. Documented in section 7.4. Remediation: a multi party ceremony for the Groth16 reference string, or a transparent proof system.
7. Build health. The Rust core does not compile (arkworks 0.3 API against a 0.4 dependency, a missing proofs module, missing rocksdb and rand_chacha dependencies, a commented out consensus module, and signature mismatches). The Go network does not compile (missing go.sum entries, a Transaction type with both a Hash field and a Hash method, a missing zapcore import, and a missing pool Start method). These are pre existing and are reported in the session gate results, not worked around. Bringing either crate to a compiling state is a separate, larger task tracked as a follow up.
