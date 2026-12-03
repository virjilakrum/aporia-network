# Aporia Zero, protocol theory (v2)

Status: theory in revision, version 2. Aporia Zero is a research protocol, not production software. There is no mainnet and no token.

## Changes from v1

v1 (2026-11-30) turned the 2024 README claims into a specification and closed the fee free spam gap with an identity rate limited admission quota. v2 keeps what survived review and changes the rest.

1. The thesis is narrowed to one category: free, private payments for humans. Aporia no longer competes on raw throughput or on general smart contracts.
2. The per identity admission quota of v1 gave every transaction a stable pseudonym, which contradicted v1's unlinkability claim. For shielded transactions v2 replaces it with rate limiting nullifier (RLN) proofs: a sender proves anonymously that it is a registered member acting within its quota for the current epoch, and exceeding the quota reveals its secret and forfeits half or more of its bond.
3. Consensus reuses CometBFT instead of a custom protocol. Committee sampling and VRF leader election are dropped.
4. Post quantum stance: confidential from genesis (hybrid X-Wing note encryption, hash based commitments, nullifiers and spend authority), sound by migration (the proof system and the signatures are replaced before a cryptographically relevant quantum computer exists, with a turnstile, a recovery path and post quantum checkpoints).
5. Ordering and MEV, the security budget, and an evaluation plan with acceptance criteria are specified.
6. An independent adversarial review of the first v2 draft (2026-12-02) found, among other things, that the spend proof was not bound to its transaction, that four constraints were missing from the spend statement, that the admission pipeline conflicted with CometBFT's mempool recheck, and that the post quantum plan was incomplete. This revision addresses those findings. A second pass confirmed the fixes and found two new problems, a verification cache that would have let block validity depend on what a node had cached, and an onboarding path that free keys could crowd out; both are addressed as well.

Notation is ASCII on purpose. `H_tag(...)` is a collision resistant hash with a distinct domain tag for each use (`leaf`, `a1`, `rln`, `x`, `digest`, `pk`, `cm`, `nf`), modeled as a random oracle where needed. `p` is the prime of the proof system's scalar field, and all arithmetic on RLN shares is modulo `p`. Facts about other systems are public information as of mid 2026; see the references at the end.

## 1. Thesis and positioning

1.1 Thesis. Aporia Zero is a payment chain on which a person can send value privately and pay no fee, and on which spam is still expensive. These three properties usually pull against each other: fees ration block space, privacy removes the identities that rate limits need, and free admission invites floods. The claim of this design is that anonymous rate limiting resolves the conflict. Every shielded transaction carries a zero knowledge proof that its sender is a registered member acting within its quota for the current epoch, without revealing which member it is.

1.2 What Aporia is not. It is not a general purpose smart contract platform, not a high throughput execution layer, and not a new consensus protocol. Those categories are crowded and run into the hard limits of section 1.4, and competing in them would spend the project's novelty where it cannot win.

1.3 Positioning.

| System | Fee free | Private by default | Spam control | Post quantum confidentiality |
|---|---|---|---|---|
| Zcash | no | partly (about 59 percent of transactions shielded in February 2026, per a commissioned report) | fees | on its roadmap |
| Monero | no | yes | fees | no |
| Nano | yes | no | proof of work and balance based priority | no |
| IOTA Rebased | only when a third party sponsors the gas | no | gas | no |
| Status Network (Ethereum layer two) | within a quota | no | RLN quota, gas paid beyond it | no |
| Aporia v2 (target) | yes | yes | RLN quota with slashing | from genesis |

The admission idea is not new. ePrint 2026/1666 describes RLN based gasless sequencer admission for Ethereum layer two rollups and reports that Status Network, a deployed layer two, implements it: users transact within a per epoch gasless quota, beyond it they pay gas, and RLN keeps users within quota pseudonymous. Its transactions are otherwise ordinary public transactions. Waku uses RLN for spam control in peer to peer messaging. Post quantum privacy alone is not a differentiator either: Zcash has a large shielded user base and a migration roadmap, and Tezos is testing post quantum private payments. Aporia's contribution is the combination in the last row: RLN admission, shielded by default, no fee path at all, and post quantum confidentiality from the first block.

1.4 Limits no chain can beat. These bound every design, this one included, and no claim in this document exceeds them.
- Fault tolerance: deterministic finality under partial synchrony requires Byzantine voting power below one third.
- Latency: global finality is bounded below by network round trips, and leading chains are already below one second.
- Throughput: when every full node executes every transaction, throughput is bounded by the hardware the protocol demands.
- Fee free admission: without a price, block space must be rationed by another scarce resource (stake, personhood, or work). Aporia rations by membership, and membership has a cost.
- Post quantum cost: lattice signatures and key encapsulations are one to two orders of magnitude larger than their elliptic curve counterparts, they do not aggregate, and hash based proofs are much larger than pairing based ones.

## 2. System model

Participants.
- Members hold a membership secret `a0` and a leaf in the membership tree. Membership is obtained by posting a bond or by presenting a personhood credential (section 4).
- Users hold shielded notes. A user is usually a member too, but need not be (section 6.8).
- Validators bond stake and run CometBFT. Validator weight is bonded stake.

Network. Partial synchrony: after an unknown global stabilization time GST, message delay is bounded by `Delta`; before GST it is arbitrary.

Time. Blocks have heights. Epochs are defined by height, `epoch(h) = floor(h / H_e)`. Roots are checkpointed every `H_r` heights, with `H_r` dividing `H_e`; a root is accepted if it was checkpointed within the last `W_h` heights, with `W_h <= H_e`. Counting in heights instead of wall clock time removes clock skew from quota accounting and makes every bound in section 6.5 deterministic.

Cryptographic assumptions.
- `H_tag` is Poseidon over the BN254 scalar field with the circomlib parameters, efficient inside the proof system. The domain tag goes in the capacity element (the initial state of the permutation), so tagging costs no constraints; a tag is the ASCII string `aporia/<tag>` read as a big endian integer. The node computes `H_a1` and `H_rln` this way with go-iden3-crypto, pinned by test vectors, and the circuits must match.
- The initial proof system is Groth16 over BN254: knowledge sound, perfectly zero knowledge, with mature RLN and note circuit tooling, and a per circuit setup (section 8.7). BN254 gives roughly 100 bits of classical security after recent number field sieve improvements, and it is not post quantum sound, so it is a starting point with a planned migration (section 8.5), not a long term choice.
- Validator signatures start as CometBFT's Ed25519, with a migration path to ML-DSA (section 8.5).
- Note encryption uses X-Wing, a hybrid of X25519 and ML-KEM-768 that is secure if either component is secure.

## 3. Threat model

- Consensus adversary: controls validators with less than one third of voting power; may equivocate, censor and delay within the network model.
- Sybil adversary: creates unlimited keys at no cost, but each membership costs a bond or a personhood credential.
- Denial of service adversary: floods transactions, including transactions with invalid proofs and valid transactions that cannot be admitted, to exhaust memory, bandwidth and verification CPU.
- Privacy adversary: a global passive observer of the ledger and the network; an active variant also controls some peers, relays or validators.
- Ordering adversary: a validator or relay that reorders, censors, or rewrites transactions for profit.
- Quantum adversary: today it records ciphertexts, addresses and proofs (harvest now, decrypt later); in the future it may break discrete logarithm assumptions, forge proofs over pairing friendly curves, and forge old Ed25519 signatures.
- Issuer adversary: a compromised personhood issuer that mints credentials.

Out of scope: Byzantine power of one third or more; network anonymity beyond the baseline of section 8.6; hardware side channels.

## 4. Membership

4.1 Leaves, tiers and periods. A member's leaf is `H_leaf(a0, t, p0)` for a tier `t` and a validity period that starts at epoch `p0` and lasts `P` epochs. Each tier has a per epoch quota `k_t` (with `k_t <= k_max`) and a bond `B_t`. Tiers are discrete and few, so that the anonymity set of a transaction is the set of members in its tier rather than a precise stake value.

4.2 Joining and rotation. A leaf is registered by a transparent transaction, so the link between a leaf and the account or personhood nullifier that pays for it is public. That link is what lets slashing find the bond. It does not link a member's transactions, because RLN proofs hide which leaf they use.
- Bond route: lock `B_t` in the staking module for the lifetime of the membership.
- Personhood route: present a zero knowledge proof over a personhood credential, for example the issuing state's signature on an electronic passport chip. The proof emits a personhood nullifier, so one credential has at most one active membership, and after a slashing that nullifier is barred for a cooldown of `K_cool` epochs, so a slashed person cannot simply register again. Because the signed data on a chip is static and can be copied, the proof must also show possession of the chip through its active or chip authentication where the document supports it; documents without it are a cloning risk. To make issuer revocation possible, registration records a coarse issuer group, which leaks that group. This route still posts a small refundable bond `B_min`, so that slashing always has something to take.
- Rotation: before a leaf's period ends, the owning account registers a fresh leaf with a new `a0` whose period starts exactly when the old one ends (`p0' = p0 + P`), so one bond backs at most one valid leaf in any epoch. The bond stays slashable for the old leaf until `L_claim` after the last epoch in which its tags are accepted, which is its period end plus one epoch. Rotation limits what a revealed secret exposes (section 6.3).
- Exit: an exiting member's bond unbonds after a delay `U >= W_h + 2 * H_e + L_claim`, where `L_claim` bounds the time for a slashing claim to be included. Claims against a leaf removed within `U` are still accepted, so exiting does not escape slashing.

4.3 Sybil statement. Consensus weight is bonded stake and does not change when stake is split across keys. Admission capacity is `k_t` per membership per epoch, and each membership costs a bond or a credential, so splitting into more memberships buys capacity only in proportion to what is paid. There is no free amplification in either subsystem. The residual risks are a compromised personhood issuer and documents without chip authentication; both are bounded by the per membership quota and by issuer revocation (section 10).

## 5. Consensus

5.1 Choice. Aporia runs on CometBFT and implements its state machine through ABCI, as Penumbra and Namada do. A new consensus protocol would add risk and add nothing the thesis needs.

5.2 Properties used.
- Safety: no two conflicting blocks are committed at one height while Byzantine voting power is below one third. The argument is quorum intersection. A commit needs precommits from more than two thirds of voting power; any two such sets intersect in more than one third, which must contain an honest validator; an honest validator precommits at most one block per height and round and follows the locking rule across rounds, so it cannot be part of both commits.
- Liveness: after GST a block is committed within a bounded number of rounds, because proposers rotate and round timeouts grow until they exceed the real message delay.
- Finality: deterministic, at commit. Committed blocks are never reorganized.
- Accountability: duplicate votes produce evidence, and the state machine slashes on it. Amnesia attacks, in which validators break the locking rule across rounds, are not attributable from CometBFT's evidence, so a fork caused that way would not be slashed automatically. This only matters above the one third bound, but it limits the emission breaker of section 10.
- Block binding: the header at height `h` commits to the block's transaction data and to the application state hash produced by executing block `h - 1`.

5.3 Validator set. The `N_max` validators with the most bonded stake vote. With no sampled committee there is no sampling failure probability to bound. Message complexity grows with the square of the set size, which is why `N_max` is capped.

5.4 Known limitation. CometBFT rotates proposers deterministically by stake, so the next proposer is predictable and can be targeted with a denial of service attack. Secret leader election is an open problem (section 13).

## 6. Fee free admission with anonymous rate limits

6.1 Lanes.
- Shielded lane: transfers inside the shielded pool. They carry one proof covering the spend statement (section 8.3) and the RLN statement (section 6.2), and no sender identity. Payments are expected to use this lane.
- Transparent lane: staking, leaf registration and rotation, slashing claims, and value crossing the shielded boundary. The sender is public in this lane, so a per account bucket leaks nothing new. Every transparent transaction must authenticate against state before it touches any budget: its sender's balance must cover what it locks or moves (a bond, a deposit) plus a minimum balance `m_min`, or it must carry a valid proof (a personhood registration, or a slashing claim, which needs a valid secret for a real leaf). Keys with neither are rejected by a state lookup, so free keys cannot crowd anyone out. Each authenticated account gets its own bucket, so its Sybil cost is `m_min` or a bond. A withdrawal has no transparent sender: it is authenticated by its spend proof, after the input nullifier lookup and before verification as in section 6.4, and its recipient needs no balance, so value can always leave the pool to a fresh address. Registrations, claims and withdrawals draw from reserved shares of the budget (section 7), so onboarding, slashing and exits keep working under load.

6.2 The RLN statement. Every shielded transaction has a digest `D = H_digest(fields)` over every field except the proof and the two RLN outputs `y` and `nf_rln`; this includes the lane, the epoch, the tier, both roots, the nullifiers, the output commitments, `v_pub`, `d`, any transparent recipient or depositor account, and the hashes of the note ciphertexts. Its RLN input is `x = H_x(D)`. The proof establishes knowledge of `a0`, `p0` and a message index `j` such that:
1. membership: `H_leaf(a0, t, p0)` is a leaf under a membership root `R_m` that is an accepted checkpoint root, and `p0 <= e < p0 + P`;
2. quota: `0 <= j < k_t`;
3. share: `a1 = H_a1(a0, e, j)` and `y = a0 + a1 * x (mod p)`;
4. nullifier: `nf_rln = H_rln(a1)`;
5. binding: `D` is a public input that is used in a constraint (for example squared), so that the proof is valid only for that digest. In Groth16 a public input that no constraint uses has no effect on verification and binds nothing.

Public: `R_m, e, t, D, x, y, nf_rln`. Hidden: `a0, a1, p0, j`, and which leaf.

Each of the `k_t` messages a member may send in epoch `e` has its own nullifier, and the nullifiers of one member are unlinkable to each other and across epochs. A single share `(x, y)` with `x != 0` is a point on a line whose slope `a1` is pseudorandom to an observer, so it reveals nothing about `a0`.

6.3 Double signalling and slashing. If two valid transactions in the same epoch carry the same `nf_rln` and different `x`, their shares lie on the same line, and anyone can recover

    a0 = (x1 * y2 - x2 * y1) / (x1 - x2)   (mod p)

- Claim. A slashing claim is a transparent transaction that presents `a0`, `t` and `p0`, and shows that `H_leaf(a0, t, p0)` is a current leaf or one removed within the unbonding delay `U`. A claim is valid only while the leaf's bond is still unslashed, and a mempool keeps at most one pending claim per leaf, so one public `a0` cannot be turned into a flood of claims against the reserved claim share. The first included claim wins. The bond is split: a fraction `r <= 1/2` goes to the claimant and the rest is burned. Since anyone who saw both transactions can compute `a0`, the fastest party, often a proposer, will usually win the reward; that still rewards detection, and the penalty is at least half the bond, so slashing oneself is always a net loss.
- Blacklist. When `a0` becomes public in epoch `e`, every node computes the member's nullifiers `H_rln(H_a1(a0, e', j))` for `e'` in `{e - 1, e, e + 1}` and every `j < k_t`, and rejects them. This covers the previous epoch's tags, which are still accepted during `e`, and, because `W_h <= H_e`, every accepted root that still contains the removed leaf, provided the claim that removes the leaf is committed within epoch `e`. If it is committed later, roots that still contain the leaf stay accepted into epochs whose tags are not listed, and the member can spend its quota there until the leaf leaves every accepted root; the quota still holds on chain. The node keeps the blacklist until no accepted root contains the leaf.
- Rebroadcasts. Two transactions with the same `nf_rln` and the same `x` carry the same digest, so they are the same transaction. They are deduplicated and never slashed.
- Retroactive linkage. Once `a0` is public, every `nf_rln` that leaf ever produced can be recomputed, so all of the member's shielded transactions in that validity period become linked to each other and to the leaf, and through the leaf to its bond account or personhood nullifier. Rotation (section 4.2) limits this to one period of `P` epochs. Honest errors (section 6.7) therefore cost privacy as well as money. A slashable construction with forward secrecy is an open problem.

6.4 Admission pipeline. CometBFT calls CheckTx when a transaction first arrives and again (recheck) on every pending transaction after each block. A node runs the following steps for a new shielded transaction, cheapest first; no step after a rejection runs.
1. Peer limits: per peer bandwidth and message budgets with peer scoring, which bound the work any single peer can cause.
2. Stateless checks: size; the fixed shape; `D` recomputed from the transaction's fields (a digest carried in the transaction is never trusted); `e` is the current or previous epoch; `R_m` and the note anchor `R` are accepted checkpoint roots; `x = H_x(D)` and `x != 0`; `nf_1 != nf_2`; every field element is canonical (less than `p`).
3. Nullifier peek, recording nothing: if `nf_rln` is blacklisted or marked bad, reject. If `(e, nf_rln)` is committed or pending with the same `x`, the transaction is a rebroadcast: drop it. If it is committed or pending with a different `x`, verify this transaction's proof once, provided the conflict share of section 7 has a token, and otherwise drop it unverified; if it verifies, emit slashing evidence, mark `nf_rln` bad, and blacklist the recovered `a0` locally; drop the transaction either way.
4. Spend nullifier check: reject if an input nullifier is already spent or pending.
5. Gates, consuming nothing: reject with a retry signal if the breaker refuses the transaction's tier or if its tier's share of the budget (section 7) has no token left.
6. Proof verification: one Groth16 check for the combined statement. Results are cached in a bounded cache keyed by the exact transaction bytes, proof included, so resubmitting the same bytes is not verified again. Keying by the public inputs alone would let a copy with a garbage proof ride on an honest transaction's cache entry.
7. Atomic commit, under one lock: re-check `(e, nf_rln)` and the input nullifiers; if they are still free, consume one token from the tier share, record the pending entry `(e, nf_rln, x, y, tx hash)` and the pending input nullifiers. If any check fails, nothing is consumed.

Recheck: after each block the node re-validates only conditions that depend on committed state: the epoch and both roots are still accepted, no input nullifier was committed, `nf_rln` is not blacklisted, and `(e, nf_rln)` was not committed by a different transaction. It verifies no proof, consumes no token, and does not mistake the transaction's own pending entry for a duplicate. If a committed transaction used the same `(e, nf_rln)` with a different `x`, the pair is a verified double signal, so the node also emits slashing evidence and blacklists the recovered `a0`, as in step 3. A transaction that fails recheck, or that expires from the mempool, is evicted and its pending entries are released.

Preconditions. The registry in `network/pkg/rln` implements steps 3 and 7, the pending part of step 4, and the RLN part of recheck; the controller in `network/pkg/antispam` implements the gate of step 5 and the token of step 7. They trust their caller for the rest, as the controller trusts authentication (section 7):
- the epoch, tier, `nf_rln`, `x` and `y` handed to the registry are exactly the public inputs of the transaction's proof, with the transaction's input nullifiers, and the transaction hash is a collision resistant hash of its exact bytes, because pending entries, releases and evidence are keyed by it;
- a transaction reaches the registry's commit only after the stateless checks of step 2, the lookup of committed spend nullifiers in state (step 4) and the proof verification of step 6, so a commit that meets the same `(e, nf_rln)` with a different `x` treats the pair as a verified double signal. Peek never emits evidence: when it reports a double signal, the caller takes a token from the conflict share (`TakeConflict`), verifies the proof once and, if it verifies, still calls commit, which takes no tier token, records the slashing and returns the evidence; the transaction is then dropped;
- the token function handed to commit draws the share of the transaction's tier (or the withdrawal share), must not call back into the registry, whose lock it runs under, and keeps the controller's decision if the caller needs to tell a retry from a permanent rejection; the controller and the registry are configured with the same tiers;
- the registry's configuration equals the consensus parameters (`H_e`, `C_block` and the tier quotas, where `C_block` counts every transaction that carries an RLN statement, withdrawals included; section 6.5). The block commit sees every committed height in order with the RLN entries of every RLN carrying transaction that block execution accepted, transfers and withdrawals alike, in block order. CometBFT keeps a rejected transaction in the block with a failure code, so a caller that passed every entry of the block would fail on a block that a proposer filled with replays. With accepted entries only, an error from the block commit means the node has diverged from consensus and is fatal, since the registry refuses the block without applying it;
- committed state does not change between the caller's lookups and the commit, which holds when CheckTx and block commits are serialized, as under CometBFT's mempool lock;
- the caller rechecks every pending transaction after each block, as CometBFT does by default, checks the roots and the committed spend nullifiers itself, and releases the entries of any transaction it evicts or expires; it should also release at once the entries of included transactions that execution rejected. The block commit releases the entries of the transactions it is given and every entry that was neither admitted nor rechecked since the previous block commit. That covers included transactions that execution rejected, released at the block commit of `h + 1` when block `h` included them, and transactions that the consensus mempool dropped without telling the application, released at the latest at the second block commit after the drop. It relies on the rechecks that follow block `h` reaching the registry before the block commit of `h + 1`, so the block commit belongs in ABCI Commit, which CometBFT calls only after it has flushed outstanding mempool requests.
The block commit compares each committed entry with the pending one for the same `(e, nf_rln)` and returns the evidence for a different `x` before it prunes the old epoch, so a previous epoch double signal in the last block of an epoch is not lost; recheck then only evicts. At admission, before acting on a recovered `a0`, the registry checks that `H_rln(H_a1(a0, e, j)) = nf_rln` for some `j < k_t`, so shares that do not lie on one member's line yield no evidence and block nothing; the block commit skips that check, because both of its shares were verified and the nullifier is already used on chain. The registry then marks `nf_rln` bad and remembers `a0`, both outside the capped blacklist, for as long as the blacklist lasts. The bad mark blocks the double signalled nullifier even after its first share has left the mempool, and a later conflicting share on any other nullifier of that member recovers the same `a0` with one modular inversion and is blocked at peek, before verification and without hashing. Neither depends on room (section 6.5).

Transparent lane: the same steps with the per account bucket of section 7 instead of the RLN checks in steps 3 and 6.

Why this order.
- Cheap state lookups (steps 3 to 5) run before verification, so valid but inadmissible transactions (a spent note, a full tier, a tripped breaker) cost no verification however often they are resubmitted, and the verified cache covers the rest. A suspected double signal skips the gates of step 5, so it is verified only with a token from its own conflict share, and garbage proofs attached to known nullifiers cannot buy unbounded verification.
- Recording happens last and atomically with the token, so a transaction rejected for capacity does not burn its member's nullifier and can be retried, and concurrent copies of one transaction (including copies whose Groth16 proofs were re-randomized into different bytes) consume at most one token, because the pending entry is keyed by `(e, nf_rln)`, not by bytes.
- Replaying an admitted transaction stops at step 3, before any verification or token.

Block execution. CheckTx is advisory, because each node has its own mempool and a proposer may include transactions the node never saw. Block execution therefore checks each transaction against the block's working state, which is the committed state plus the effects of the earlier transactions in the same block: `D` is recomputed from the transaction's fields, the roots and epoch are accepted, `nf_1 != nf_2`, the input nullifiers are unspent, `(e, nf_rln)` is unused (a second use with a different `x` is rejected and is slashing evidence), `nf_rln` is not on the blacklist that committed slashing claims define (section 6.3), the per block caps of section 6.5 hold, and the proof verifies. Each node verifies every proof itself or reuses only an exact byte match from its verified cache, so block validity never depends on what a node happens to have cached. Committed state therefore holds at most one transaction per `(e, nf_rln)` and never spends a note twice. Detection of double signalling is best effort, because the second transaction may never reach a block, but the quota itself always holds on chain.

6.5 Bounds. All bounds are per block, so none depends on how long an epoch lasts in wall clock time.
- A block contains at most `C_block` shielded transactions, and at most `C_t` from tier `t`, where the caps of all tiers other than the base tier sum to at most `C_block - C_base`, so that `C_base` places are always left for the base tier; these are block validity rules. Every transaction that carries an RLN statement counts, withdrawals included, toward `C_block` and toward the cap of its tier. A proposer can still leave those places empty (section 9).
- The committed RLN nullifier set covers the current and previous epoch only, so it has at most `2 * C_block * H_e` entries. With `C_block = 1000` and `H_e = 600` that is 1.2 million entries, about 125 MB of raw data and roughly twice that with index overhead, kept in the application database.
- Pending entries are bounded by the mempool's capacity, and the verified cache and the blacklist (`3 * k_t` entries per slashed member, each kept while its epoch is current or previous, so for at most three epochs from detection) have fixed caps. The bad marks and the record of recovered secrets (section 6.4) have none: each holds one entry per member slashed within three epochs, and each of those members forfeits at least half a bond. When the blacklist is full, or a block has used its blacklist budget, a new slashing is still evidenced, recorded and marked bad and is counted, but the member's other nullifiers are not blacklisted, so the blacklist should be sized for the slashings an attacker can afford over three epochs, at `3 * k_t` entries each.
- Slashing work is bounded as well. At admission a suspected double signal is verified only with a token from the conflict share, and a verified one costs at most `4 * k_t` nullifier derivations. A block commit computes the blacklists of at most a configured number of newly slashed members (`3 * k_t` derivations each) and one modular inversion for every other conflict, so the hashing that one block can cause is fixed instead of growing with `C_block`.
- The mempool's wall clock token buckets (one per share, section 7) remain as a local guard against floods between blocks. When a share's bucket is exhausted the node refuses new transactions of that share with a retry signal; nothing in the shielded lane halts.

6.6 Spam cost. Sustaining `F` committed shielded transactions per block needs at least `F * H_e / k_max` memberships, each costing a bond or a credential, so the cost is linear in `F`. Exceeding a quota is not merely refused; it forfeits at least half the bond. An attacker who stays within quota cannot be slashed, so the defense against in quota saturation is the per tier share: saturating tier `t` for a whole epoch needs `C_t * H_e / k_t` memberships of that tier and locks `C_t * H_e * B_t / k_t` in bonds, which sets the minimum bond for a target attack budget, while the reserved base tier share keeps personhood members served regardless. A member can spend up to `2 * k_t` around an epoch boundary (unused previous epoch slots plus the current ones); this burst is bounded and accepted. What RLN does not bound is the cost of verifying invalid proofs, because an invalid proof has no valid nullifier to punish; that cost is bounded by the peer limits of step 1 and must be measured (section 12).

6.7 Honest error. A member who uses one message index `j` for two different transactions in one epoch is slashed even without malice, and loses the privacy of that validity period (section 6.3). Wallets must therefore treat `j` as consumed at first broadcast and never reuse it, even if that transaction fails or goes stale; a stale transaction (an expired root or epoch) is rebuilt with a fresh `j`. Devices that share a membership split the index space with a fixed device count `n_dev` for the lifetime of a leaf: device `d` uses only indices with `j mod n_dev = d`, and `n_dev` changes only at rotation. Because both roots are part of the digest and a root is accepted for only `W_h <= H_e` heights, a transaction that waits longer than `W_h` goes stale and must be rebuilt with a fresh `j`, which burns quota under congestion; `W_h` and `H_e` must therefore exceed the expected inclusion delay of every tier (section 12). The base tier bond should be small enough that an honest error is survivable.

6.8 Free for whom. Transactions carry no fee. Membership needs a refundable bond (`B_min` on the personhood route), so participation is free once that bond is posted. A non member can transact by asking a member to relay, so a relay market can form off chain, and the relay learns the non member's network origin. A fee free protocol removes fees from the protocol; it cannot remove them from every market around it.

## 7. Aggregate limits and the transparent lane

The aggregate layer is the admission controller in `network/pkg/antispam`, extended by this specification. The mempool budget is a set of token buckets, one per share, and no share draws from another share's bucket, so traffic in one share cannot exhaust another share's budget. The node's total budget is the sum of its shares.

Implemented and tested:
- the general share of the transparent lane: a token bucket at `R_global` with burst `G` (the global bucket of v1), drawn only by general transparent traffic;
- one share per tier of the shielded lane, and one reserved share each for leaf registrations, for withdrawals, for slashing claims and for staking; each share has a rate, a burst and a reserved fraction;
- one share for verifying suspected double signals (`TakeConflict`): a transaction whose `(e, nf_rln)` is pending or committed with a different `x` is verified only with a token from it (section 6.4, step 3);
- a circuit breaker with hysteresis: it trips when mempool depth reaches `H_hi` and resets at `H_lo`, with `H_lo < H_hi` (a configuration with `H_lo >= H_hi` degrades to a single threshold at `H_hi`); while tripped, general transparent traffic is served only for authenticated accounts at or above a stake threshold, registrations, claims and staking are still served only for authenticated accounts with membership state available (only the stake threshold is waived), and every share other than general transparent traffic is held to its reserved fraction of its rate and burst instead of being shed by rank; the defaults reserve the whole share of the base tier, registrations, withdrawals and claims, so personhood members, who sit in the base tier, are never the first to lose service;
- a fail closed fallback when membership state is unavailable (`SetRegistryAvailable(false)` in the code): every account gets the base bucket, the breaker trips earlier, and the stake threshold exception is withdrawn;
- for the transparent lane, a per account bucket for authenticated accounts (the known flag) with a floor `r_base` and a ceiling `r_max`; buckets are created only for admitted accounts, and when the tracked set is full, buckets that have refilled to capacity are evicted, which loses nothing because a full bucket equals a fresh one; requests without authentication share one base bucket, as defense in depth for a caller that skips the state check of section 6.1; registrations, claims and staking draw the account's bucket and their reserved share instead of `R_global`;
- the shielded lane and withdrawals use no per account bucket, because a bucket key would be a stable identifier: a shielded request carries only its tier, or the withdrawal flag, and the per member limit is enforced by RLN; the gate of step 5 (`CheckShielded`) consumes nothing, and the token (`TakeShielded`) is taken inside the registry's atomic commit of step 7;
- configurations are sanitized: a NaN, infinite or negative rate, burst or stake coefficient becomes zero, in every share and in the general fields (`R_global`, `G`, and the floor, ceiling and stake coefficient of the per account rate and burst, such as `r_base` and `r_max`), and a reserved fraction or the stake threshold of the breaker is clamped to `[0, 1]` with NaN as zero, so a configuration error can never make a bucket unlimited, token arithmetic never produces NaN, and a broken field admits nothing beyond what the same field set to zero admits.

Specified, not implemented:
- the per block shares of section 6.5, enforced in consensus;
- lending unused capacity between shares; today the capacity of an idle share is not available to a busy one;
- a minimum withdrawal value, or withdrawal shares per tier: today one withdrawal share serves every tier and keeps its whole rate while tripped, so members of a tier held to a small reserved fraction could move their traffic into dust withdrawals and crowd out exits.

Authentication precondition. The controller trusts the account, the known flag and the stake value it is handed, so the caller must run the state check of section 6.1 and read balances, registration and stake from state, never from the sender's claim.

## 8. Privacy

8.1 Model. Value is held in notes in a shielded pool. Creating a note appends its commitment to an append only note commitment tree; spending a note reveals its nullifier, which enters the spent set. Every shielded transaction has the same shape, two inputs and two outputs, padded with dummy notes of value zero. Wallets use the latest accepted checkpoint roots for both trees, so that the choice of root does not reveal when a wallet last synchronized.

8.2 Keys, commitments and nullifiers, all hash based. A spending key yields an authorization key `ak` and a nullifier key `nk`; a note's owner field is `pk = H_pk(ak, nk)`. A note commitment is `cm = H_cm(v, pk, rho, r)` and its nullifier is `nf = H_nf(nk, rho, pos)`, where `pos` is the note's position in the tree. Ownership means knowing the preimage of `pk`, which a quantum adversary cannot derive from published data. A viewing key contains `nk`, so it can recognize spends, but never `ak`, which alone authorizes spending. Binding the nullifier to the position gives distinct notes distinct nullifiers.

8.3 The spend statement. Public: the transaction digest `D` (section 6.2), the note anchor `R`, input nullifiers `nf_1, nf_2`, output commitments `cm_1, cm_2`, public value `v_pub` and direction `d`. Private: for each input its note `(v, pk, rho, r)`, its position and authentication path, and its keys `ak, nk`; for each output its note `(v, pk_r, rho_out, r_out)`. The proof establishes:
1. anchor: `R` is an accepted checkpoint root of the note tree (checked by the verifier against state, not by the circuit);
2. inputs: for each input, either `v = 0` (a dummy) or its commitment is a leaf under `R`;
3. keys: for each input, `pk = H_pk(ak, nk)` and the commitment opens to that `pk`, so the nullifier key is the one the note was created for;
4. nullifiers: each `nf_i = H_nf(nk_i, rho_i, pos_i)`, and `nf_1 != nf_2` (checked by the verifier);
5. outputs: each `cm_j` is a well formed commitment;
6. balance: `sum(inputs) = sum(outputs) + v_pub` for a withdrawal and `sum(inputs) + v_pub = sum(outputs)` for a deposit, with `v_pub = 0` for a private transfer;
7. range: every value and `v_pub` lies in `[0, 2^64)`; since `p` is about `2^254`, no sum can wrap modulo `p`, so the balance equation holds over the integers and value cannot be created by wraparound;
8. binding: `D` is constrained as in section 6.2, and a deposit additionally carries the depositor's signature over `D`.

A verifier learns `D`, `R`, the nullifiers, the output commitments, `v_pub` and `d`, and nothing else. Because `D` covers the transparent recipient, the ciphertexts and the RLN fields, nobody who sees a pending transaction can redirect a withdrawal, swap the ciphertexts, or reuse the proof in another transaction.

8.4 Privacy definition and leakage. The target is ledger indistinguishability: two transaction sequences with the same public effects are indistinguishable to an observer of the ledger and of admission metadata. For the parts that protect confidentiality over time (note encryption, commitments, proofs) the observer is quantum polynomial time; a formal argument needs the quantum random oracle model for `H_tag`. v1 could not claim indistinguishability of admission metadata, because its quota exposed a stable identifier; the RLN fields of section 6.2 are unlinkable, so v2 can. What remains visible:
- that a shielded transaction happened, its epoch and its tier, so tiers must be few and well populated, since a sparse tier is a small anonymity set that a proposer could also single out for censorship;
- the boundary: `v_pub`, `d` and the transparent account of deposits and withdrawals;
- the network origin of a transaction (section 8.6), and to a relay, the origin of a non member it relays for;
- after a slashing, all transactions of the slashed leaf's validity period (section 6.3).

8.5 Post quantum stance. Confidentiality loss is retroactive and permanent: ciphertexts recorded today can be decrypted once a quantum computer exists. Soundness loss is prospective: forged proofs and signatures become possible only after such a computer exists, and the systems can be replaced before then. v2 therefore makes confidentiality post quantum from genesis and soundness post quantum by migration.

Confidential from genesis:
- Note encryption uses X-Wing (X25519 plus ML-KEM-768); each output note carries a 1120 byte encapsulation, plus the encrypted note and its authentication tag.
- Commitments, nullifiers, RLN shares and spend authority are hash based (sections 6.2 and 8.2), so addresses reveal nothing a quantum adversary can turn into spending keys.
- Groth16 is perfectly zero knowledge, so archived proofs reveal nothing about their witnesses to any adversary. If a PLONK family system is used instead, it must use the corrected blinding, because the zero knowledge argument of the original PLONK was shown to be flawed (Sefranek, ePrint 2024/848).

Sound by migration, which requires four mechanisms in addition to the new proof system:
1. Migration: the proof system moves to a hash based (STARK) system, and both validator signatures and transparent account signatures (deposits, registrations, claims, bonds) move to ML-DSA (ML-DSA-44 signatures are about 2.4 KB, ML-DSA-65 about 3.3 KB; the parameter set follows what the consensus engine supports), on a schedule announced well before quantum attacks are practical. Transparent addresses are hashes of public keys, so a key that has never signed stays safe until it migrates. RLN over a STARK friendly field needs a secret of at least 128 bits, which on small fields means an extension field.
2. Recovery: after a cutoff, notes that were not migrated can be spent only with a hash based proof of knowledge of their keys and openings, so old notes stay spendable by their owners and by nobody else. Transparent accounts whose public keys were exposed and that did not migrate are frozen at the cutoff and released only with a hash based proof of knowledge of the seed their key was derived from, which a quantum adversary cannot invert. This works only because every account key and spending key is derived from a seed by a hash, which is therefore a key generation requirement from genesis.
3. Turnstile: the chain tracks the shielded pool's total value from deposits and withdrawals in public, and rejects any withdrawal that would make it negative. A forged proof can then never take out more than was put in, so undetectable inflation cannot leak into the transparent economy.
4. Checkpoints: validators sign periodic checkpoints with post quantum signatures, so that a node syncing from scratch cannot be fed a history rewritten with forged Ed25519 signatures.

Cost: after migration individual proofs grow to the order of a hundred kilobytes or more (the Tezos prototype reports about 300 KB), so the migration must include per block aggregation or recursion; the 5 KB target of section 12 applies to the initial pairing based system only.

8.6 Network layer. The baseline is Dandelion++ style propagation, so that the first node to relay a transaction is not trivially its origin. This needs an application managed mempool, because CometBFT's default mempool floods every transaction to all peers. A mixnet transport is an open problem.

8.7 Setup. Groth16 needs a per circuit structured reference string, produced by a multi party ceremony that is secure as long as one participant is honest. Changing a circuit means a new ceremony.

## 9. Ordering and MEV

With zero fees, ordering is the only price left, so the incentive to extract value from it needs explicit treatment.
- Binding first: because every proof is bound to its transaction's digest (sections 6.2 and 8.3), a proposer or relay that sees a pending transaction cannot redirect a withdrawal, re-encrypt outputs, or reuse a proof. Without that binding, ordering would decide who receives a withdrawal; with it, it cannot.
- Shielded lane: amounts, recipients and senders are hidden, so there is nothing to front run. A proposer can still delay or exclude shielded transactions, but it cannot single out a sender, because senders are unlinkable; it can single out a sparse tier.
- Transparent lane: deposits, withdrawals and staking have no ordering dependent payoff in the payments scope.
- Consequence: in the payments scope MEV is minimal. A threshold encrypted mempool, in which validators decrypt only after ordering is fixed, is a precondition for adding any exchange or other ordering sensitive feature, not a launch requirement.
- Blanket censorship of the shielded lane is visible in the mempool but not prevented by CometBFT. Inclusion guarantees are an open problem.

## 10. Incentives and the security budget

- Emission: a fixed schedule followed by a constant tail emission per block, so that validator rewards never reach zero (Monero adopted a tail emission for the same reason). Inflation then declines as supply grows.
- Rewards are split among validators by participation in commits; equivocation is slashed from evidence; prolonged absence removes a validator.
- There is no fee revenue, so security depends on the value of bonded stake and therefore on the token price. This is inherent to fee free proof of stake and is stated rather than hidden.
- Circuit breakers: emission pauses if a safety invariant is violated, for example equivocation evidence against more than a threshold of voting power. This breaker fires only on attributable evidence, so it does not cover amnesia attacks (section 5.2). A personhood issuer can be revoked by governance, which freezes the memberships of its issuer group until they are verified again.
- RLN slashing pays the first claimant `r <= 1/2` of the bond and burns the rest.

## 11. Limits, circuit breakers and fallbacks

| Mechanism | Hard limit | Circuit breaker | Fallback |
|---|---|---|---|
| Per member admission | `k_t` per epoch, `k_t <= k_max` | slashing of at least half the bond on double signal | blacklist a slashed member's nullifiers for three epochs |
| Block admission | `C_block` shielded transactions per block, `C_t` per tier, `C_base` places kept for the base tier | reserved shares for the base tier, registrations, withdrawals and claims | transactions wait in the mempool for a later block |
| Mempool admission | one bucket per share: `R_global` with burst `G` for general transparent traffic, one per tier, one each for registrations, withdrawals, claims, staking and conflict verification | breaker trips at depth `H_hi`, resets at `H_lo`, and holds every share except general transparent traffic to its reserved fraction | reject with a retry signal, never fail open |
| Committed RLN nullifiers | `2 * C_block * H_e` entries | per block caps make overflow impossible | entries older than the previous epoch are pruned |
| Verification work | per peer budgets, verified cache | peer scoring and disconnection | prefer known peers under load |
| Membership | bond `B_t`, or one per personhood credential with chip authentication | issuer revocation | freeze the revoked issuer group's memberships |
| Transparent accounts | state check (balance of at least `m_min`, or a valid proof), `r_max` per account, bounded tracked accounts with eviction of full buckets | breaker serves only the secured set | shared base bucket for unauthenticated requests and for overflow |
| Shielded pool | turnstile on the pool's total value | reject withdrawals below zero | recovery proofs for unmigrated notes |
| Emission | fixed schedule plus tail | pause on attributable invariant breach | no discretionary minting |
| Validator set | `N_max` validators | evidence based slashing | round timeouts grow until progress resumes |

## 12. Evaluation plan

The reference implementation is accepted when the following are measured and reported against Zcash (Orchard) and Nano:
1. proving time for one shielded transfer with its RLN statement on a mid range phone, target at most 2 seconds;
2. transaction size including the proof and both X-Wing ciphertexts, target at most 5 KB for the initial pairing based system;
3. verification time per transaction per core, and CheckTx throughput per core, including recheck;
4. commit latency with 100 validators spread across regions;
5. a spam experiment: an attacker with `m` memberships floods within and beyond quota; report the committed rate per tier, the time to slash a double signaller, and node memory;
6. an invalid proof flood and a valid but inadmissible flood: report the CPU cost and confirm that peer limits and the verified cache bound it;
7. the anonymity set per tier under a realistic distribution of members;
8. the inclusion delay per tier under load, compared with the root window `W_h`.

These targets are acceptance thresholds for a reference implementation that does not exist yet. They are not measured results.

## 13. Open problems

1. Personhood issuance: coverage (not everyone has an electronic passport), multiplicity (people with several passports), documents without chip authentication, trust in issuers, and the nationality leak of issuer groups.
2. Honest error slashing (section 6.7), which costs both bond and privacy; the mitigations reduce the risk but do not remove it.
3. A slashable rate limit with forward secrecy, so that a revealed secret does not link past transactions.
4. Relay markets for non members, and what relays learn (section 6.8).
5. Post quantum migration: proof size after the move to STARKs, aggregation, and RLN over STARK friendly fields.
6. Predictable proposers, inclusion guarantees, and censorship of sparse tiers (sections 5.4 and 9).
7. Attributability of amnesia attacks (section 5.2).
8. Network level anonymity beyond Dandelion++.
9. Proving cost on phones.
10. The long run security budget under a tail emission.

## 14. Status of the code

Verified on 2026-12-03.

1. Aggregate admission: the controller in `network/pkg/antispam` implements the shares of section 7 (the general transparent share at `R_global`, one share per shielded tier, reserved shares for registrations, withdrawals, claims and staking, and a share for verifying suspected double signals), the breaker that holds every share other than general transparent traffic to its reserved fraction and still requires authentication for every transparent kind, the fail closed fallback, per account buckets for authenticated accounts with eviction of full buckets, a shared bucket for unauthenticated requests, and sanitizing of every configured rate, burst, stake coefficient and fraction (section 7), with regression tests that pass under the race detector. The state check of section 6.1 and the per block shares of section 6.5 are not implemented.
2. RLN registry, share recovery, blacklist and slashing evidence (sections 6.2 to 6.5): implemented in `network/pkg/rln` under the preconditions of section 6.4. Share recovery uses `math/big` and rejects non canonical field elements, `x = 0` and `x1 = x2`; every field element in the registry is a canonical 32 byte encoding, so a second encoding of one nullifier cannot make a second key. The epoch registry peeks without recording, commits atomically with the token under its lock (pending entry, pending input nullifiers, one token for any number of copies of one share; a screening, capacity or token rejection records and consumes nothing, while a verified double signal records its slashing), rechecks without verifying or consuming and without counting a transaction's own entry, emits the evidence for a committed different `x` when the block commits, releases evicted, expired, rejected and dropped entries (an entry neither admitted nor rechecked between two block commits is released at the second), and keeps only the current and previous epoch. Bounds: pending entries are capped; the blacklist is capped at no less than `3 * k_t` entries and counts the slashings it cannot hold; the bad marks and the record of recovered secrets have no cap of their own (one entry each per slashed member), so neither depends on room; all three drop entries with their epoch; a block commit computes at most a configured number of blacklists; per tier quotas are at most 256; and a block commit rejects more entries than its cap, out of order heights, tags outside the accepted epochs and reused nullifiers without changing state, so the committed set never exceeds `2 * C_block * H_e`. Measured on an Apple silicon laptop: one nullifier derivation (`H_a1` then `H_rln`) takes about 25 microseconds; at `k_t = 256` a slashing at admission holds the registry lock for at most about 25 milliseconds, and a block commit with 40 conflicts and a budget of one blacklist took about 19 milliseconds; a replayed double signal of a recorded member is blocked at peek in under a microsecond, also with a full blacklist. Not implemented: proof verification and the verified cache (inputs to the registry), persistence of committed entries, the committed blacklist that slashing claims define in block execution, and the slashing claim transaction itself.
3. Shielded lane gate in the controller (section 7): implemented (`CheckShielded` for step 5, `TakeShielded` as the token of step 7), with no account identifier in a shielded request.
4. Admission wiring: the live path today is the API's transaction submission in `network/cmd/main.go`, which calls `mempool.TransactionPool.AddTransaction`; that function checks only pool size, transaction size and duplicates, with no authentication and no call to the controller. `mempool.TransactionHandler` returns "not implemented" for every call, and there is no CometBFT dependency yet. No live path calls the RLN registry or the shielded gate yet. Pinned by a skipped test.
5. Spend statement, membership circuit and X-Wing note encryption (section 8): specified, not implemented. The 2024 toy circuits were removed when the build was repaired; the 2024 placeholder cipher in `core/src/crypto/encryption.rs` (a byte XOR) is still present and must not be used.
6. Consensus: delegated to CometBFT (section 5). The 2024 consensus code in `core` is a dormant prototype and not part of v2.
7. Build health: `cargo build` and `cargo test` pass in `core` (46 tests). `go build ./...` and `go vet ./...` pass in `network`. Where tests may bind local ports, `go test ./...` passes for `pkg/antispam` and `pkg/rln` and fails 32 top level tests in `pkg/api` (8), `pkg/mempool` (10) and `pkg/p2p` (14); in a sandbox that forbids binding, more of them fail (45). The failures come from logic that is missing or that does not match the tests, and were left failing rather than faked.

## References

- RLN for gasless sequencer admission in Ethereum layer two rollups, describing Status Network: https://eprint.iacr.org/2026/1666
- Waku RLN relay, privacy preserving peer to peer spam protection: https://arxiv.org/abs/2207.00117
- Rate limiting nullifier, PSE: https://pse.dev/blog/rate-limiting-nullifier-a-spam-protection-mechanism-for-anonymous-environments
- Zcash shielded usage and post quantum plans (a CoinDesk research report commissioned by a Zcash organization): https://www.coindesk.com/research/encryption-supremacy-zcash-and-privacy-in-the-age-of-scale
- Tezos TzEL post quantum private payments: https://spotlight.tezos.com/tzel-and-the-future-of-blockchain-privacy/
- IOTA gas pricing and transaction fees: https://docs.iota.org/about-iota/tokenomics/gas-pricing
- How (not) to simulate PLONK, Sefranek: https://eprint.iacr.org/2024/848
- Quantum disruption, a systematization of how post quantum attackers reshape blockchain security and performance: https://arxiv.org/abs/2512.13333
- X-Wing, a hybrid KEM: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
- NIST FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204 (ML-DSA): https://csrc.nist.gov/pubs/fips/204/final
- Tornado Cash withdraw circuit, binding public inputs by squaring them: https://github.com/tornadocash/tornado-core/blob/master/circuits/withdraw.circom
- Dandelion++: https://arxiv.org/abs/1805.11060
- CometBFT: https://github.com/cometbft/cometbft
