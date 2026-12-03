# Aporia Zero

Free, private payments for humans. A research protocol.

Status: theory in revision (v2). This is not production software: there is no mainnet, no token, and the code is an incomplete prototype. The specification is [docs/THEORY.md](docs/THEORY.md).

## The idea

Fees, privacy and spam resistance usually pull against each other. Fees ration block space, privacy removes the identities that rate limits need, and free admission invites floods.

Aporia Zero resolves this with anonymous rate limiting. Every shielded transaction carries a zero knowledge proof that its sender is a registered member acting within its quota for the current epoch, without revealing which member. Exceeding the quota reveals the sender's secret and forfeits at least half of its bond. Transactions are free and private, and spam is still expensive.

The rate limiting idea builds on RLN (rate limiting nullifiers), which Status Network, an Ethereum layer two, already uses for gasless transactions within a quota. To our knowledge (mid 2026), no live chain combines free transactions, privacy by default, and spam control without any fee path. Section 1.3 of the specification compares Aporia with Zcash, Monero, Nano, IOTA and Status Network.

## How it works

- Membership: join by posting a bond, or by proving personhood in zero knowledge (for example over an electronic passport chip). Each membership has a quota per epoch.
- Admission: shielded transactions carry an RLN proof instead of a fee. Two different transactions that use the same quota slot reveal the sender's secret, and the bond is slashed.
- Privacy: a shielded pool with hash based keys, commitments and nullifiers, and a fixed shape of two inputs and two outputs. The specification states exactly what each proof establishes, binds every proof to its transaction so that nobody can redirect or replay it, and lists what stays visible.
- Post quantum: note encryption uses X-Wing (X25519 plus ML-KEM-768) from genesis, because recorded ciphertexts could be decrypted retroactively. The proof system and signatures migrate later, behind a turnstile on the shielded pool's value, because forged proofs are only a future risk.
- Consensus: CometBFT with stake weighted validators and deterministic finality. Consensus is deliberately not where Aporia innovates.
- Limits: the specification gives every resource mechanism a hard limit, a circuit breaker and a fallback, enforced per block, so that under attack the chain sheds load instead of halting.

## Repository

| Path | What it is | State |
|---|---|---|
| [docs/THEORY.md](docs/THEORY.md) | Protocol specification (v2) | Current |
| [network/pkg/antispam](network/pkg/antispam) | Admission controller: token bucket shares for general transparent traffic, each shielded tier, registrations, withdrawals, claims, staking and conflict verification; circuit breaker that holds shares to reserved fractions; fail closed fallback; per account buckets with eviction; shared bucket for unauthenticated requests | Implemented and tested |
| [network/pkg/rln](network/pkg/rln) | Node side of RLN admission: share recovery, tagged Poseidon nullifiers, and the epoch registry with atomic commit, recheck, blacklist and slashing evidence; proof verification is an input | Implemented and tested |
| [network](network) | Go node prototype (libp2p, API, mempool); the submission path does not use the admission controller or the RLN registry yet | Builds; most logic not implemented |
| [core](core) | Rust prototype from 2024: state, crypto primitives, a dormant consensus prototype, and a placeholder XOR cipher that must not be used | Builds and tests; not part of the v2 design |
| [tools](tools) | Benchmark script and empty integration test stubs | Stubs |

## Build and test

```bash
cd core && cargo test
```

```bash
cd network && go test -race ./pkg/antispam/ ./pkg/rln/
```

Where tests may bind local ports, `go test ./...` in `network` currently fails 32 tests: 8 in `pkg/api`, 10 in `pkg/mempool` and 14 in `pkg/p2p`. They exercise logic that is missing or does not match the tests yet, and are left failing rather than faked.

## Next steps

1. A reference implementation of the new core. The RLN registry and the shielded lane of the admission controller are implemented (section 14 of the specification); next are the spend and membership circuits, proof verification, and wiring admission into CometBFT CheckTx.
2. Measurements against Zcash and Nano, following section 12 of the specification: proving time on a phone, transaction size, verification throughput, and spam and invalid proof floods.
3. A paper.

A mainnet is out of scope until the measurements meet the acceptance thresholds.

## License

MIT. See [LICENSE](LICENSE).
