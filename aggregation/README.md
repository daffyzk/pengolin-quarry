# aggregation

Can 10 signatures be checked as one proof? This crate tries it with real recursion on both
sides: Plonky3-recursion for the STARK signatures, and arkworks Groth16-in-Groth16 for the
pairing-based ones.

> **Research test, not production code.** Plonky3-recursion is unaudited and under active
> development. Every Groth16 setup here runs locally, so its secret is known.

```sh
cargo run --release --bin aggregate -- 10           # STARK: 10 hiding signatures -> 1 root proof
cargo run --release --bin groth16_aggregate -- 10   # Groth16: batch verify + recursive root
```

## What runs

**STARK (`src/lib.rs`, `src/bin/aggregate.rs`)**

- **Leaves.** Each leaf is the pengolin-quarry signature statement: a hiding uni-stark proof
  of a Poseidon2 preimage, public values `pk ‖ msg_digest`, 512 rows. The AIR source is shared
  with the parent crate (`../src/air.rs`).
- **Tree.** Leaves are folded pairwise by `TrustedPreparedAggregation`. Each merge is a STARK
  proof that two child proofs verify. Each node's statement is its children's statements
  joined left to right, so the root's statement is all 10 `pk ‖ msg_digest` in order.
- **Root check.** The verifier supplies that statement itself, and the root is checked
  against it. Changing one message digest makes the root fail.

**Groth16 (`src/groth16.rs`, `src/bin/groth16_aggregate.rs`)**

- **BN254 batch verification.** 10 signature proofs from `bn254-baseline` are checked with one
  random-linear-combination multi-pairing. This is not aggregation: all 10 proofs are still
  sent.
- **Recursion.** 10 signature proofs on BLS12-377 are verified inside one Groth16 circuit on
  BW6-761. BW6-761's scalar field is BLS12-377's base field, so the inner pairings are native
  arithmetic. The outer proof's public inputs are all 10 `(pk, msg)`.

  BN254 can't do this: it has no pairing-friendly partner curve, so verifying a BN254 proof
  inside a BN254 circuit needs emulated field arithmetic, which costs orders of magnitude
  more constraints than the 36 k per proof here.

## Results (16 threads, N = 10)

| | STARK (KoalaBear, hiding) | Groth16 BN254, batch | Groth16 BLS12-377 → BW6-761 |
|---|---|---|---|
| Make 10 proofs | 0.47 s | 0.20 s | 0.33 s |
| 10 proofs, total size | 1.11 MB | 1.28 KB | 1.92 KB |
| Verify 10 separately | 48 ms | 13.0 ms | — |
| Aggregation setup | none (transparent) | none | 31 s, 185 MB proving key, trusted |
| Aggregate | 19.8 s (9 merges, 4 levels) | — | 34 s (356 k constraints) |
| Result | 1 proof, 445 KB | 10 proofs, 1.28 KB | 1 proof, 288 B |
| Verify result | 13 ms | 10.4 ms (batch) | 14.7 ms |
| Post-quantum | yes (hashes only) | no | no |
| Verifiable on Ethereum L1 | no precompiles; calldata alone ≈ 7 M gas | yes | no (no BW6-761 precompile) |

STARK tree, per level:

| Level | Inputs → merges | Prepare (once per shape) | Prove | Largest node |
|---|---|---|---|---|
| 1 | 10 → 5 | 0.37 s | 4.95 s | 265 KB |
| 2 | 5 → 2 (+1 carried) | 1.56 s | 4.26 s | 319 KB |
| 3 | 3 → 1 (+1 carried) | 1.16 s | 3.20 s | 419 KB |
| 4 | 2 → 1 | 1.20 s | 3.03 s | 445 KB |

## Reading the numbers

- **STARK: 2.5× smaller and 3.7× faster to verify than 10 separate signatures.** The root
  still grows with N, because it carries every leaf's statement (160 field elements here) and
  more circuit tables per level. Committing to the statement with a hash instead would keep
  the root near a constant size. That isn't done here.
- **STARK merges cost about 1 s each.** The 9 merges ran one after another. The merges within
  a level are independent, so on enough machines the wall time drops to about one merge per
  level: 4 levels for 10 proofs, about 10 levels for 1,000.
- **Groth16 recursion gives the smallest result (288 B), but at a price.** It needs a second
  trusted setup that is fixed to exactly N = 10. A different N means a new circuit and a new
  setup. It runs on curves Ethereum can't verify, and nothing about it is post-quantum.
- **BN254 batch verification barely helps on a CPU** (10.4 vs 13.0 ms). Its win is on chain:
  13 pairings instead of 40. With EIP-1108 prices that comes to an estimated 0.8 M gas instead
  of 1.9 M. This is an estimate, not measured in an EVM.

## Design choices and caveats

- **Plonky3 version.** Plonky3-recursion at `3a69ba61` builds against Plonky3 `0.9.0-rc.2`
  (crates.io). The parent crate pins an earlier git commit. Both contain the #2368 fix.
- **Not byte-compatible with `pqsig`.** The leaf config is Plonky3-recursion's built-in
  `KoalaBearD4Poseidon2Salted` suite. It is the same construction as the parent's
  `HidingConfig<EF4>`: hiding FRI, 4 random codewords, 4-element Merkle salts, Poseidon2-16,
  rate 1/4, 42 queries, 16-bit grinding. But it is built against a different Plonky3, so
  `pqsig` signatures can't be fed into this crate directly.
- **Aggregation layers don't hide.** Leaves are hiding, merges aren't. A merge's witness is
  only its child proofs, which are already zero knowledge. Hiding merges also run on one
  thread: Plonky3-recursion's guard for #2368. In a first try with hiding merges, one merge
  took 15 s instead of 1.2 s.
- **Odd counts.** An odd leaf is paired with itself, so its statement appears twice in the
  root (`expected_statement` handles this). An odd node is carried up a level unchanged.
- **Groth16 inner statement.** This is the same signature circuit as `bn254-baseline`, made
  generic over the field. The same caveats apply: Groth16 proofs are malleable, and the
  message is bound only as a public input.
