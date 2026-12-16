# bn254-baseline

Groth16 over BN254 (arkworks 0.6) versions of pengolin-quarry's two statements, benchmarked
against the Plonky3 STARK versions. The STARK side uses the same message, recipient and
8-note tree.

```sh
cargo bench                        # all threads
RAYON_NUM_THREADS=1 cargo bench    # single thread
cargo test --release               # Groth16 round trips
```

## Results

Measured on 16 threads, median of 15 runs.

**Signature** (preimage proof, message bound)

| system | circuit size | setup | proof | prove | verify |
|---|---|---|---|---|---|
| STARK (Plonky3, KoalaBear, hiding) | 512 rows × 164 cols | none | 113,735 B | 60.5 ms | 13.0 ms |
| Groth16 (arkworks, BN254) | 240 constraints | 15 ms, 46 KB proving key | 128 B | 15.0 ms | 1.5 ms |

**Note spend** (depth-8 tree)

| system | circuit size | setup | proof | prove | verify |
|---|---|---|---|---|---|
| STARK (Plonky3, KoalaBear, hiding) | 512 rows × 171 cols | none | 114,226 B | 63.1 ms | 16.7 ms |
| Groth16 (arkworks, BN254) | 2,665 constraints | 58 ms, 546 KB proving key | 128 B | 87.4 ms | 1.8 ms |

Single thread, same benchmark:

| | STARK prove | STARK verify | Groth16 prove | Groth16 verify |
|---|---|---|---|---|
| Signature | 491 ms | 21.0 ms | 66.5 ms | 3.8 ms |
| Note spend | 341 ms | 12.9 ms | 283 ms | 4.0 ms |

## Reading the numbers

- **Proof size.** Groth16 is about 900× smaller: 128 bytes against about 114 KB.
- **Verification.** Groth16 is about 10× faster natively. On Ethereum it costs roughly 200k gas,
  using the BN254 pairing precompiles (not measured here). The STARK's calldata alone would cost
  about 1.8M gas (114 KB × 16 gas per byte), before any verification work.
- **Proving cost and circuit size.**
  - The STARK cost is flat: both statements take about 60 ms. The hiding bound sets a floor of
    512 rows, and both circuits fit under it. The signature uses 1 row and the note 11.
  - Groth16 cost grows with the constraint count. It is 4× faster on the tiny signature but
    already slower on the note.
  - At Tornado's depth 20 (about 6,000 constraints, extrapolated at ~270 per level), Groth16 should be well
    behind. The STARK note would still fit in 512 rows and cost about the same.
- **Setup.** Groth16 needs a per-circuit trusted setup. The keys here are generated locally
  and the toxic waste is not destroyed, which is fine for a benchmark and fatal in production.
  The STARK has no setup.
- **Post-quantum security.** A quantum computer breaks BN254 (Shor), which lets an attacker
  forge proofs. The STARK relies on hashes only.

## Caveats

- **Different hashes.** Each side uses the hash that is cheap for its own field: Poseidon on
  BN254 (width 3, x^5, 8 full + 57 partial rounds, Grain-LFSR constants) and Poseidon2-16
  on KoalaBear. The comparison is "each system done its natural way", not the identical
  circuit.
- **Signature binding.** The Groth16 message binding is only a constrained public input.
  Groth16 proofs are re-randomizable (malleable), so this is a benchmark of the statement,
  not a vetted signature scheme. The STARK binds the message through Fiat–Shamir.
- **Noisy timing.** The STARK prover grinds 16 bits of proof of work, which adds random
  variance. That probably explains the single-thread signature/note gap. Treat these numbers
  as indicative.
- **Security levels are comparable but not identical.** BN254 gives about 100 bits classically
  (reduced from 128 by number-field-sieve attacks). The STARK targets 100 bits, conjectured.
