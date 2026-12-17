# pengolin-quarry

A hash-based post-quantum signature built on [Plonky3](https://github.com/Plonky3/Plonky3).
A signature is a zero-knowledge STARK proof of the statement "I know `sk` such that
`Poseidon2(sk) = pk`", with the message bound in through Fiat–Shamir. The only cryptographic
assumption is the hash function: no elliptic curves, no lattices.

> **Research code. Not production cryptography.** Do not protect anything real with it.
> The zero-knowledge property rests on Plonky3's hiding mode, which has no written proof yet.

## Quick start

```sh
cargo build --release --bin pqsig
alias pqsig=$PWD/target/release/pqsig

pqsig keygen alice                                # alice.sk (secret, mode 600) + alice.pk
pqsig sign alice.sk "hello world" -o hello.sig
pqsig verify alice.pk "hello world" hello.sig     # VALID   (exit 0)
pqsig verify alice.pk "hello world!" hello.sig    # INVALID (exit 1)

pqsig sign alice.sk -f doc.txt -o doc.sig         # sign a file
pqsig verify alice.pk -f doc.txt doc.sig
```

- Keys are 64 hex characters (8 KoalaBear field elements).
- Signatures are about 110 KB and take about 70 ms to produce.
- Signing is randomized: two signatures of the same message differ, and both verify.
- Keys and signing randomness come from the OS RNG.

## Private notes (Tornado-style)

One tree of up to 256 notes (`tree.txt`) and one spent list (`nullifiers.txt`), both in the
current folder.

```sh
pqsig note new alice                       # alice.note: the secret that lets you spend it
pqsig note deposit alice.note              # add its commitment to tree.txt
pqsig note spend alice.note 0xRecipient -o a.proof
pqsig note redeem a.proof 0xRecipient      # REDEEMED, nullifier recorded
pqsig note redeem a.proof 0xRecipient      # DOUBLE SPEND
pqsig note redeem a.proof 0xMallory        # INVALID: the proof is bound to its recipient
```

The spend proof shows "I own one of the commitments in this tree, and this is its nullifier"
without revealing which commitment.

- The nullifier is the same every time a given note is spent, which is how a double spend is
  caught.
- The nullifier is unlinkable to the commitment without the note secret.
- Depositing another note changes the root. A spend proof made before that deposit then no
  longer verifies, because there is one tree and no root history. Spend again to get a fresh
  proof.

See `src/note.rs` for the circuit layout.

## As a library

```rust
use rand::{SeedableRng, rngs::{StdRng, SysRng}};
let mut rng = StdRng::try_from_rng(&mut SysRng).unwrap();
let (sk, pk) = pengolin_quarry::keygen(&mut rng);
let sig = pengolin_quarry::sign(&sk, &pk, b"hello", &mut rng);
assert!(pengolin_quarry::verify(&pk, b"hello", &sig));
```

To use other configurations (non-hiding, degree-8 challenge field, custom parameters), call
`sign_with::<Mode, _>` and `verify_with::<Mode>`.

## How it works

- **Keys.** `sk` is 8 random KoalaBear elements. `pk` is the first 8 outputs of
  `Poseidon2([sk, DOMAIN_TAG, 0, …])`, using Plonky3's width-16 constants.
- **Statement.** The public values are `pk ‖ msg_digest`. Row 0 of the trace is the key
  permutation, checked by `p3-poseidon2-air`. Boundary constraints pin its tag lane, its zero
  lanes and its first 8 outputs. The other rows are valid permutations of the zero state.
- **Message binding.** `msg_digest` is a Poseidon2 sponge over the message bytes, computed
  outside the AIR. Plonky3's `uni-stark` takes in all public values before drawing the first
  challenge, and a test checks that the message moves that challenge.
- **Zero knowledge.** `HidingFriPcs` adds `N` random rows to the trace and random codewords to
  the FRI batch, and masks the quotient chunks. `MerkleTreeHidingMmcs` salts every leaf with 4
  field elements.

## Parameters (`src/params.rs`)

| Item | Default |
|---|---|
| Field | KoalaBear (31-bit), degree-4 extension for challenges |
| Hash | Poseidon2 width 16 (statement, Merkle tree, transcript) |
| FRI | rate 1/4, 42 queries, 16 bits of query grinding (about 100 bits, conjectured) |
| Trace | 512 rows |
| Plonky3 | git rev `0d803737`, which includes the hiding-mode deadlock fix (#2368) |

Why 512 rows: Plonky3's own hiding check would accept 128. The Haböck–Kindi bound
`2·d·(e·n_DEEP + n_FRI) + n_FRI ≤ N` needs 512 for this AIR. We use the stricter of the two
until it is settled which bound applies.

## Leakage results

A separate experiment attacked proofs with linear algebra over everything they reveal:

- **Non-hiding proofs give up `sk` immediately.** This works even for large traces, because the
  padding rows are public.
- **Hiding proofs leaked nothing** at any height Plonky3 accepts.

The attack ignores the quotient openings, so this is evidence, not a proof of zero knowledge.

## Compared with Groth16 on BN254

`bn254-baseline/` implements both statements in arkworks Groth16 and benchmarks them side by
side (`cd bn254-baseline && cargo bench`). On 16 threads:

| | proof | prove | verify | setup |
|---|---|---|---|---|
| Signature: STARK / Groth16 | 114 KB / 128 B | 61 / 15 ms | 13 / 1.5 ms | none / trusted, per circuit |
| Note spend: STARK / Groth16 | 114 KB / 128 B | 63 / 87 ms | 17 / 1.8 ms | none / trusted, per circuit |

Details and caveats are in `bn254-baseline/README.md`.

## Aggregating signatures (recursion test)

`aggregation/` folds 10 hiding signatures into one recursive STARK proof with
[Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion), and runs the same test on
Groth16 (BN254 batch verification, and BLS12-377 inside BW6-761 recursion). On 16 threads:

| 10 signatures | STARK | Groth16 recursive |
|---|---|---|
| Separately | 1.11 MB, verify 48 ms | 1.9 KB |
| Aggregated | 1 proof, 445 KB, verify 13 ms | 1 proof, 288 B, verify 15 ms |
| Aggregation cost | 19.8 s, no setup | 34 s + trusted setup fixed to N = 10 |
| Post-quantum | yes | no |

The root binds every `(pk, msg)`: change one message and it fails. Details are in
`aggregation/README.md`.

## Development

```sh
cargo test     # 24 tests: signatures (round trips, tampering, Fiat–Shamir binding) and notes
cargo bench    # signature size and sign/verify time per configuration
```

## License

GPL-3.0, see [LICENSE](LICENSE). Plonky3 is MIT/Apache-2.0.
