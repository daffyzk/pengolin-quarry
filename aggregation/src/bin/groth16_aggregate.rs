//! `cargo run --release --bin groth16_aggregate -- [N]`: the Groth16 side of the test.
//!
//! 1. BN254: N signature proofs, verified one by one and as one batch.
//! 2. Recursion: N signature proofs on BLS12-377, verified inside one BW6-761 Groth16 proof.

use std::time::Instant;

use aggregation::groth16::{batch_verify, poseidon_config, recursive::*};
use aggregation::timing::median;
use ark_bn254::{Bn254, Fr};
use ark_ff::{One, UniformRand};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use ark_std::rand::SeedableRng;
use ark_std::rand::rngs::StdRng;

fn size<T: CanonicalSerialize>(t: &T) -> usize {
    t.compressed_size()
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .map_or(10, |s| s.parse().expect("N"));
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    // Benchmark seed: setups here are never safe for real use anyway.
    let mut rng = StdRng::seed_from_u64(7);
    println!("Groth16 aggregation: {n} signatures, {threads} threads\n");

    // ---------------------------------------------------------------- BN254 batch
    let keys = bn254_baseline::setup(
        bn254_baseline::SigCircuit {
            sk: Fr::from(0u64),
            pk: Fr::from(0u64),
            msg: Fr::from(0u64),
        },
        &mut rng,
    );
    let t = Instant::now();
    let items: Vec<(Vec<Fr>, ark_groth16::Proof<Bn254>)> = (0..n)
        .map(|i| {
            let sk = Fr::rand(&mut rng);
            let pk = bn254_baseline::derive_pk(sk);
            let msg = bn254_baseline::msg_digest(format!("message #{i}").as_bytes());
            let proof =
                bn254_baseline::prove(&keys, bn254_baseline::SigCircuit { sk, pk, msg }, &mut rng);
            (vec![pk, msg], proof)
        })
        .collect();
    let prove_all = t.elapsed();
    let bytes: usize = items.iter().map(|(_, p)| size(p)).sum();
    let (all, verify_each) = median(15, || {
        items
            .iter()
            .all(|(x, p)| bn254_baseline::verify(&keys, x, p))
    });
    assert!(all);
    let (ok, verify_batch) = median(15, || batch_verify(&keys.pvk, &items, &mut rng));
    let mut bad = items.clone();
    bad[n - 1].0[1] += Fr::one();
    let rejects = !batch_verify(&keys.pvk, &bad, &mut rng);
    println!(
        "BN254      prove {n}: {prove_all:>9.2?}  ({:.2?} each)",
        prove_all / n as u32
    );
    println!("           size: {bytes} B total ({} B each)", bytes / n);
    println!("           verify one by one: {verify_each:.2?}");
    println!(
        "           batch verify:      {verify_batch:.2?}  valid={ok}, tampered msg rejected={rejects}\n"
    );
    assert!(ok && rejects);

    // ---------------------------------------------------------------- recursion
    let cfg = poseidon_config::<InnerFr>();
    let t = Instant::now();
    let (ipk, ivk) = inner_setup(&cfg, &mut rng);
    let inner_setup_t = t.elapsed();
    let t = Instant::now();
    let sigs: Vec<InnerSig> = (0..n)
        .map(|i| inner_sig(&ipk, &cfg, InnerFr::from(1000 + i as u64), &mut rng))
        .collect();
    let inner_prove = t.elapsed();
    let ipvk = InnerG16::process_vk(&ivk).unwrap();
    assert!(
        sigs.iter()
            .all(|s| InnerG16::verify_with_processed_vk(&ipvk, &s.inputs, &s.proof).unwrap())
    );
    let inner_bytes: usize = sigs.iter().map(|s| size(&s.proof)).sum();
    println!(
        "BLS12-377  inner setup {inner_setup_t:.2?}, prove {n}: {inner_prove:.2?} ({:.2?} each), {inner_bytes} B total",
        inner_prove / n as u32
    );

    let circuit = AggCircuit {
        vk: ivk.clone(),
        sigs: sigs.clone(),
    };
    let t = Instant::now();
    let constraints = num_constraints(circuit.clone());
    println!(
        "BW6-761    outer circuit: {constraints} constraints ({} per inner proof), synthesis {:.2?}",
        constraints / n,
        t.elapsed()
    );
    let t = Instant::now();
    let (opk, ovk) = OuterG16::circuit_specific_setup(circuit.clone(), &mut rng).unwrap();
    let outer_setup = t.elapsed();
    let opvk = prepare_outer(&ovk);
    println!(
        "           setup {outer_setup:.2?}, proving key {:.1} MB",
        size(&opk) as f64 / 1e6
    );
    let t = Instant::now();
    let proof = OuterG16::prove(&opk, circuit, &mut rng).unwrap();
    let outer_prove = t.elapsed();
    let inputs = outer_inputs(&sigs);
    let (ok, outer_verify) = median(15, || {
        OuterG16::verify_with_processed_vk(&opvk, &inputs, &proof).unwrap()
    });
    let mut bad = inputs.clone();
    bad[1] += <OuterFr as One>::one();
    let rejects = !OuterG16::verify_with_processed_vk(&opvk, &bad, &proof).unwrap();
    println!(
        "           prove {outer_prove:.2?}, proof {} B, verify {outer_verify:.2?} ({} public inputs)",
        size(&proof),
        inputs.len()
    );
    println!("           valid={ok}, tampered msg rejected={rejects}");
    assert!(ok && rejects);
}
