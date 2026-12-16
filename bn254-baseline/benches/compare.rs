//! Same two statements, two proof systems, one table.
//!
//! `cargo bench` (all threads) or `RAYON_NUM_THREADS=1 cargo bench` (single thread).
//! Median of RUNS warm runs. Plain timing loop, so numbers are indicative.

use std::time::Instant;

use bn254_baseline as b;
use bn254_baseline::{CanonicalSerialize, Compress};
use pengolin_quarry::air::PreimageAir;
use pengolin_quarry::config::EF4;
use pengolin_quarry::note::{self as pq_note, NOTE_WIDTH, NoteSecret};
use pengolin_quarry::params::Params;
use pengolin_quarry::{Hiding, keygen, sign_with, verify_with};

const RUNS: usize = 15;
const MSG: &[u8] = b"benchmark message";
const RECIPIENT: &[u8] = b"0xRecipient";
const NUM_NOTES: usize = 8;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn time_ms<T>(f: impl FnOnce() -> T) -> (T, f64) {
    let t = Instant::now();
    let out = f();
    (out, t.elapsed().as_secs_f64() * 1e3)
}

struct Row {
    system: &'static str,
    size: String,
    setup: String,
    proof_bytes: usize,
    prove_ms: f64,
    verify_ms: f64,
}

fn print(title: &str, rows: &[Row]) {
    println!("\n### {title}\n");
    println!("| system | circuit size | setup | proof (bytes) | prove (ms) | verify (ms) |");
    println!("|---|---|---|---|---|---|");
    for r in rows {
        println!(
            "| {} | {} | {} | {} | {:.1} | {:.2} |",
            r.system, r.size, r.setup, r.proof_bytes, r.prove_ms, r.verify_ms
        );
    }
}

fn stark_signature() -> Row {
    use rand::SeedableRng;
    let p = Params::DEFAULT;
    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    let (sk, pk) = keygen(&mut rng);
    let (mut pt, mut vt, mut size) = (vec![], vec![], 0);
    for _ in 0..RUNS {
        let (sig, ms) = time_ms(|| sign_with::<Hiding<EF4>, _>(&p, &sk, &pk, MSG, &mut rng).unwrap());
        pt.push(ms);
        let (ok, ms) = time_ms(|| verify_with::<Hiding<EF4>>(&p, &pk, MSG, &sig).is_ok());
        assert!(ok);
        vt.push(ms);
        size = sig.0.len();
    }
    Row {
        system: "STARK (Plonky3, KoalaBear, hiding)",
        size: format!(
            "{} rows × {} cols",
            1 << p.log_height(4),
            PreimageAir::default().width()
        ),
        setup: "none".into(),
        proof_bytes: size,
        prove_ms: median(pt),
        verify_ms: median(vt),
    }
}

fn stark_note() -> Row {
    use rand::SeedableRng;
    let p = Params::DEFAULT;
    let mut rng = rand::rngs::StdRng::seed_from_u64(2);
    let notes: Vec<_> = (0..NUM_NOTES).map(|_| NoteSecret::random(&mut rng)).collect();
    let mut tree = pq_note::Tree::default();
    for n in &notes {
        tree.insert(n.commitment()).unwrap();
    }
    let (mut pt, mut vt, mut size) = (vec![], vec![], 0);
    for i in 0..RUNS {
        let note = &notes[i % NUM_NOTES];
        let (s, ms) = time_ms(|| pq_note::spend(&p, note, &tree, RECIPIENT, &mut rng).unwrap());
        pt.push(ms);
        let (ok, ms) = time_ms(|| pq_note::verify_spend(&p, &tree.root(), RECIPIENT, &s).is_ok());
        assert!(ok);
        vt.push(ms);
        size = s.encode().len();
    }
    Row {
        system: "STARK (Plonky3, KoalaBear, hiding)",
        size: format!("{} rows × {} cols", 1 << pq_note::log_height(&p), NOTE_WIDTH),
        setup: "none".into(),
        proof_bytes: size,
        prove_ms: median(pt),
        verify_ms: median(vt),
    }
}

fn groth16<C: ark_relations::gr1cs::ConstraintSynthesizer<ark_bn254::Fr> + Clone>(
    circuits: &[(C, Vec<ark_bn254::Fr>)],
) -> Row {
    use ark_std::rand::SeedableRng;
    let mut rng = ark_std::rand::rngs::StdRng::seed_from_u64(3);
    let constraints = b::num_constraints(circuits[0].0.clone());
    let (keys, setup_ms) = time_ms(|| b::setup(circuits[0].0.clone(), &mut rng));
    let pk_bytes = keys.pk.serialized_size(Compress::Yes);
    let (mut pt, mut vt, mut size) = (vec![], vec![], 0);
    for i in 0..RUNS {
        let (c, inputs) = &circuits[i % circuits.len()];
        let (proof, ms) = time_ms(|| b::prove(&keys, c.clone(), &mut rng));
        pt.push(ms);
        let (ok, ms) = time_ms(|| b::verify(&keys, inputs, &proof));
        assert!(ok);
        vt.push(ms);
        size = proof.serialized_size(Compress::Yes);
    }
    Row {
        system: "Groth16 (arkworks, BN254)",
        size: format!("{constraints} R1CS constraints"),
        setup: format!("{setup_ms:.0} ms, proving key {} KB", pk_bytes / 1024),
        proof_bytes: size,
        prove_ms: median(pt),
        verify_ms: median(vt),
    }
}

fn main() {
    use ark_std::rand::SeedableRng;
    let threads = std::env::var("RAYON_NUM_THREADS")
        .unwrap_or_else(|_| format!("all ({})", std::thread::available_parallelism().unwrap()));
    println!("Threads: {threads}. Median of {RUNS} runs.");

    // Signature: preimage proof + bound message.
    let mut rng = ark_std::rand::rngs::StdRng::seed_from_u64(4);
    let sk = <ark_bn254::Fr as ark_ff::UniformRand>::rand(&mut rng);
    let pk = b::derive_pk(sk);
    let msg = b::msg_digest(MSG);
    let sig = vec![(b::SigCircuit { sk, pk, msg }, vec![pk, msg])];
    print("Signature (preimage proof, message bound)", &[stark_signature(), groth16(&sig)]);

    // Note spend: depth-8 tree holding NUM_NOTES notes.
    let notes: Vec<b::Note> = (0..NUM_NOTES).map(|_| b::Note::random(&mut rng)).collect();
    let tree = b::Tree { leaves: notes.iter().map(b::Note::commitment).collect() };
    let spends: Vec<_> = (0..NUM_NOTES)
        .map(|i| {
            let c = b::NoteCircuit::new(notes[i], &tree, i, RECIPIENT);
            let inputs = c.public_inputs();
            (c, inputs)
        })
        .collect();
    print("Note spend (depth-8 tree)", &[stark_note(), groth16(&spends)]);
}
