//! `cargo run --release --bin aggregate -- [N]`: sign N messages, fold them into one
//! recursive proof, print the cost of every stage.

use std::time::Instant;

use aggregation::timing::median;
use aggregation::{
    Val, aggregate, config, expected_statement, leaf_bytes, node_bytes, node_config, sign_fresh,
    verify_leaf,
};
use p3_field::PrimeCharacteristicRing;
use rand::SeedableRng;
use rand::rngs::{StdRng, SysRng};

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .map_or(10, |s| s.parse().expect("N"));
    let mut rng = StdRng::try_from_rng(&mut SysRng).unwrap();
    let cfg = config(&mut rng);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    println!("STARK recursive aggregation: {n} hiding signatures, {threads} threads\n");

    // Leaves.
    let t = Instant::now();
    let leaves: Vec<_> = (0..n)
        .map(|i| sign_fresh(&cfg, format!("message #{i}").as_bytes(), &mut rng))
        .collect();
    let sign_total = t.elapsed();
    let bytes: usize = leaves.iter().map(|l| leaf_bytes(&l.proof)).sum();
    let (all, verify_all) = median(15, || leaves.iter().all(|l| verify_leaf(&cfg, l)));
    assert!(all);
    println!(
        "leaves     sign {n}: {sign_total:>9.2?}  ({:.2?} each)",
        sign_total / n as u32
    );
    println!("           size: {bytes} B total ({} B each)", bytes / n);
    println!("           verify all {n} natively: {verify_all:.2?}\n");

    // Tree.
    let t = Instant::now();
    let node_cfg = node_config();
    let (root, levels) = aggregate(&cfg, &node_cfg, &leaves);
    let agg_total = t.elapsed();
    for (i, l) in levels.iter().enumerate() {
        println!(
            "level {}    {:>2} in -> {:>2} merges{}  prepare {:>8.2?}  prove {:>8.2?}  node {:>7} B",
            i + 1,
            l.inputs,
            l.merges,
            if l.carried == 1 {
                " (+1 carried)"
            } else {
                "             "
            },
            l.prepare,
            l.prove,
            l.max_node_bytes
        );
    }
    println!("aggregate total: {agg_total:.2?}\n");

    // Root.
    // The verifier supplies the expected statement itself: every (pk, msg_digest), in order.
    let expected = expected_statement(&leaves);
    let (ok, verify_root) = median(15, || root.verify(&expected));
    let root_bytes = node_bytes(&root.out);
    println!(
        "root       size {root_bytes} B, statement {} values, verify {verify_root:.2?}, valid={ok}",
        expected.len()
    );

    // Swap one message: the root must reject.
    let mut forged = expected.clone();
    forged[aggregation::air::PK_LEN] += Val::from_u32(1);
    let rejects = !root.verify(&forged);
    println!("           tampered statement (leaf 0 msg_digest) rejected={rejects}");
    assert!(rejects);
    println!(
        "summary    {n} sigs: {bytes} B -> {root_bytes} B ({:.1}x smaller), verify {verify_all:.2?} -> {verify_root:.2?}",
        bytes as f64 / root_bytes as f64
    );
    assert!(ok, "root proof must verify");
}
