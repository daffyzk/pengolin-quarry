//! Stage 3: Tornado-style private note.

use pengolin_quarry::note::{NoteSecret, Spend, Tree, spend, verify_spend};
use pengolin_quarry::params::Params;
use rand::SeedableRng;
use rand::rngs::StdRng;

fn setup(n: usize) -> (StdRng, Vec<NoteSecret>, Tree) {
    let mut rng = StdRng::seed_from_u64(1);
    let notes: Vec<_> = (0..n).map(|_| NoteSecret::random(&mut rng)).collect();
    let mut tree = Tree::default();
    for note in &notes {
        tree.insert(note.commitment()).unwrap();
    }
    (rng, notes, tree)
}

#[test]
fn spend_and_verify() {
    let p = Params::DEFAULT;
    let (mut rng, notes, tree) = setup(5);
    for i in [0, 2, 4] {
        let s = spend(&p, &notes[i], &tree, b"alice", &mut rng).unwrap();
        verify_spend(&p, &tree.root(), b"alice", &s).unwrap();
        assert_eq!(s.nullifier().unwrap(), notes[i].nullifier());
    }
}

#[test]
fn full_tree_last_slot() {
    let p = Params::DEFAULT;
    let mut rng = StdRng::seed_from_u64(2);
    let mut tree = Tree::default();
    let note = NoteSecret::random(&mut rng);
    for _ in 0..255 {
        tree.insert(NoteSecret::random(&mut rng).commitment())
            .unwrap();
    }
    tree.insert(note.commitment()).unwrap();
    assert!(
        tree.insert([Default::default(); 8]).is_err(),
        "tree holds 256 notes"
    );
    let s = spend(&p, &note, &tree, b"bob", &mut rng).unwrap();
    verify_spend(&p, &tree.root(), b"bob", &s).unwrap();
}

#[test]
fn wrong_recipient_rejected() {
    let p = Params::DEFAULT;
    let (mut rng, notes, tree) = setup(3);
    let s = spend(&p, &notes[1], &tree, b"alice", &mut rng).unwrap();
    assert!(verify_spend(&p, &tree.root(), b"mallory", &s).is_err());
}

#[test]
fn stale_root_rejected() {
    let p = Params::DEFAULT;
    let (mut rng, notes, mut tree) = setup(3);
    let s = spend(&p, &notes[0], &tree, b"alice", &mut rng).unwrap();
    tree.insert(NoteSecret::random(&mut rng).commitment())
        .unwrap();
    assert!(verify_spend(&p, &tree.root(), b"alice", &s).is_err());
}

#[test]
fn tampered_public_values_rejected() {
    let p = Params::DEFAULT;
    let (mut rng, notes, tree) = setup(3);
    let s = spend(&p, &notes[0], &tree, b"alice", &mut rng).unwrap();
    // Swap in another note's nullifier: the proof must not verify.
    let bad = Spend {
        nf: Spend { ..s.clone() }.nf.map(|x| x ^ 1),
        ..s.clone()
    };
    assert!(verify_spend(&p, &tree.root(), b"alice", &bad).is_err());
    // Flip a proof byte.
    let mut bad = s.clone();
    let mid = bad.proof.len() / 2;
    bad.proof[mid] ^= 1;
    assert!(verify_spend(&p, &tree.root(), b"alice", &bad).is_err());
}

#[test]
fn nullifier_is_per_note_and_stable() {
    let p = Params::DEFAULT;
    let (mut rng, notes, tree) = setup(2);
    let a = spend(&p, &notes[0], &tree, b"alice", &mut rng).unwrap();
    let b = spend(&p, &notes[0], &tree, b"bob", &mut rng).unwrap();
    let c = spend(&p, &notes[1], &tree, b"alice", &mut rng).unwrap();
    assert_eq!(
        a.nf, b.nf,
        "same note, same nullifier: double spends are detectable"
    );
    assert_ne!(a.nf, c.nf);
    assert_ne!(a.proof, b.proof, "proofs are randomized");
}

#[test]
fn note_not_in_tree_cannot_spend() {
    let p = Params::DEFAULT;
    let (mut rng, _, tree) = setup(3);
    let outsider = NoteSecret::random(&mut rng);
    assert!(spend(&p, &outsider, &tree, b"alice", &mut rng).is_err());
}

/// A trace whose path leads to a different root violates the AIR: the prover's
/// constraint check (debug builds) refuses it.
#[test]
#[cfg(debug_assertions)]
#[should_panic]
fn constraints_catch_wrong_root() {
    use pengolin_quarry::note::NoteAir;
    let p = Params::DEFAULT;
    let (_, notes, tree) = setup(3);
    let air = NoteAir::default();
    let trace = air.generate_trace(&notes[0], &tree, 0, pengolin_quarry::note::log_height(&p));
    let mut pv = Vec::new();
    pv.extend_from_slice(&[Default::default(); 8]); // wrong root
    pv.extend_from_slice(&notes[0].nullifier());
    pv.extend_from_slice(&[Default::default(); 8]);
    p3_air::check_constraints(&air, &trace, &pv);
}
