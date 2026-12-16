//! Command-line signing tool. Research code: do not protect anything real with it.
//!
//! ```text
//! pqsig keygen <name>                      writes <name>.sk (mode 600) and <name>.pk
//! pqsig sign   <name>.sk <message|-f file> [-o out.sig]
//! pqsig verify <name>.pk <message|-f file> <file.sig>
//!
//! pqsig note new     <name>                    writes <name>.note (secret, mode 600)
//! pqsig note deposit <name>.note               adds its commitment to tree.txt
//! pqsig note spend   <name>.note <recipient> [-o spend.proof]
//! pqsig note redeem  <spend.proof> <recipient> checks the proof against tree.txt and
//!                                              records the nullifier in nullifiers.txt
//! ```

use std::process::ExitCode;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use pengolin_quarry::config::Val;
use pengolin_quarry::note::{self, NoteSecret, Spend, Tree};
use pengolin_quarry::params::Params;
use pengolin_quarry::{PublicKey, SecretKey, Signature, derive_pk, keygen, sign, verify};
use rand::SeedableRng;
use rand::rngs::{StdRng, SysRng};

const USAGE: &str = "usage:
  pqsig keygen <name>
  pqsig sign   <name>.sk <message | -f file> [-o out.sig]
  pqsig verify <name>.pk <message | -f file> <file.sig>
  pqsig note new     <name>
  pqsig note deposit <name>.note
  pqsig note spend   <name>.note <recipient> [-o spend.proof]
  pqsig note redeem  <spend.proof> <recipient>";

type Res<T> = Result<T, String>;

fn to_hex(v: &[Val; 8]) -> String {
    v.iter()
        .map(|x| format!("{:08x}", x.as_canonical_u32()))
        .collect()
}

fn from_hex(s: &str) -> Res<[Val; 8]> {
    let s = s.trim();
    if s.len() != 64 || !s.is_ascii() {
        return Err("key file must hold 64 hex characters".into());
    }
    let mut out = [Val::ZERO; 8];
    for (i, o) in out.iter_mut().enumerate() {
        let x = u32::from_str_radix(&s[8 * i..8 * i + 8], 16).map_err(|e| e.to_string())?;
        if x >= Val::ORDER_U32 {
            return Err("key element out of range".into());
        }
        *o = Val::from_u32(x);
    }
    Ok(out)
}

fn read(path: &str) -> Res<Vec<u8>> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

/// `<message>` or `-f <file>`; returns the bytes and the remaining arguments.
fn message(args: &[String]) -> Res<(Vec<u8>, &[String])> {
    match args {
        [flag, path, rest @ ..] if flag == "-f" => Ok((read(path)?, rest)),
        [msg, rest @ ..] => Ok((msg.as_bytes().to_vec(), rest)),
        [] => Err("missing message".into()),
    }
}

fn os_rng() -> Res<StdRng> {
    StdRng::try_from_rng(&mut SysRng).map_err(|e| format!("OS RNG: {e}"))
}

fn write_secret(path: &str, contents: &str) -> Res<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("{path}: {e} (refusing to overwrite)"))?;
    writeln!(f, "{contents}").map_err(|e| e.to_string())
}

fn cmd_keygen(name: &str) -> Res<()> {
    let (sk, pk) = keygen(&mut os_rng()?);
    let sk_path = format!("{name}.sk");
    let pk_path = format!("{name}.pk");
    write_secret(&sk_path, &to_hex(&sk.0))?;
    std::fs::write(&pk_path, format!("{}\n", to_hex(&pk.0))).map_err(|e| e.to_string())?;
    println!("wrote {sk_path} (secret, keep private)");
    println!("wrote {pk_path} (public)");
    println!("pk = {}", to_hex(&pk.0));
    Ok(())
}

fn cmd_sign(args: &[String]) -> Res<()> {
    let [sk_path, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let sk = SecretKey(from_hex(&String::from_utf8_lossy(&read(sk_path)?))?);
    let pk = derive_pk(&sk);
    let (msg, rest) = message(rest)?;
    let out = match rest {
        [flag, path] if flag == "-o" => path.clone(),
        [] => "out.sig".into(),
        _ => return Err(USAGE.into()),
    };
    let t = std::time::Instant::now();
    let sig = sign(&sk, &pk, &msg, &mut os_rng()?);
    std::fs::write(&out, &sig.0).map_err(|e| format!("{out}: {e}"))?;
    println!(
        "signed {} bytes -> {out} ({} bytes, {:.0} ms)",
        msg.len(),
        sig.0.len(),
        t.elapsed().as_secs_f64() * 1e3
    );
    Ok(())
}

fn cmd_verify(args: &[String]) -> Res<bool> {
    let [pk_path, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let pk = PublicKey(from_hex(&String::from_utf8_lossy(&read(pk_path)?))?);
    let (msg, rest) = message(rest)?;
    let [sig_path] = rest else {
        return Err(USAGE.into());
    };
    let sig = Signature(read(sig_path)?);
    Ok(verify(&pk, &msg, &sig))
}

const TREE: &str = "tree.txt";
const NULLIFIERS: &str = "nullifiers.txt";

/// Read a list of digests, one hex line each; a missing file is an empty list.
fn read_digests(path: &str) -> Res<Vec<[Val; 8]>> {
    match std::fs::read_to_string(path) {
        Ok(s) => s
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(from_hex)
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

fn append_digest(path: &str, d: &[Val; 8]) -> Res<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    writeln!(f, "{}", to_hex(d)).map_err(|e| e.to_string())
}

fn load_tree() -> Res<Tree> {
    let mut tree = Tree::default();
    for cm in read_digests(TREE)? {
        tree.insert(cm).map_err(|e| e.to_string())?;
    }
    Ok(tree)
}

fn read_note(path: &str) -> Res<NoteSecret> {
    let s = String::from_utf8_lossy(&read(path)?).trim().to_string();
    if s.len() != 128 || !s.is_ascii() {
        return Err("note file must hold 128 hex characters".into());
    }
    Ok(NoteSecret {
        nk: from_hex(&s[..64])?,
        r: from_hex(&s[64..])?,
    })
}

fn cmd_note(args: &[String]) -> Res<bool> {
    match args {
        [cmd, name] if cmd == "new" => {
            let note = NoteSecret::random(&mut os_rng()?);
            let path = format!("{name}.note");
            write_secret(&path, &format!("{}{}", to_hex(&note.nk), to_hex(&note.r)))?;
            println!("wrote {path} (secret: whoever holds it can spend the note)");
            println!("commitment = {}", to_hex(&note.commitment()));
            Ok(true)
        }
        [cmd, note_path] if cmd == "deposit" => {
            let cm = read_note(note_path)?.commitment();
            let mut tree = load_tree()?;
            if tree.position(&cm).is_some() {
                return Err("note already deposited".into());
            }
            let index = tree.insert(cm).map_err(|e| e.to_string())?;
            append_digest(TREE, &cm)?;
            println!("deposited at index {index} of {TREE}");
            println!("root = {}", to_hex(&tree.root()));
            Ok(true)
        }
        [cmd, note_path, recipient, rest @ ..] if cmd == "spend" => {
            let out = match rest {
                [flag, path] if flag == "-o" => path.clone(),
                [] => "spend.proof".into(),
                _ => return Err(USAGE.into()),
            };
            let note = read_note(note_path)?;
            let tree = load_tree()?;
            let t = std::time::Instant::now();
            let s = note::spend(
                &Params::DEFAULT,
                &note,
                &tree,
                recipient.as_bytes(),
                &mut os_rng()?,
            )
            .map_err(|e| e.to_string())?;
            let bytes = s.encode();
            std::fs::write(&out, &bytes).map_err(|e| format!("{out}: {e}"))?;
            println!(
                "spend proof -> {out} ({} bytes, {:.0} ms)",
                bytes.len(),
                t.elapsed().as_secs_f64() * 1e3
            );
            println!(
                "nullifier = {}",
                to_hex(&s.nullifier().map_err(|e| e.to_string())?)
            );
            Ok(true)
        }
        [cmd, proof_path, recipient] if cmd == "redeem" => {
            let s = Spend::decode(&read(proof_path)?).map_err(|e| e.to_string())?;
            let tree = load_tree()?;
            if let Err(e) =
                note::verify_spend(&Params::DEFAULT, &tree.root(), recipient.as_bytes(), &s)
            {
                println!("INVALID ({e})");
                return Ok(false);
            }
            let nf = s.nullifier().map_err(|e| e.to_string())?;
            if read_digests(NULLIFIERS)?.contains(&nf) {
                println!("DOUBLE SPEND: nullifier already in {NULLIFIERS}");
                return Ok(false);
            }
            append_digest(NULLIFIERS, &nf)?;
            println!("REDEEMED to {recipient} (nullifier recorded in {NULLIFIERS})");
            Ok(true)
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((cmd, [name])) if cmd == "keygen" => cmd_keygen(name).map(|()| true),
        Some((cmd, rest)) if cmd == "sign" => cmd_sign(rest).map(|()| true),
        Some((cmd, rest)) if cmd == "verify" => cmd_verify(rest).inspect(|&ok| {
            println!("{}", if ok { "VALID" } else { "INVALID" });
        }),
        Some((cmd, rest)) if cmd == "note" => cmd_note(rest),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
