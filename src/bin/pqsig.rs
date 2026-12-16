//! Command-line signing tool. Research code: do not protect anything real with it.
//!
//! ```text
//! pqsig keygen <name>                      writes <name>.sk (mode 600) and <name>.pk
//! pqsig sign   <name>.sk <message|-f file> [-o out.sig]
//! pqsig verify <name>.pk <message|-f file> <file.sig>
//! ```

use std::process::ExitCode;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use pengolin_quarry::config::Val;
use pengolin_quarry::{PublicKey, SecretKey, Signature, derive_pk, keygen, sign, verify};
use rand::SeedableRng;
use rand::rngs::{StdRng, SysRng};

const USAGE: &str = "usage:
  pqsig keygen <name>
  pqsig sign   <name>.sk <message | -f file> [-o out.sig]
  pqsig verify <name>.pk <message | -f file> <file.sig>";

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

fn cmd_keygen(name: &str) -> Res<()> {
    let (sk, pk) = keygen(&mut os_rng()?);
    let sk_path = format!("{name}.sk");
    let pk_path = format!("{name}.pk");
    {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts
            .open(&sk_path)
            .map_err(|e| format!("{sk_path}: {e} (refusing to overwrite)"))?;
        writeln!(f, "{}", to_hex(&sk.0)).map_err(|e| e.to_string())?;
    }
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((cmd, [name])) if cmd == "keygen" => cmd_keygen(name).map(|()| true),
        Some((cmd, rest)) if cmd == "sign" => cmd_sign(rest).map(|()| true),
        Some((cmd, rest)) if cmd == "verify" => cmd_verify(rest).inspect(|&ok| {
            println!("{}", if ok { "VALID" } else { "INVALID" });
        }),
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
