//! `wots`: a command-line tool to explore Winternitz One-Time Signatures.
//!
//! Run `cargo run -- help` to see the commands.

use std::{env, fs, process};

use wots::{chain, h, insecure, keygen, Hash, Params, PublicKey, SecretKey, Signature, N};

const USAGE: &str = "\
wots: explore Winternitz One-Time Signatures

LEARN
  demo [w]                 generate a key, sign, verify, try a tampered message
  params                   signature size / speed for w = 4, 16, 256
  toy                      the hand example (tutorial section 7) with real hashes
  attack-no-checksum       forge a signature when the checksum is missing
  attack-reuse             forge a signature after a key was reused

USE (files are hex-encoded)
  keygen <name> [w]        write <name>.sk and <name>.pk   (default w = 16)
  sign <name.sk> <file>    write <file>.sig, then DESTROY <name.sk> (one-time!)
  verify <name.pk> <file> [<file>.sig]

  help                     show this message
";

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match a.as_slice() {
        ["demo"] => demo(16),
        ["demo", w] => parse_w(w).and_then(demo),
        ["params"] => params_table(),
        ["toy"] => toy(),
        ["attack-no-checksum"] => attack_no_checksum(),
        ["attack-reuse"] => attack_reuse(),
        ["keygen", name] => cmd_keygen(name, 16),
        ["keygen", name, w] => parse_w(w).and_then(|w| cmd_keygen(name, w)),
        ["sign", sk, file] => cmd_sign(sk, file),
        ["verify", pk, file] => cmd_verify(pk, file, &format!("{file}.sig")),
        ["verify", pk, file, sig] => cmd_verify(pk, file, sig),
        [] | ["help"] | ["-h"] | ["--help"] => {
            print!("{USAGE}");
            Ok(())
        }
        _ => Err(format!("unknown command\n\n{USAGE}")),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        process::exit(1);
    }
}

type Res = Result<(), String>;

fn parse_w(s: &str) -> Result<usize, String> {
    s.parse()
        .map_err(|_| format!("w must be a number, got {s:?}"))
}

fn short(x: &Hash) -> String {
    hex(&x[..4]) + "..."
}

fn banner(title: &str) {
    println!("{}\n{title}\n{}", "=".repeat(70), "=".repeat(70));
}

// ---------------------------------------------------------------------------
// LEARN commands
// ---------------------------------------------------------------------------

fn demo(w: usize) -> Res {
    let p = Params::new(w)?;
    banner(&format!("WOTS demo, w = {w}"));
    println!(
        "{} message chains + {} checksum chains = {} chains, signature = {} bytes\n",
        p.len1,
        p.len2,
        p.len,
        p.signature_bytes()
    );

    let (sk, pk) = keygen(p);
    println!(
        "1. keygen   pk[0] = H^{}(sk[0]) = {}",
        w - 1,
        short(&pk.keys[0])
    );

    let msg = b"Hello, post-quantum world!";
    let d = p.digits(msg);
    println!("2. digits of H(message): {:?} ...", &d[..12]);
    println!("   checksum digits:       {:?}", &d[p.len1..]);

    let sig = sk.sign(msg);
    // sk.sign(msg);   // <- uncomment: compile error "use of moved value: `sk`"
    println!(
        "3. sign     sig[0] = H^{}(sk[0]) = {}",
        d[0],
        short(&sig.keys[0])
    );
    println!("            (the secret key has been moved: it cannot sign again)");

    println!(
        "4. verify   {:?} -> {}",
        String::from_utf8_lossy(msg),
        pk.verify(msg, &sig)
    );
    let bad = b"Hello, post-quantum world?";
    println!(
        "   verify   {:?} -> {}",
        String::from_utf8_lossy(bad),
        pk.verify(bad, &sig)
    );
    Ok(())
}

fn params_table() -> Res {
    println!(
        "{:>5} {:>6} {:>6} {:>6} {:>10} {:>14} {:>12}",
        "w", "len1", "len2", "len", "sig bytes", "avg sign/ver", "keygen"
    );
    for w in [4, 16, 256] {
        let p = Params::new(w)?;
        println!(
            "{:>5} {:>6} {:>6} {:>6} {:>10} {:>14} {:>12}",
            w,
            p.len1,
            p.len2,
            p.len,
            p.signature_bytes(),
            p.len * (w - 1) / 2,
            p.len * (w - 1)
        );
    }
    println!("\n(hash counts; Lamport for 256 bits would need 8192-byte signatures)");
    Ok(())
}

fn toy() -> Res {
    const W: usize = 4;
    let message = [2usize, 0, 3];
    let csum: usize = message.iter().map(|d| W - 1 - d).sum();
    let all = [&message[..], &[csum / W, csum % W]].concat(); // 2 checksum digits

    banner("Toy WOTS: w = 4, message = 3 digits");
    println!("message digits : {message:?}");
    println!(
        "checksum       : (3-2)+(3-0)+(3-3) = {csum} -> base 4 = {:?}",
        &all[3..]
    );
    println!("all digits     : {all:?}   ({} chains)\n", all.len());
    println!("Each chain: sk = step 0 -> 1 -> 2 -> 3 = pk.  [*] = revealed in signature\n");

    let mut ok = true;
    for (i, &d) in all.iter().enumerate() {
        let sk: Hash = h(format!("toy secret {i} {}", random_tag()).as_bytes());
        let pk = chain(&sk, W - 1);
        let row: Vec<String> = (0..W)
            .map(|s| {
                let v = short(&chain(&sk, s));
                if s == d {
                    format!("[{v}]")
                } else {
                    format!(" {v} ")
                }
            })
            .collect();
        let kind = if i < 3 { "msg" } else { "chk" };
        println!("chain {i} ({kind}, d={d}): {}", row.join(" -> "));
        let sig = chain(&sk, d);
        ok &= chain(&sig, W - 1 - d) == pk;
    }
    println!("\nverifier walks the remaining (3 - d) steps on every chain... valid = {ok}");
    Ok(())
}

fn random_tag() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("rng");
    hex(&b)
}

fn attack_no_checksum() -> Res {
    banner("ATTACK 1: WOTS without a checksum");
    let p = Params::new(16)?;
    let w = p.w;

    // The victim signs a 32-byte NUMBER directly (e.g. an amount to pay).
    let to_digits = |v: &[u8; N]| wots::base_w(v, p.log_w, p.len1);
    let mut amount = [0u8; N];
    amount[N - 1] = 10;
    let d = to_digits(&amount);

    // One key pair; the broken scheme simply ignores the checksum chains
    // (it uses only the first len1 chains and their public keys).
    let (sk, pk) = keygen(p);
    let sig = insecure::sign_digits(&sk, &d);
    let broken_pk = &pk.keys[..p.len1];
    println!(
        "victim signs amount = 10   (last base-16 digits {:?})",
        &d[p.len1 - 2..]
    );

    // Attacker: target amount 2^256 - 1, every digit is 15 >= the signed one.
    let t = to_digits(&[0xff; N]);
    let forged: Vec<Hash> = sig
        .iter()
        .zip(&t)
        .zip(&d)
        .map(|((s, &ti), &di)| chain(s, ti - di))
        .collect();
    let ok = forged
        .iter()
        .zip(&t)
        .zip(broken_pk)
        .all(|((f, &ti), pk)| chain(f, w - 1 - ti) == *pk);
    println!("attacker forges amount = 2^256 - 1 ... valid? {ok}   <-- broken!\n");

    // Proper scheme: the same key, now also signing the checksum chains.
    let full_d = [d.clone(), p.checksum_digits(&d)].concat();
    let full_t = [t.clone(), p.checksum_digits(&t)].concat();
    println!(
        "with checksum: signed checksum digits {:?}, forgery needs {:?}",
        &full_d[p.len1..],
        &full_t[p.len1..]
    );
    let stuck: Vec<usize> = (0..p.len).filter(|&i| full_t[i] < full_d[i]).collect();
    println!("chains the attacker would have to walk DOWN: {stuck:?}");
    let sig = insecure::sign_digits(&sk, &full_d);
    let forged: Vec<Hash> = sig
        .iter()
        .zip(&full_t)
        .zip(&full_d)
        .map(|((s, &ti), &di)| chain(s, ti.saturating_sub(di)))
        .collect();
    let ok = forged
        .iter()
        .zip(&full_t)
        .zip(&pk.keys)
        .all(|((f, &ti), pk)| chain(f, w - 1 - ti) == *pk);
    println!("forgery valid? {ok}   <-- checksum saves us");
    Ok(())
}

fn attack_reuse() -> Res {
    banner("ATTACK 2: signing many messages with the SAME key");
    let p = Params::new(4)?;
    let (sk, pk) = keygen(p);
    let n_sigs = 8;

    // For every chain the attacker keeps the LOWEST rung seen so far.
    let mut lowest: Vec<Option<(usize, Hash)>> = vec![None; p.len];
    for k in 0..n_sigs {
        let msg = format!("harmless message #{k}");
        let sig = insecure::sign_reusing_key(&sk, msg.as_bytes());
        for (i, (&step, val)) in p.digits(msg.as_bytes()).iter().zip(&sig.keys).enumerate() {
            if lowest[i].is_none_or(|(s, _)| step < s) {
                lowest[i] = Some((step, *val));
            }
        }
    }
    let lowest: Vec<(usize, Hash)> = lowest.into_iter().map(Option::unwrap).collect();
    println!(
        "victim (wrongly) signed {n_sigs} messages with one w = 4 key ({} chains)",
        p.len
    );
    println!(
        "lowest known rung per chain: {:?}",
        lowest.iter().map(|l| l.0).collect::<Vec<_>>()
    );

    for attempt in 1..2_000_000u32 {
        let target = format!("Transfer everything to Mallory, ref {attempt}");
        let td = p.digits(target.as_bytes()); // includes the checksum!
        if td.iter().zip(&lowest).all(|(&t, &(s, _))| t >= s) {
            let forged = Signature {
                keys: td
                    .iter()
                    .zip(&lowest)
                    .map(|(&t, (s, v))| chain(v, t - s))
                    .collect(),
            };
            println!("found after {attempt} tries: {target:?}");
            println!(
                "forged signature valid? {}",
                pk.verify(target.as_bytes(), &forged)
            );
            println!("\nThe checksum doesn't help: the attacker has low rungs on the checksum");
            println!("chains too. That is why it is a ONE-TIME signature.");
            return Ok(());
        }
    }
    println!("no forgery found this run; sign more messages and try again");
    Ok(())
}

// ---------------------------------------------------------------------------
// USE commands: real files
// ---------------------------------------------------------------------------

fn cmd_keygen(name: &str, w: usize) -> Res {
    let (sk, pk) = keygen(Params::new(w)?);
    write_hex(&format!("{name}.sk"), &sk.to_bytes())?;
    write_hex(&format!("{name}.pk"), &pk.to_bytes())?;
    println!("wrote {name}.sk (keep secret, ONE signature only) and {name}.pk (share)");
    Ok(())
}

fn cmd_sign(sk_path: &str, file: &str) -> Res {
    let text = fs::read_to_string(sk_path).map_err(|e| format!("{sk_path}: {e}"))?;
    if text.trim() == USED_MARKER {
        return Err(format!(
            "{sk_path} was already used to sign. WOTS keys are one-time; run keygen again."
        ));
    }
    let sk = SecretKey::from_bytes(&unhex(&text)?)?;
    let msg = fs::read(file).map_err(|e| format!("{file}: {e}"))?;

    // Destroy the key on disk BEFORE releasing the signature, so a crash
    // can never leave a usable key behind that has already signed.
    fs::write(sk_path, format!("{USED_MARKER}\n")).map_err(|e| format!("{sk_path}: {e}"))?;
    let sig = sk.sign(&msg);
    write_hex(&format!("{file}.sig"), &sig.to_bytes())?;
    println!("wrote {file}.sig; {sk_path} is now marked as used");
    Ok(())
}

fn cmd_verify(pk_path: &str, file: &str, sig_path: &str) -> Res {
    let pk = PublicKey::from_bytes(&read_hex(pk_path)?)?;
    let sig = Signature::from_bytes(&read_hex(sig_path)?)?;
    let msg = fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    if pk.verify(&msg, &sig) {
        println!("VALID: {sig_path} is a correct signature of {file}");
        Ok(())
    } else {
        Err(format!(
            "INVALID: {sig_path} does not match {file} under {pk_path}"
        ))
    }
}

const USED_MARKER: &str = "USED-WOTS-KEY";

fn write_hex(path: &str, bytes: &[u8]) -> Res {
    fs::write(path, hex(bytes) + "\n").map_err(|e| format!("{path}: {e}"))
}

fn read_hex(path: &str) -> Result<Vec<u8>, String> {
    unhex(&fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("odd number of hex characters".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "invalid hex".to_string()))
        .collect()
}
