# WOTS in Rust

A Rust version of the [Winternitz One-Time Signature tutorial](../README.md):
a small library plus a command-line app that lets you **see** every step and
**use** WOTS on real files.

It is the same algorithm as [`../wots.py`](../wots.py) and gives the same
digits for the same message, so you can switch between the two while reading.

## Build

You need Rust 1.87 or newer ([install with rustup](https://rustup.rs)).

```bash
cd winternitz-ots/rust
cargo run -- help
```

No Rust installed? Use Docker:

```bash
docker run --rm -it -v "$PWD":/work -w /work rust:latest cargo run -- demo
```

## Learn: watch it work

| Command | What you see | Tutorial section |
|---|---|---|
| `cargo run -- demo` | keygen, message digits, checksum, sign, verify, a tampered message failing | 8 |
| `cargo run -- demo 256` | the same with `w = 256` (also `4`) | 9 |
| `cargo run -- params` | chains, signature size and hash counts for each `w` | 9 |
| `cargo run -- toy` | the hand example (`w = 4`, message `2, 0, 3`) with real SHA-256 values | 7 |
| `cargo run -- attack-no-checksum` | forging "amount 2²⁵⁶−1" from a signature on "amount 10" | 5, 6 |
| `cargo run -- attack-reuse` | forging a new message after one key signed 8 messages | 10 |

Example:

```text
$ cargo run -q -- demo
======================================================================
WOTS demo, w = 16
======================================================================
64 message chains + 3 checksum chains = 67 chains, signature = 2144 bytes

1. keygen   pk[0] = H^15(sk[0]) = 905a2793...
2. digits of H(message): [4, 10, 12, 1, 0, 14, 11, 15, 10, 15, 6, 0] ...
   checksum digits:       [1, 13, 7]
3. sign     sig[0] = H^4(sk[0]) = 6eaf7ab5...
            (the secret key has been moved: it cannot sign again)
4. verify   "Hello, post-quantum world!" -> true
   verify   "Hello, post-quantum world?" -> false
```

## Use: sign a real file

```bash
cargo build --release
B=target/release/wots

echo "I approve release 1.0" > msg.txt
$B keygen alice                 # writes alice.sk (secret) and alice.pk (public)
$B sign alice.sk msg.txt        # writes msg.txt.sig, then destroys alice.sk
$B verify alice.pk msg.txt      # VALID: msg.txt.sig is a correct signature of msg.txt

$B sign alice.sk msg.txt        # error: alice.sk was already used to sign...
echo "I approve release 6.6" > msg.txt
$B verify alice.pk msg.txt      # error: INVALID ... (exit code 1)
```

`sign` overwrites the secret key file with a `USED-WOTS-KEY` marker
**before** it writes the signature. That way, a crash can never leave behind a
key that has already signed something. This is the "state" problem that real
stateful schemes like XMSS and LMS have to solve.

## How the one-time rule is enforced in code

In Rust the type system can help. `SecretKey::sign` takes `self` **by value**:

```rust
pub fn sign(self, message: &[u8]) -> Signature
```

so once you've signed, the key has been *moved* and can't be used again:

```rust
let (sk, pk) = keygen(Params::new(16)?);
let a = sk.sign(b"first");
let b = sk.sign(b"second");   // error[E0382]: use of moved value: `sk`
```

`SecretKey` is also deliberately **not** `Clone`. A `compile_fail` doctest in
`src/lib.rs` checks that this really is rejected by the compiler.

The attack demos need to break this rule on purpose, so they use functions in
`wots::insecure` that are clearly named for it (`sign_reusing_key`,
`sign_digits`).

## Code map

| File | Contents |
|---|---|
| [`src/lib.rs`](src/lib.rs) | `h`, `chain`, `base_w`, `Params` (len1/len2/checksum/digits), `keygen`, `SecretKey::sign`, `PublicKey::verify`, (de)serialization, the `insecure` module, unit tests |
| [`src/main.rs`](src/main.rs) | the `wots` command-line app: learn commands and file commands |

Using it as a library:

```rust
use wots::{keygen, Params};

let params = Params::new(16).unwrap();
let (sk, pk) = keygen(params);
let sig = sk.sign(b"hello");
assert!(pk.verify(b"hello", &sig));
```

## Tests

```bash
cargo test     # 8 unit tests + 2 doctests (one checks that signing twice fails to compile)
cargo clippy --all-targets
```

## Exercises

1. Uncomment the line `// sk.sign(msg);` in `demo()` in `src/main.rs` and read
   the compiler error. Why does Rust's ownership model fit one-time signatures
   so well?
2. Make `Params::digits` skip the checksum. Which test fails?
3. Add a `--w` option to `attack-reuse` and find out how many signatures an
   attacker needs for `w = 16` before forging gets easy.
4. Implement WOTS+: hash `pub_seed || chain_index || step || x` instead of `x`
   at every step (RFC 8391, section 3.1.2).
5. Build a mini-XMSS: a Merkle tree over 8 WOTS public keys, so one root can
   verify 8 signatures.

---

*For learning only. Not constant-time, secrets are not zeroized from memory,
and it has no WOTS+ tweaks. Use an audited library for anything real.*
