# Winternitz One-Time Signatures (WOTS): a tutorial for beginners

> **Who this is for:** you know a bit of programming. You don't need to know
> any cryptography or advanced math. If you can follow "apply a function 5
> times in a loop", you can follow this tutorial.
>
> **What you'll get:** by the end you will understand *why* WOTS works, you will
> be able to sign and verify by hand on a toy example, and you will have run a
> working implementation and two real attacks on it.

---

## Table of contents

1. [Why should I care?](#1-why-should-i-care)
2. [The one tool we need: a hash function](#2-the-one-tool-we-need-a-hash-function)
3. [Warm-up: Lamport signatures](#3-warm-up-lamport-signatures-sign-one-bit)
4. [Winternitz's idea: hash chains](#4-winternitzs-big-idea-hash-chains)
5. [The problem: walking up is free](#5-the-problem-anyone-can-walk-up)
6. [The fix: the checksum](#6-the-fix-the-checksum)
7. [A full example by hand](#7-a-full-example-you-can-do-by-hand)
8. [The real scheme, step by step](#8-the-real-scheme-step-by-step)
9. [The parameter w: size vs speed](#9-the-parameter-w-size-vs-speed)
10. [Why "one-time"? (key reuse attack)](#10-why-one-time-the-key-reuse-attack)
11. [Run the code](#11-run-the-code)
12. [Where WOTS is used in the real world](#12-where-wots-is-used-in-the-real-world)
13. [Common beginner mistakes](#13-common-beginner-mistakes)
14. [Glossary](#14-glossary)
15. [Further reading](#15-further-reading)

---

## 1. Why should I care?

A **digital signature** lets you prove that *you* approved a message. Your
computer uses them all the time: software updates, HTTPS, Git commits,
cryptocurrencies.

Most signatures in use today (RSA, ECDSA, Ed25519) depend on math problems
like factoring big numbers. A large enough **quantum computer** could solve
those problems quickly with Shor's algorithm, and then anyone could forge
those signatures.

**Hash-based signatures** depend on one thing only: that a hash function
(like SHA-256) can't be run backwards. Quantum computers don't break that
in any practical way. They only speed up brute-force search somewhat
(Grover's algorithm), and a large enough hash output covers that. This makes
hash-based signatures some of the most trusted **post-quantum** signatures
we have. NIST has standardized them as **SPHINCS+ / SLH-DSA (FIPS 205)**,
and **XMSS / LMS** (RFC 8391, RFC 8554, NIST SP 800-208).

All of these schemes have a **Winternitz one-time signature** inside them.
Learn WOTS and you understand the core of all of them.

---

## 2. The one tool we need: a hash function

A hash function `H` takes any input and gives back a fixed-size "fingerprint".
We use **SHA-256**, which always outputs 32 bytes (256 bits).

```text
H("hello")  = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
H("hellp")  = fdd7585e08c4e2afd71dcabdb4636c89d557a3f42db9e2040c8bbd1708aa4ce7   (completely different)
```

There are three properties we rely on:

| Property | What it means in plain words |
|---|---|
| **Easy forward** | Computing `H(x)` is fast. |
| **One-way** (preimage resistance) | Given `y`, you can't find any `x` with `H(x) = y`. You can't run `H` **backwards**. |
| **No collisions** (collision resistance) | You can't find two different inputs with the same output. |

The one-way property is what everything in this tutorial depends on. Keep this
picture in mind:

```text
   x  ──H──▶  H(x)        easy
   x  ◀──?──  H(x)        impossible
```

We will also apply `H` several times in a row. We write `Hᵏ(x)` for "apply H
k times":

```text
H⁰(x) = x
H¹(x) = H(x)
H²(x) = H(H(x))
H³(x) = H(H(H(x)))
```

In code that's just a loop (see [`wots.py`](wots.py)):

```python
def chain(x, steps):
    for _ in range(steps):
        x = H(x)
    return x
```

A useful fact: `chain(chain(x, 2), 3) == chain(x, 5)`. If you start at step 2
and walk 3 more steps, you end up at step 5.

---

## 3. Warm-up: Lamport signatures (sign one bit)

Before Winternitz, there was Leslie Lamport (1979). His idea for signing **a
single bit** (0 or 1):

1. **Key generation:** pick two random secrets `s0`, `s1`. Publish
   `p0 = H(s0)` and `p1 = H(s1)` as your **public key**.
2. **Sign bit 0:** reveal `s0`. **Sign bit 1:** reveal `s1`.
3. **Verify:** hash the revealed secret and check it matches `p0` or `p1`.

```text
 secret       public
 s0  ──H──▶  p0        to sign "0", reveal s0
 s1  ──H──▶  p1        to sign "1", reveal s1
```

Nobody else can produce `s0` or `s1`, because that would mean running `H`
backwards. To sign 256 bits (a SHA-256 digest), you repeat this 256 times.

**The catch:** the keys are huge. You need 2 × 256 secrets of 32 bytes each,
so the private key is 16 KB and a signature is 8 KB. Winternitz found a way to
make this much smaller.

---

## 4. Winternitz's big idea: hash chains

Lamport handles **one bit** per secret. Winternitz (as described by Merkle in
1979) asked: *what if one secret handles several bits at once?*

Take a group of bits, for example 4 bits. 4 bits make a number from 0 to 15.
We call that number a **digit** in base `w = 16`.

To sign one digit `d` (0 … 15) with a single secret:

1. **Key generation:** pick a random secret `sk`. Hash it `w − 1 = 15` times.
   The result is the public key `pk = H¹⁵(sk)`.
2. **Sign digit `d`:** reveal `sig = Hᵈ(sk)`, which is the value after `d` steps.
3. **Verify:** the verifier walks the **remaining** `15 − d` steps and
   checks that they land on `pk`.

```text
 step:   0        1        2        3       ...       15
        sk ──H──▶ • ──H──▶ • ──H──▶ • ──H──▶ ... ──H──▶ pk
                           ▲
                           │
                  sign d = 2: reveal this value
                  verifier: walk 15 - 2 = 13 more steps, expect pk
```

This line of values is called a **hash chain**. Think of it as a ladder:

- The **bottom rung** (`sk`) is secret.
- The **top rung** (`pk`) is public.
- To sign the digit `d`, you stand on rung `d` and show where you are.
- The verifier climbs the rest of the way to the top and checks it reaches `pk`.

Why the verifier believes you: the only way to know the value at rung `d`
without the secret would be to climb **down** from `pk`, which means running
`H` backwards.

One chain now signs 4 bits instead of 1, so the keys shrink about 4×. With
`w = 16` a 256-bit digest has 64 digits, so we need 64 chains (plus a few extra,
see the next section).

---

## 5. The problem: anyone can walk UP

Something is wrong with the scheme above. Look at the ladder again:

```text
        sk ──▶ • ──▶ [•] ──▶ • ──▶ • ──▶ ... ──▶ pk
                      ▲       ▲
                 you signed   attacker computes H(sig)
                   d = 2      and gets a valid signature for d = 3!
```

Climbing **down** is impossible, but climbing **up** is easy for anyone. If I
see your signature for digit `2`, I can hash it once and get a valid signature
for digit `3`. Hash it again and I have digit `4`, and so on up to `15`.

So from one signature an attacker can forge a signature for **any message
whose digits are all greater than or equal to yours**.

A concrete case: you sign "pay amount 10". In base 16, the last digits are
`0, 10` and every other digit is `0`. The attacker pushes every digit up to
`15` and gets a valid signature for "pay amount 2²⁵⁶ − 1". The
[`attacks.py`](attacks.py) script does exactly this.

Note that some articles and implementations skip this part. A WOTS without the
fix below is **not secure**.

---

## 6. The fix: the checksum

The trick is to add more chains that move the **opposite** way. When the
message digits go **up**, these extra digits must go **down**. The attacker
can only climb up, so they can never fix both at once.

For message digits `d₁, d₂, …, d_len1`, compute:

```text
checksum C = (w-1 - d₁) + (w-1 - d₂) + ... + (w-1 - d_len1)
```

Then write `C` in base `w` (as a few more digits) and **sign those digits too**,
with their own chains.

Why this works:

- If the attacker raises any message digit by 1, the term `(w-1 - dᵢ)` drops by
  1, so `C` gets **smaller**.
- A smaller `C` means at least one checksum digit must get **smaller**.
- Making a digit smaller means walking **down** a chain. That's impossible.

```text
          message digits ↑     ⇒     checksum ↓
       (attacker can do this)       (attacker can't do this)
```

So the checksum closes the hole. The attacker can no longer forge from a
single signature.

**How many checksum digits?** The largest possible checksum is
`len1 × (w − 1)`, so we need enough base-`w` digits to write that number:

```text
len2 = floor( log2(len1 × (w−1)) / log2(w) ) + 1
```

For `w = 16` and SHA-256: `len1 = 64`, max checksum `= 64 × 15 = 960`, and
`len2 = floor(9.91 / 4) + 1 = 3`. In total `len = 64 + 3 = 67` chains.

---

## 7. A full example you can do by hand

We'll use tiny numbers. Say `w = 4`, so each digit is 0, 1, 2 or 3 and each
chain has 4 rungs (steps 0 … 3). Our "message" is just three digits:

```text
message digits:  2, 0, 3
```

**Step 1: compute the checksum.**

```text
C = (3-2) + (3-0) + (3-3) = 1 + 3 + 0 = 4
```

The largest possible checksum is `3 × 3 = 9`, which needs 2 digits in base 4.
`4` in base 4 is `10` (that's 1×4 + 0), so the checksum digits are `1, 0`.

**Step 2: list all digits we sign.**

```text
chain:     0    1    2    3    4
digit:     2    0    3    1    0
           └─ message ──┘ └ checksum ┘
```

**Step 3: key generation.** Five random secrets `sk₀ … sk₄`. Each public key
part is `pkᵢ = H³(skᵢ)`.

**Step 4: sign.** Reveal `H^digit(skᵢ)` for each chain:

```text
chain 0 (d=2):  sk₀ → •  → [•] → pk₀      reveal H²(sk₀)
chain 1 (d=0): [sk₁] → •  →  •  → pk₁     reveal sk₁ itself
chain 2 (d=3):  sk₂ → •  →  •  → [pk₂]    reveal H³(sk₂) = pk₂
chain 3 (d=1):  sk₃ → [•] →  •  → pk₃     reveal H¹(sk₃)
chain 4 (d=0): [sk₄] → •  →  •  → pk₄     reveal sk₄ itself
```

**Step 5: verify.** For each chain, the verifier hashes `3 − digit` more times
and compares with `pkᵢ`: 1 hash on chain 0, 3 on chain 1, 0 on chain 2, 2 on
chain 3 and 3 on chain 4. If all five match, the signature is valid.

**Step 6: try to cheat.** The attacker wants to change the message to
`3, 0, 3` (bump the first digit). The new checksum is
`0 + 3 + 0 = 3` = `03` in base 4, so the checksum digits are `0, 3`. Chain 3
would need digit `0`, but we revealed step `1`. Getting step `0` means
climbing down. ❌ Forgery blocked.

You can see this example with real SHA-256 values by running:

```bash
python3 toy_example.py
```

```text
message digits : [2, 0, 3]
checksum       : (3-2)+(3-0)+(3-3) = 4 -> base 4 = [1, 0]
all digits     : [2, 0, 3, 1, 0]   (5 chains)

chain 0 (msg, d=2):  fb775a7d...  ->  f3874ad7...  -> [6be20205...] ->  0889feee...
chain 1 (msg, d=0): [12c15646...] ->  29b7d064...  ->  9fd12aec...  ->  d0a25ab5...
chain 2 (msg, d=3):  903ba508...  ->  15fad08f...  ->  59c742c2...  -> [518fa46a...]
chain 3 (chk, d=1):  f116c335...  -> [5ae2a4ed...] ->  f13c3005...  ->  97474785...
chain 4 (chk, d=0): [57baf57f...] ->  be385679...  ->  d08e2be4...  ->  c1b5f1fd...

verifier walks the remaining (3 - d) steps on every chain... valid = True
```

(Your hex values will be different, because the secrets are random.)

---

## 8. The real scheme, step by step

Now the same thing with real sizes. Parameters:

| Symbol | Meaning | Value for `w = 16` |
|---|---|---|
| `n` | hash output size in bytes | 32 (SHA-256) |
| `w` | base of a digit = number of rungs per chain | 16 |
| `len1` | digits in the message hash: `ceil(8n / log2 w)` | 64 |
| `len2` | checksum digits (formula in section 6) | 3 |
| `len` | total chains: `len1 + len2` | 67 |

### Key generation

```text
for i in 0 .. len-1:
    sk[i] = 32 random bytes             (use a cryptographically secure RNG!)
    pk[i] = H^(w-1)(sk[i])
private key = sk[0..len-1]
public key  = pk[0..len-1]
```

### Turning a message into digits

```text
h       = H(message)                      # 32 bytes
d       = h split into len1 digits of log2(w) bits each, most significant first
C       = sum over i of (w - 1 - d[i])
d      += C written as len2 base-w digits, most significant first
```

Example for `w = 16`: the byte `0xA7` gives the digits `10` (`A`) and `7`.

### Signing

```text
for i in 0 .. len-1:
    sig[i] = H^(d[i])(sk[i])
```

### Verifying

```text
for i in 0 .. len-1:
    if H^(w-1-d[i])(sig[i]) != pk[i]:
        return INVALID
return VALID
```

That's the whole algorithm. The Python version in [`wots.py`](wots.py) has
these same three methods (`keygen`, `sign`, `verify`) and is about 60 lines of
actual code.

```python
from wots import WOTS

scheme = WOTS(w=16)
sk, pk = scheme.keygen()
sig = scheme.sign(sk, b"Hello, post-quantum world!")

scheme.verify(pk, b"Hello, post-quantum world!", sig)   # True
scheme.verify(pk, b"Hello, post-quantum world?", sig)   # False
```

> **A note on conventions.** Some texts flip the direction: they sign with
> `H^(w - d)(sk)` and verify with `H^d(sig)`. That works the same way (the
> checksum must then be computed the other way around too). Here we follow
> the convention of RFC 8391 (XMSS) and SPHINCS+: sign by walking `d` steps,
> verify by walking the remaining `w − 1 − d` steps.

---

## 9. The parameter w: size vs speed

`w` is the "knob" of WOTS. A bigger `w` means fewer, longer chains:

| `w` | bits per digit | chains (`len`) | signature size | avg. hashes to sign or verify |
|---:|---:|---:|---:|---:|
| 4 | 2 | 133 | 4 256 B | ~200 |
| 16 | 4 | 67 | 2 144 B | ~500 |
| 256 | 8 | 34 | 1 088 B | ~4 300 |

(Key generation always costs `len × (w − 1)` hashes: 399, 1 005 and 8 670.)

- **Small `w`:** bigger signatures, faster.
- **Large `w`:** smaller signatures, slower.

`w = 16` is the usual middle ground, and it's what XMSS and SPHINCS+ use. For
comparison, plain Lamport for 256 bits needs an 8 192-byte signature.

You can print these numbers yourself with `python3 wots.py`.

---

## 10. Why "one-time"? The key reuse attack

Every signature reveals **one rung on every chain**. Suppose you sign two
different messages with the same key. On chain `i`, one signature revealed rung
`a` and the other revealed rung `b`. The attacker now knows the **lower** of
the two, and from there can climb to any rung above it.

```text
signature 1 reveals:   sk → • → • → [•] → • → ... → pk      (rung 3)
signature 2 reveals:   sk → [•] → • → • → • → ... → pk      (rung 1)
attacker knows rung 1  ⇒  can produce rungs 1, 2, 3, ..., 15 on this chain
```

With every new signature, the attacker learns lower rungs on more chains,
**including the checksum chains**. Soon they can sign a message of their own
choice. The checksum doesn't help anymore, because the attacker already has low
rungs on the checksum chains too.

The [`attacks.py`](attacks.py) script demonstrates this. It signs 8 messages
with one `w = 4` key, then searches for a forged message:

```text
victim (wrongly) signed 8 messages with one key
found after 9 tries: b'Transfer everything to Mallory, ref 9'
forged signature valid? True
```

**Rule: one WOTS key pair signs exactly one message, ever.** Even signing the
same message twice is only safe if it really is byte-for-byte the same message.

The obvious next question is *"how do I sign more than one message then?"*.
The answer is a **Merkle tree**: generate many WOTS key pairs, hash all their
public keys into a tree, and publish only the tree's root as your long-term
public key. Each signature uses a fresh WOTS key plus a short proof that it
belongs to the tree. That is the **XMSS** scheme (stateful). **SPHINCS+**
goes further and removes the need to remember which keys you already used
(stateless).

---

## 11. Run the code

The same scheme is implemented twice, so pick the language you like:

- **Python** (this folder): stdlib only, you need Python 3.9+.
- **Rust** ([`rust/`](rust/README.md)): a library plus a `wots` command-line
  app. It shows every step and can sign and verify real files. The compiler
  itself stops you from signing twice with one key.

### Python

```bash
cd winternitz-ots

python3 wots.py               # sign & verify a message, print parameter sizes
python3 toy_example.py        # the hand example from section 7, with real hashes
python3 attacks.py            # missing-checksum forgery + key reuse forgery
python3 -m unittest -v test_wots.py
```

| File | What's inside |
|---|---|
| [`wots.py`](wots.py) | The complete scheme: `chain`, `to_base_w`, checksum, `keygen`, `sign`, `verify` |
| [`toy_example.py`](toy_example.py) | 3-digit message, `w = 4`, prints every chain |
| [`attacks.py`](attacks.py) | Attack 1: no checksum. Attack 2: key reuse |
| [`test_wots.py`](test_wots.py) | Unit tests, including the RFC 8391 parameter values |

### Rust

```bash
cd winternitz-ots/rust
cargo run -- demo                 # keygen, sign, verify, tampered message
cargo run -- toy                  # the hand example from section 7
cargo run -- attack-no-checksum   # section 5
cargo run -- attack-reuse         # section 10

cargo run -- keygen alice                  # alice.sk + alice.pk
cargo run -- sign alice.sk msg.txt         # msg.txt.sig, and alice.sk is destroyed
cargo run -- verify alice.pk msg.txt       # VALID
```

All commands and the code layout are described in [`rust/README.md`](rust/README.md).

### Exercises

1. In `toy_example.py`, change `MESSAGE` to `[3, 3, 3]`. What is the checksum?
   Which chains reveal the secret key itself?
2. In `attacks.py`, change `n_sigs` from 8 to 2. How many tries does the
   attacker need now? Try `w=16`.
3. Change `WOTS(w=16)` to `WOTS(w=256)` in `wots.py` and time it with
   `time python3 wots.py`. Does it match the table in section 9?
4. Delete the checksum (return `msg_digits` only in `digits()`). Which unit
   test catches it? Write one that would, if none does.
5. Harder: implement a Merkle tree over 8 WOTS public keys, so one root public
   key can verify 8 signatures. You have just built a mini XMSS.

---

## 12. Where WOTS is used in the real world

| Scheme | Standard | How it uses WOTS |
|---|---|---|
| **XMSS** | RFC 8391, NIST SP 800-208 | Merkle tree of WOTS+ keys; signer must keep state |
| **LMS / HSS** | RFC 8554, NIST SP 800-208 | Similar to XMSS, uses LM-OTS (a Winternitz variant) |
| **SPHINCS+ / SLH-DSA** | NIST FIPS 205 | Huge tree of trees with WOTS+; no state needed |

These are used for firmware and secure-boot signing, in some hardware security
modules, and are candidates for long-lived roots of trust.

Real schemes use **WOTS+**, which adds a small change to every hash step: each
`H` call also takes a public seed and an "address" (which key, which chain,
which step). This makes every step a slightly different function, so an
attack on one chain doesn't help with the others. It also allows using shorter
hashes safely. The core idea of chains, digits and a checksum is exactly what
you learned here.

---

## 13. Common beginner mistakes

| Mistake | Why it's bad |
|---|---|
| Forgetting the checksum | Anyone can forge "higher" messages from one signature (section 5). |
| Reusing a key | Forgeries after a few signatures (section 10). |
| Using `random` instead of `secrets` / OS randomness | Predictable secret keys mean anyone can recompute them. |
| Signing the raw message instead of its hash | Messages have different lengths; the digit count must be fixed. Always hash first. |
| Mixing conventions (`H^d` vs `H^(w-d)`) between signer and verifier | Every signature fails to verify, or worse, the checksum goes the wrong way. |
| Thinking "post-quantum" means "secure no matter what" | It's only as good as the hash function and the rules above. |

---

## 14. Glossary

- **Hash function `H`**: turns any input into a fixed-size fingerprint; can't be run backwards.
- **Hash chain**: `x, H(x), H(H(x)), …`, a ladder you can climb up but not down.
- **`w` (Winternitz parameter)**: number of rungs per chain; each chain signs one base-`w` digit.
- **Digit**: a group of `log2(w)` bits interpreted as a number from 0 to `w − 1`.
- **Checksum**: extra digits that go down when message digits go up; blocks forgery.
- **One-time signature (OTS)**: a key pair that may sign only one message.
- **Merkle tree**: a tree of hashes that lets one small root vouch for many public keys.
- **Post-quantum**: designed to remain secure even against large quantum computers.

---

## 15. Further reading

- R. Merkle, *A Certified Digital Signature* (1979/1989): the original
  description of the Winternitz idea.
- [RFC 8391: XMSS](https://www.rfc-editor.org/rfc/rfc8391): section 3 is a
  precise WOTS+ specification; good to read after this tutorial.
- [RFC 8554: LMS](https://www.rfc-editor.org/rfc/rfc8554)
- [NIST FIPS 205: SLH-DSA (SPHINCS+)](https://csrc.nist.gov/pubs/fips/205/final)
- A. Hülsing, *W-OTS+: Shorter Signatures for Hash-Based Signature Schemes* (2013).
- [Understanding the Winternitz One-Time Signature Scheme](https://hackmd.io/@0xdeveloperuche/Bk8UzubUel):
  a short article with a Rust implementation. Note that it leaves out the
  checksum, which section 5 here explains is needed for security.

---

*The code in this folder is for learning only. It is not constant-time and has
no protection against key reuse. Use an audited library for anything real.*
