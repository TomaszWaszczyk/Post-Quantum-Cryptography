"""
Two attacks every WOTS user must understand.

  1. Forgery when the checksum is missing.
  2. Forgery when a key is used more than once.

Both use the same fact: anyone can walk a hash chain UP (apply H more times),
nobody can walk it DOWN (undo H).

Run:  python3 attacks.py
"""

import secrets

from wots import WOTS, chain, to_base_w


def attack_without_checksum():
    print("=" * 70)
    print("ATTACK 1: WOTS without a checksum")
    print("=" * 70)

    w = 16
    scheme = WOTS(w)

    # To keep the story concrete, the victim signs a 32-byte NUMBER directly
    # (think: "amount to pay", or a digest the verifier receives as-is).
    def digits_no_checksum(value: bytes) -> list[int]:
        return to_base_w(value, w, scheme.len1)

    amount = 10
    value = amount.to_bytes(32, "big")
    d = digits_no_checksum(value)

    # --- broken scheme: only the len1 message chains ---------------------
    sk = [secrets.token_bytes(32) for _ in range(scheme.len1)]
    pk = [chain(s, w - 1) for s in sk]
    sig = [chain(s, di) for s, di in zip(sk, d)]
    print(f"victim signs amount = {amount}  (last digits in base 16: {d[-2:]})")

    # Attacker wants amount = 0xFF...FF. Every target digit is >= the signed
    # digit, so it just keeps hashing each signature element upward.
    big = (2**256 - 1).to_bytes(32, "big")
    t = digits_no_checksum(big)
    forged = [chain(s, ti - di) for s, ti, di in zip(sig, t, d)]
    ok = all(chain(f, w - 1 - ti) == p for f, ti, p in zip(forged, t, pk))
    print(f"attacker forges amount = 2^256 - 1 ... valid? {ok}   <-- broken!")

    # --- proper scheme: same trick, but now with checksum chains ---------
    sk, pk = scheme.keygen()
    full_d = d + scheme.checksum_digits(d)
    sig = [chain(s, di) for s, di in zip(sk, full_d)]
    full_t = t + scheme.checksum_digits(t)
    print(f"with checksum: signed checksum digits {full_d[-scheme.len2:]}, "
          f"needed for forgery {full_t[-scheme.len2:]}")
    # The attacker can only walk UP; where the target is lower it is stuck.
    stuck = [i for i, (ti, di) in enumerate(zip(full_t, full_d)) if ti < di]
    print(f"chains the attacker would have to walk DOWN: {stuck}")
    forged = [chain(s, max(ti - di, 0)) for s, ti, di in zip(sig, full_t, full_d)]
    ok = all(chain(f, w - 1 - ti) == p for f, ti, p in zip(forged, full_t, pk))
    print(f"forgery valid? {ok}   <-- checksum saves us\n")


def attack_key_reuse():
    print("=" * 70)
    print("ATTACK 2: signing many messages with the SAME key")
    print("=" * 70)

    # Small w makes the effect visible quickly; real w only makes it slower.
    scheme = WOTS(w=4)
    sk, pk = scheme.keygen()
    n_sigs = 8

    # For every chain, the attacker keeps the LOWEST step seen so far.
    lowest = [None] * scheme.len  # (step, value)
    for k in range(n_sigs):
        msg = f"harmless message #{k}".encode()
        sig = scheme.sign(sk, msg)
        for i, (val, step) in enumerate(zip(sig, scheme.digits(msg))):
            if lowest[i] is None or step < lowest[i][0]:
                lowest[i] = (step, val)
    print(f"victim (wrongly) signed {n_sigs} messages with one key "
          f"({scheme.describe()})")
    print("lowest known step per chain:", [s for s, _ in lowest])

    # Attacker now searches for a NEW message it can sign.
    for attempt in range(1, 2_000_000):
        target = f"Transfer everything to Mallory, ref {attempt}".encode()
        td = scheme.digits(target)  # includes the checksum!
        if all(t >= s for t, (s, _) in zip(td, lowest)):
            forged = [chain(v, t - s) for t, (s, v) in zip(td, lowest)]
            print(f"found after {attempt} tries: {target!r}")
            print("forged signature valid?", scheme.verify(pk, target, forged))
            break
    else:
        print("no forgery found in this run (try again or sign more messages)")
    print("The checksum does not help here: the attacker has low points on the")
    print("checksum chains too. That is why it is a ONE-TIME signature.\n")


if __name__ == "__main__":
    attack_without_checksum()
    attack_key_reuse()
