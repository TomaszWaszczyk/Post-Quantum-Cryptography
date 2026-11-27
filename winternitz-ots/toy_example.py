"""
A tiny WOTS you can follow by eye.

Instead of hashing a real message, we sign a "message" made of just 3 digits
in base w = 4 (each digit is 0, 1, 2 or 3). This is the same worked example as
in the tutorial (README.md, section 6), so you can compare the output with the
text.

Run:  python3 toy_example.py
"""

import secrets

from wots import chain

W = 4
MESSAGE = [2, 0, 3]  # our 3-digit "message"
LEN2 = 2  # checksum digits: max checksum is 3 * (4-1) = 9 = "21" in base 4


def short(b: bytes) -> str:
    return b.hex()[:8] + "..."


def checksum(msg):
    csum = sum(W - 1 - d for d in msg)
    digits = []
    for _ in range(LEN2):
        digits.append(csum % W)
        csum //= W
    return digits[::-1], sum(W - 1 - d for d in msg)


cs_digits, cs_value = checksum(MESSAGE)
all_digits = MESSAGE + cs_digits
print(f"message digits : {MESSAGE}")
print(f"checksum       : (3-2)+(3-0)+(3-3) = {cs_value} -> base 4 = {cs_digits}")
print(f"all digits     : {all_digits}   ({len(all_digits)} chains)\n")

# Key generation
sk = [secrets.token_bytes(32) for _ in all_digits]
pk = [chain(s, W - 1) for s in sk]

print("Each chain: sk = step 0 -> step 1 -> step 2 -> step 3 = pk")
print("[*] marks the value published in the signature\n")
for i, (s, d) in enumerate(zip(sk, all_digits)):
    row = []
    for step in range(W):
        v = short(chain(s, step))
        row.append(f"[{v}]" if step == d else f" {v} ")
    label = "msg" if i < len(MESSAGE) else "chk"
    print(f"chain {i} ({label}, d={d}): " + " -> ".join(row))

# Sign / verify
sig = [chain(s, d) for s, d in zip(sk, all_digits)]
ok = all(chain(sg, W - 1 - d) == p for sg, d, p in zip(sig, all_digits, pk))
print(f"\nverifier walks the remaining (3 - d) steps on every chain... valid = {ok}")
