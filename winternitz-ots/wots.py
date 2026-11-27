"""
Winternitz One-Time Signature (WOTS) - an educational implementation.

Only the Python standard library is used, so you can read every line and run
it anywhere with `python3`.

    from wots import WOTS
    scheme = WOTS(w=16)
    sk, pk = scheme.keygen()
    sig = scheme.sign(sk, b"hello")
    assert scheme.verify(pk, b"hello", sig)

WARNING: this code is for learning. It is not constant-time, has no protection
against key reuse, and skips the tweaks (seeds, addresses) that real schemes
like WOTS+ / XMSS / SPHINCS+ add. Do not use it to protect anything real.
"""

import hashlib
import math
import secrets

N = 32  # bytes: SHA-256 output size, also the size of every key/sig element


def H(data: bytes) -> bytes:
    """Our one-way function: SHA-256."""
    return hashlib.sha256(data).digest()


def chain(x: bytes, steps: int) -> bytes:
    """Apply H to x `steps` times:  H(H(...H(x)...)).

    steps == 0 returns x unchanged.
    """
    for _ in range(steps):
        x = H(x)
    return x


def to_base_w(data: bytes, w: int, out_len: int) -> list[int]:
    """Split `data` into `out_len` digits in base w (most significant first).

    w must be 4, 16 or 256 so that a digit is 2, 4 or 8 bits and digits never
    straddle a byte boundary.
    """
    log_w = int(math.log2(w))
    digits = []
    bits = 0  # bit buffer
    nbits = 0  # how many bits are in the buffer
    i = 0
    while len(digits) < out_len:
        if nbits < log_w:
            bits = (bits << 8) | data[i]
            i += 1
            nbits += 8
        nbits -= log_w
        digits.append((bits >> nbits) & (w - 1))
    return digits


class WOTS:
    def __init__(self, w: int = 16):
        if w not in (4, 16, 256):
            raise ValueError("w must be 4, 16 or 256")
        self.w = w
        self.log_w = int(math.log2(w))
        # len1: how many base-w digits a 256-bit message hash has
        self.len1 = math.ceil(8 * N / self.log_w)
        # len2: how many base-w digits the checksum needs.
        # Largest possible checksum is len1 * (w - 1).
        self.len2 = math.floor(math.log2(self.len1 * (w - 1)) / self.log_w) + 1
        # total number of hash chains
        self.len = self.len1 + self.len2

    # ------------------------------------------------------------------ #
    # Turning a message into the list of "how far to walk" numbers.
    # ------------------------------------------------------------------ #
    def checksum_digits(self, msg_digits: list[int]) -> list[int]:
        """Checksum = sum of (w-1 - d) over all message digits, in base w."""
        csum = sum(self.w - 1 - d for d in msg_digits)
        out = []
        for _ in range(self.len2):
            out.append(csum % self.w)
            csum //= self.w
        return out[::-1]  # most significant digit first

    def digits(self, message: bytes) -> list[int]:
        """Hash the message, split into base-w digits, append checksum."""
        msg_digits = to_base_w(H(message), self.w, self.len1)
        return msg_digits + self.checksum_digits(msg_digits)

    # ------------------------------------------------------------------ #
    # The three algorithms.
    # ------------------------------------------------------------------ #
    def keygen(self) -> tuple[list[bytes], list[bytes]]:
        """Private key: `len` random 32-byte strings.
        Public key: each of them hashed w-1 times (the top of each chain)."""
        sk = [secrets.token_bytes(N) for _ in range(self.len)]
        pk = [chain(s, self.w - 1) for s in sk]
        return sk, pk

    def sign(self, sk: list[bytes], message: bytes) -> list[bytes]:
        """For chain i, walk d_i steps up from the private key."""
        return [chain(s, d) for s, d in zip(sk, self.digits(message))]

    def verify(self, pk: list[bytes], message: bytes, sig: list[bytes]) -> bool:
        """Finish each walk: (w-1 - d_i) more steps must land on pk_i."""
        if len(sig) != self.len:
            return False
        d = self.digits(message)
        return all(
            chain(s, self.w - 1 - d_i) == p for s, d_i, p in zip(sig, d, pk)
        )

    def describe(self) -> str:
        sig_bytes = self.len * N
        return (
            f"WOTS with w={self.w}: len1={self.len1}, len2={self.len2}, "
            f"len={self.len} chains, signature = {sig_bytes} bytes"
        )


if __name__ == "__main__":
    for w in (4, 16, 256):
        print(WOTS(w).describe())
    print()

    scheme = WOTS(w=16)
    sk, pk = scheme.keygen()
    msg = b"Hello, post-quantum world!"
    sig = scheme.sign(sk, msg)
    print("message:   ", msg)
    print("digits:    ", scheme.digits(msg))
    print("valid?     ", scheme.verify(pk, msg, sig))
    print("tampered?  ", scheme.verify(pk, b"Hello, post-quantum world?", sig))
