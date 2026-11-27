"""Run:  python3 -m unittest -v test_wots.py"""

import unittest

from wots import WOTS, chain, to_base_w


class TestWOTS(unittest.TestCase):
    def test_parameters_match_rfc8391_for_w16(self):
        s = WOTS(16)
        self.assertEqual((s.len1, s.len2, s.len), (64, 3, 67))

    def test_parameters_w256(self):
        s = WOTS(256)
        self.assertEqual((s.len1, s.len2, s.len), (32, 2, 34))

    def test_base_w(self):
        self.assertEqual(to_base_w(bytes([0x12, 0x34]), 16, 4), [1, 2, 3, 4])
        self.assertEqual(to_base_w(bytes([0b11_10_01_00]), 4, 4), [3, 2, 1, 0])
        self.assertEqual(to_base_w(bytes([7, 200]), 256, 2), [7, 200])

    def test_chain_composes(self):
        x = b"x" * 32
        self.assertEqual(chain(chain(x, 3), 4), chain(x, 7))
        self.assertEqual(chain(x, 0), x)

    def test_sign_verify_all_w(self):
        for w in (4, 16, 256):
            s = WOTS(w)
            sk, pk = s.keygen()
            sig = s.sign(sk, b"msg")
            self.assertTrue(s.verify(pk, b"msg", sig))
            self.assertFalse(s.verify(pk, b"msh", sig))

    def test_tampered_signature_rejected(self):
        s = WOTS(16)
        sk, pk = s.keygen()
        sig = s.sign(sk, b"msg")
        sig[5] = bytes(32)
        self.assertFalse(s.verify(pk, b"msg", sig))

    def test_wrong_length_rejected(self):
        s = WOTS(16)
        sk, pk = s.keygen()
        self.assertFalse(s.verify(pk, b"msg", s.sign(sk, b"msg")[:-1]))

    def test_checksum_goes_down_when_message_goes_up(self):
        s = WOTS(16)
        low = [0] * s.len1
        high = [1] + [0] * (s.len1 - 1)
        to_int = lambda ds: int("".join(f"{d:x}" for d in ds), 16)
        self.assertLess(to_int(s.checksum_digits(high)), to_int(s.checksum_digits(low)))


if __name__ == "__main__":
    unittest.main()
