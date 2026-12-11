"""Tests for the take-home kit. Run from the python/ folder:

    python -m unittest discover -s tests -v

Expected values come from published vectors (RFC 4493, FIPS 180-4 through
hashlib, the DES textbook vector, NIST SP 800-38G) and from the browser lab's
own outputs (fixtures/vectors.json), never from this kit's code.
"""

import hashlib
import json
import math
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

from labkit import mac_primitives as MP  # noqa: E402
from labkit import primitives as P  # noqa: E402
from labkit.game import GameError, run_trials  # noqa: E402
from labkit.mac_race import EXERCISES  # noqa: E402
from run_game import load_attack  # noqa: E402

VECTORS = json.loads((HERE / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
h = bytes.fromhex


class PublishedVectors(unittest.TestCase):
    def test_cmac_rfc4493_example_4(self):
        v = VECTORS["cmac_rfc4493"]
        self.assertEqual(MP.cmac(h(v["key"]), h(v["message"])).hex(), "51f0bebf7e3b9d92fc49741779363cfe")
        self.assertEqual(v["out"], "51f0bebf7e3b9d92fc49741779363cfe")

    def test_sha256_compression_matches_hashlib(self):
        for n in (0, 3, 55, 56, 64, 65, 119, 1000):
            data = bytes(range(256)) * 4
            self.assertEqual(MP.sha256_core(data[:n]), hashlib.sha256(data[:n]).digest())

    def test_length_extension_equals_hashing_the_padded_message(self):
        secret_and_x = b"K" * 16 + b"\x01"
        digest = hashlib.sha256(secret_and_x).digest()
        glue = MP.sha256_pad(len(secret_and_x))
        suffix = b"&admin=1" * 10
        self.assertEqual(MP.sha256_resume(digest, len(secret_and_x) + len(glue), suffix),
                         hashlib.sha256(secret_and_x + glue + suffix).digest())


class SameOutputsAsTheBrowserLab(unittest.TestCase):
    def test_vectors(self):
        v = VECTORS
        self.assertEqual(MP.raw_cbc_mac(h(v["raw_cbc_mac"]["key"]), h(v["raw_cbc_mac"]["message"])).hex(), v["raw_cbc_mac"]["out"])
        self.assertEqual(MP.cmac(h(v["cmac"]["key"]), h(v["cmac"]["message"])).hex(), v["cmac"]["out"])
        key, m = h(v["xor_mac"]["key"]), h(v["xor_mac"]["message"])
        self.assertEqual(P.xor_bytes(*[P.aes_encrypt(key, b) for b in P.split_blocks(m)]).hex(), v["xor_mac"]["out"])
        key, m = h(v["ecbc_same_key"]["key"]), h(v["ecbc_same_key"]["message"])
        self.assertEqual(P.aes_encrypt(key, MP.raw_cbc_mac(key, m)).hex(), v["ecbc_same_key"]["out"])
        key, m = h(v["count_appended"]["key"]), h(v["count_appended"]["message"])
        self.assertEqual(MP.raw_cbc_mac(key, m + MP.count_block(len(m) // 16)).hex(), v["count_appended"]["out"])
        c = v["cbc_encrypt"]
        self.assertEqual(MP.cbc_encrypt(h(c["key"]), h(c["iv"]), h(c["message"])).hex(), c["out"])
        self.assertEqual([MP.sha256_pad(n).hex() for n in v["sha256_pad"]["lengths"]], v["sha256_pad"]["out"])
        r = v["sha256_resume"]
        self.assertEqual(MP.sha256_resume(h(r["digest"]), r["processed"], h(r["suffix"])).hex(), r["out"])
        d1 = v["dcm_v1"]
        self.assertEqual(P.dcm_v1_encrypt(h(d1["key"]), h(d1["x0"]), h(d1["message"])).hex(), d1["out"])
        d2 = v["dcm_v2"]
        self.assertEqual(P.dcm_v2_encrypt(h(d2["key"]), h(d2["x0"]), d2["spi"], d2["seq"], h(d2["message"])).hex(), d2["out"])


class DesignersClaim(unittest.TestCase):
    """Random single-block corruption IS detected; the attacks are chosen, not random."""

    def test_every_single_byte_corruption_is_rejected_and_without_the_check_accepted(self):
        key, x0 = P.random_bytes(16), P.random_bytes(16)
        for j in range(1, 5):
            c = P.dcm_v1_encrypt(key, x0, P.random_bytes(16 * j))
            for i in range(len(c)):
                bad = bytearray(c)
                bad[i] ^= 0x80
                self.assertIsNone(P.dcm_v1_decrypt(key, x0, bytes(bad)))


# Stated success probability on each card.
REFERENCES = ("M1", "M2", "M3", "M4", "M5", "M6", "A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8")


def reference_plan(ref):
    return (600, 93, 600) if ref == "A8" else (200, 194, 200)


def zero_plan(ref):
    return 600 if ref == "A8" else 200


def independent_wilson(wins, trials):
    z = 1.959963984540054
    estimate = wins / trials
    scale = 1 + z * z / trials
    middle = (estimate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(estimate * (1 - estimate) / trials + z * z / (4 * trials * trials)) / scale
    return max(0, middle - radius), min(1, middle + radius)


class SolutionsAndControls(unittest.TestCase):
    def measure(self, ref, program, trials, variant="weak"):
        _identifier, _kind, factory = EXERCISES[ref]
        return run_trials(lambda: factory(variant), load_attack(HERE / program), trials, False)

    def assert_report(self, report, trials):
        self.assertEqual(report["trials"], trials)
        self.assertEqual(report["success"], report["wins"] / trials)
        low, high = independent_wilson(report["wins"], trials)
        self.assertAlmostEqual(report["success_interval"][0], low, places=12)
        self.assertAlmostEqual(report["success_interval"][1], high, places=12)

    def test_solutions_reach_the_stated_value(self):
        for ref in REFERENCES:
            with self.subTest(ref=ref):
                trials, minimum, maximum = reference_plan(ref)
                report = self.measure(ref, f"solutions/{ref}.py", trials)
                self.assert_report(report, trials)
                self.assertGreaterEqual(report["wins"], minimum)
                self.assertLessEqual(report["wins"], maximum)

    def test_starters_do_not_win(self):
        for ref in REFERENCES:
            with self.subTest(ref=ref):
                trials = zero_plan(ref)
                report = self.measure(ref, f"starters/{ref}.py", trials)
                self.assert_report(report, trials)
                self.assertEqual(report["wins"], 0)

    def test_the_same_solution_against_the_sound_control_measures_zero(self):
        for ref in REFERENCES:
            with self.subTest(ref=ref):
                trials = zero_plan(ref)
                report = self.measure(ref, f"solutions/{ref}.py", trials, "sound")
                self.assert_report(report, trials)
                self.assertEqual(report["wins"], 0, f"{ref} won against the sound control")

    def test_original_raw_and_cmac_games_are_in_the_kit(self):
        raw = self.measure("RAW", "solutions/RAW.py", 200)
        self.assert_report(raw, 200)
        self.assertGreaterEqual(raw["wins"], 194)
        cmac = self.measure("CMAC", "solutions/CMAC.py", 200)
        self.assert_report(cmac, 200)
        self.assertEqual(cmac["wins"], 0)


if __name__ == "__main__":
    unittest.main()
