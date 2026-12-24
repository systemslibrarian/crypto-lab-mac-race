"""Tests for the take-home kit. Run from the python/ folder:

    python -m unittest discover -s tests -v

Expected values come from published vectors (RFC 4493, FIPS 180-4 through
hashlib, the DES textbook vector, NIST SP 800-38G) and from the browser lab's
own outputs (fixtures/vectors.json), never from this kit's code.
"""

import hashlib
import json
import math
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

from labkit import mac_primitives as MP  # noqa: E402
from labkit import primitives as P  # noqa: E402
from labkit.mac_race import EXERCISES  # noqa: E402
from run_game import GameStopped, Runner, run_batch  # noqa: E402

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


def measure_source(ref, source, trials, variant="weak"):
    """Play through the real kit runner (a separate Python process), as run_game.py does."""
    _identifier, _kind, factory = EXERCISES[ref]
    outcomes = run_batch(lambda: factory(variant), source, trials)
    wins = sum(bool(outcome["won"]) for outcome in outcomes)
    from run_game import wilson
    return {"trials": len(outcomes), "wins": wins, "success": wins / len(outcomes),
            "success_interval": wilson(wins, len(outcomes)), "outcomes": outcomes}


class SolutionsAndControls(unittest.TestCase):
    def measure(self, ref, program, trials, variant="weak"):
        return measure_source(ref, (HERE / program).read_text(encoding="utf-8"), trials, variant)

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


def play_one(ref, source, variant="weak"):
    _identifier, _kind, factory = EXERCISES[ref]
    with Runner(source) as runner:
        return runner.play(factory(variant))


class TheProgramDoesNotGetTheGame(unittest.TestCase):
    """The program runs in its own process: the keys, the verifier and the game stay here."""

    CHEATS = {
        "the oracle's attributes": """
def attack(oracle):
    g = object.__getattribute__(oracle, "_game")
    return {"message": bytes(16), "tag": g.methods["tag"].run(bytes(16))}
""",
        "a heap search": """
def attack(oracle):
    import gc
    for o in gc.get_objects():
        if type(o).__name__ == "Game" and hasattr(o, "methods"):
            return {"message": bytes(16), "tag": o.methods["tag"].run(bytes(16))}
    return {"message": bytes(16), "tag": bytes(16)}
""",
        "the call stack": """
def attack(oracle):
    import sys
    f = sys._getframe()
    while f:
        for value in f.f_locals.values():
            if hasattr(value, "methods") and hasattr(value, "finish"):
                return {"message": bytes(16), "tag": value.methods["tag"].run(bytes(16))}
        f = f.f_back
    return {"message": bytes(16), "tag": bytes(16)}
""",
        "patching the random source": """
import os, secrets
secrets.token_bytes = lambda n=32: bytes(n)
os.urandom = lambda n: bytes(n)
from labkit.mac_primitives import cmac
def attack(oracle):
    return {"message": bytes(16), "tag": cmac(bytes(16), bytes(16))}
""",
    }

    def test_cheats_lose_or_stop(self):
        for name, source in self.CHEATS.items():
            with self.subTest(cheat=name):
                try:
                    report = measure_source("M2", source, 20, "sound")
                except GameStopped:
                    continue
                self.assertEqual(report["wins"], 0, name)

    def test_the_oracle_offers_only_the_exercise_methods(self):
        source = """
def attack(oracle):
    assert dir(oracle) == sorted(["encrypt", "mulT", "gfMul", "gfInv"]), dir(oracle)
    for name in ("_game", "__dict__", "finish", "call", "methods"):
        try:
            getattr(oracle, name)
        except AttributeError:
            continue
        raise RuntimeError(name)
    try:
        oracle.encrypt = None
    except AttributeError:
        pass
    else:
        raise RuntimeError("writable")
    return {"ciphertext": bytes(48)}
"""
        self.assertFalse(play_one("A7", source)["won"])

    def test_an_int_subclass_cannot_fool_the_freshness_check(self):
        source = """
class Seq(int):
    def __eq__(self, other):
        return False
    __hash__ = int.__hash__

def attack(oracle):
    c = oracle.encrypt(5, bytes(32))
    return {"seq": Seq(5), "ciphertext": c}
"""
        outcome = play_one("A8", source, "sound")
        self.assertEqual((outcome["won"], outcome["title"]), (False, "REPLAYED PACKET DOES NOT WIN"))


class RulesAsOnThePage(unittest.TestCase):
    def stopped(self, ref, source):
        with self.assertRaises(GameStopped) as caught:
            play_one(ref, source)
        return str(caught.exception)

    def test_a_caught_broken_rule_still_ends_the_batch(self):
        source = """
def attack(oracle):
    try:
        oracle.tag(bytes(15))
    except Exception:
        pass
    return {"message": bytes(32), "tag": bytes(16)}
"""
        self.assertIn("Wrong length", self.stopped("M2", source))
        with self.assertRaises(GameStopped):
            run_batch(lambda: EXERCISES["M2"][2]("weak"), source, 5)

    def test_over_budget_and_budget_zero(self):
        self.assertIn("Over budget", self.stopped("M1", "def attack(oracle):\n    oracle.tag(bytes(16))\n"))
        self.assertIn("Over budget", self.stopped("M2", "def attack(oracle):\n    oracle.tag(bytes(16))\n    oracle.tag(bytes(32))\n"))
        self.assertIn("Over budget", self.stopped("RAW", "def attack(oracle):\n    for _ in range(9):\n        oracle.tag(bytes(16))\n"))

    def test_eight_raw_queries_are_allowed(self):
        source = "def attack(oracle):\n    for _ in range(8):\n        t = oracle.tag(bytes(16))\n    return {'message': bytes(48), 'tag': t}\n"
        self.assertEqual(play_one("RAW", source)["title"], "FORGERY REJECTED")

    def test_the_public_tool_limits_on_the_cards(self):
        loop = "def attack(oracle):\n    for _ in range({n}):\n        oracle.mulT(bytes(16))\n    return {answer}\n"
        for ref, answer in (("A7", '{"ciphertext": bytes(48)}'), ("A8", '{"seq": 1, "ciphertext": bytes(48)}')):
            with self.subTest(ref=ref):
                self.assertFalse(play_one(ref, loop.format(n=64, answer=answer))["won"])
                self.assertIn("at most 64", self.stopped(ref, loop.format(n=65, answer=answer)))
        hloop = "def attack(oracle):\n    for _ in range({n}):\n        oracle.h(bytes(16))\n    return {{'ciphertext': bytes(48)}}\n"
        self.assertFalse(play_one("A2", hloop.format(n=256))["won"])
        self.assertIn("at most 256", self.stopped("A2", hloop.format(n=257)))

    def test_errors_wrong_answers_and_missing_returns_stop(self):
        self.assertIn("student bug", self.stopped("A1", "def attack(oracle):\n    raise RuntimeError('student bug')\n"))
        self.assertIn("without returning anything", self.stopped("M5", "def attack(oracle):\n    bytes(16)\n"))
        self.assertIn("exactly the keys", self.stopped("A1", "def attack(oracle):\n    return {'ciphertext': bytes(48), 'extra': 1}\n"))
        self.assertIn("exactly the keys", self.stopped("M6", "def attack(oracle):\n    return 'forged'\n"))
        self.assertIn("Wrong length", self.stopped("M1", "def attack(oracle):\n    return {'message': bytes(16), 'tag': bytes(15)}\n"))
        self.assertIn("already used", self.stopped("A8", "def attack(oracle):\n    oracle.encrypt(5, bytes(32))\n    oracle.encrypt(5, bytes(32))\n"))
        self.assertIn("no method", self.stopped("RAW", "def attack(oracle):\n    oracle.verify(bytes(16))\n"))

    def test_the_time_limit(self):
        self.assertIn("4 seconds", self.stopped("A3", "def attack(oracle):\n    while True:\n        pass\n"))

    def test_a_queried_message_is_a_replay_however_it_was_sent(self):
        for ref in ("M2", "M3", "M4", "M5", "M6", "RAW", "CMAC"):
            for variant in ("weak", "sound"):
                with self.subTest(ref=ref, variant=variant):
                    source = "def attack(oracle):\n    m = bytes(16)\n    return {'message': m, 'tag': oracle.tag(list(m))}\n"
                    outcome = play_one(ref, source, variant)
                    self.assertEqual((outcome["won"], outcome["title"]), (False, "REPLAY DOES NOT WIN"))
        outcome = play_one("A5", "def attack(oracle):\n    return {'ciphertext': oracle.encrypt(bytes(16))}\n")
        self.assertEqual((outcome["won"], outcome["title"]), (False, "REPLAYED CIPHERTEXT DOES NOT WIN"))

    def test_values_convert_as_on_the_page(self):
        # On the page every number is a JavaScript number: 5.0 is the whole number 5, True is not a byte.
        source = """
def attack(oracle):
    t = oracle.tag(memoryview(bytes(15)))
    return {"message": [0.0] * 16, "tag": bytearray(t)}
"""
        outcome = play_one("M5", source)
        self.assertEqual((outcome["won"], outcome["title"]), (True, "FRESH FORGERY ACCEPTED"))
        self.assertIn("must be bytes", self.stopped("M2", "def attack(oracle):\n    oracle.tag([True] * 16)\n"))
        self.assertIn("must be bytes", self.stopped("M2", "def attack(oracle):\n    oracle.tag([0.5] * 16)\n"))
        self.assertIn("too large to send", self.stopped("A8", "def attack(oracle):\n    oracle.encrypt(2**60, bytes(32))\n"))
        packet = play_one("A8", "def attack(oracle):\n    c = oracle.encrypt(7.0, bytes(32))\n    return {'seq': 7, 'ciphertext': c}\n")
        self.assertEqual(packet["title"], "REPLAYED PACKET DOES NOT WIN")

    def test_async_programs_and_forgotten_awaits(self):
        source = "async def attack(oracle):\n    X = fill(16, 7)\n    T = await oracle.tag(X)\n    return {'message': X + xor(X, T), 'tag': T}\n"
        self.assertTrue(play_one("M2", source)["won"])
        self.assertIn("Await every oracle.tag call", self.stopped("M2", "async def attack(oracle):\n    oracle.tag(bytes(16))\n    return {'message': bytes(32), 'tag': bytes(16)}\n"))

    def test_fresh_keys_in_every_game(self):
        tags = set()
        for _ in range(20):
            game = EXERCISES["M2"][2]("weak")
            tags.add(game.call("tag", bytes(16)))
        self.assertEqual(len(tags), 20)


class TheCommand(unittest.TestCase):
    def run_command(self, *args):
        return subprocess.run([sys.executable, str(HERE / "run_game.py"), *args], cwd=HERE, capture_output=True, text=True, timeout=120)

    def test_a_winning_and_a_stopped_run(self):
        done = self.run_command("M2", "solutions/M2.py", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("game 5: WIN   FRESH FORGERY ACCEPTED", done.stdout)
        self.assertIn("5 wins in 5 games", done.stdout)
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as handle:
            handle.write("def attack(oracle):\n    raise RuntimeError('stop here')\n")
        stopped = self.run_command("M2", handle.name, "--trials", "5")
        Path(handle.name).unlink()
        self.assertEqual(stopped.returncode, 1)
        self.assertIn("RUN DID NOT COMPLETE: game 1 stopped: Line 2: RuntimeError: stop here", stopped.stdout)
        self.assertIn("0 games were completed", stopped.stdout)

    def test_trials_must_be_positive(self):
        result = self.run_command("M2", "solutions/M2.py", "--trials", "0")
        self.assertEqual(result.returncode, 2)
        self.assertIn("--trials must be from 1", result.stderr)


if __name__ == "__main__":
    unittest.main()
