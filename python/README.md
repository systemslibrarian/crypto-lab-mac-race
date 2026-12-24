# MAC Race — take-home Python kit

Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).
The exercises build on Mihir Bellare's public lecture notes and videos
(UCSD CSE 207; <https://cseweb.ucsd.edu/~mihir/teaching.html>).

The same sixteen games as the lab’s **Challenge** (RAW, CMAC, M1–M6, A1–A8), run on
your own computer. Your program is the same in both places:

```python
def attack(oracle) -> dict[str, bytes]:
    X = fill(16, 7)
    T = oracle.tag(X)
    return {"message": X + xor(X, T), "tag": T}
```

## Setup

Python 3.10 or newer, and the `cryptography` package (for AES, CBC, CMAC and DES;
nothing in this kit hand-rolls a block cipher):

```bash
pip install cryptography
```

## Run a game

```bash
python run_game.py --list                       # the exercises
python run_game.py M2 starters/M2.py            # a starter: never forges
python run_game.py A6 my_attack.py --trials 500
python run_game.py A6 solutions/A6.py --sound   # the same attack once the flaw is removed
```

The report gives the forgery success rate and a Wilson 95% interval, exactly as
the lab page does. A sample is not a proof:
compare it with your own calculation. With 20 games or fewer it also prints each
game's result, in the page's words (for example `FRESH FORGERY ACCEPTED` or
`REPLAY DOES NOT WIN`).

The rules are the page's. Your program runs in a separate Python process and gets
only an `oracle` with the exercise's methods; the keys, the verifier and the game
stay in `run_game.py`'s own process. Each game has 4 seconds. Going over the budget,
a wrong length or type, an error in your program, or a wrong answer shape ends the
game and the whole batch, even when your program catches the error, and that game
is never counted as a loss.

Helpers already in scope, with no import (the browser editor has the same seven):
`hex`, `xor`, `blocks`, `concat`, `equal`, `complement`, `fill`. `hex("00ff")`
parses hexadecimal text; `bytes.hex()` performs the reverse. Python itself gives
you `bytes(16)`, slicing, and big-endian `int.to_bytes`/`int.from_bytes`.

## What is here

| Folder | Contents |
|---|---|
| `oracle.py` | Public fresh-game and deterministic fixture adapters. |
| `starters/` | One starter per exercise: the right shape, no attack. |
| `solutions/` | One worked solution per exercise, with the reasoning as comments. The solutions are public on purpose: these exercises are practice, not graded assessment. |
| `labkit/` | The games (`mac_race.py`), CBC/CMAC/SHA-256 resumption (`mac_primitives.py`), and three files shared byte for byte with Hidden Bit's kit: the harness (`game.py`), AES/DES/GF/Dual Counter Mode (`primitives.py`) and the helpers (`helpers.py`, the same file the browser loads). |
| `fixtures/vectors.json` | Outputs of the lab's JavaScript constructions under fixed keys. |
| `tests/` | `python -m unittest discover -s tests` checks the primitives against published vectors (RFC 4493 CMAC; SHA-256 against hashlib), reproduces every fixture byte for byte, checks that every single-byte corruption of a DCM ciphertext is rejected, runs every solution, starter and sound control through `run_game.py`'s separate process, and checks the rules, limits and refusals, and that a program cannot reach the game. |

A6–A8 are Dual Counter Mode, designed by M. Boyle and C. Salter (NSA, 2001);
the attacks are from P. Donescu, V. D. Gligor and D. Wagner,
[“A Note on NSA's Dual Counter Mode of Encryption”](https://people.eecs.berkeley.edu/~daw/papers/dcm-prelim.pdf) (2001).
This lab's choice for the mode's update function f, which the note does not fix,
is multiplication by t in GF(2¹²⁸) modulo t¹²⁸ + t⁷ + t² + t + 1.

The kit is generated from the lab's own sources; `src/python-kit.test.ts` fails
if the starters, solutions or fixture vectors drift from what the page runs.
