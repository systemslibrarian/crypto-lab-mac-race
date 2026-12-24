# Lecture-note exercises (M1–M6, A1–A8)

Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).

Prof. Hoang approved that credit line on 10 Dec 2026. It lives in one constant, `LECTURE_CREDIT` in
[`src/challenge/lecture/credit.ts`](../src/challenge/lecture/credit.ts); every card and worksheet renders it
from there. The lecture notes build on Mihir Bellare's public lecture notes and videos (UCSD CSE 207,
<https://cseweb.ucsd.edu/~mihir/teaching.html>), credited beside it.

## What changed on 10 Dec 2026

- **Python-only production workspace**, through the shared workspace (Hidden Bit's
  [lecture-exercises notes](https://github.com/systemslibrarian/crypto-lab-hidden-bit/blob/main/docs/lecture-exercises.md#python)
  describe the runner). JavaScript is retained only in a test fixture that checks compatibility with the pre-migration solutions; it is not offered on the page.
- **Paper, then code, then a demo**: printable worksheets
  ([student](../worksheets/index.html), [instructor with solutions](../worksheets/instructor.html)), the take-home
  [Python kit](../python/) (served as `mac-race-python-kit.zip`), and **Share my solution** links (URL fragment only).
- **Solutions are public**, in Python, behind **Show solution**
  ([`src/challenge/lecture/solutions.ts`](../src/challenge/lecture/solutions.ts)).
- **Dual Counter Mode**: A6–A8 below. A3 stays the warm-up; Prof. Hoang confirmed the exercise does not
  depend on how X_i is generated, so its card states this lab's derivation as a choice rather than as provisional.
Every construction diagram was drawn fresh for this lab
([`src/challenge/lecture/diagrams.ts`](../src/challenge/lecture/diagrams.ts)).

The lecture exercises use n = 128 and E = AES-128 on this lab’s existing WebCrypto
AES path, under keys that are fresh in each game. The original Challenge
exercises keep AES-256 and eight queries. Each card states the construction with a diagram, the
game, the query budget and a question that asks for a prediction (the stated value is in the solution). Each opens with a starter that has the right shape and no attack
logic. Unit tests run every starter and check that it loses: the first draft of M1’s starter
(two equal blocks with a zero tag) was itself a winning forgery and was changed.

## Message forgery (UF-CMA)

Return `{ message, tag }`. You win if the message was never sent to `oracle.tag`
and the private verifier accepts the tag.

| Ref | Id | Construction | Budget | Stated |
|---|---|---|---|---|
| M1 | `xor-mac` | T = E_K(M1) ⊕ … ⊕ E_K(Mm) | 0 | 1 |
| M2 | `cbc-mac-variable` | plain CBC-MAC, variable length | 1 | 1 |
| M3 | `ecbc-same-key` | T = E_K(CBC_K(M)), same key | 1 | 1 |
| M4 | `cbc-mac-count-appended` | T = CBC_K(M ‖ ⟨m⟩), block count appended | 3 | 1 |
| M5 | `ecbc-zero-padding` | T = E_K2(CBC_K1(M ‖ 0*)), independent keys, any byte length | 1 | 1 |
| M6 | `secret-prefix-sha256` | T = SHA-256(K ‖ x), \|K\| = 16 public; free `pad(n)` and `resume(digest, n, suffix)` | 1 | 1 |

M2 is the same construction as the original “Raw CBC-MAC” exercise, which uses AES-256,
eight queries and a public worked answer. It is kept for the one-query budget and the AES-128 setting.
M6 overlaps Babel Hash, which runs the secret-prefix game with a hidden key
length; the card links there. `resume` uses this lab’s own from-scratch SHA-256 core. That core
now matches FIPS 180-2 Appendix B.1 (“abc”), B.2 (the 56-byte two-block message) and B.3 (one
million “a”), each also cross-checked against WebCrypto. Resumption over prefixes longer than
64 bytes is cross-checked against WebCrypto as well
([`src/sha256core.test.ts`](../src/sha256core.test.ts)).

## Ciphertext forgery (INT-CTXT)

Return `{ ciphertext }`. You win if decryption accepts it and the encryption oracle never
returned that exact ciphertext.

| Ref | Id | Construction | Budget | Stated |
|---|---|---|---|---|
| A1 | `cbc-zero-block` | CBC (random IV) of M ‖ 0ⁿ; Dec checks the last block is 0ⁿ | 1 | 1 |
| A2 | `cbc-hash-redundancy` | CBC of M ‖ h(M), h = SHA-256 truncated to 128 bits; free `oracle.h` | 1 | 1 |
| A3 | `dual-counter-warmup` | Dual Counter **warm-up**: C_i = E_K(M_i ⊕ X_i) ⊕ X_i plus a checksum block; X_i = E_K′(X0 + i), stated as this lab’s choice | 1 | 1 |
| A4 | `etm-same-key` | Encrypt-then-MAC, CBC + CBC-MAC with one key over C0 ‖ C1 ‖ C2 ‖ C3 | 1 | at least 1 − 2⁻¹²⁸ |
| A5 | `etm-iv-unauthenticated` | Encrypt-then-MAC, independent HMAC key, MAC over C1..Cm only, not the IV | 1 | 1 |
| A6 | `dcm-v1-splice` | Dual Counter Mode, Variant 1 | 2 | 1 |
| A7 | `dcm-v1-recover-x0` | Dual Counter Mode, Variant 1; free `mulT`, `gfMul`, `gfInv` | 3 | 1 |
| A8 | `dcm-v2-forge` | Dual Counter Mode, Variant 2: `oracle.encrypt(seq, M)`, answer `{ seq, ciphertext }`; free `mulT`, `gfMul`, `gfInv` | 2 | at least 1/4 |

A3's card states its offsets X_i = E_K′(X0 + i) as this lab's choice and says the exercise does not depend
on it, as Prof. Hoang confirmed.

## Dual Counter Mode (A6–A8)

- **Source.** P. Donescu, V. D. Gligor and D. Wagner, [“A Note on NSA's Dual Counter Mode of
  Encryption”](https://people.eecs.berkeley.edu/~daw/papers/dcm-prelim.pdf), 28 Sep 2001. DCM was designed by
  M. Boyle and C. Salter (NSA) and submitted to NIST in August 2001. The mode is implemented once, as the note
  defines it, in Hidden Bit (`crypto-lab-hidden-bit/dcm`), and runs here on this lab's WebCrypto AES.
- **A6, the splice.** Encrypt P = ⟨a, a, z⟩ and Q = ⟨0, 0⟩; ⟨C1, C2, D3⟩ decrypts to ⟨a, a⟩. Two queries, and the
  attack uses only that x0 is reused: it does not depend on how x_1 … x_4 are generated, which matches
  Prof. Hoang's description of the conceptual exercise.
- **A7, x0 recovery.** C2 ⊕ D2 from ⟨0⟩ and ⟨0, 0⟩ is x0 ⊕ x2 = (1 + t²)·x0, so x0 follows with one field
  inversion; the note's forgery ⟨E1, E2 ⊕ x0 ⊕ x2⟩ on a third query ⟨a, a⟩ then decrypts to ⟨a⟩. This one depends on f.
- **A8, Variant 2.** The note's SEQ_P = 100…0 and SEQ_Q = 110…0 make the headers differ, word by word, by
  c = ⟨010…0, 0, 110…0, 0⟩. The note says the needed relation y0_Q = y0_P ⊕ c holds when three bits of y0_P are
  zero (1/8). That condition is sufficient but not necessary: a carry out of bit 31 is discarded modulo 2³², so
  only two bits matter and the alignment relation holds with probability exactly **1/4**. This proves attack
  success of at least **1/4**; it does not rule out additional success outside the alignment event. Hidden Bit's
  `dcm.test.ts` checks the two-bit condition against the relation on 4,000 keys.
  **Note for instructors:** the 1/4 belongs to the note's sequence numbers. With SEQ_P = 0 and SEQ_Q = 0x80000000
  the headers differ only in bit 31 of the first and third words (c = ⟨100…0, 0, 100…0, 0⟩). A carry out of bit 31
  is always discarded, so adding is the same as XOR there, and the same attack wins **every** game. That is a
  correct answer to the exercise, so expect some students to report 100%. A unit test plays 100 such games.
- **The designers' claim.** “An error in a cipher block causes all data in the packet to fail the integrity
  check.” It holds for random errors: the tests flip one random byte of a DCM ciphertext 400 times (unit) and
  every byte of ciphertexts of one to four blocks (Python kit), and decryption rejects every one; with the
  checksum comparison removed, the same corruptions are all accepted. The A6 card says so. A splice is a chosen
  error, not a random one.
- **This lab's choices, which the note does not fix:** f is multiplication by t in GF(2^128) modulo
  t^128 + t^7 + t^2 + t + 1 (pinned to the RFC 4493 CMAC subkeys), big-endian blocks and words, AES-128, SPI = 0x00001001.
- **Sound control:** a fresh secret x0 = E_K′(N) per message from a public nonce N sent first, the repair the note
  describes. It is a mutation control, not a mode offered as proven secure.

## Further reading

Six exercises carry a paper: a "Read:" note on the card naming the paper and
what to look for in it, and a link to it by DOI. The worksheets print the DOI in
full and collect every paper in a closing "Further reading" section (the shared
renderer from Hidden Bit release `2026.12.10.1`, pinned at `b70969fc88ded0ca8c983a9d1874f720072fbbd8`). The list is in
`src/challenge/lecture/reading.ts`; the Further reading list at the end of the
page and the README (`src/reading.json`) gives the same papers by exercise,
alongside the lab's other research and attack papers.

## Evidence

The reference attacks are the published worked solutions; [`e2e/lecture/ref-attacks.ts`](../e2e/lecture/ref-attacks.ts)
pairs each with the stated value copied from its worked solution.
[`e2e/lecture/lecture.spec.ts`](../e2e/lecture/lecture.spec.ts) runs each ordinary case for 200 games and A8 for 600
through the production page’s Python Challenge workspace and reads the page’s own counts and Wilson
interval. The record is [`docs/evidence/lecture-exercises.json`](evidence/lecture-exercises.json).

| Ref | Test-only JS compatibility solution, success, 95% interval | Production Python solution, success, 95% interval | Random bytes (JS / Py) | Same solution vs sound construction (JS / Py) |
|---|---|---|---|---|
| M1 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (AES-CMAC) |
| M2 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (AES-CMAC) |
| M3 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (AES-CMAC) |
| M4 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (AES-CMAC) |
| M5 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (AES-CMAC) |
| M6 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (HMAC-SHA256) |
| A1 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (CBC + HMAC-SHA256, independent keys, over IV ‖ C) |
| A2 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (CBC + HMAC-SHA256, independent keys, over IV ‖ C) |
| A3 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (CBC + HMAC-SHA256, independent keys, over IV ‖ C) |
| A4 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (CBC + HMAC-SHA256, independent keys, over IV ‖ C) |
| A5 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (CBC + HMAC-SHA256, independent keys, over IV ‖ C) |
| A6 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (fresh x0 per message) |
| A7 | 1 [0.981, 1] | 1 [0.981, 1] | 0 / 0 | 0 / 0 (fresh x0 per message) |
| A8 | 0.260 [0.227, 0.297] | 0.287 [0.252, 0.324] | 0 / 0 | 0 / 0 (fresh x0 per message) |

Recorded 10 Dec 2026 ET ([`docs/evidence/lecture-exercises.json`](evidence/lecture-exercises.json)), 200 games per
ordinary batch and 600 for A8. Acceptance uses fixed integer gates: ordinary references require 200/200,
A8 requires 93–600 wins, and every random and sound control requires 0 wins. Wilson intervals are independently
recomputed and checked as output arithmetic; interval containment is not the acceptance rule. No game was adjusted.
The sound constructions sit behind the same oracle interfaces (`lectureExercises('sound')`). Only the
test fixture [`e2e/lecture/mutants.fixture.ts`](../e2e/lecture/mutants.fixture.ts) mounts them, into the same
workspace bundle; the page cannot select them. The unit suite
([`src/challenge/lecture/lecture.test.ts`](../src/challenge/lecture/lecture.test.ts)) repeats reference, null and
mutation runs in Node (A8 over 800 games) and checks AES-128 against `@noble/ciphers`. The browser spec checks that
every worked solution ships in the built `dist/` (they used to be kept out; they are public on purpose now) and
that the build contains no source maps. The take-home kit's own tests
([`python/tests/test_kit.py`](../python/tests/test_kit.py)) run every Python solution, starter and sound control again
outside the browser.

## Fail-closed behaviour

Browser tests cover each of these cases, and each is followed by a valid batch on the same page:

- an over-budget query, including any query in M1’s budget-0 game;
- a wrong length;
- code that throws, returns garbage, ends without `return`, or runs past the time limit.
- in Python ([`e2e/python.spec.ts`](../e2e/python.spec.ts)): Pyodide failing to load (the page says so and links the
  take-home kit), a replayed A8 packet, and share links; Hidden Bit's suite covers the Python runner's other
  fail-closed paths, since the runner is the shared package's.

A queried message and a returned ciphertext are judged “REPLAY DOES NOT WIN” and
“REPLAYED CIPHERTEXT DOES NOT WIN”. As in the original exercises, the first error ends the batch,
which then reports no estimate (rule (b)), rather than being scored as a lost trial.

The student program never receives the key, the verifier or the decryption oracle. These browser games are not
tamper-resistant grading, and the worked solutions are public on purpose: they are practice and participation
exercises, as Prof. Hoang intends them.
