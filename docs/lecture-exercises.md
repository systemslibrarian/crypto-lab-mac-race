# Lecture-note exercises (M1–M6, A1–A5)

Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU).

That credit line is provisional and lives in one constant, `LECTURE_CREDIT` in
[`src/challenge/lecture/credit.ts`](../src/challenge/lecture/credit.ts); every card renders it from there.
Every construction diagram was drawn fresh for this lab
([`src/challenge/lecture/diagrams.ts`](../src/challenge/lecture/diagrams.ts)).

The lecture exercises use n = 128 and E = AES-128 on this lab’s existing WebCrypto
AES path, under keys that are fresh in each game. The original Attack Challenge
exercises keep AES-256 and eight queries. Each card states the construction with a diagram, the
game, the query budget and the target. Each opens with a starter that has the right shape and no attack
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
| A3 | `dual-counter-warmup` | Dual Counter **warm-up**: C_i = E_K(M_i ⊕ X_i) ⊕ X_i plus a checksum block; X_i = E_K′(X0 + i), **stated as provisional** | 1 | 1 |
| A4 | `etm-same-key` | Encrypt-then-MAC, CBC + CBC-MAC with one key over C0 ‖ C1 ‖ C2 ‖ C3 | 1 | 1 |
| A5 | `etm-iv-unauthenticated` | Encrypt-then-MAC, independent HMAC key, MAC over C1..Cm only, not the IV | 1 | 1 |

The full Dual Counter exercise is **not built**. A3’s card says so in a “Coming” note, which waits on
confirming the derivation of X_i against the course notes.

## Evidence

The reference attacks are in [`e2e/lecture/ref-attacks.ts`](../e2e/lecture/ref-attacks.ts) and nowhere else.
[`e2e/lecture/lecture.spec.ts`](../e2e/lecture/lecture.spec.ts) runs each one for 200 games
through the production page’s Attack Challenge workspace and reads the page’s own counts and Wilson
interval. The record is [`docs/evidence/lecture-exercises.json`](evidence/lecture-exercises.json).

| Ref | Ref attack, 200 games | 95% interval | Random bytes | Same attack vs sound construction |
|---|---|---|---|---|
| M1–M5 | success 1 each | [0.981, 1] | 0 | 0 (AES-CMAC) |
| M6 | success 1 | [0.981, 1] | 0 | 0 (HMAC-SHA256) |
| A1–A5 | success 1 each | [0.981, 1] | 0 | 0 (CBC, then HMAC-SHA256 under an independent key over IV ‖ C) |

Every stated value (1) lies inside its interval. No reference attack failed on its weak
construction, and no game was adjusted. The sound constructions sit behind the same oracle interfaces
(`lectureExercises('sound')`). Only the test fixture
[`e2e/lecture/mutants.fixture.ts`](../e2e/lecture/mutants.fixture.ts) mounts them, into the same workspace
bundle; the page cannot select them. The unit suite
([`src/challenge/lecture/lecture.test.ts`](../src/challenge/lecture/lecture.test.ts)) repeats
reference, null and mutation runs in Node. It also checks AES-128 against `@noble/ciphers`, and checks
that no `REF-` token is in `src/`. The browser spec greps the built `dist/` for
every token and attack line and checks that the build contains no source maps.

## Fail-closed behaviour

Browser tests cover each of these cases, and each is followed by a valid batch on the same page:

- an over-budget query, including any query in M1’s budget-0 game;
- a wrong length;
- code that throws, returns garbage, ends without `return`, or runs past the time limit.

A queried message and a returned ciphertext are judged “REPLAY DOES NOT WIN” and
“REPLAYED CIPHERTEXT DOES NOT WIN”. As in the original exercises, the first error ends the batch,
which then reports no estimate (rule (b)), rather than being scored as a lost trial.

The student program never receives the key, the verifier or the decryption oracle. These browser games are not
tamper-resistant grading: the reference attacks are absent from the page, but they are in this public
repository’s tests.
