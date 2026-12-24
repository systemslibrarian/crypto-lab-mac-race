# MAC Race Challenge: write a fresh-message forger

Open the [Challenge](https://systemslibrarian.github.io/crypto-lab-mac-race/#challenge). This worksheet accompanies the raw CBC-MAC demonstration and the Python workspace. The aim is to write an attack, predict its probability of winning a precisely stated game, and explain what the receiver checks. The answers below are public teaching notes.

## The game

For every independent trial in the original raw/CMAC games, the challenger samples a fresh 32-byte AES-256 key. That key stays fixed throughout the trial. The isolated Python worker gives each game a fresh program namespace. The fourteen lecture-note games state their own primitive, key size, oracle, and budget on the selected card.

In the original games, the student receives only synchronous `oracle.tag(message)`. It returns the construction's full 16-byte tag as `bytes`. The key, verifier, and internal AES traces are not oracle methods.

The program returns exactly `{"message": message, "tag": tag}`. A win requires both conditions:

1. These exact message bytes have never been submitted to the tagging oracle in this game.
2. The submitted tag equals the tag recomputed by the private receiver under this game's key.

Freshness is byte-based. Different Python object identity or a different submitted tag does not make a queried message fresh. The challenger copies canonical query bytes before MAC work, so student code cannot alter that history later.

An already queried message is a completed loss; the game rejects it at the freshness check without invoking its verifier. A well-formed fresh candidate with an incorrect tag is also a completed loss. Malformed input, an invalid return value, a query-limit violation, or a code exception is an error and invalidates the batch.

| Setting | Classroom contract |
|---|---|
| Message length | 16–128 bytes, in multiples of 16 |
| Byte values | Integers from 0 through 255 |
| Input representation | Python `bytes` |
| Submitted tag | Exactly 16 bytes |
| Tag queries | At most eight per game |
| Final submissions | One message–tag pair per game |
| Batch length | 10–1,000 independent games, fixed before the run |
| Time limit | Four seconds per Python game, enforced outside the worker |
| Step one | One debugging game, without a batch confidence claim |

Neither construction adds padding to these inputs. CMAC's standard definition supports a broader message-length domain; this workspace deliberately gives both exercises the same nonempty, whole-block input contract.

## The constructions

**Raw CBC-MAC.** Divide the message into 16-byte blocks `M1, ..., Mn`. Set `C0 = 0^128`, then compute `Ci = AES_K(Ci-1 XOR Mi)`. The tag is `Cn`. The sender and receiver accept every length in the classroom range. That unrestricted choice of length is essential to the extension attack.

**AES-CMAC control.** The second exercise exposes only its own CMAC tagging oracle, with an independent key. For a complete final block, CMAC applies a secret subkey before the last AES call. Its one-block tag therefore has a different role from a raw CBC-MAC intermediate chain value. See [RFC 4493 §2.2–2.5](https://datatracker.ietf.org/doc/html/rfc4493#section-2.2) for the mechanism in the AES-128 presentation and [NIST's CMAC examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CMAC.pdf) for AES-128, AES-192, and AES-256 examples.

The control never exposes a raw CBC-MAC oracle under its CMAC key. Such an extra oracle would change the experiment.

## Start with a prediction

Write down the messages your adversary will query, its number of queries, and the final message it will submit. State how you know the final message is fresh.

The starter makes no query and submits a uniformly random 128-bit tag on a fixed message:

```python
def attack(oracle) -> dict[str, bytes]:
    import secrets
    message = bytes(16)
    tag = secrets.token_bytes(16)
    return {"message": message, "tag": tag}
```

For each fixed key and message there is one correct full tag, so this independent random-tag strategy wins with probability `2^-128`. Ordinary classroom samples cannot meaningfully measure such a small probability.

To query the oracle, use `tag = oracle.tag(message)`. Returning this same message and tag loses the freshness check even though the tag itself is valid.

## Student tasks

1. Derive a one-query extension attack on raw CBC-MAC. Explain the cancellation in the second block and prove that the final message was never queried.
2. Predict its success probability for every key, then implement it without reading a key or calling a verifier.
3. Step through one game. Explain the query, response, submitted message, submitted tag, and verdict.
4. Run a batch with a sample size chosen in advance. Compare the measured result with your prediction.
5. Submit an already queried message with its valid tag. Then submit your fresh forged message with one tag bit changed. Explain the different loss conditions.
6. Try the original extension program against the CMAC control. Identify the algebraic step that no longer follows. Explain why a finite run with no accepted forgeries does not prove security.
7. Make your program throw after observing a tag. Explain why completing some games before the error cannot justify a confidence claim for the requested batch.

Hand in the code, construction, query plan, theoretical calculation, requested sample size, complete ledger, measured result, and explanation. The JSON download contains source, settings, counts, metric, batch history, and the last completed submission and transcript.

## Reading the statistics

For a successfully completed batch, the displayed forgery success rate is `wins / completed games`. Its Wilson 95% interval describes that probability on `[0, 1]`. There is no challenge bit in this game and no transformation to `2p - 1`.

The worked prediction belongs to the named program and construction. It is not a universal prediction for arbitrary student code. A raw CBC-MAC forgery does not recover the key, and a failed CMAC attack does not establish a security theorem.

The runner stops at the first error or timeout. Failed and stopped batches retain their completed, failed, and interrupted counts but show no success estimate or confidence interval. A valid but rejected candidate is a completed loss; a malformed submission or crashed program does not silently become a loss or disappear.

The workspace counts repeated batches with the same source and construction during the session. Reporting only a favorable rerun changes the sampling procedure; a nominal interval for one preselected batch does not account for choosing among attempts. Report all attempted batches. Editing inputs retires the result; returning to previously used code restores its session batch history.

## Public worked answers

### One-query raw CBC-MAC extension

For one block `M`, the observed tag is `T = AES_K(M)`. Submit `M* = M || (M XOR T)` with `T* = T`.

The first chain value is `T`. The second AES input is `T XOR (M XOR T) = M`, so the final tag is again `T`. The only queried message has 16 bytes; the submitted message has 32. It is fresh. The probability of winning the raw game is exactly **1**, for every key.

```python
def attack(oracle) -> dict[str, bytes]:
    message = bytes(16)
    tag = oracle.tag(message)
    forged = message + xor(message, tag)
    return {"message": forged, "tag": tag}
```

### Valid replay: a guaranteed loss

```python
def attack(oracle) -> dict[str, bytes]:
    message = bytes(16)
    tag = oracle.tag(message)
    return {"message": message, "tag": tag}
```

The tag is valid, but the exact message was queried. The game must return `REPLAY DOES NOT WIN`. This tests freshness rather than tag correctness alone.

### Fresh message with the wrong tag: a guaranteed raw-game loss

Use the extension program, then replace the returned tag with `bytes([tag[0] ^ 1]) + tag[1:]` **after constructing the complete forged message and before returning**. The original tag remains the correct tag of that already constructed message. Changing one bit makes the submitted tag unequal, so the receiver must reject it.

Changing the tag before constructing the second block describes a different calculation. Keep this order explicit in your explanation.

### CMAC control

Load the same extension source while selecting CMAC. Its one-block response includes the secret final-block treatment; it is not the raw chain value assumed by the cancellation. The raw argument therefore supplies no 100% CMAC prediction. The control uses its own oracle and key, and its receiver computes CMAC on the submitted message.

## Instructor and implementation notes

The source is ordinary Python. The editor, statistics controller, Pyodide worker, and execution bridge come from a full-commit Git dependency on Hidden Bit. MAC Race supplies its construction adapters and teaching content. Pyodide is pinned, self-hosted under the lab’s Pages base path, and loaded only on the first Run; no runtime CDN script is fetched.

Student code runs in a dedicated worker inside the shared opaque-origin, network-blocked frame. The parent retains the challenger and verifier. A timeout terminates that worker and the next Run creates a clean replacement. This is a local classroom boundary with bounded messages, queries, and time; it is not a production authentication service or a remote examination grader. The solutions are public.

Tests use fixed synthetic keys where exact outcomes are required. Independent Node/OpenSSL CBC computations check raw tags and forged candidates; independent noble CMAC computations check the control. Browser tests execute the student source through the isolated runtime and verify the ledger, raw probability interval, export, retirement, errors, timeouts, and cancellation.

Separate interface tests run raw CBC-MAC, CMAC, and test-only uniform-tag fixtures in independent contexts. They check the tag's constructor and type, 16-byte length, 16-byte backing buffer, zero byte offset, own index keys, and exact validation-error type and message for invalid inputs and the ninth query. A uniform-tag fixture retains the production factory and MAC work but replaces successful tag values inside the test. It adds no public mode or hidden bit. The exercise still measures fresh-message forgery probability, and an interface check makes no timing or general security claim.

The checker mutation gate introduces concrete faults: accept every tag, ignore freshness, verify under another key, retain mutable query bytes, reuse a key between games, report estimates after failures or stops, omit errors, return one construction's tag in an offset buffer, change one construction's validation error, judge a lecture game's freshness only against queries sent as `Uint8Array`, and drop A7's limit of 64 public tool calls. Each fault must build and fail its named assertion. The gate restores the source and shipping build exactly, then reruns the passing assertion. Shared-controller faults patch only this consumer's installed pinned package, never the canonical repository.

```bash
npx vitest run src/challenge/game.test.ts src/challenge/game-interface.test.ts
npx playwright test e2e/challenge.spec.ts e2e/challenge-a11y.spec.ts --project=chromium --workers=2
npm run test:mutations:challenge
```

Evidence is written to `docs/evidence/challenge-mutations.json` and uploaded by ordinary CI. Existing CRC/HMAC, CBC-MAC/CMAC, PMAC, accessibility, and publication gates remain required.

## Lecture-note exercises

The workspace menu opens on fourteen exercises adapted from V. T. Hoang, CIS 5371 lecture notes (FSU): M1–M6 (message forgery) and A1–A8 (ciphertext forgery). The original raw CBC-MAC exercise and its CMAC control follow them in their own group. Their public worked answers are behind **Show solution**. Their constructions, budgets, predictions, and measurements are in [Lecture-note exercises](lecture-exercises.md).
