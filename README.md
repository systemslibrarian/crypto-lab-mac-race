# crypto-lab-mac-race

Primitives: CRC-32/ISO-HDLC · HMAC-SHA-256 · HMAC-SHA-512 · Raw CBC-MAC · AES-CMAC · PMAC (Black–Rogaway 2002) · Poly1305 · GHASH

## What It Is

crypto-lab-mac-race is a browser demo for CRC-32, HMAC-SHA-256, HMAC-SHA-512, raw CBC-MAC, AES-CMAC, the 2002 Black–Rogaway PMAC, and Poly1305, plus GHASH and attack panels that show where incorrect authentication constructions fail. CRC-32 is an unkeyed checksum for accidental corruption; the MACs use shared secret material to verify message integrity and origin authenticity. None of these mechanisms encrypt plaintext. The project shows how each construction behaves under correct and incorrect usage, including checksum repair, block-position and final-rule changes, one-time-key reuse, length extension on a vulnerable prefix-MAC pattern, and timing leakage from naive comparison. The GHASH attacker exercise is a raw field-algebra toy with no nonce; the lab does not run a GCM nonce-reuse forgery or key recovery.

A newcomer starts at a "What is a MAC?" intro card — a one-sentence framing plus a small animation of a message and secret key flowing into a fixed-size tag, and an attacker who alters the message getting rejected — so the mental model is grounded before any primitive appears. A guided tour then walks the panels in pedagogical order. Field-math mechanisms are shown as pictures, not just hex: the GHASH panel animates `T1 ⊕ T2 = (C1 ⊕ C2)·H` as stacked 128-bit bit-rows showing the shared `·H` factor remains after XOR; this raw-field toy omits GCM framing and its nonce mask, and the length-extension panel draws the forged message as labelled `[secret][message][glue padding][append]` segments with the secret greyed as unknown. First-use jargon (ipad/opad, Merkle-Damgard, clamped r, GF(2^128), FIPS 198-1) carries inline hover/focus definitions.

## Exhibits

The intro card defines a MAC and shows a message and key flowing into a tag. The guided tour covers nine lessons:

1. **Checksum vs MAC** — CRC-32 catches flipped bits and a naive tamper, then accepts a repaired checksum or four-byte forced target. HMAC-SHA-256 rejects the same changed message until the optional key-leak toggle is enabled.
2. **HMAC** (the algorithmic default) — step-through of the ipad/opad nested construction, a diffusion bit-diff grid that explicitly is not a security proof, a qualified implementation-leakage example, a concrete structured-input encoding collision, and a server verifier.
3. **Length-extension attack** — capture a `SHA-256(secret ∥ msg)` tag, forge an extended tag without the secret, and see a labelled diagram of the forged message layout; a side-by-side HMAC server rejects the same attack.
4. **Raw CBC-MAC — fixed length only** — get one or two real tags, construct a longer message without the key, then compare the vulnerable receiver with agreed-length, length-prepended and CMAC checks. The trace shows the exact chain cancellation that motivates CMAC.
5. **CMAC** — NIST SP 800-38B subkey (K1/K2) derivation and final-block handling, step-by-step.
6. **PMAC** — execute the exact byte-aligned, full-tag Black–Rogaway 2002 construction with AES-256, inspect its Gray-code offsets and independent AES inputs, mutate content/position/final-block treatment, and compare its AES dependency graph with CMAC. The scheduling view models AES calls; it is not a speed benchmark.
7. **Poly1305** (one-time only) — reuse the one-time key across two messages to recover `r` and forge a tag, with a disclosed teaching simplification of the search size (the algebra is real and runs live).
8. **GHASH** — ordinary computation includes the ciphertext length block with no AAD, but returns an unmasked hash, not a GCM tag. A separate raw single-block `T=C·H` toy visualizes fixed-H linearity. It has no nonce, length block or authentication mask and its verifier is not a real GCM endpoint.
9. **MAC comparison + timing attack** — a primitive comparison table and a byte-by-byte tag recovery against a simulated server that checks tags with the page's own early-exit `naiveEqual`. Its simulated time is the exact number of byte comparisons `naiveEqual` makes, with no noise; an on-screen banner says this stands in for timing a real attacker would average over many samples. A guess of the wrong length is rejected before any byte is compared, so the attacker always sends full 16-byte guesses: the known bytes, one guessed byte, then filler. Timing finds bytes 1 to 15 (256 guesses each, 3,840 queries). It cannot find byte 16: once the first 15 bytes are right, every guess makes the same 16 comparisons. So the last byte is found by trying values until the server accepts one (1 to 256 more queries; 3,841 to 4,096 in all).

A tenth, full-width **Challenge** follows the nine guided demonstrations. Students write Python attacks, query the exercise’s stated oracle, return a concrete forgery, and run independent trials. It includes raw variable-length CBC-MAC and an independent-key AES-CMAC control, plus the fourteen lecture-note games below.

## Challenge

Open the [Challenge](https://systemslibrarian.github.io/crypto-lab-mac-race/#challenge) and the [classroom worksheet and public instructor notes](docs/attack-challenge.md). The published `#student-adversary` and `#attack-challenge` fragments redirect to `#challenge`.

Each game creates fresh secret state and a fresh Python program namespace. The original raw-CBC-MAC and CMAC games use AES-256; every lecture-note card states its own primitive, key size, oracle, and budget. A message-forgery program calls synchronous methods such as `oracle.tag(message)` and returns `{"message": message, "tag": tag}`; the private challenger accepts only a fresh message whose tag verifies. Ciphertext-forgery cards give their exact dictionary schema. Returning an oracle response unchanged is a completed replay loss.

The original raw/CMAC games accept 16–128-byte whole-block messages, full 16-byte tags, and at most eight queries; the other cards state their own contracts. Python games have a four-second deadline enforced outside the worker. Batches contain 10–1,000 trials. Results report **forgery success probability and its Wilson interval**, with no distinguishing-advantage transformation. Errors, timeouts, and cancelled batches retain their accounting but receive no estimate. Changing code retires the visible result, and session batch history warns against selecting a favorable rerun. Completed records can be downloaded with source, settings, counts, and the last public transcript and submission.

The one-query raw CBC-MAC extension has a public algebraic proof of 100% success for every key. Two diagnostic programs test the checker itself: replaying a queried message with its valid tag must lose, and changing a bit of the correct tag after constructing the forged message must lose. The CMAC control provides only its own oracle and independent key; a finite unsuccessful experiment is not a proof of security.

The editor, controller, statistics, and isolated runtime come from the canonical Hidden Bit package pinned to a full Git commit. The local adapter exposes no key, verifier, or internal AES traces. The bounded browser runtime is a classroom execution boundary, and the solutions are public; it is not an examination grader or a production authentication service.

### Lecture-note exercises

Adapted from V. T. Hoang, CIS 5371 lecture notes (FSU). The exercises build on Mihir Bellare's public [lecture notes and videos](https://cseweb.ucsd.edu/~mihir/teaching.html) (UCSD CSE 207). Fourteen more exercises sit in the same workspace; each card states its primitive and key size and supplies a fresh construction diagram, its own query budget, a question that asks for a prediction, and a starter with no attack logic:

- **Message forgery:** M1 XOR-MAC (budget 0); M2 plain CBC-MAC; M3 encrypted CBC-MAC with the same key; M4 CBC-MAC with the block count appended (budget 3); M5 encrypted CBC-MAC with 0* padding; M6 SHA-256(K ‖ x).
- **Ciphertext forgery** (return `{ ciphertext }`): A1 CBC with a 0ⁿ block; A2 CBC with an h(M) block; A3 a Dual Counter warm-up; A4 Encrypt-then-MAC with one key; A5 Encrypt-then-MAC with the IV left out of the MAC.
- **Dual Counter Mode** (the NSA's 2001 mode, designed by M. Boyle and C. Salter, with the attacks of Donescu, Gligor and Wagner, [“A Note on NSA's Dual Counter Mode of Encryption”](https://people.eecs.berkeley.edu/~daw/papers/dcm-prelim.pdf)): A6 the Variant 1 splice (two queries; it uses only the reuse of x0, not how the offsets are computed); A7 Variant 1 x0 recovery and the note's forgery; A8 the Variant 2 packet forgery (`{ seq, ciphertext }`), for which the note gives a 1/8 lower bound and this lab derives an exact 1/4 alignment event, hence attack success at least 1/4. The A6 card also shows the designers' claim holding as far as it goes: every random single-byte corruption is rejected. Hidden Bit H14–H15 have the same mode's secrecy attacks.

Each Python worked solution sits behind **Show solution**: the exercises are done in class for no credit, and Prof. Hoang confirmed that revealing solutions is fine. The production Python solution and a retained test-only JavaScript compatibility version are checked with fixed integer acceptance gates (200 games; 600 for A8), not by asking whether a nominal confidence interval happens to contain the prediction. A random-bytes program measures 0, and the same solution against CMAC, HMAC, Encrypt-then-MAC with independent keys, or Dual Counter Mode with a fresh x0 per message measures 0. See [Lecture-note exercises](docs/lecture-exercises.md).

The **Challenge is Python-only**. Programs run in CPython in the browser (Pyodide, self-hosted, loaded only on the first Run) in a dedicated worker with a fresh program namespace for every game. The exercises are meant to run in three steps: on paper in class with the [student worksheet](https://systemslibrarian.github.io/crypto-lab-mac-race/worksheets/) ([instructor version with solutions](https://systemslibrarian.github.io/crypto-lab-mac-race/worksheets/instructor.html)); in code at home, in the page or with the take-home [Python kit](python/) (`python run_game.py A6 my_attack.py`); and as a demo in class, from a **Share my solution** link that carries only the program in the URL fragment.

### Reviewed shared-runner updates

`crypto-lab-hidden-bit` advances only through an intentional, reviewed update. Its manifest declaration, root lock declaration, and resolved package URL must all name the same full 40-character commit using Git HTTPS, with package integrity retained. A branch or moving tag is not an acceptable replacement.

Dependabot explicitly ignores this dependency without a `versions` or `update-types` restriction; see [GitHub's ignore configuration](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference#ignore). This is an explicit maintenance policy, independent of an updater's current treatment of a Git commit reference. Existing grouped updates for other dependencies remain eligible for the ordinary automated process.

The automatic merge job also executes `scripts/check-runner-pin.mjs` from the trusted PR base commit. It compares the actual base and head manifest/lock declarations, resolved runner URL, and integrity, so an already-open or grouped update cannot advance the runner. Missing files, invalid pins, and unreadable Git objects fail closed. The merge command uses [`--match-head-commit`](https://cli.github.com/manual/gh_pr_merge), binding any permitted merge to the exact head that was compared.

For an intentional update, review the shared runner changes, update both package files to the selected full commit, and run `npm ci`, the pin-policy tests, and every ordinary build, unit, browser, and mutation gate. Review changes to oracle isolation, result parsing, fresh-game state, and failed-batch accounting along with the MAC adapter. Passing tests do not authorize an automatic runner update; the pin change remains a manual review decision.

## When to Use It

- Use HMAC-SHA-256 or HMAC-SHA-512 for API request signing and token integrity because HMAC is designed to resist Merkle-Damgard length extension that breaks bare prefix-hash MACs. Authenticate a canonical, injective request encoding with unambiguous field boundaries, and use a vetted side-channel-resistant implementation; an algorithm choice alone does not protect key-dependent computation from physical leakage.
- Use AES-CMAC in NIST/FIPS-oriented environments because it provides a standardized block-cipher-based MAC when AES primitives are already required.
- Use the PMAC lesson to study a parallelizable block-cipher MAC because its independently offset non-final AES calls expose a different dependency graph from CMAC; do not infer NIST standardization or deployment guidance from this historical construction.
- Use Poly1305 only as a one-time authenticator key schedule (typically ChaCha20-derived) because reusing its one-time key enables practical forgeries.
- Use GHASH only inside correctly implemented AES-GCM with strict nonce discipline because GHASH linearity makes nonce reuse catastrophic for integrity.
- Do not use this set of primitives as a substitute for public-key signatures when third-party verifiability is required because all listed MAC constructions are symmetric and require shared secrets.
- Do NOT use this as production code — it is a teaching demo that includes deliberately vulnerable constructions for illustration, not a hardened MAC library.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-mac-race](https://systemslibrarian.github.io/crypto-lab-mac-race/)**

The demo lets you run nine guided interactive panels: Checksum vs MAC, HMAC, Raw CBC-MAC, CMAC, PMAC, Poly1305, GHASH, a SHA-256 length-extension attack, and a timing-attack comparison for naive vs constant-time verification. A tenth Challenge tab lets students write and measure their own Python forgers. You can edit messages and attack inputs, then recompute outputs to observe how checksums, tags, dependency schedules, and attack outcomes change. It does not provide encrypt/decrypt workflows; it is focused on message authentication behavior and misuse demonstrations.

## What Can Go Wrong

- Raw CBC-MAC accepts a spliced longer message when lengths are unrestricted. An agreed-length receiver must share that restriction with its sender. The length-prepended and CMAC controls also test the recipe against their own oracles; they use separate keys, because exposing raw CBC-MAC under a CMAC key creates a different cross-protocol attack.
- The CRC conclusion applies to bare, public CRC-32. A larger keyed nonlinear construction may contain a CRC register; any authentication claim belongs to the complete construction, not to the CRC component alone. Mundja is included only as historical design evidence, not as a production recommendation.
- HMAC's algorithmic security does not establish implementation leakage resistance. Lecomte et al. report 21% HMAC-SHA-256 key recovery with 1,250 traces in a profiled multiposition-EM experiment on an STM32F303. Their attack did not require control or knowledge of the input. Those device, profiling and trace conditions are essential; this browser performs no physical-side-channel or compiled-code constant-time evaluation. See [the primary paper](https://doi.org/10.46586/tches.v2026.i3.1205-1227).
- A secure HMAC still authenticates bytes, not an abstract request structure. Naive concatenation maps both `(00, 1, 1101)` and `(001, 11, 01)` to `0011101`; canonical injective encoding must preserve every field boundary, empty field and field order. See [Furuya and Minematsu](https://doi.org/10.46586/tosc.v2025.i3.261-288).
- Prefix-MAC length extension with bare SHA-256(secret || message): an attacker can forge a valid MAC for extended data without knowing the secret, which is demonstrated in the length-extension panel.
- Poly1305 one-time key reuse breaks message authenticity. The in-app demo narrows `r` to 16 bits for simple classroom brute force, not because full-size single-block reuse is intractable. For known single-block messages, reduction modulo 2^130−5 removes the large pre-reduction quotient, leaving a small number of tag-truncation carry candidates; an additional observation may be needed to distinguish them. Two tags do not universally identify one key, and arbitrary multi-block cases have different polynomial equations. The displayed forgery is checked by the real authenticator with the deliberately narrowed key. See [RFC 8439 §2.5](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.5).
- Real GCM uses padded AAD/ciphertext, the mandatory length block and the nonce-derived mask `E_K(J0)` (NIST SP 800-38D algorithms 4/5). `H=E_K(0^128)` stays the same for a fixed key even across distinct nonces. With equal-length one-block ciphertexts, no AAD and full tags under one key/nonce, tag differences involve `H²`, not the toy's `H`. Local toy acceptance does not demonstrate a real GCM forgery.
- GHASH nonce reuse in GCM contexts: because GHASH is linear over GF(2^128), nonce reuse can expose relationships that permit forgery and broader AEAD failure.
- Non-constant-time MAC comparison: byte-by-byte early-exit checks leak timing information that helps attackers recover or validate tag bytes incrementally.
- CMAC implementation mistakes (subkey/padding/final-block handling): incorrect K1/K2 derivation or final block processing can produce incompatible or insecure tags.
- PMAC implementation mistakes can break interoperability or authenticity if the Gray-code offset recurrence, block position, 10* padding, or complete-final-block `L·x^-1` adjustment changes. This lab pins the 2002 construction rather than silently mixing in later PMAC refinements.
- For classical queries against the original PMAC family, security analysis tracks the number of queries `q`, maximum message length `ℓ` in blocks and total queried blocks `σ`; the bounds are message-length dependent. Length-independent results belong to named later variants and restrictions, and one two-powering-mask proof has an unresolved gap. The browser's dependency waves do not measure or prove any of those bounds. See [Chakraborty et al.](https://eprint.iacr.org/2020/656).
- A PMAC dependency span is not a runtime speedup claim. The model counts AES scheduling waves under a selected lane limit and excludes XOR, offset preparation, API overhead, hardware scheduling, and cached per-key setup.
- PMAC's post-quantum status depends on the oracle model. This lesson permits ordinary classical MAC queries. Kaplan, Leurent, Leverrier and Naya-Plasencia give a Simon-style forgery with quantum-superposition (Q2) oracle access, so the 2002 construction is not Q2-secure; this lab does not implement that stronger oracle. See [*Breaking Symmetric Cryptosystems Using Quantum Period Finding*](https://arxiv.org/abs/1602.05973).
- GHASH's byte display is non-intuitive: under its reversed bit-to-polynomial convention, `80…00` is the field identity rather than `00…01`. POLYVAL's mapping, reciprocal field polynomial and Montgomery-style reduction are not interchangeable with GHASH byte-for-byte. See [*Poly Versus Polyval*](https://eprint.iacr.org/2026/2707).

## Real-World Usage

- TLS 1.2 record protection and PRF: HMAC-based constructions are used for record authentication and key-derivation components in legacy TLS suites.
- AWS Signature Version 4: request authentication uses chained HMAC-SHA-256 derivations to bind credentials, date scope, and canonical request data.
- ChaCha20-Poly1305 in TLS 1.3 and QUIC: Poly1305 is used as the authenticator in the AEAD construction with per-record nonce/key derivation.
- AES-GCM in TLS/IPsec: GHASH is the authentication polynomial component inside GCM tag generation and verification.
- 3GPP LTE EIA2 integrity algorithm: AES-CMAC is used to authenticate signaling messages in mobile network protocols.

**Sources reviewed 15 November 2026:** the Poly1305 panel attributed the sentence
"The key MUST be unpredictable for each invocation." to RFC 8439; that sentence is
not in the RFC. The requirement is stated in
[§2.5](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.5) ("The pair (r,s)
should be unique, and MUST be unpredictable for each invocation") and in
[§4](https://www.rfc-editor.org/rfc/rfc8439.html#section-4) ("The Poly1305 key MUST
be unpredictable to an attacker"), and the panel now quotes both. The
WireGuard/QUIC key-reuse incidents that followed the quotation named no source and
could not be substantiated, so they are removed. The Lucky 13 callout described
"key-byte recovery"; the attack recovers **plaintext**. Per the
[authors' own page](https://www.isg.rhul.ac.uk/tls/Lucky13.html), full plaintext
recovery was demonstrated against OpenSSL, partial recovery (up to 4 bits of the
last byte in any block) against GnuTLS, and NSS was examined as source code and
judged potentially vulnerable rather than attacked.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-mac-race
cd crypto-lab-mac-race
npm install
npm run dev
```

## Tests

Correctness is gated by a runnable unit suite (Vitest), not just the in-browser
self-tests:

```bash
npm test        # KAT / property / forgery-rejection unit tests
node --test tests/runner-pin.node.mjs  # immutable runner pin and automatic-merge policy
npx playwright install chromium firefox webkit
npm run test:a11y  # browser gate (Playwright): on-screen claims + axe-core WCAG A/AA
npm run test:mutations  # original eight CRC/HMAC faults, unchanged
npm run test:mutations:cbcmac  # six raw-CBC-MAC / CMAC faults
npm run test:mutations:pmac  # ten PMAC arithmetic / verifier / model / boundary faults
npm run test:mutations:challenge  # student checker, freshness, key isolation and failed-batch faults
```

The suite covers CRC-32/ISO-HDLC check and residue vectors, fixed-seed checksum repairs and four-byte target forcing through the real receiver, RFC 4231 HMAC vectors, NIST SP 800-38B AES-CMAC, RFC 8439
Poly1305, GHASH GF(2^128) vectors and field laws, the from-scratch SHA-256
core cross-checked against WebCrypto, and bounded local demonstrations: the raw
GHASH toy recovers a live-derived `H` and checks another raw field product.
This is not AES-GCM acceptance; genuine WebCrypto GCM verification controls accept
a published tag and reject the toy product and unmasked GHASH output; the length-extension forgery is verified against a
full re-hash and rejected on a wrong length guess; the Poly1305 reuse forgery
must match the tag the real key produces. PMAC is checked against the authors'
published AES-128 and AES-256 vectors (including the 1,000-byte cases) and an
independent noble-AES/BigInt implementation across every byte length from 0 to
257. The implementation follows [Black and Rogaway, EUROCRYPT 2002, §§2–5](https://www.cs.ucdavis.edu/~rogaway/papers/pmac.pdf);
the author-hosted [AES-128](https://www.cs.ucdavis.edu/~rogaway/ocb/pmac128.txt)
and [AES-256](https://www.cs.ucdavis.edu/~rogaway/ocb/pmac256.txt) vector files
are the known-answer sources. The later 2004 refinements are not substituted.

`e2e/claims.spec.ts` gates the *page* on the same standard: it independently recomputes every displayed CRC from the displayed bytes, checks the affine equation and HMAC control, and drives the real
panels and re-derives each verdict from what the page printed — the HMAC tag
against its own step list, the bit-diff labels against the cells they drew, the
GHASH deltas against the ciphertexts and tags beside them, the timing summary
against the rows above it — and sweeps the attacker's whole 8..24-byte secret
length search space, asserting exactly one guess forges a tag the broken server
accepts while the HMAC server rejects every one. The browser gate scans the
dark-only page at desktop and phone widths in Chromium, and checks the core lesson in
Firefox and WebKit. The unit, browser, and mutation gates run in CI before
every Pages deploy.

`e2e/pmac.spec.ts` reads the run's disclosed public teaching keys and recomputes
every displayed PMAC and CMAC tag with noble AES and independent BigInt field
arithmetic. It checks every lane's block, offset, AES input and AES output, both
final-block rules, content and position mutations, dependency spans, result
retirement, delayed obsolete work, and the variant/standardization/performance
boundaries. Disclosing those random teaching keys makes the trace auditable; it
is not an attacker model or an authenticity deployment.

The raw-CBC-MAC extension adds 19 unit tests (85 total). The byte-level CMAC
API preserves the existing string/passphrase-to-AES-256 behavior and permits
exact AES-128/256 vectors through the original WebCrypto block path. Pins:

- NIST SP 800-38A F.1.1/F.1.5 first AES-128/256 ECB blocks.
- RFC 4493 §4: all four AES-128 CMAC examples (0, 16, **40**, 64 bytes) and both subkeys.
- NIST CSRC `AES_CMAC.pdf`: all four AES-256 examples (0, 16, **20**, 64 bytes).
  The 2016 SP 800-38B update moved its former Appendix D examples to CSRC;
  the old test comment is re-anchored to that actual file.
- A **derived** raw-CBC-MAC check: fold SP 800-38A F.2.1’s IV into its first
  plaintext block, then compare the zero-IV MAC with the published last CBC
  ciphertext. This is not a published CBC-MAC vector.

Independent noble AES/CMAC checks cover 100 random 1–8-block raw chains and
all message lengths 0–100. One- and two-query algebra is tested for 100 random
keys, including the own-CMAC-oracle control. Another independent regression
pins the shared-key cross-protocol caveat, so the comparison cannot silently
reintroduce it. Shipping crypto does not call noble.

Five browser claims reconstruct forged bytes from printed messages/tags, check
actual aligned chain convergence and every verdict cause/style, exercise the
negative claim, UTF-8, general splices, mismatched sender/receiver lengths,
no-op preservation, retirement and delayed AES completions. The tour has nine
steps. Accessibility walks include the new states at desktop, 380px and 320px.
`cbcmac-mutation-evidence.json` records actual patches, successful changed builds,
named zero-retry assertion failures, exact restoration and passing owning tests.
Browser mutation runs verify served-JavaScript identity. The original CRC
mutation runner is unchanged.

The PMAC extension adds 21 unit tests (106 total), five browser claim tests and
a ten-case zero-retry mutation gate. `pmac-mutation-evidence.json` records the
concrete patches, owning assertion failures, served-asset guard and exact clean
restoration. CI runs the original CRC/HMAC, raw-CBC-MAC/CMAC and PMAC mutation
gates before deployment.

The current suite has 229 Vitest cases, one of which runs the take-home kit’s own Python tests when Python 3.10+ with `cryptography` is installed. Independent Node/OpenSSL CBC and noble CMAC computations check the actual tagging and verification paths. Interface checks compare raw CBC-MAC, CMAC, and test-only uniform-tag fixtures in separate fresh contexts: constructor/type, byte length, backing-buffer size, byte offset, own keys, and exact validation-error type/message, including the ninth query. These fixtures exercise the production adapter without adding a public world bit or changing the forgery metric. Browser checks cover the Python runtime, known-good and known-bad programs, probability intervals, structured exports, malformed submissions, query bounds, load failures, exceptions, wrong returns, timeouts, cancellation, recovery, reruns, duplicate submissions, result retirement, legacy fragments, and the ten-tab shell. Accessibility walks cover ready, completed, retired, replay, and error states at 1280px, 380px, and 320px.

`npm run test:mutations:challenge` introduces twelve checker/accounting/interface faults, requires a fresh passing baseline and a failure in the fault's own assertion, and restores exact source and shipping-build hashes before a passing rerun. The interface faults change one construction's reply buffer metadata and validation error; both must be caught by their named interface assertions. Two lecture-game faults judge freshness only against queries sent as `Uint8Array` (so a message queried as a Python list would count as fresh) and drop A7’s 64-call limit on the public field tools. Browser mutations verify served asset hashes. Shared-policy mutations touch only this consumer's installed pinned package, with a path guard against symlinks into another checkout. `docs/evidence/challenge-mutations.json` retains the patches and actual assertion failures. This gate is required alongside all existing gates before deployment.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original HMAC paper.** Mihir Bellare, Ran Canetti and Hugo Krawczyk, “Keying Hash Functions for Message Authentication,” Advances in Cryptology — CRYPTO ’96, 1996, pp. 1–15 [doi:10.1007/3-540-68697-5_1](https://doi.org/10.1007/3-540-68697-5_1). How to key a cryptographic hash function to build a MAC: the paper behind the HMAC exhibit’s construction, which the Length extension exhibit’s HMAC server uses to reject the forgery that bare SHA-256(secret ‖ message) accepts.
- **CBC-MAC security and the variable-length forgery (Challenge M2).** Mihir Bellare, Joe Kilian and Phillip Rogaway, “The Security of the Cipher Block Chaining Message Authentication Code,” Journal of Computer and System Sciences 61(3), 2000, pp. 362–399 [doi:10.1006/jcss.1999.1694](https://doi.org/10.1006/jcss.1999.1694). M2: The paper proves CBC-MAC secure for fixed-length messages and gives this kind of variable-length forgery to show why the restriction matters.
- **Three-key CBC MACs, EMAC and ECBC (Challenge M3, M5).** John Black and Phillip Rogaway, “CBC MACs for Arbitrary-Length Messages: The Three-Key Constructions,” Advances in Cryptology — CRYPTO 2000, 2000, pp. 197–215 [doi:10.1007/3-540-44598-6_12](https://doi.org/10.1007/3-540-44598-6_12). M3: EMAC and ECBC encrypt the CBC-MAC result under a second, independent key; this exercise shows what reusing the first key costs. M5: ECBC uses injective padding and separates padded from unpadded finalization, removing the systematic padded-form ambiguity shown here; accidental tag collisions remain possible.
- **Original OMAC paper, standardized as CMAC (Challenge M5).** Tetsu Iwata and Kaoru Kurosawa, “OMAC: One-Key CBC MAC,” Fast Software Encryption, 2003, pp. 129–153 [doi:10.1007/978-3-540-39887-5_11](https://doi.org/10.1007/978-3-540-39887-5_11). M5: OMAC1, standardized by NIST as CMAC, obtains the final-block separation with one AES key and two derived masks.
- **Key recovery on universal-hash MACs.** Helena Handschuh and Bart Preneel, “Key-Recovery Attacks on Universal Hash Function Based MAC Algorithms,” Advances in Cryptology — CRYPTO 2008, 2008, pp. 144–161 [doi:10.1007/978-3-540-85174-5_9](https://doi.org/10.1007/978-3-540-85174-5_9). Key-recovery attacks on MACs built from universal hash functions, the family Poly1305 and GHASH belong to; read it with the Poly1305 key-reuse exhibit and the GHASH toy.
- **Lucky Thirteen timing attack.** Nadhem J. AlFardan and Kenneth G. Paterson, “Lucky Thirteen: Breaking the TLS and DTLS Record Protocols,” 2013 IEEE Symposium on Security and Privacy, 2013, pp. 526–540 [doi:10.1109/sp.2013.42](https://doi.org/10.1109/sp.2013.42). Distinguishing and plaintext-recovery attacks on TLS and DTLS from a timing analysis of record decryption, shown to work over realistic networks against several implementations, OpenSSL among them; the attack in the Lucky 13 callout of the Compare & timing exhibit.
- **Encrypt-then-MAC and generic composition (Challenge A4, A5).** Mihir Bellare and Chanathip Namprempre, “Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm,” Journal of Cryptology 21(4), 2008, pp. 469–491 [doi:10.1007/s00145-008-9026-x](https://doi.org/10.1007/s00145-008-9026-x). A4: The Encrypt-then-MAC result assumes independently chosen encryption and MAC keys. A5: The paper’s Encrypt-then-MAC composition authenticates the complete ciphertext produced by encryption, including its IV.
- **IAPM, the mode Dual Counter Mode set out to beat (Challenge A6).** Charanjit S. Jutla, “Encryption Modes with Almost Free Message Integrity,” Advances in Cryptology — EUROCRYPT 2001, 2001, pp. 529–544 [doi:10.1007/3-540-44987-6_32](https://doi.org/10.1007/3-540-44987-6_32). A6: DCM was presented as a lower-latency alternative to IAPM. Jutla’s randomized per-message-seed IAPM variant derives its whitening sequence from a fresh seed under a second key; the paper also describes safe sequential-IV variants.
- **Attacks on Dual Counter Mode (Challenge A6–A8).** P. Donescu, V. D. Gligor and D. Wagner, “A Note on NSA’s Dual Counter Mode of Encryption,” preliminary note, 28 September 2001 [Author-hosted note (no DOI)](https://people.eecs.berkeley.edu/~daw/papers/dcm-prelim.pdf). The attacks on NSA’s 2001 Dual Counter Mode behind Challenge A6 to A8: the reuse of x0 that the A6 splice exploits, x0 recovery with the note’s Variant 1 forgery (A7), and the Variant 2 packet forgery (A8).

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Poly1305 MAC](https://systemslibrarian.github.io/crypto-lab-poly1305-mac/)
- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [Babel Hash](https://systemslibrarian.github.io/crypto-lab-babel-hash/)
- [Hash Zoo](https://systemslibrarian.github.io/crypto-lab-hash-zoo/)
- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
