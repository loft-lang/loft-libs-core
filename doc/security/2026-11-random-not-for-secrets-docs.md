# `random` did not say it is not for secrets; `web` documented a TLS switch that does not exist

## What was wrong

Two pieces of documentation that could lead a user to an unsafe program:

- The `random` library did not say that none of its generators is cryptographic. Each tier is seeded from a value a program can guess (the global tier starts at `12345`), and its next output follows from the ones already seen, yet nothing in its README or module header warned against using it for keys, tokens or salts.
- A comment in `web/src/web.loft` (loft-libs-net) described a `LOFT_WS_INSECURE_SKIP_VERIFY` environment switch for turning off certificate validation on a `wss://` connection. No code in loft or the libraries reads that switch; certificate validation is always on.

## Who could reach it and how

Nobody directly: neither is a defect in code. A program that followed the gap in `random`'s documentation and drew a session id, a password-reset code or a key from it would hand out values that someone who sees a few of them can predict. The stale `web` comment could lead a user to believe a deployment had validation switched off (or could switch it off) when it had not.

## Cause in the code

`random/README.md` and the header comment of `random/src/random.loft` described the generators without saying what they must not be used for. `web/src/web.loft` kept the description of an opt-out from an earlier TLS client that is no longer there.

## Cure

`random/README.md` gains a **Not for secrets** paragraph and the header of `random/src/random.loft` says the same: every generator here is predictable from its seed and its earlier output, so a key, a token, a session id, a password-reset code, a nonce or a salt comes from `crypto::random_bytes`, which reads the operating system's generator. `random/docs/01-getting-started.loft` already said it is not a source of cryptographic randomness.

Fixed in `loft-libs-core` commit `9a9a869c7e` (PR #64), published as `random` `0.5.3` (`tag: random-v0.5.3`, `2026-11-23`).

The `web` comment was corrected earlier, in `loft-libs-net` commit `cd99f3a42b` (PR #35, "Docs read against the code"): it now says the native client dials TLS with certificate validation on and that no switch turns it off. That commit changes comments only, and no `web` release has been cut since it (the latest, `web` `0.5.0`, `tag: web-v0.5.0`, predates it); the corrected comment is on `main` and goes out with the next `web` release.

## Tests that guard it

No program can test a sentence of documentation, and no test fails without this fix. What holds it:

- `random/README.md` (§ **Not for secrets**) and the header of `random/src/random.loft` carry the warning, and `random/docs/01-getting-started.loft` repeats it in the guide.
- `crypto::random_bytes`, the generator the warning points to, is checked by `crypto/tests/random.loft`.
- For `web`: no code in loft or the libraries reads `LOFT_WS_INSECURE_SKIP_VERIFY`, and no source in the library repositories names it. loft's generated pages for the `web` library (`doc/lib-web-api.html`, `doc/lib-web-src.html`) still show the old comment, as released in `web` `0.5.0`, until they are generated again from a `web` release that carries the correction.
