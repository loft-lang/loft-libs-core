# `crypto`: no constant-time compare, no password hashing, and an all-zero X25519 secret

## What was wrong

Three gaps in what the library offered, each of which led a careful caller to a wrong answer:

- There was no constant-time compare and no `hmac_sha256_verify`. The only way to check a MAC or a token was `==`, which answers sooner the earlier the bytes differ, so the time it takes tells whoever sends guesses how many leading bytes were right.
- There was no password hashing. Monocypher, which the library already vendors, carries Argon2, but nothing exposed it; a program that stored passwords had nothing better than `sha256`, which a guesser computes billions of times a second.
- `x25519_dh` accepted a public key of small order. For such a key every secret gives the all-zero point (RFC 7748 § 6.1), and `x25519_dh` returned it as the shared secret: a value that depends on neither party's secret.

## Who could reach it and how

It depends on how a program used the library. A program that compared a MAC or token with `==` could have it found one byte at a time by anyone able to send guesses and time the answers. A program that stored `sha256` of passwords left them open to fast offline guessing by anyone who obtained the stored values. A program that ran `x25519_dh` on a public key supplied by a peer could be handed a small-order key, after which its "shared secret" was all zeros and known to the peer and to anyone else.

## Cause in the code

`crypto/src/crypto.loft` and `crypto/c/crypto_glue.c` had no compare, verify or password functions. In `crypto/c/crypto_glue.c`, `cr_x25519` copied the result of the curve multiplication to the output without checking whether it was all zeros.

## Cure

- `constant_time_equal(a, b)` compares two texts through `cr_equal`, which ORs the XOR of every byte pair over the whole length with no early exit, so its time depends on the length only; a null text equals nothing. `hmac_sha256_verify(key, data, mac_hex)` computes the MAC and compares it with `constant_time_equal`.
- `password_hash(password)` stores an Argon2id PHC string (`$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`: 19 MiB, two passes, one lane, a fresh 16-byte salt from the system's generator), and `password_verify(password, stored)` reads the cost from the stored string, refuses anything that is not an Argon2id v19 PHC string within its limits, recomputes the hash and compares it with `constant_time_equal`. Both run over Monocypher's Argon2 through `cr_argon2id`. The cost a stored string may name was later narrowed ([2026-11-crypto-password-verify-stored-cost.md](2026-11-crypto-password-verify-stored-cost.md)).
- `cr_x25519` refuses an all-zero result, so `x25519_dh` answers `""` for a small-order public key, as it does for malformed input.

Fixed in `loft-libs-core` commit `9a9a869c7e` (PR #64), published as `crypto` `0.5.0` (`tag: crypto-v0.5.0`, `2026-11-23`).

## Tests that guard it

- `crypto/tests/password.loft` — `test_x25519_refuses_a_small_order_point`: `x25519_dh` answers `""` for the points 0 and 1. Fails without the fix.
- `crypto/tests/password.loft` — `test_constant_time_equal`: equal texts, a last byte that differs, a different length, two empty texts, and a byte past a NUL.
- `crypto/tests/password.loft` — `test_hmac_sha256_verify`: RFC 4231 test case 2 verifies; a MAC one bit off and a prefix of the MAC do not.
- `crypto/tests/password.loft` — `test_password_verify_an_independent_vector`, `test_password_verify_reads_the_cost_from_the_text`, `test_password_hash_round_trip`, `test_password_verify_refuses_what_it_cannot_read`: PHC strings computed with OpenSSL 3.6's Argon2id (an implementation independent of the vendored one) verify for the right password and not for another; two hashes of one password differ; strings of another variant or version, an out-of-range cost, a short salt or a hash that is not base64 are refused.
- `crypto/tests/worked-examples.loft` — `test_check_a_mac_in_constant_time` (`@CRY-007`) and `test_store_a_password_hash_not_a_digest` (`@CRY-008`): the documented use of each.

The compare and password functions are new surface, so no test of them fails "without the fix"; the tests hold their answers. That `constant_time_equal` takes the same time wherever the bytes differ is held by the code of `cr_equal` in `crypto/c/crypto_glue.c` (no branch on the data inside its loop); no test measures time.
