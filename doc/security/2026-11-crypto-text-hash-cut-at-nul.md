# `crypto`: `sha256` and `hmac_sha256` of a text stopped at its first NUL byte

## What was wrong

A loft `text` carries its length and may hold a NUL byte. The text forms of `sha256` and `hmac_sha256` measured their arguments as C strings, so they covered only the bytes before the first NUL. `sha256("abc\0def")` answered the digest of `abc`, and `hmac_sha256` ignored everything after a NUL in the data and in the key. Every text that agreed up to its first NUL got the same digest and the same MAC. Reproduced on the interpreter and on `--native`.

## Who could reach it and how

Anyone who holds one valid message and its MAC from a program that signs texts with `hmac_sha256`: appending a NUL and any bytes to the message left the MAC valid, so the program accepted the extended message as authentic. The same holds for a digest made with `sha256` over a text, and two keys that differed only after a NUL were the same key.

## Cause in the code

`crypto/c/crypto_glue.c`: `cr_sha256_text` and `cr_hmac_sha256_text` took `const char*` arguments and passed `strlen(data)` (and `strlen(key)`) as the length to the hash. `crypto/src/crypto.loft` bound them with `#c` signatures that passed no length. The byte-vector forms always passed the length and were not affected.

## Cure

`crypto/src/crypto.loft` binds the text forms straight to the length-taking `cr_sha256` and `cr_hmac_sha256` and passes `size(data)` and `size(key)` beside each text, so `sha256` and `hmac_sha256` cover every byte; the two `strlen` functions are removed from `crypto/c/crypto_glue.c`. This release needs no newer loft.

Fixed in `loft-libs-core` commit `9a9a869c7e` (PR #64), published as `crypto` `0.5.0` (`tag: crypto-v0.5.0`, `2026-11-23`). The change was first versioned 0.4.5 on its branch; 0.5.0 is the first published release that carries it.

The loft half is loft commit `e6d995a7af` (PR #2606). Every backend already handed C all of a text's bytes and then one NUL, but nothing said so and nothing held the backends to it. `doc/claude/PACKAGES_C_BINDING.md` now states it (§ *A text that may hold a NUL*) and names the shape for a binding that hashes, signs, matches or validates a text: the byte count as its own argument, passed `size(t)`.

## Tests that guard it

- `crypto/tests/crypto.loft` — `test_sha256_covers_bytes_past_a_nul`: `sha256("abc\0def")` is the known digest of all seven bytes and differs from `sha256("abc")`. Fails without the fix.
- `crypto/tests/crypto.loft` — `test_hmac_sha256_covers_bytes_past_a_nul`: the known MAC of `"abc\0def"` under key `"k"` (a NUL in the data), and of `"abc"` under key `"k\0x"` (a NUL in the key). Fails without the fix.
- `crypto/tests/password.loft` — `test_constant_time_equal`: `constant_time_equal("a\0b", "a\0c")` is false, so the compare added in the same release also reads past a NUL.
- In loft (`tests/native.rs`, not the library) — `interpreted_and_native_c_bindings_agree`, the `past` cell: `memcmp` through a `#c` binding sees the bytes after an interior NUL, on the interpreter and on `--native`.
