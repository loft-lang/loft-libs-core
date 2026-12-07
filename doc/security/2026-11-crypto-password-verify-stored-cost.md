# `crypto`: `password_verify` ran a stored hash's cost up to 1 GiB and 64 passes

## What was wrong

`password_verify` reads the Argon2id cost — memory, passes, lanes — from the stored PHC string it is given, and accepted up to 1 GiB of memory (`m=1048576`) and 64 passes. One check against such a string allocated a gigabyte and made 64 passes over it. The comment above the bound said a stored text could not make one check take a gigabyte or a minute; the bound did not keep that promise. A correct Argon2id hash at `m=64,t=11,p=2` verified `true` under the old bound.

## Who could reach it and how

Whoever can write a stored password hash that a program later checks with `password_verify`: someone with write access to the database the hashes are kept in, or a source the program imports PHC strings from, or a user the program lets supply one. Each check against such a string costs the program memory and time; nothing else.

## Cause in the code

`crypto/src/crypto.loft`: `argon2_cost_ok` accepted `passes <= 64` and `kib <= 1048576`, and `argon2id_raw` then allocated a work area of `kib * 1024 + 8` bytes. `crypto/c/crypto_glue.c` (`cr_argon2id`) checked the same bounds.

## Cure

The bound is now 256 MiB (`kib <= 262144`) and ten passes, in `argon2_cost_ok` and in `cr_argon2id` alike. That holds what the common Argon2 tools write (RFC 9106's 64 MiB at three passes, libsodium's "moderate" 256 MiB at three) with room above them. A stored string that names more is refused without being run; libsodium's "sensitive" setting (1 GiB, four passes) no longer verifies. The README's documented limit changed with it.

Fixed in `loft-libs-core` commit `56dc055757` (PR #65), published as `crypto` `0.5.1` (`tag: crypto-v0.5.1`, `2026-11-25`).

## Tests that guard it

- `crypto/tests/password.loft` — `test_password_verify_holds_the_stored_cost_to_its_limits`: three hashes of `"password"`, each the right one for the cost it names (computed with OpenSSL 3.6), so only the limit decides: ten passes verify, eleven passes do not, and 256 MiB + 1 KiB does not. Without the fix the eleven-pass hash verifies and the test fails.
- `crypto/tests/password.loft` — `test_password_verify_refuses_what_it_cannot_read`: 4 GiB of memory and a thousand passes are refused, among other strings that are not a valid Argon2id PHC string within the limits.
