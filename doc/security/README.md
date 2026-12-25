<!--
Copyright (c) 2026 Jurjen Stellingwerff
SPDX-License-Identifier: LGPL-3.0-or-later
-->
# Security write-ups

Each finding fixed in this repository is written up here once its fix has been installable
for a week ([SECURITY.md](https://github.com/loft-lang/loft/blob/main/SECURITY.md)): what was
wrong, who could reach it and how, the cause, the cure, and the tests that guard it.  Each of
those tests names its write-up.  `sec#N` is the number a finding had while it was private;
the reviews below cite findings by it.

| sec# | Write-up | Published issue |
|---|---|---|
| 13 | [`cbor`: a huge declared array or map count looped after premature end of input](2026-11-cbor-declared-count-loop.md) | [loft-libs-core#73](https://github.com/loft-lang/loft-libs-core/issues/73) |
| 14 | [`regex`: long repetition input overflowed the C call stack](2026-11-regex-recursion-depth.md) | [loft-libs-core#74](https://github.com/loft-lang/loft-libs-core/issues/74) |
| 27 | [`regex`: the matcher's depth cap still let a long input overflow a smaller call stack](2026-11-regex-small-stack-overflow.md) | [loft-libs-core#75](https://github.com/loft-lang/loft-libs-core/issues/75) |
| 28 | [`crypto`: `sha256` and `hmac_sha256` of a text stopped at its first NUL byte](2026-11-crypto-text-hash-cut-at-nul.md) | [loft-libs-core#77](https://github.com/loft-lang/loft-libs-core/issues/77) |
| 29 | [`regex`: the input was matched only up to its first NUL byte](2026-11-regex-input-cut-at-nul.md) | [loft-libs-core#76](https://github.com/loft-lang/loft-libs-core/issues/76) |
| 57 | [`crypto`: no constant-time compare, no password hashing, and an all-zero X25519 secret](2026-11-crypto-constant-time-and-small-order-point.md) | [loft-libs-core#78](https://github.com/loft-lang/loft-libs-core/issues/78) |
| 59 | [`random` did not say it is not for secrets; `web` documented a TLS switch that does not exist](2026-11-random-not-for-secrets-docs.md) | [loft-libs-core#79](https://github.com/loft-lang/loft-libs-core/issues/79) |
| 65 | [`crypto`: `password_verify` ran a stored hash's cost up to 1 GiB and 64 passes](2026-11-crypto-password-verify-stored-cost.md) | [loft-libs-core#72](https://github.com/loft-lang/loft-libs-core/issues/72) |
| 87 | [`script`: `glob_match` took a time that grew with the number of stars](2026-12-script-glob-match-many-stars.md) | [loft-libs-core#91](https://github.com/loft-lang/loft-libs-core/issues/91) |
