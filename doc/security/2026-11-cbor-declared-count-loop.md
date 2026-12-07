# `cbor`: a huge declared array or map count looped after premature end of input

## What was wrong

A nine-byte CBOR payload declaring an array or map of `2^62` elements with no remaining bytes kept the decoder iterating across the declared count instead of stopping at the first truncated element.

## Who could reach it and how

Any remote peer or file supplier sending untrusted CBOR bytes to `cbor::decode`.

## Cause in the code

`cbor/src/cbor.loft` accepted the 64-bit declared item count from the CBOR major-type 4/5 header without comparing it against the remaining input byte slice, and continued the decode loop even after a child element failed at end-of-buffer.

## Cure

`cbor/src/cbor.loft` checks that a declared array count cannot exceed the remaining unread bytes (and a declared map pair count cannot exceed half the remaining unread bytes) before entering the loop, and breaks immediately if any element or key/value decode fails.

Fixed in `loft-libs-core` commit `c0ae92ada7` (PR #63, `69773ec99f`), published as `cbor` `0.1.14` (`tag: cbor-v0.1.14`, `2026-11-20`).

## Tests that guard it

- `cbor/tests/cbor.loft` — `main` (truncated huge-count array `[0x9b, ...]` and map `[0xbb, ...]` assertions, plus deep nesting limit checks).
