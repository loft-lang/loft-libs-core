# `regex`: long repetition input overflowed the C call stack

## What was wrong

Matching a pattern with a repeated atom such as `\w+` against an 80,000-character input string recursed once per matched character in C and crashed the process with a call-stack overflow.

## Who could reach it and how

Anyone supplying input text matched by a loft program using `regex` — even when the regular expression pattern itself is fixed by the application.

## Cause in the code

`regex/c/regex.c` implemented quantifier repetition by recursive calls to the C matching step without bounding call depth.

## Cure

`regex/c/regex.c` tracks recursion depth across every nested step and aborts the match attempt cleanly past the ceiling instead of overflowing the C stack.

Fixed in `loft-libs-core` commit `c0ae92ada7` (PR #63, `aa373624d9`), published as `regex` `0.6.2` (`tag: regex-v0.6.2`, `2026-11-20`).

## Tests that guard it

- `regex/tests/regex.loft` — long-input repetition test (`test_a_long_run_is_given_up_on_not_a_crash` in `0.6.2`, expanded to `test_a_long_input_matches_and_does_not_overflow` on `main`).
