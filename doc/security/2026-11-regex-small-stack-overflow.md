# `regex`: the matcher's depth cap still let a long input overflow a smaller call stack

## What was wrong

The backtracking matcher went one C call deeper for every repetition it was inside, so the length of the input decided how much call stack a match took. `regex` 0.6.2 capped that depth at 50,000 calls ([2026-11-regex-recursion-depth.md](2026-11-regex-recursion-depth.md)), a figure chosen below where an 8 MiB stack ran out. A thread with a smaller stack — the 1 MiB main thread on Windows, or a secondary thread — can run out below 50,000 calls, so a long enough input still ended the process with a stack overflow there. And where the stack was large enough, an input that needed more than 50,000 calls was given up on and answered "no match" for text that does match.

## Who could reach it and how

Anyone who supplies the input text that a loft program matches with `regex` on a thread whose stack is smaller than 8 MiB, even when the pattern is fixed by the program. A pattern with a repetition (`\w+`, `(ab)+`) over a long run of matching characters is enough.

## Cause in the code

`regex/c/regex.c`: `rx_step` recursed through `rx_step_at` for each alternative tried (`RX_SPLIT`), each capture saved (`RX_SAVE`) and each iteration of a repetition, restoring captures and counters on the way back out. The only bound was `RX_DEPTH_LIMIT` (50,000), a number of calls rather than a number of bytes of stack.

## Cure

`regex/c/regex.c` no longer recurses. The matcher keeps the places it may have to come back to (`rx_choice`) and the values to restore when a path fails (`rx_undo`) on two heap lists of its own, each with a ceiling (`RX_CHOICE_LIMIT` 500,000 entries, `RX_TRAIL_LIMIT` 2,000,000 entries); an attempt that would need more gives up and answers no match, as it already did past the step limit (`RX_STEP_LIMIT`). A repetition of one character instruction (`\w+`, `.*`, `x*?`) is walked as a run with a single entry to come back to. `rx_step` is now called only from the search loop, once per start position, so how much call stack a match takes no longer depends on the input.

Fixed in `loft-libs-core` commit `9a9a869c7e` (PR #64), published as `regex` `0.6.4` (`tag: regex-v0.6.4`, `2026-11-23`).

## Tests that guard it

- `regex/tests/regex.loft` — `test_a_long_input_matches_and_does_not_overflow`: a 200,000-character input matches `^\w+$` (a single-character repetition) and `^(ab)+$` (a grouped one), gives every pair back before answering no to `^(ab)+a$`, and a greedy `^(\w*)b$` gives one character back; a match that needs more room than the matcher keeps (`^(a|b)*$`) answers no match, and the next match is unaffected. On `regex` 0.6.2 the 200,000-character input was given up on at the depth cap, so the first match assertion fails there.
- `regex/tests/regex.loft` — `test_what_a_repetition_takes_and_gives_back`: the answers the recursive matcher gave, hand-computed (greedy and lazy runs, bounded runs, a character given back as a whole UTF-8 character, a grouped repetition keeping its last iteration), held for the iterative one.

No test runs a match on a thread with a small stack; what holds that is that `regex/c/regex.c` has no recursive call left in the matcher.
