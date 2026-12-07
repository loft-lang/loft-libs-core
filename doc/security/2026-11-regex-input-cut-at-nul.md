# `regex`: the input was matched only up to its first NUL byte

## What was wrong

A loft `text` carries its length and may hold a NUL byte. The regex engine measured its input as a C string, so it matched only the bytes before the first NUL. A pattern that vets a whole text accepted text whose tail it never read — `"abc\0<script>".matches("^[a-z0-9]+$")` answered `true` — and a search found nothing after a NUL — `"ab\0cd9".search("9")` answered `null`. Reproduced on the interpreter and on `--native`.

## Who could reach it and how

Anyone who supplies text that a loft program validates or searches with `regex`: a NUL in the input hides everything after it from the pattern, so a check such as `^[a-z0-9]+$` passes text that holds anything at all after the NUL.

## Cause in the code

`regex/c/regex.c`: the entry points `rx_spans`, `rx_is_match` and `rx_match_edge` (behind `rx_match_start_at` / `rx_match_end_at`) took the input as a `const char*` and set its end with `strlen(input)`. `regex/src/regex.loft` bound them with `#c` signatures that passed no length.

## Cure

Every input entry point in `regex/c/regex.c` takes the input's byte count as an argument, and `regex/src/regex.loft` passes `size(input)` beside the text (`is_match_raw`, `spans_raw`, `match_start_raw`, `match_end_raw`), so the input is matched to its end. The pattern still crosses as a C string and ends at a NUL it holds; `\x00` in a pattern matches a NUL byte, and the binding's comment says so.

The guarantee this relies on — that a `text` crosses a `#c` binding with every byte and then one NUL — is stated in loft's binding doc and held on both backends by loft commit `e6d995a7af` (PR #2606); see [2026-11-crypto-text-hash-cut-at-nul.md](2026-11-crypto-text-hash-cut-at-nul.md).

Fixed in `loft-libs-core` commit `9a9a869c7e` (PR #64), published as `regex` `0.6.4` (`tag: regex-v0.6.4`, `2026-11-23`). The change was first versioned 0.6.3 on its branch; 0.6.4 is the first published release that carries it.

## Tests that guard it

- `regex/tests/regex.loft` — `test_the_input_is_matched_past_a_nul`: `"abc\0<script>"` does not match `^[a-z0-9]+$`; `"ab\0cd9".search("9")` is 5; `[a-z]+$` on `"ab\0cd"` captures bytes 3..5 (`cd`); `^a\x00b$` matches `"a\0b"`; `replace_on`, `capture_all` and `split_on` act on both sides of a NUL. Without the fix the first two assertions fail.
