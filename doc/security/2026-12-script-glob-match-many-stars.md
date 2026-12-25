# `script`: `glob_match` took a time that grew with the number of stars

## What was wrong

`glob_match(pattern, name)` tried every way to divide the name between the stars of the pattern. For a pattern that does not match, the time grew with the length of the name to the power of the number of stars. Eight stars against a name of 32 characters took 5.5 seconds on the interpreter and 1 second compiled.

## Who could reach it and how

Anyone who chooses the pattern that a program matches with, such as a filter a user types, or the names it is matched against when the pattern has many stars. The result was a program that keeps computing. Nothing else was affected.

## Cause in the code

`glob_at` in `script/src/script.loft` called itself for every possible length of every star, and remembered nothing about what it had tried.

## Cure

`glob_at` goes over the name once and remembers only the last star and where the name stood there. When a character does not match, that star takes one more character. The work is at most the length of the pattern times the length of the name, and there is no recursion. What matches did not change: the old and the new code agreed on all 1.86 million short pairs they were compared on.

Fixed in `loft-libs-core` commit `07dcf84270` (PR #81), published as `script` `0.4.1` (`tag: script-v0.4.1`, `2026-12-10`).

## Tests that guard it

- `script/tests/script.loft` — `test_glob_match_many_stars_long_name_is_quick` — eight stars against 32 characters answers within 250 ms, where the old code took a second or more.
- `script/tests/script.loft` — `test_glob_match_star_and_question_cases` — what `*`, `?` and plain characters match, including names where a star has to take more than its first try.
