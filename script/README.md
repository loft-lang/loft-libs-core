<!--
Copyright (c) 2026 Jurjen Stellingwerff
SPDX-License-Identifier: LGPL-3.0-or-later
-->

# script — what a script reaches for, on demand

The helpers a script needs that the standard library keeps out of itself: each is loft over
primitives the runtime already answers.  The `text` and `sorted` methods (`dir.walk(".loft")`,
`seen.has(w)`) and the `set(words)` builder auto-load `script` without `use`; the free function
`script::glob_match` and struct `script::Word` use `script::` or `use script::(glob_match, Word);`.

| Call | Answers | Notes |
|---|---|---|
| `dir.walk(suffix = "", links = true)` | `iterator<text>` | every file below `dir`, recursively, one at a time as a `for` loop asks: each directory's files in name order, then its subdirectories, depth first — nothing listed before the loop reaches it, nothing sorted.  A link to a directory is never entered; a link to a file is given unless `links: false`.  `suffix` keeps the names ending with it |
| `dir.walk_sorted(suffix = "", links = true)` | `vector<text>` | the same files as one vector in path order — the whole tree listed first, then sorted.  `links: false` omits symbolic links to files |
| `src.copy_to(dst)` | `boolean` | the bytes of `src` written to `dst` as they are; false when `src` cannot be read or the write fails, and nothing written |
| `pattern.glob()` | `vector<text>` | the paths in one directory matching the last component: `*` any run, `?` one character, the directory part literal; name order.  A name starting with `.` matches only a pattern starting with `.` |
| `script::glob_match(pattern, name)` | `boolean` | the match alone, for a name already in hand (call via `script::` or `use script::(glob_match, Word);`) |
| `set(words)` | `sorted<Word[key]>` | a set of texts: each once, in key order — a keyed collection over the one-field `Word`, with every lookup, removal and prefix range such a collection has; `set([])` is empty.  Builder trigger: bare `set(words)` auto-loads `script`, and `script::set(words)` always reaches this one |
| `s.put(w)` | | `w` in the set, once |
| `s.has(w)` | `boolean` | membership |
| `a.minus(b)` | `vector<text>` | the texts of `a` not in `b`, in key order |
| `s.words()` | `vector<text>` | the texts, in key order |

## Install

```sh
loft install script
```

The `text` and `sorted` methods and the `set(words)` builder auto-load `script` without `use`
(a local definition of the same name wins; `script::walk(dir)` and `script::set(words)` always
reach `script`).  The free function `script::glob_match(pattern, name)` and struct `script::Word`
use `script::` or `use script::(glob_match, Word);`.

## Scope

A primitive only the runtime can answer belongs in the standard library; anything expressible in
loft over such primitives belongs in a library that loads on demand.
