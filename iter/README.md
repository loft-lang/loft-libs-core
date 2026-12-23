<!--
Copyright (c) 2026 Jurjen Stellingwerff
SPDX-License-Identifier: LGPL-3.0-or-later
-->

# iter — pipelines that make one item at a time

Methods on any cursor that chain into a pipeline, and answers that stop at the item that
settles them.  The standard library's `map`, `filter` and `reduce` build their whole answer
at once; a pipeline here makes an item when the next one is asked for.

```loft
big = orders.lazy()
  .lazy_filter(|o| { o.open })
  .lazy_map(|o| { o.id })
  .take(2)
  .to_vector();
```

No `use` is needed.  A method of `iter` on a cursor loads the library, as do the sources
`count_from`, `repeat`, `forever` and `successors`; `iter::count_from(1)` always reaches a
source by its qualified name.  A definition of the same name in the program wins.

Until loft-lang/loft#2970 is closed, write the sources qualified (`iter::count_from(1)`)
and leave out `use iter::*;` in a program that is compiled: a second compiled build of a
program that has the library either other way does not find its methods.  The methods
alone, and the qualified sources, build every time.

## Sources

| Call | Gives | Notes |
|---|---|---|
| `v.lazy()` | `iterator<T>` | the items of a vector; for any other collection write `x as iterator<T>` |
| `count_from(start = 0, step = 1)` | `iterator<integer>` | without end |
| `repeat(item, times)` | `iterator<T>` | nothing for 0 or less |
| `forever(item)` | `iterator<T>` | without end |
| `successors(first, step)` | `iterator<T>` | `first`, `step(first)`, … until `step` answers null |

## Adapters — a cursor in, a cursor out

| Call | Gives |
|---|---|
| `g.lazy_map(f)` | `f` of each item |
| `g.lazy_filter(keep)` · `g.reject(drop)` | the items a test accepts · refuses |
| `g.filter_map(f)` | `f` of each item, without the ones it answers null for |
| `g.inspect(look)` | each item, after `look` has seen it |
| `g.enumerate(start = 0)` | `(number, item)` |
| `g.take(n)` · `g.skip(n)` | the first `n` · the items after them |
| `g.take_while(keep)` · `g.skip_while(drop)` | up to · from the first refusal |
| `g.step_by(n)` | the first item and every `n`-th after it |
| `g.chain(other)` | the items of `g`, then of `other` |
| `g.zip(other)` | `(a, b)` until the shorter side ends |
| `g.zip_longest(other, fill_self, fill_other)` | `(a, b)` until both sides end |
| `g.interleave(other)` | one of each in turn, then the rest of the longer |
| `g.intersperse(sep)` | the items with `sep` between each two |
| `g.cycle()` | the items again and again; keeps one pass in memory |
| `g.pairwise()` | each item with the next: `(a, b)`, `(b, c)` |
| `g.windows(n)` | every `n` items in a row, as vectors |
| `g.chunks(n)` | the items in vectors of `n`, the last one shorter |
| `g.group_runs(key)` | `(key, run)` for each run of neighbours with one key |
| `g.running(f)` · `g.scan(init, f)` | each step of a `reduce` · the same from a start, to another type |
| `g.dedup()` · `g.unique()` | equal neighbours once · each different item once |
| `g.flatten()` · `g.flat_map(f)` | the items of each vector in turn |

## Answers — where a pipeline ends

| Call | Answers |
|---|---|
| `g.to_vector()` | every remaining item |
| `g.any(test)` · `g.all(test)` · `g.none(test)` | `boolean`, stopping at the item that settles it |
| `g.first_where(test)` | the first item accepted, or null |
| `g.index_where(test)` | how many items come before it, or null |
| `g.nth(n)` · `g.last()` | one item, or null |
| `g.count()` · `g.count_if(test)` | `integer` |
| `g.smallest()` · `g.largest()` | the least · greatest item, or null |
| `g.min_by(key)` · `g.max_by(key)` | the item with the least · greatest key, or null |
| `g.total(init)` | `init` plus every item |
| `g.joined(sep = ", ")` | one text |
| `g.partition(test)` | `(accepted, refused)` as two vectors |

The standard library's `g.reduce(init, f)` folds a cursor already.

## Arrangements of a vector

| Call | Gives |
|---|---|
| `v.product(w)` | every `(a, b)` of an item of `v` with an item of `w` |
| `v.combinations(r)` | every pick of `r` items in order of position |
| `v.combinations_with_repeats(r)` | the same, an item allowed more than once |
| `v.permutations()` · `v.permutations(r)` | every ordering of all · of `r` items |

## What to know before using it

- **One cursor under every adapter.**  An adapter does not copy the cursor it is given:
  stepping the pipeline steps the source.  A pipeline is walked once, and a second
  `to_vector()` on it is empty.
- **`take` is exact.**  It takes `n` items from its source and no more, so the source goes
  on where `take` stopped.  `take_while` has to take the item it refuses, and `zip` asks its
  own side first, so one item can be taken that is not given; each says so in its doc
  comment.
- **A `for` over a pipeline needs its end named.**  loft asks every `for` over a generator
  for the line that says what ends it (`#ends "take gives three items"`).  An answer such as
  `to_vector()` needs none.
- **A tuple is read by position.**  `zip`, `enumerate`, `pairwise` and `group_runs` give
  tuples: `p.0`, `p.1`, or `(a, b) = p`.

## Install

```sh
loft install iter
```

## Scope

Pure loft over the standard library's cursor, running the same on the interpreter and the
compiled backends.  It runs in the program that calls it: a pipeline holds closures and a
cursor, neither of which crosses to a library placed out of process.  Every loop it runs is
bounded by its source, so a pipeline over a source without end has to be bounded by the
caller (`take`, `take_while`, an answer that stops).

Built for consumers; none calls it yet.  The routines have no speed measurement against a
twin in another language yet.

Needs a loft that finds a generic method as a trigger and reads a generator's arguments
after a reference where they are (loft-lang/loft#2966); the releases before that load
`iter` only through `iter::` or a source.

Left out, each for a defect in loft that its tests would meet on the interpreter: a
`take_while` and a `zip` that look ahead with `peek` and so take nothing they do not give
(loft-lang/loft#2967), and `tee` (loft-lang/loft#2969).
