"""Read an HTTP client's words as the client reads them: which are options, with what value, and which are
operands.

A long option that takes a value takes its `=` value or the next word. A short option's letters in one word are
each an option (`-sSfL`), and the first letter that takes a value takes the rest of the word (`-d@notes.md`,
`-sTfile`) or, with nothing after it, the next word (`-sT notes.md`). Every word is read once, so the work grows
with the length of the command.
"""

from __future__ import annotations

from collections.abc import Container, Iterator, Sequence
from typing import NamedTuple


class ClientWord(NamedTuple):
    #: The option (`-d`, `--data`), or None for an operand.
    name: str | None
    #: The option's value (None for a flag), or the operand itself.
    value: str | None
    #: The word it was read from (`-sd@f` for `-d`).
    word: str


def client_words(
    args: Sequence[str],
    *,
    short_values: Container[str],
    long_values: Container[str],
    short_flags: bool = False,
    fold_long: bool = False,
) -> Iterator[ClientWord]:
    """The client's words after its head. `short_values` are the letters whose option takes a value,
    `long_values` the long options that do. With `short_flags` (HTTPie), a word that starts with one `-` is one
    flag, read whole. With `fold_long`, a long option's name is read lower-case (`long_values` are)."""
    i = 0
    while i < len(args):
        w = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else ""
        i += 1
        if w.startswith("--"):
            name, eq, value = w.partition("=")
            if fold_long:
                name = name.lower()
            if eq:
                yield ClientWord(name, value, w)
            elif name in long_values:
                yield ClientWord(name, nxt, w)
                i += 1
            else:
                yield ClientWord(name, None, w)
            continue
        if not w.startswith("-") or len(w) == 1:
            yield ClientWord(None, w, w)
            continue
        if short_flags:
            yield ClientWord(w, None, w)
            continue
        letters = w[1:]
        for j, ch in enumerate(letters):
            if ch in short_values:
                attached = letters[j + 1 :]
                if attached:
                    yield ClientWord("-" + ch, attached, w)
                else:
                    yield ClientWord("-" + ch, nxt, w)
                    i += 1
                break
            yield ClientWord("-" + ch, None, w)
