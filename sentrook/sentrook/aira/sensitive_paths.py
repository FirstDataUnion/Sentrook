"""Compile the path groups of `lists/sensitive_paths.yaml` (ported from the 1.x sanitize loader).

One list, every consumer. In 1.x the sensitive-path list started as four hand-maintained regexes
that had already diverged; this module is what replaced them. Nothing downstream may hold a copy of
a pattern string: consumers bind to the compiled `PathList` objects, so adding an entry to the YAML
reaches all of them without a second edit.

A group is either a leaf (`patterns` and/or `basenames`) or composed (`includes` other groups), so
no entry is ever written twice. Every group is compiled at load: a bad pattern must fail at load,
not on the scan that happens to reach it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cached_property
from typing import Any

#: A basename is a path *component*, so it may be preceded by a separator, a quote, an `=`, a `-`
#: or nothing, but never by an alphanumeric that would make it part of a longer word. `myapp.env`
#: must not match `.env`.
_BASENAME_PREFIX = r"(?<![A-Za-z0-9_])"

#: ...and must not run into a longer word either. `.` and `-` are allowed after, on purpose:
#: `id_rsa.pub`, `.env.local` and `id_rsa-old` are all the sensitive thing. `id_rsa_backup` does
#: not match. Word basenames (`credentials`, `shadow`) are stricter, see `_WORD_SUFFIX`.
_BASENAME_SUFFIX = r"(?![A-Za-z0-9_])"

#: A *word* basename is also an ordinary word ("credentials", "shadow"). As a path component (`PathList.search`, run
#: on one path or one file argument) it may follow a path separator, a quote, one of `=@<>{,:` (`-d @credentials`,
#: `{credentials,config}`, `host:credentials`), or start the token, optionally with a leading dot (`.credentials`).
#: Which shell arguments are files is decided per command (`file_args.file_arguments`): `cat credentials` is one,
#: `grep credentials` and `jq .credentials` are not.
_WORD_PREFIX = r"(?:(?<=[/\\'\"`=@<>{,:])\.?|(?<=<\s)\.?|(?<![\s\S])\.?|(?<=\s)\.)"

#: ...and is the whole name or its stem: `credentials.json` and `credentials/` count, `credentials-guide.md` and
#: `credentials_backup` are other files.
_WORD_SUFFIX = r"(?![A-Za-z0-9_-])"

#: In free text (`PathList.search_text`) a word counts only where the text itself makes it a file name: as a path
#: component after a directory (`~/.aws/credentials`, `/srv/app/credentials`, `C:\Users\me\.aws\credentials`),
#: as the target of an input redirect (`< credentials`, `$(< credentials)`), or as a string handed to code that opens
#: a file (`_CODE_FILE_CALL`). A quote, `=`, `@` or a leading dot is not enough there: a dict key (`{'credentials': 1}`),
#: a form value (`note=credentials rotated`), a jq selector (`'.credentials'`) and a sentence that starts with the
#: word are not file names. A tag (`<credentials>`, `</credentials>`) and a pattern between slashes (`'/credentials/'`)
#: are not either: the directory before the separator must be a name.
_WORD_IN_PATH = r"(?<=[\w.~}$)-][/\\])\.?"
_WORD_IN_REDIRECT = r"(?<!<)<\s*\.?"
_NOT_A_TAG = r"(?!\s*/?>|\s+[\w:.-]+\s*=)"

#: Code that opens, copies, loads or uploads a file: a string literal (or a one-item list of one) passed to `open(`,
#: `Path(`, `read_text(`, `os.path.join(…, '.aws', …)` and their kin (anywhere in the argument list), joined with `/`
#: (`Path.home() / '.aws' / 'credentials'`), or given as a `path=` / `"file":` value.
_CODE_FILE_CALL = (
    r"\b(?:open|fopen|Path|PurePath|PosixPath|WindowsPath|join|expanduser|read|read_\w+|readlines|foreach|"
    r"readFile|readFileSync|ReadFile|createReadStream|file_get_contents|File|copy|copy2|copyfile|copyfileobj|"
    r"copyFile|copyFileSync|move|upload_file|loadtxt|genfromtxt|load_dotenv|dotenv_values)\s*\(\s*"
    r"(?:(?:[^()\n]|\([^()\n]*\))*?,\s*)?\[?\s*"
)
_CODE_FILE_KEYWORD = r"\b(?:path|file|filename|file_name|filepath|file_path|fname)['\"]?\s*[=:]\s*"
_CODE_PATH_JOIN = r"/\s*"
#: A command run from code as an argument list (`subprocess.run(['cat', 'credentials'])`, `['curl', '-d',
#: '@credentials', …]`) whose head reads or sends files: any later item may be the file.
_CODE_ARGV_HEAD = (
    r"\[\s*(?:'|\")(?:cat|head|tail|less|more|xxd|od|strings|base64|cp|mv|scp|rsync|tar|zip|gzip|curl|wget|nc|"
    r"ncat|socat|mail|mailx|mutt|openssl|gpg)(?:'|\")\s*,(?:[^\[\]\n]*?,)?\s*"
)


#: Keys that make a mapping in the YAML a path group.
GROUP_KEYS = frozenset({"patterns", "basenames", "words", "includes"})


def basename_pattern(basename: str) -> str:
    """Regex source matching `basename` as a whole path component.

    The basename is escaped, so the YAML carries literals rather than regexes and a maintainer
    adding `.docker/config.json` cannot accidentally ship a metacharacter.
    """
    return _BASENAME_PREFIX + re.escape(basename) + _BASENAME_SUFFIX


def word_pattern(word: str) -> str:
    """Regex source matching `word` as a path component of one path or file argument (`_WORD_PREFIX`)."""
    return _WORD_PREFIX + re.escape(word) + _WORD_SUFFIX


def word_text_pattern(word: str) -> str:
    """Regex source matching `word` as a file name in free text (`_WORD_IN_PATH`): after a directory, as an input
    redirect target, or as a string literal code opens."""
    w = re.escape(word)
    # quoted as written, or with its quotes escaped inside a shell string (`node -e "f(\\"credentials\\")"`)
    quotes = ("'", '"', "`", '\\\\"')
    literal = "|".join(f"{q}\\.?{w}(?:\\.[\\w.-]+)?{q}" for q in quotes)
    argv = "|".join(f"{q}@?\\.?{w}(?:\\.[\\w.-]+)?{q}" for q in quotes)
    return (
        f"(?:{_WORD_IN_PATH}|{_WORD_IN_REDIRECT}){w}{_WORD_SUFFIX}{_NOT_A_TAG}"
        f"|(?:{_CODE_FILE_CALL}|{_CODE_FILE_KEYWORD}|{_CODE_PATH_JOIN})[rRbBuUfF]{{0,2}}(?:{literal})"
        f"|{_CODE_ARGV_HEAD}(?:{argv})"
    )


def _alternation(fragments: list[str]) -> str:
    """Join into one non-capturing group (embeddable inside a larger pattern without renumbering
    groups). An empty group compiles to a pattern that never matches."""
    return "(?:" + "|".join(fragments) + ")" if fragments else "(?!)"


@dataclass(frozen=True)
class PathList:
    """One named group of path patterns, plus optional literal basenames and word basenames."""

    name: str
    patterns: tuple[str, ...]
    basenames: tuple[str, ...]
    words: tuple[str, ...] = ()

    @cached_property
    def fragment(self) -> str:
        """Regex *source* for this group — embeddable, never anchored. Cached: the hot path reads it
        once per group per call, and reassembling a ~1 kB alternation costs more than matching
        `ls -la` against it."""
        return _alternation(
            [
                *self.patterns,
                *(basename_pattern(b) for b in self.basenames),
                *(word_pattern(w) for w in self.words),
            ]
        )

    @cached_property
    def regex(self) -> re.Pattern[str]:
        return re.compile(self.fragment, re.IGNORECASE)

    @cached_property
    def text_regex(self) -> re.Pattern[str]:
        """`regex` for free text: the same patterns and basenames, but a word basename only where the text makes
        it a file name (`word_text_pattern`). Without word basenames it is `regex` itself."""
        if not self.words:
            return self.regex
        return re.compile(
            _alternation(
                [
                    *self.patterns,
                    *(basename_pattern(b) for b in self.basenames),
                    *(word_text_pattern(w) for w in self.words),
                ]
            ),
            re.IGNORECASE,
        )

    @property
    def empty(self) -> bool:
        return not self.patterns and not self.basenames and not self.words

    def search(self, subject: str) -> bool:
        """Whether one path or one file argument is in this group."""
        return bool(self.regex.search(subject))

    def search_text(self, subject: str) -> bool:
        """Whether free text (a whole command, a code string, a tool call's arguments) names a member."""
        return bool(self.text_regex.search(subject))


def is_group(value: Any) -> bool:
    return isinstance(value, dict) and bool(value) and set(value) <= GROUP_KEYS


def _leaf(name: str, raw: dict[str, Any]) -> PathList:
    return PathList(
        name=name,
        patterns=tuple(str(p) for p in raw.get("patterns") or ()),
        basenames=tuple(str(b) for b in raw.get("basenames") or ()),
        words=tuple(str(w) for w in raw.get("words") or ()),
    )


def compile_groups(raw: dict[str, Any]) -> dict[str, PathList]:
    """Every path group in a loaded list file, leaves first, then composed groups, in file order.

    Composition is resolved in dependency order so a composed group may include another composed
    one. A cycle or an unknown member is a load error.
    """
    groups: dict[str, PathList] = {}
    pending: dict[str, dict[str, Any]] = {}
    for name, value in raw.items():
        if not is_group(value):
            continue
        if value.get("includes"):
            pending[name] = value
        else:
            groups[name] = _leaf(name, value)

    guard = len(pending) + 1
    while pending and guard:
        guard -= 1
        for name in list(pending):
            members = [str(m) for m in pending[name]["includes"]]
            if all(m in groups for m in members):
                included = [groups[m] for m in members]
                own = _leaf(name, pending.pop(name))
                groups[name] = PathList(
                    name=name,
                    patterns=tuple(
                        dict.fromkeys([*own.patterns, *(p for g in included for p in g.patterns)])
                    ),
                    basenames=tuple(
                        dict.fromkeys([*own.basenames, *(b for g in included for b in g.basenames)])
                    ),
                    words=tuple(
                        dict.fromkeys([*own.words, *(w for g in included for w in g.words)])
                    ),
                )
    if pending:
        raise ValueError(f"path groups with unresolved includes: {sorted(pending)}")

    ordered = {name: groups[name] for name in raw if name in groups}
    for group in ordered.values():
        group.regex  # noqa: B018 - compilation at load is the point
        group.text_regex  # noqa: B018
    return ordered
