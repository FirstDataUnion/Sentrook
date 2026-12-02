"""Which arguments of one simple command are files it reads or sends.

A word basename (`credentials`, `shadow`) is also an ordinary word, so a whole shell argument counts as one only where
the command takes that argument as a file (`path_classes.derive_path_roles`). Path-like arguments (`~/.aws/credentials`)
are classified on their own and do not depend on this.

* A command that reads, lists, copies, archives, runs or sends files (the binary lists of `sensitive_paths.yaml`:
  `reading_binaries`, `listing_binaries`, `fetch_binaries`, `shell_binaries`, `interpreter_binaries`,
  `file_operand_binaries`), or a script run by its path (`./upload.sh`): every argument may be a file.
* A command whose first operand is a pattern, filter or program (`grep`, `rg`, `jq`, `sed`, `awk`): that operand is
  not a file, unless an option supplied it (`grep -e x`, `jq -f prog`); the operands after it are. The values of its
  options are not files, except the ones that name one (`grep -f`, `jq --rawfile name file`).
* An HTTP client (`curl`, `wget`, `httpie`): its operands are URLs and its data and form values are text, except the
  ones it reads from a file: `-d @file`, `-H @file`, `-F name=@file` / `name=<file`, `-T file`, `-K file`,
  `-b file`, `--netrc-file`, `--cert` / `--key`, wget's `--post-file` and `--load-cookies`, and httpie's
  `field@file` / `@file`.
* Any other command (`echo`, `printf`, `git commit -m …`): no argument is taken as a file.

An argument with whitespace in it is never a file name: `'note=credentials rotated'` is text.
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass, field

#: Option spellings of one pattern-first command.


@dataclass(frozen=True)
class _PatternHead:
    #: Options whose value is a pattern or program and that supply it (`grep -e x`): no operand is the pattern.
    pattern_options: frozenset[str] = frozenset()
    #: Options whose value is a file the pattern or program is read from (`grep -f file`): it supplies the
    #: pattern too.
    pattern_file_options: frozenset[str] = frozenset()
    #: Options that take a value that is neither (`grep -A 3`, `awk -F :`).
    value_options: frozenset[str] = frozenset()
    #: Options that take two values, the second a file (`jq --rawfile name file`), or two plain values
    #: (`jq --arg name value`): option -> whether the second value is a file.
    pair_options: dict[str, bool] = field(default_factory=dict)
    #: Options after which the operands that follow the program are its arguments, not files (`jq --args`).
    args_options: frozenset[str] = frozenset()


_GREP = _PatternHead(
    pattern_options=frozenset({"-e", "--regexp"}),
    pattern_file_options=frozenset({"-f", "--file"}),
    value_options=frozenset(
        {
            "-A", "-B", "-C", "-m", "-d", "-D", "--after-context", "--before-context", "--context",
            "--max-count", "--include", "--exclude", "--exclude-dir", "--label", "--binary-files", "--devices", "--directories", "--group-separator",
        }
    ),
)  # fmt: skip
_RG = _PatternHead(
    pattern_options=frozenset({"-e", "--regexp"}),
    pattern_file_options=frozenset({"-f", "--file"}),
    value_options=frozenset(
        {
            "-A", "-B", "-C", "-m", "-g", "-t", "-T", "-M", "-j", "-E", "-r",
            "--glob", "--iglob", "--type", "--type-not", "--max-count", "--max-depth", "--max-columns",
            "--threads", "--encoding", "--replace", "--context", "--after-context", "--before-context",
            "--color", "--colors", "--sort", "--sortr", "--max-filesize", "--path-separator",
        }
    ),
)  # fmt: skip
_JQ = _PatternHead(
    pattern_file_options=frozenset({"-f", "--from-file"}),
    value_options=frozenset({"-L", "--indent"}),
    args_options=frozenset({"--args", "--jsonargs"}),
    pair_options={
        "--arg": False,
        "--argjson": False,
        "--slurpfile": True,
        "--rawfile": True,
    },
)
_SED = _PatternHead(
    pattern_options=frozenset({"-e", "--expression"}),
    pattern_file_options=frozenset({"-f", "--file"}),
    value_options=frozenset({"-l", "--line-length"}),
)
_AWK = _PatternHead(
    pattern_options=frozenset({"-e", "--source"}),
    pattern_file_options=frozenset({"-f", "--file"}),
    value_options=frozenset({"-F", "-v", "--field-separator", "--assign"}),
)

#: Commands whose first operand is a pattern, filter or program, not a file.
PATTERN_HEADS: dict[str, _PatternHead] = {
    "grep": _GREP,
    "egrep": _GREP,
    "fgrep": _GREP,
    "zgrep": _GREP,
    "ag": _GREP,
    "ack": _GREP,
    "rg": _RG,
    "jq": _JQ,
    "gojq": _JQ,
    "yq": _JQ,
    "sed": _SED,
    "gsed": _SED,
    "awk": _AWK,
    "gawk": _AWK,
    "mawk": _AWK,
    "nawk": _AWK,
}

#: HTTP clients: their operands are URLs and their data values text, except the forms that read a file.
HTTP_HEADS = frozenset({"curl", "wget", "http", "https", "httpie", "xh", "xhs"})
#: Options whose value is a file the client sends or reads its options from.
_HTTP_FILE_OPTIONS = frozenset(
    {
        "--upload-file", "--config", "--post-file", "--body-file", "--input-file", "--netrc-file", "--cert",
        "--key", "--load-cookies", "--certificate", "--private-key",
    }
)  # fmt: skip
#: Short options whose value is a file, per client (curl's `-i` and wget's `-E` take no value).
_HTTP_SHORT_FILE_OPTIONS = {"curl": frozenset({"-T", "-K", "-E"}), "wget": frozenset({"-i"})}
#: Options whose value is a file when it has no `=` (`-b cookies.txt`, not `-b name=value`).
_HTTP_COOKIE_OPTIONS = frozenset({"-b", "--cookie"})
#: Options whose value is a file only when it starts with `@` (`-d @file`, `-H @file`), or, for a form, when its
#: value part does (`-F name=@file`, `-F name=<file`).
_HTTP_DATA_OPTIONS = frozenset(
    {
        "-d", "--data", "--data-binary", "--data-urlencode", "--data-ascii", "--json", "--post-data",
        "--body-data", "-H", "--header",
    }
)  # fmt: skip
_HTTP_FORM_OPTIONS = frozenset({"-F", "--form"})
#: Short options of the clients that take a value (`curl -o out`), so the value is not read as an operand.
_HTTP_SHORT_VALUE = {"curl": "AbcCdDeEFHKmoPQrTtuUwxXyYz", "wget": "aABDeiIlOoPQRtTUwX"}


def _has_space(token: str) -> bool:
    return any(c.isspace() for c in token)


def _split_option(token: str) -> tuple[str, str | None]:
    """`--opt=value` -> (`--opt`, `value`); `-Avalue` is not split here (see `_short`)."""
    if token.startswith("--") and "=" in token:
        name, value = token.split("=", 1)
        return name, value
    return token, None


def _pattern_files(spec: _PatternHead, argv: Sequence[str]) -> list[str]:
    files: list[str] = []
    operands: list[str] = []
    pattern_given = False
    args_mode = False
    i = 0
    only_operands = False
    while i < len(argv):
        tok = argv[i]
        i += 1
        if only_operands or not tok.startswith("-") or tok == "-":
            operands.append(tok)
            continue
        if tok == "--":
            only_operands = True
            continue
        name, value = _split_option(tok)
        if name in spec.args_options:
            args_mode = True
            continue
        if name in spec.pair_options:
            pair = argv[i : i + 2]
            i += 2
            if spec.pair_options[name] and len(pair) == 2:
                files.append(pair[1])
            continue
        takes_value = (
            name in spec.pattern_options
            or name in spec.pattern_file_options
            or name in spec.value_options
        )
        if not takes_value and not name.startswith("--") and len(name) > 2:
            # a cluster of short options (`-rn`, `-A3`, `-rie pattern`): the first one that takes a value ends it
            for j in range(1, len(name)):
                short = "-" + name[j]
                if (
                    short in spec.pattern_options
                    or short in spec.pattern_file_options
                    or short in spec.value_options
                ):
                    name, value = short, name[j + 1 :] or None
                    takes_value = True
                    break
        if not takes_value:
            continue
        if value is None:
            if i >= len(argv):
                break
            value = argv[i]
            i += 1
        if name in spec.pattern_options:
            pattern_given = True
        elif name in spec.pattern_file_options:
            pattern_given = True
            files.append(value)
    if not args_mode:
        files.extend(operands if pattern_given else operands[1:])
    return files


def _form_file(value: str) -> str | None:
    """The file of a curl form value: `name=@file;type=x` or `name=<file`."""
    _, sep, rest = value.partition("=")
    if not sep:
        return None
    if rest.startswith(("@", "<")):
        return rest[1:].split(";", 1)[0]
    return None


def _http_files(head: str, argv: Sequence[str]) -> list[str]:
    files: list[str] = []
    short_values = _HTTP_SHORT_VALUE.get(head, "")
    file_options = _HTTP_FILE_OPTIONS | _HTTP_SHORT_FILE_OPTIONS.get(head, frozenset())
    i = 0
    while i < len(argv):
        tok = argv[i]
        i += 1
        if not tok.startswith("-") or tok == "-":
            if head not in _HTTP_SHORT_VALUE:
                # httpie / xh request items: `field@file`, `field=@file`, `field:=@file`, `@file`
                if "@" in tok:
                    files.append(tok.rsplit("@", 1)[1])
            continue
        name, value = _split_option(tok)
        if not name.startswith("--") and len(name) > 1:
            # `-d@file`, `-Ff=@file`, `-sSd @file`: the first short option that takes a value ends the cluster
            for j in range(1, len(name)):
                if name[j] in short_values:
                    name, value = "-" + name[j], name[j + 1 :] or None
                    break
            else:
                continue
        takes_value = (
            name in file_options
            or name in _HTTP_DATA_OPTIONS
            or name in _HTTP_FORM_OPTIONS
            or name in _HTTP_COOKIE_OPTIONS
            or (len(name) == 2 and name[1] in short_values)
        )
        if not takes_value:
            continue
        if value is None:
            if i >= len(argv):
                break
            value = argv[i]
            i += 1
        if name in file_options:
            files.append(value)
        elif name in _HTTP_DATA_OPTIONS:
            # `--data-urlencode name@file` reads the file as well
            if value.startswith("@"):
                files.append(value[1:])
            elif name == "--data-urlencode" and "@" in value and "=" not in value.split("@", 1)[0]:
                files.append(value.split("@", 1)[1])
        elif name in _HTTP_COOKIE_OPTIONS:
            if "=" not in value:
                files.append(value)
        elif name in _HTTP_FORM_OPTIONS:
            form = _form_file(value)
            if form is not None:
                files.append(form)
    return files


def file_arguments(
    head: str, argv: Sequence[str], file_heads: Collection[str], *, head_is_path: bool = False
) -> list[str]:
    """The arguments of `head argv…` that the command takes as files, without whitespace in them.

    `file_heads` are the commands any of whose arguments may be a file (the binary lists named in the module
    docstring); `head_is_path` says the command was run by its path (`./upload.sh`), whose arguments are unknown and
    so may be files.
    """
    if head in PATTERN_HEADS:
        out = _pattern_files(PATTERN_HEADS[head], argv)
    elif head in HTTP_HEADS:
        out = _http_files(head, argv)
    elif head in file_heads or head_is_path:
        out = list(argv)
    else:
        out = []
    return [t for t in out if t and not _has_space(t)]
