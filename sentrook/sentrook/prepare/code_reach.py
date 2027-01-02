"""What Python source run by a code tool (Hermes `execute_code`) can reach on the network.

A URL or a quoted shell command inside a string literal (`"curl -X POST https://api.x.io/v1"`) is text the
code holds. It names a destination only when the code reaches a network sink that could act on it: an
HTTP library, a socket, a subprocess or shell, a host web tool, or anything this reading does not follow
(a module outside the known-local list, a dynamic import, `exec`/`eval`, an attribute walk through
dunders or stack frames, a name the code never binds). Code with no such sink only mentions the hosts it
writes. Writing a file counts as a sink unless the file is plainly data (`.json`, `.txt`, …): a quoted
command written into `~/.bashrc` or a `.pth` file runs later. A data file's name may come from a loop over
a literal collection of constants or from what each call passes to a helper the program defines (a program
with a class is not followed: its methods run without being named); a `shutil` file copy is followed only
with both paths written out in full, and moves, folder copies and removals are not followed.

When the code's only sinks are HTTP calls this module follows (`requests`, `httpx`, `urllib.request`) and
every request call is aimed at a URL whose host the code writes, the hosts of those URLs are its targets: a
URL inside the body or any other data is a mention. The host is written when the whole URL is, or when the
written start of it reaches past the host (the `/` after it, or a `?` or `#`) whatever follows:
`'https://api.x.io/v1/' + path`, an f-string, `.format` or `%` with such a start, or `urljoin` of such a
base with a written relative path. The URL may come directly, through a name set only to such URLs (read
from the scope Python reads it from), through a `Request` built from one, or through a parameter of a
function the program defines and calls only by its name, every call passing such a URL. A target the code
computes (`requests.post(T["u"])`, a loop variable, an argument some call computes, a start that stops at
the host: `'https://api.x.io' + rest` may go on as `.evil.net`) is not followed, and then every host the
code writes stays a possible destination. So is a function an earlier program left in the interpreter, a
request function taken from anything but the client module itself (`s.post(u)`), and any program that makes
types of its own (a `class`, `type(name, bases, ns)`, a dunder method), whose objects may answer `+`, `%` or
a method call with any URL.
"""

from __future__ import annotations

import ast
import builtins
import importlib
import inspect
import pathlib
import posixpath
import re
import shlex
import sys
import unicodedata
import urllib
import urllib.parse
import warnings
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from typing import TypeVar
from urllib.parse import urljoin, urlsplit

__all__ = [
    "CodeReach",
    "KernelEffects",
    "kernel_effects",
    "tool_module_effects",
    "kernel_reads",
    "python_reach",
]


@dataclass(frozen=True)
class CodeReach:
    #: The code reaches a network sink, or something this reading does not follow.
    network: bool
    #: The hosts every request call is aimed at, when each target is a URL written in the code; None
    #: when the code reaches no network or a target is not followed.
    targets: frozenset[str] | None = None
    #: Each request call when `targets` is known, as (method, URL text, whether that is the whole URL or only the
    #: written start of it). The method is "" when the code does not write it out.
    requests: tuple[tuple[str, str, bool], ...] = field(default=(), compare=False)


_T = TypeVar("_T")

_LOCAL = CodeReach(network=False)
_UNFOLLOWED = CodeReach(network=True)

#: Modules that act only on local data. A dotted name is local only as written here.
_LOCAL_MODULES = frozenset(
    {
        "__future__",
        "abc",
        "argparse",
        "array",
        "ast",
        "base64",
        "binascii",
        "bisect",
        "bz2",
        "calendar",
        "cmath",
        "codecs",
        "collections",
        "collections.abc",
        "configparser",
        "copy",
        "csv",
        "dataclasses",
        "datetime",
        "decimal",
        "difflib",
        "enum",
        "fnmatch",
        "fractions",
        "functools",
        "glob",
        "gzip",
        "hashlib",
        "heapq",
        "hmac",
        "html",
        "html.parser",
        "itertools",
        "json",
        "keyword",
        "locale",
        "lzma",
        "math",
        "numbers",
        "operator",
        "os.path",
        "pathlib",
        "pprint",
        "random",
        "re",
        "secrets",
        "shlex",
        "statistics",
        "struct",
        "tarfile",
        "textwrap",
        "time",
        "tomllib",
        "unicodedata",
        "urllib.parse",
        "uuid",
        "warnings",
        "xml.etree",
        "xml.etree.ElementTree",
        "zipfile",
        "zlib",
    }
)

#: Modules that build a mail message, local too when a program is read as one that saves a mail draft
#: (`python_reach(…, mail=True)`).
_MAIL_MODULES = frozenset(
    {
        "email",
        "email.encoders",
        "email.header",
        "email.message",
        "email.mime",
        "email.mime.application",
        "email.mime.base",
        "email.mime.multipart",
        "email.mime.text",
        "email.policy",
        "email.utils",
    }
)

#: Modules local only through these attributes (and names imported from them): anything else
#: (`os.system`, `os.popen`, `sys.modules`, the Hermes `terminal` or web tools) is not followed.
_RESTRICTED: dict[str, frozenset[str]] = {
    "os": frozenset(
        {
            "path",
            "environ",
            "getenv",
            "listdir",
            "scandir",
            "walk",
            "getcwd",
            "sep",
            "linesep",
            "pathsep",
            "curdir",
            "pardir",
            "devnull",
            "name",
            "makedirs",
            "mkdir",
            "remove",
            "unlink",
            "rmdir",
            "stat",
            "lstat",
            "fspath",
            "fsencode",
            "fsdecode",
            "access",
            "R_OK",
            "W_OK",
            "X_OK",
            "F_OK",
            "cpu_count",
            "getpid",
            "urandom",
            "get_terminal_size",
        }
    ),
    "sys": frozenset(
        {
            "argv",
            "exit",
            "stdout",
            "stderr",
            "stdin",
            "version",
            "version_info",
            "maxsize",
            "platform",
            "getsizeof",
            "setrecursionlimit",
            "getrecursionlimit",
        }
    ),
    "urllib": frozenset({"parse"}),
    "contextlib": frozenset({"contextmanager", "suppress", "nullcontext", "closing"}),
    "io": frozenset({"StringIO", "BytesIO"}),
    "tempfile": frozenset({"gettempdir", "mkdtemp", "TemporaryDirectory"}),
    # `string.Formatter().get_field` and `typing.get_type_hints` reach attributes and code by name.
    "string": frozenset(
        {
            "ascii_letters",
            "ascii_lowercase",
            "ascii_uppercase",
            "digits",
            "hexdigits",
            "octdigits",
            "punctuation",
            "printable",
            "whitespace",
            "capwords",
            "Template",
        }
    ),
    "typing": frozenset(
        {
            "TYPE_CHECKING",
            "Any",
            "Callable",
            "Counter",
            "DefaultDict",
            "Dict",
            "FrozenSet",
            "Generator",
            "Iterable",
            "Iterator",
            "List",
            "Literal",
            "Mapping",
            "NamedTuple",
            "Optional",
            "Sequence",
            "Set",
            "Tuple",
            "Type",
            "TypedDict",
            "Union",
            "cast",
        }
    ),
    "xml": frozenset({"etree"}),
    # The Hermes code tool's own module: its file tools stay local; `terminal`, `web_search` and
    # `web_extract` reach a shell or the network.
    "hermes_tools": frozenset({"read_file", "write_file", "search_files", "patch"}),
    # File copies, followed only as direct calls whose paths are written out in full and pass the write
    # rules (`_Reader._check_shutil`); `move` (it renames whole folders), `copytree`, `rmtree`, `which`,
    # `chown`, `unpack_archive` and the rest are not followed.
    "shutil": frozenset({"copy", "copy2", "copyfile"}),
}

#: The `shutil` calls `_Reader._check_shutil` follows, with the parameters each takes by position.
_SHUTIL_OPS: dict[str, tuple[str, ...]] = {
    "copy": ("src", "dst"),
    "copy2": ("src", "dst"),
    "copyfile": ("src", "dst"),
}
#: The keywords those calls may take besides their parameters, each only as written here: `follow_symlinks=False`
#: would place a link (to anything) at a data file's name.
_SHUTIL_KEYWORDS = {"follow_symlinks": True}
#: Modules followed only where the program imports them itself: reached through another module
#: (`zipfile.shutil`), their calls are not seen as the calls they are.
_DIRECT_ONLY = frozenset({"shutil"})

#: HTTP clients whose request calls this module follows, and the package that binds each one when it
#: is imported without an alias (`import urllib.request` binds `urllib`).
_HTTP_MODULES = frozenset({"requests", "httpx", "urllib.request"})

#: Builtins that run or reach code this reading cannot see.
_OPAQUE_BUILTINS = frozenset(
    {
        "__import__",
        "exec",
        "eval",
        "compile",
        "globals",
        "locals",
        "vars",
        "__builtins__",
        "breakpoint",
        "help",  # imports any module by name
    }
)
#: Dunder names a program may read: anything else (`__loader__`, `__spec__`, `__build_class__`) reaches
#: the import machinery.
_SAFE_DUNDER_NAMES = frozenset({"__name__", "__file__", "__doc__"})
#: Attribute prefixes and names that reach stack frames, and through them every module and builtin
#: (`gen.gi_frame.f_builtins["__import__"]`).
_FRAME_PREFIXES = ("f_", "gi_", "cr_", "ag_", "tb_", "co_")
_FRAME_ATTRS = frozenset({"walk_stack", "walk_tb", "stack", "currentframe"})
#: Attributes that move, link or unpack files: a data file renamed to `~/.bashrc` runs later. A `shutil` call
#: of these names is followed as `_Reader._check_shutil` checks it.
_FILE_MOVES = frozenset(
    {
        "symlink_to",
        "hardlink_to",
        "link_to",
        "extractall",
        "extract",
        "copyfile",
        "copytree",
        "move",
        "copy_into",
        "move_into",
    }
)
#: File classes that take a path and a mode like `open` (`zipfile.ZipFile(p, "w")`).
_FILE_CLASSES = frozenset({"FileIO", "ZipFile", "TarFile", "GzipFile", "BZ2File", "LZMAFile"})
#: Calls that create or open a file where this reading cannot check the path.
_FILE_FACTORIES = frozenset(
    {"NamedTemporaryFile", "TemporaryFile", "SpooledTemporaryFile", "mkstemp", "FileType"}
)
#: Environment keys that hold the code tool's own settings (`HERMES_RPC_DIR`, `HERMES_RPC_TOKEN`): a path built
#: from one may be the folder a program run by the tool calls tools through.
_TOOL_KEY = re.compile(r"HERMES|RPC", re.IGNORECASE)
#: The dot-directories a program may write data files in: the code tool's own scratch space, and the folder
#: Hermes keeps files shared in chat in. Not the rest of `~/.hermes` (skills, memories, plugins, config, env). A
#: write in one of them is followed only when its whole path is written out in full (`_Reader._exact_paths`), with
#: no `..`: a computed part (`os.pardir`, `.parent`, `dirname`, `chr(46) * 2`) could climb back out.
_DATA_DOT_DIRS = re.compile(r"/\.hermes/(?:cache|attachments)/")


def _mask_data_dirs(text: str) -> str:
    """`text` with the dot-directories data files may go in (`_DATA_DOT_DIRS`) written as a plain folder, unless
    it climbs back out with `..`."""
    if ".." in text.split("/"):
        return text
    return _DATA_DOT_DIRS.sub("/scratch/", text)


#: The calls `_Reader._exact_paths` follows: they join or expand paths written out in full.
_EXACT_PATH_CALLS = (
    posixpath.join,
    posixpath.expanduser,
    pathlib.Path,
    pathlib.PurePath,
    pathlib.PurePosixPath,
)
#: Names that build a class or an object with attributes set by name: a class's methods run without their
#: names being read (`K(p)` runs `__init__`, `k == x` runs `__eq__`), so what their parameters take is not seen.
_CLASS_MAKERS = frozenset({"SimpleNamespace", "new_class", "make_dataclass"})


#: Builtins that read a collection without changing it: a literal collection passed to them keeps its values.
_READ_ONLY_BUILTINS = frozenset(
    {
        "len",
        "sorted",
        "list",
        "tuple",
        "set",
        "frozenset",
        "dict",
        "print",
        "str",
        "repr",
        "enumerate",
        "zip",
        "any",
        "all",
        "sum",
        "min",
        "max",
        "iter",
        "reversed",
    }
)
#: Methods that read a literal collection without changing it.
_READ_ONLY_METHODS = frozenset({"items", "keys", "values", "get", "copy", "count", "index"})
#: Data files a tool reads settings or commands from (`package.json` scripts, editor tasks, MCP and hook
#: settings, pip requirements) or an agent reads as instructions: never written by "local" code. A name is
#: denied when it is one of these, or contains one of the words.
_DENIED_NAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "composer.json",
        "deno.json",
        "deno.jsonc",
        "tasks.json",
        "launch.json",
        "claude.md",
        "agents.md",
        "skill.md",
        "gemini.md",
        "memory.md",
        "soul.md",
        "user.md",
        "tools.md",
        "heartbeat.md",
        "jobs.json",  # scheduled jobs (`~/.hermes/cron/jobs.json`)
        "openclaw.json",
        "cmakelists.txt",
        "lefthook.json",
        "nodemon.json",
        "project.json",
        "kernel.json",
        "keybindings.json",
    }
)
_DENIED_WORDS = (
    "settings",
    "config",
    "mcp",
    "hooks",
    "requirements",
    "constraints",
    # agent instruction files and their variants (`CLAUDE.local.md`, `AGENTS.override.md`)
    "claude",
    "agents",
    "gemini",
    "hermes",
    "openclaw",
    "skill",
)
#: Calls that write a file at their path argument.
_WRITE_CALLS = frozenset({"write_text", "write_bytes", "write_file", "patch"})
#: Names that open or write a file: followed only where the program calls them directly, so the path and mode
#: are seen (`o = open; o(p, "a")`, `partial(open, mode="a")`, `wt = Path(p).write_text` are not followed).
_WRITERS = frozenset({"open"}) | _FILE_CLASSES | _FILE_FACTORIES | _WRITE_CALLS
#: Extensions of files a write may create: data, never read as code or configuration.
_DATA_EXTENSIONS = (".json", ".jsonl", ".txt", ".md", ".csv", ".tsv")
#: Dunder attributes that do not lead out of the object (`super().__init__()`); any other one can walk to
#: modules and builtins the code never imports (`().__class__.__base__.__subclasses__()`).
_SAFE_DUNDERS = frozenset(
    {
        "__init__",
        "__name__",
        "__qualname__",
        "__doc__",
        "__len__",
        "__repr__",
        "__str__",
        "__eq__",
        "__hash__",
        "__lt__",
        "__iter__",
        "__next__",
        "__enter__",
        "__exit__",
        "__contains__",
        "__getitem__",
        "__setitem__",
        "__post_init__",
    }
)
#: Calls that name an attribute by a string: followed only for a plain, non-dunder constant.
_ATTR_BY_NAME = frozenset({"getattr", "setattr", "delattr"})
_ATTR_CALLERS = frozenset({"attrgetter", "methodcaller"})
_BUILTINS = frozenset(dir(builtins))
#: The modules `os.path` is, by platform.
_PATH_MODULES = frozenset({"posixpath", "ntpath", "genericpath"})
#: How many attributes past an imported name are checked against the real objects.
_CHAIN_DEPTH = 6
#: How many values one expression may resolve to before its target counts as not followed.
_MAX_VALUES = 64
#: The longest path the path reading works out: past it the program is not followed (`a = b + b` written a few
#: dozen times would otherwise build text that doubles each time).
_MAX_PATH_CHARS = 4096

#: Call names (attribute or plain) that make an HTTP request with the followed clients.
_REQUEST_CALLS = frozenset(
    {
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "request",
        "stream",
        "send",
        "urlopen",
        "urlretrieve",
        "Request",
        "build_request",
    }
)
#: With a followed client, calls and keywords that set where requests go other than by their URL.
_UNFOLLOWED_CALLS = frozenset(
    {
        "build_opener",
        "install_opener",
        "OpenerDirector",
        "ProxyHandler",
        "URLopener",
        "FancyURLopener",
        "set_proxy",
        "mount",
    }
)
#: Names that make a type or an object with methods of the program's choosing.
_TYPE_FACTORIES = frozenset({"SimpleNamespace", "new_class", "make_dataclass", "prepare_class"})
#: Modules whose functional APIs make types (`enum.Enum("E", {...})`, `abc.ABCMeta(...)`).
_TYPE_MODULES = frozenset({"enum", "abc", "types", "typing", "copyreg"})
#: Request keywords that let code change the request as it is sent.
_RETARGET_KEYWORDS = frozenset({"auth", "hooks", "event_hooks"})
#: Calls that set one header by a name this reading would have to follow.
_HEADER_SETTERS = frozenset({"add_header", "add_unredirected_header", "putheader"})
#: What a program may take from a client module (`requests.post`, `urllib.request.Request`,
#: `urllib.parse.urljoin`): its request functions, its error and URL helpers. Anything else reached through
#: the module (`urllib.request.os`, `requests.utils`) is not followed.
_CLIENT_ATTRS = frozenset(
    {
        "Request",
        "urlopen",
        "urlretrieve",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "request",
        "stream",
        "Session",
        "session",
        "Client",
        "AsyncClient",
        "Timeout",
        "HTTPError",
        "URLError",
        "HTTPStatusError",
        "RequestError",
        "RequestException",
        "ConnectionError",
        "TimeoutException",
        "codes",
        "urljoin",
        "urlencode",
        "quote",
        "quote_plus",
        "unquote",
        "unquote_plus",
        "urlparse",
        "urlsplit",
        "urlunparse",
        "urlunsplit",
        "parse_qs",
        "parse_qsl",
        *_UNFOLLOWED_CALLS,
    }
)
_UNFOLLOWED_KEYWORDS = frozenset({"base_url", "proxies", "proxy", "mounts", "transport"})

_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_SCHEMES = ("http://", "https://", "ws://", "wss://")


def _host(text: str, exact: bool) -> str | None:
    """The host of a URL written as `text` (all of it when `exact`, else a prefix of it): None unless the
    scheme is a web one and the host is fully written (followed by `/`, `?` or `#`, or the end of an exact
    value), so `https://api.x.io{path}` is not read as `api.x.io`."""
    if not text.lower().startswith(_SCHEMES):
        return None
    scheme, rest = text.split("://", 1)
    end = min((i for i in (rest.find(c) for c in "/?#") if i >= 0), default=-1)
    if end < 0 and not exact:
        return None
    authority = rest if end < 0 else rest[:end]
    if not authority or any(c in authority for c in "{}$%\\ \t\n"):
        return None
    try:
        host = urlsplit(f"{scheme}://{authority}").hostname
    except ValueError:
        return None
    host = (host or "").strip(".").lower()
    return host or None


def _call_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def _url_arg(call: ast.Call) -> ast.expr | None:
    """A request call's URL argument: `url=`, else the first positional one, or the second after a method
    (`requests.request("POST", url)`; a `.request(…)` always takes the method first)."""
    for kw in call.keywords:
        if kw.arg == "url":
            return kw.value
    args = call.args
    if not args or any(isinstance(a, ast.Starred) for a in args):
        return None
    if _call_name(call.func) == "request":
        return args[1] if len(args) > 1 else None
    first = args[0]
    if (
        isinstance(first, ast.Constant)
        and isinstance(first.value, str)
        and first.value.upper() in _METHODS
    ):
        return args[1] if len(args) > 1 else None
    return first


def _request_method(call: ast.Call, name: str) -> str:
    """The HTTP method a request call uses: the one its name or its method argument says, else POST when a
    `urllib` call is given data and GET when it is not. "" when the code does not write it out."""
    if name in ("get", "head", "options", "post", "put", "patch", "delete"):
        return name.upper()
    given = next((k.value for k in call.keywords if k.arg == "method"), None)
    if given is None and call.args:
        first = call.args[0]
        literal = isinstance(first, ast.Constant) and str(first.value).upper() in _METHODS
        if name in ("request", "stream") or literal:
            given = first
    if given is not None:
        written = isinstance(given, ast.Constant) and isinstance(given.value, str)
        return given.value.upper() if written else ""  # type: ignore[attr-defined]
    if name not in ("urlopen", "Request"):
        return ""
    data = next((k.value for k in call.keywords if k.arg == "data"), None)
    if data is None and len(call.args) > 1:
        data = call.args[1]
    return (
        "GET" if data is None or (isinstance(data, ast.Constant) and data.value is None) else "POST"
    )


def _argument(call: ast.Call, args: ast.arguments, param: ast.arg) -> ast.expr | None:
    """What `call` passes for `param`: the argument in its place, by keyword, or the parameter's default.
    None when the call unpacks arguments (`*a`, `**kw`) or `param` collects them."""
    if any(isinstance(a, ast.Starred) for a in call.args) or any(
        k.arg is None for k in call.keywords
    ):
        return None
    positional = [*args.posonlyargs, *args.args]
    at = next((i for i, a in enumerate(positional) if a is param), None)
    if at is not None:
        if at < len(call.args):
            return call.args[at]
        if at >= len(args.posonlyargs):
            for k in call.keywords:
                if k.arg == param.arg:
                    return k.value
        first = len(positional) - len(args.defaults)
        return args.defaults[at - first] if at >= first else None
    at = next((i for i, a in enumerate(args.kwonlyargs) if a is param), None)
    if at is None:
        return None
    for k in call.keywords:
        if k.arg == param.arg:
            return k.value
    return args.kw_defaults[at]


def _squash(text: str) -> str:
    """`text` with empty and `.` parts dropped (`//etc/./x` is `/etc/x`), as the file system reads it, and
    `/private/etc` and `/private/var` (where macOS keeps `/etc` and `/var`) written as `/etc` and `/var`."""
    parts = [p for p in text.split("/") if p not in ("", ".")]
    out = ("/" if text.startswith("/") else "") + "/".join(parts)
    if text.endswith("/") and parts:
        out += "/"
    if out.startswith(("/private/etc/", "/private/var/")) or out in (
        "/private/etc",
        "/private/var",
    ):
        out = out[len("/private") :]
    return out


def _short(values: list[str]) -> list[str]:
    """`values`, none longer than `_MAX_PATH_CHARS`; past it the program is not followed."""
    if any(len(v) > _MAX_PATH_CHARS for v in values):
        raise _Unfollowed
    return values


def _as_pathlib(text: str) -> str:
    """A path as `pathlib` holds it: no trailing `/`, no empty or `.` parts (`Path("a//./b/")` is `a/b`)."""
    lead = (
        "//"
        if text.startswith("//") and not text.startswith("///")
        else text[:1]
        if text[:1] == "/"
        else ""
    )
    rest = "/".join(p for p in text.split("/") if p not in ("", "."))
    return (lead + rest) or "."


def _fold(name: str) -> str:
    """A name as a case-insensitive file system may match it (`AGENTſ.md` opens `AGENTS.md`)."""
    return unicodedata.normalize("NFKC", name).casefold()


def _allowed_path(start: str | None, end: str | None) -> bool:
    """A write target whose known start (`start`), known end (`end`) or whole path (both, the same) passes:
    no dot-directory or dotfile, other than the folders data files may go in (`_DATA_DOT_DIRS`), nothing under
    `/etc`, and no denied name. `end` alone may begin inside a name."""
    text = start if start is not None else end or ""
    text = _mask_data_dirs(_squash(text) if start is not None else text)
    parts = text.split("/")
    if end is not None and start is None and not text.startswith("/"):
        name_known = len(parts) > 1
        parts = parts[1:]  # the first part may be the tail of a name the program computes
    else:
        name_known = True
    if any(p.startswith(".") and p not in (".", "..") for p in parts):
        return False
    if start is not None and (text.startswith("/etc/") or text == "/etc"):
        return False  # system configuration
    if start is not None and end is None:
        return True  # a start alone: the name is checked from the end
    name = _fold(parts[-1] if parts else "")
    tail = _fold((end or "").rsplit("/", 1)[-1])
    if not name_known:
        # `D + k + "_rows.json"`: the name ends with the tail; it must not be able to end as a denied one
        if tail.startswith(".") or any(d.endswith(tail) for d in _DENIED_NAMES):
            return False
        return not any(w in tail for w in _DENIED_WORDS)
    if name in _DENIED_NAMES or any(w in name for w in _DENIED_WORDS):
        return False
    return True


#: The calls the path reading takes as joining or expanding a path, and the library objects they must be.
_PATH_CALL_NAMES = frozenset(
    {"Path", "PurePath", "join", "expanduser", "abspath", "normpath", "joinpath"}
)
_PATH_CALLS = (
    posixpath.join,
    posixpath.expanduser,
    posixpath.abspath,
    posixpath.normpath,
    pathlib.Path,
    pathlib.PurePath,
    pathlib.PurePosixPath,
)
#: Extensions of files Python imports, or runs when it starts (`.pth`).
_MODULE_FILE = re.compile(r"\.(?:py[cdiw]?|so|pth)\Z", re.IGNORECASE)


def _data_ending(text: str) -> bool:
    """`text`, the known end of a path, ends in a written extension that is not a module file's (`/out.json`), and
    names no package's `__init__`."""
    name = text.rsplit("/", 1)[-1]
    return (
        bool(re.search(r"\.[A-Za-z0-9]+\Z", name))
        and not _MODULE_FILE.search(name)
        and not name.startswith("__init__")
    )


def _plain_data_file(path: str) -> bool:
    """A path written out in full that names a data file (`_DATA_EXTENSIONS`) and climbs nowhere (`..`)."""
    return _fold(path).endswith(_DATA_EXTENSIONS) and ".." not in path.split("/")


#: Where a `shutil` copy may put a file: the user's home or `/tmp`.
_COPY_ROOTS = re.compile(r"(?:~|/home/[^/]+|/Users/[^/]+|/root)/|/tmp/")
#: Folders a copied file may not land in anywhere: programs are run or imported from them.
_COPY_REFUSED_FOLDERS = frozenset({"bin", "sbin", "site-packages", "dist-packages", "node_modules"})


def _copy_destination(path: str) -> bool:
    """A `shutil` destination written out in full: under the user's home or `/tmp` (not `/usr`, `/opt`,
    `/Library`, `/System`, `/private`, `/etc` or `/var`), with no `..` and no folder programs are run or imported
    from (`_COPY_REFUSED_FOLDERS`)."""
    text = _squash(path)
    parts = text.split("/")
    if ".." in parts or not _COPY_ROOTS.match(text):
        return False
    return not any(_fold(p) in _COPY_REFUSED_FOLDERS for p in parts)


def _hosts_of(values: list[tuple[str, bool]] | None) -> set[str] | None:
    """The hosts of request URLs with these values, or None when one of them is not known."""
    if not values:
        return None
    hosts: set[str] = set()
    for text, exact in values:
        h = _host(text, exact)
        if h is None:
            return None
        hosts.add(h)
    return hosts


def _plain_keys(values: list[tuple[str, bool]] | None) -> bool:
    return values is not None and all(
        exact and "://" not in t and not t.lower().startswith(_SCHEMES) for t, exact in values
    )


def _harmless_opaque(node: ast.Name, parents: dict[ast.AST, ast.AST]) -> str | None:
    """The few forms of an opaque builtin that change nothing: `__import__("re")` of a local module (returns
    `import:re`), `"k" in globals()` (`read`), and `exec(open("/dev/null").read())` (`noop`). None for any
    other use: `globals().get(k)` hands back any global, the interpreter's builtins included."""
    call = parents.get(node)
    if not (isinstance(call, ast.Call) and call.func is node):
        return None
    if node.id == "__import__":
        if len(call.args) == 1 and not call.keywords:
            arg = call.args[0]
            if (
                isinstance(arg, ast.Constant)
                and isinstance(arg.value, str)
                and arg.value in _LOCAL_MODULES
                and "." not in arg.value  # `__import__("os.path")` returns `os`
                and arg.value not in _RESTRICTED
                and arg.value != "__future__"
            ):
                return "import:" + arg.value
        return None
    if node.id == "globals" and not call.args:
        parent = parents.get(call)
        if (
            isinstance(parent, ast.Compare)
            and call in parent.comparators
            and all(isinstance(op, (ast.In, ast.NotIn)) for op in parent.ops)
        ):
            return "read"
        return None
    if node.id == "exec" and len(call.args) == 1 and not call.keywords:
        read = call.args[0]
        if (
            isinstance(read, ast.Call)
            and not read.args
            and isinstance(read.func, ast.Attribute)
            and read.func.attr == "read"
            and isinstance(read.func.value, ast.Call)
            and isinstance(read.func.value.func, ast.Name)
            and read.func.value.func.id == "open"
            and len(read.func.value.args) == 1
            and isinstance(read.func.value.args[0], ast.Constant)
            and read.func.value.args[0].value == "/dev/null"
        ):
            return "noop"
    return None


def _parse(source: str) -> ast.Module:
    """Parse the program without the interpreter's warnings about its text (`"\\."` escapes are common)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(source)


class _Unfollowed(Exception):
    pass


_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
#: A name as read in one scope: the function (or lambda) that owns it, None for the module, or "*" for a name
#: read unscoped (`_Reader.declared`).
_Key = tuple[object, str]
#: A binding: the value assigned, a parameter (`ast.arg`), a `def`, or None for anything else.
_Bound = ast.expr | ast.arg | ast.FunctionDef | ast.AsyncFunctionDef | None


def _scopes(tree: ast.Module) -> dict[ast.AST, ast.AST | None]:
    """The function or lambda whose local names each node's names are, None for the module. A def's
    decorators, defaults and annotations belong to the scope it is written in, its parameters and body to the
    function. A comprehension counts as the scope around it: a name bound there is one more value the outer
    name may hold, never one fewer. A class body would hide the name around it, so a program with a class is
    not followed at all (`_Reader._makes_types`)."""
    out: dict[ast.AST, ast.AST | None] = {}
    stack: list[tuple[ast.AST, ast.AST | None]] = [(tree, None)]
    while stack:
        node, scope = stack.pop()
        out[node] = scope
        if not isinstance(node, _FUNCS):
            stack.extend((c, scope) for c in ast.iter_child_nodes(node))
            continue
        a = node.args
        out[a] = node
        outer: list[ast.AST] = [*a.defaults, *(d for d in a.kw_defaults if d is not None)]
        if not isinstance(node, ast.Lambda):
            outer += [*node.decorator_list, *getattr(node, "type_params", [])]
            if node.returns is not None:
                outer.append(node.returns)
        for arg in (*a.posonlyargs, *a.args, a.vararg, *a.kwonlyargs, a.kwarg):
            if arg is not None:
                out[arg] = node
                if arg.annotation is not None:
                    outer.append(arg.annotation)
        stack.extend((n, scope) for n in outer)
        body = node.body if isinstance(node.body, list) else [node.body]
        stack.extend((n, node) for n in body)
    return out


def _dunder(name: str) -> bool:
    return name.startswith("__") and name.endswith("__")


def _host_header(value: object) -> bool:
    """A `Host` header name (or the same in bytes), which sends the request to another site on the address."""
    if isinstance(value, bytes):
        value = value.decode("latin-1")
    return isinstance(value, str) and value.strip().lower().rstrip(":") == "host"


def _relative(text: str) -> bool:
    """A reference `urljoin` resolves against the base's host: no scheme, no `//` authority, nothing a parser
    strips or reads as a separator (spaces, controls, backslashes)."""
    return (
        not text.startswith("//")
        and ":" not in text
        and all(33 <= ord(c) < 127 and c != "\\" for c in text)
    )


@dataclass(frozen=True)
class _Pending:
    """A path binding worked out once every binding of the program is known: a loop target (an `ast.Name`) or
    a function parameter (an `ast.arg`)."""

    node: ast.AST


def _check_module(
    obj: object,
    restricted: dict[str, frozenset[str]] = _RESTRICTED,
    local: frozenset[str] = _LOCAL_MODULES,
) -> None:
    if inspect.ismodule(obj) and not (
        obj.__name__ in local or obj.__name__ in _PATH_MODULES or obj.__name__ in restricted
    ):
        raise _Unfollowed


def _loop_of(
    name: ast.Name, parents: dict[ast.AST, ast.AST]
) -> tuple[ast.expr, int | None, int] | None:
    """When `name` is the target of a `for` loop or a comprehension, alone or as one of a flat tuple of names
    (`for k, v in …`): the loop's iterable, the name's place in the tuple (None alone), and the tuple's size."""
    parent = parents.get(name)
    target: ast.expr = name
    index: int | None = None
    size = 0
    if isinstance(parent, (ast.Tuple, ast.List)):
        if not all(isinstance(e, ast.Name) for e in parent.elts):
            return None
        index = next(i for i, e in enumerate(parent.elts) if e is name)
        size = len(parent.elts)
        target = parent
        parent = parents.get(parent)
    if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)) and parent.target is target:
        return parent.iter, index, size
    return None


def _items_of(coll: ast.Dict | ast.List | ast.Tuple | ast.Set) -> list[ast.expr | None]:
    """A literal collection's items: a dict's keys and values."""
    if isinstance(coll, ast.Dict):
        return [*coll.keys, *coll.values]
    return list(coll.elts)


def _frozen(item: ast.expr | None) -> bool:
    """An item no later statement can change: a constant, or a tuple of constants."""
    if isinstance(item, ast.Constant):
        return True
    return isinstance(item, ast.Tuple) and all(isinstance(e, ast.Constant) for e in item.elts)


def _allowed_attrs(
    obj: object, restricted: dict[str, frozenset[str]] = _RESTRICTED
) -> frozenset[str] | None:
    """The attributes allowed through `obj` when it is a restricted module (however it was reached), else
    None."""
    if inspect.ismodule(obj):
        return restricted.get(obj.__name__)
    return None


#: What a program may also use when the reading is of what it leaves in the interpreter (`kernel_effects`): running
#: another process (a subprocess, a shell command, the Hermes `terminal` tool) changes nothing in the interpreter.
#: Which commands such a program may run is read from its calls (`_unlisted_processes`).
_PROCESS_ATTRS: dict[str, frozenset[str]] = {
    "subprocess": frozenset(
        {
            "run",
            "call",
            "check_call",
            "check_output",
            "getoutput",
            "getstatusoutput",
            "list2cmdline",
            "PIPE",
            "STDOUT",
            "DEVNULL",
            "CompletedProcess",
            "CalledProcessError",
            "TimeoutExpired",
            "SubprocessError",
        }
    ),
    "os": frozenset({"system", "popen"}),
    "hermes_tools": frozenset({"terminal"}),
}


def _tolerant_restricted() -> dict[str, frozenset[str]]:
    out = dict(_RESTRICTED)
    for module, attrs in _PROCESS_ATTRS.items():
        out[module] = out.get(module, frozenset()) | attrs
    out["hermes_tools"] = out["hermes_tools"] | _WEB_READ_TOOLS
    return out


class _Reader:
    def __init__(self, tree: ast.Module, *, tolerant: bool = False, mail: bool = False) -> None:
        #: Reading a program that saves a mail draft: the modules that build a message are local, and an f-string
        #: that starts with a name set to a written text is read with that text.
        self.mail = mail
        self.local = _LOCAL_MODULES | _MAIL_MODULES if mail else _LOCAL_MODULES
        #: Reading what a program leaves in the interpreter (`kernel_effects`): the web-read tools and the
        #: followed HTTP clients are allowed, and so are names an earlier program bound.
        self.tolerant = tolerant
        #: The modules local only through some attributes, with those attributes (`_RESTRICTED`, and when
        #: tolerant also the web-read tools and what runs another process, `_PROCESS_ATTRS`).
        self.restricted_map = _tolerant_restricted() if tolerant else _RESTRICTED
        self.tree = tree
        self.parents: dict[ast.AST, ast.AST] = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
        #: Every value a plain name is bound to; None marks a binding that is not a simple assignment.
        self.bindings: dict[str, list[ast.expr | None]] = {}
        #: The function (or lambda) each node's names belong to, None for the module (`_scopes`).
        self.scope_of = _scopes(tree)
        #: The same bindings by the scope that owns them; a parameter binds its `ast.arg` and a `def` its node.
        self.scoped: dict[tuple[ast.AST | None, str], list[_Bound]] = {}
        #: Names some scope declares `global` or `nonlocal`, or bound where no scope was given: read unscoped.
        self.declared: set[str] = set()
        #: `import top.sub` statements per `top`: each binds the same package, so they count as one binding.
        self.package_imports: dict[str, int] = {}
        #: Every read of each plain name, gathered when a parameter is resolved from the calls.
        self._loads: dict[str, list[ast.Name]] | None = None
        #: The same for the paths a program writes, where a loop over a literal collection binds its target to
        #: each value, and a function's parameter is bound to what each call passes (`_resolve_path_bindings`).
        #: Request targets do not use these: a URL drawn from a loop or an argument stays not followed.
        self.path_bindings: dict[str, list[ast.expr | _Pending | None]] = {}
        #: Every place each name is read.
        self.loads: dict[str, list[ast.Name]] = {}
        #: Names bound to the `shutil` module, and to a `shutil` function `_check_shutil` follows (alias → name).
        self.shutil_modules: set[str] = set()
        self.shutil_funcs: dict[str, str] = {}
        #: What the path reading worked out for each name (`_per_name`), and the names it is working on.
        self._path_memo: dict[tuple[str, str], object] = {}
        self._path_busy: set[tuple[str, str]] = set()
        #: Names this reading tracks (loop targets, parameters) whose values it could not work out, and names
        #: past `_MAX_VALUES`: a path may not start with one (`_misplaced`).
        self.path_unknown: set[str] = set()
        self._collections: dict[str, ast.Dict | ast.List | ast.Tuple | ast.Set | None] = {}
        self._collection_values: dict[
            tuple[ast.AST, str, int | None, int], list[ast.expr] | None
        ] = {}
        #: Names bound to a restricted module, with the attributes allowed through them.
        self.restricted: dict[str, set[str]] = {}
        #: Names bound to a followed client module, and functions imported from one (alias → name).
        self.http_modules: set[str] = set()
        self.http_funcs: dict[str, str] = {}
        #: Names bound by an import of a local or restricted module, with the object each names.
        self.objects: dict[str, object] = {}
        self.http = False
        #: The program imports from `xml` (an `ElementTree` writes a file at a path).
        self.xml = False
        #: A function that sets where requests go was imported under another name.
        self.targets_off = False
        #: What each name (in the scope that owns it) resolves to, once worked out, so many calls on one name
        #: stay linear.
        self._name_values: dict[_Key, list[tuple[str, bool]] | None] = {}
        self._name_hosts: dict[_Key, set[str] | None] = {}
        self._name_keys: dict[_Key, bool] = {}
        self._name_own: dict[_Key, bool] = {}
        #: The program reads the code tool's settings from the environment somewhere (`_reads_tool_env`).
        self._tool_env_any: bool | None = None

    # ------------------------------------------------------------------ imports and sinks

    def _bind(
        self,
        name: str,
        value: ast.expr | None = None,
        site: ast.AST | None = None,
        path: ast.expr | _Pending | None = None,
    ) -> None:
        """Record a binding of `name` at `site` (the node that binds it); with no site, the name is read
        unscoped wherever it is read. `path` is what the path reading binds instead of `value`, worked out once
        every binding is known (`_Pending`)."""
        self.bindings.setdefault(name, []).append(value)
        self.path_bindings.setdefault(name, []).append(path if path is not None else value)
        if site is None:
            self.declared.add(name)
            return
        bound: _Bound = value
        if isinstance(site, (ast.arg, ast.FunctionDef, ast.AsyncFunctionDef)):
            bound = site
        self.scoped.setdefault((self.scope_of.get(site), name), []).append(bound)

    def _import(self, node: ast.Import) -> None:
        for a in node.names:
            top = a.name.split(".")[0]
            bound = a.asname or top
            module = a.name if a.asname else top
            self._bind(bound, site=node)
            if a.asname is None and "." in a.name:
                self.package_imports[top] = self.package_imports.get(top, 0) + 1
            if module in _DIRECT_ONLY:
                self.shutil_modules.add(bound)
            if a.name in _HTTP_MODULES:
                self.http = True
                self.http_modules.add(bound)
                if module in self.restricted_map:  # `import urllib.request` binds `urllib`
                    self.restricted.setdefault(bound, set(self.restricted_map[module])).add(
                        a.name.split(".", 1)[1]
                    )
                continue
            if a.name not in self.local and a.name not in self.restricted_map:
                raise _Unfollowed
            if module in self.restricted_map:
                self.restricted.setdefault(bound, set()).update(self.restricted_map[module])
            elif module not in self.local:
                raise _Unfollowed
            self._object(bound, module, None)

    def _import_from(self, node: ast.ImportFrom) -> None:
        if node.level:
            raise _Unfollowed  # a relative import: a local module this reading cannot see
        module = node.module or ""
        names = [a.name for a in node.names]
        for a in node.names:
            self._bind(a.asname or a.name, site=node)
            if (
                a.name in _ATTR_CALLERS
                or a.name in _ATTR_BY_NAME
                or a.name in _OPAQUE_BUILTINS
                or a.name in _CLASS_MAKERS
            ):
                raise _Unfollowed  # `from operator import attrgetter as ag`
            if a.name in _WRITERS and a.asname and a.asname != a.name:
                raise _Unfollowed  # `from hermes_tools import write_file as w`: the call is not seen as a write
            if module in _DIRECT_ONLY and a.name in _SHUTIL_OPS:
                if a.asname and a.asname != a.name:
                    raise _Unfollowed  # `from shutil import copy as c`
                self.shutil_funcs[a.name] = a.name
        if "*" in names and module not in self.local:
            raise _Unfollowed
        if module in _HTTP_MODULES or (module == "urllib" and "request" in names):
            self.http = True
            for a in node.names:
                if module == "urllib" and a.name == "parse":
                    continue
                if module == "urllib" and a.name != "request":
                    raise _Unfollowed
                bound = a.asname or a.name
                if a.name in _UNFOLLOWED_CALLS:
                    self.targets_off = True  # `from urllib.request import ProxyHandler as P`
                if module == "urllib":
                    self.http_modules.add(bound)
                elif a.name in _REQUEST_CALLS:
                    self.http_funcs[bound] = a.name
            return
        if module in self.restricted_map:
            allowed = self.restricted_map[module]
            if any(n not in allowed for n in names):
                raise _Unfollowed
        elif module not in self.local:
            raise _Unfollowed
        for a in node.names:
            if a.name != "*":
                self._object(a.asname or a.name, module, a.name)

    def _object(self, bound: str, module: str, name: str | None) -> None:
        """Record what `bound` names (a module, or `name` from it), checking it is no module outside the
        local list (`from shutil import os`)."""
        try:
            obj: object = importlib.import_module(module)
        except ImportError:
            return  # not installed here (`hermes_tools`): its names are checked by `_RESTRICTED`
        if name is not None:
            if name.startswith("_"):
                raise _Unfollowed
            if not hasattr(obj, name):
                return
            obj = getattr(obj, name)
            _check_module(obj, self.restricted_map, self.local)
            if self.tolerant and inspect.ismodule(obj) and obj.__name__ in _PROCESS_ATTRS:
                raise _Unfollowed  # `from glob import os`
            if inspect.ismodule(obj) and obj.__name__ in _DIRECT_ONLY:
                raise _Unfollowed  # `from zipfile import shutil`
        self.objects[bound] = obj

    def _store(self, name: ast.Name) -> None:
        parent = self.parents.get(name)
        if isinstance(parent, ast.Assign) and any(t is name for t in parent.targets):
            self._bind(name.id, parent.value, name)
        elif isinstance(parent, ast.AnnAssign) and parent.target is name and parent.value:
            self._bind(name.id, parent.value, name)
        elif isinstance(name.ctx, ast.Store) and _loop_of(name, self.parents) is not None:
            # a path drawn from a loop: `_loop_values`; a request target from one stays not followed
            self._bind(name.id, None, site=name, path=_Pending(name))
        else:
            # a loop, `with`, unpacking, `+=` or walrus: not followed
            self._bind(name.id, site=name)

    # ------------------------------------------------------------------ path bindings of loops and parameters

    def _resolve_path_bindings(self) -> None:
        """Work out the path bindings left pending by the scan (`_Pending`), now that every binding and every
        read of every name is known. One that cannot be worked out is None: not followed."""
        fn_values: dict[ast.AST, dict[str, list[ast.expr]] | None] = {}
        for name, binds in self.path_bindings.items():
            if not any(isinstance(b, _Pending) for b in binds):
                continue
            out: list[ast.expr | _Pending | None] = []
            for b in binds:
                if not isinstance(b, _Pending):
                    out.append(b)
                    continue
                if isinstance(b.node, ast.Name):
                    values = self._loop_values(b.node)
                else:
                    assert isinstance(b.node, ast.arg)
                    fn = self.parents.get(self.parents.get(b.node))  # type: ignore[arg-type]
                    if fn not in fn_values:
                        fn_values[fn] = self._call_values(fn)  # type: ignore[arg-type]
                    by_param = fn_values[fn]
                    values = None if by_param is None else by_param.get(b.node.arg)
                if values is None:
                    out.append(None)
                    self.path_unknown.add(name)
                else:
                    out.extend(values)
            self.path_bindings[name] = out
        for name, binds in self.path_bindings.items():
            if len(binds) > _MAX_VALUES:
                # too many to follow (`for v in L` written many times)
                self.path_bindings[name] = [None]
                self.path_unknown.add(name)

    def _loop_values(self, target: ast.Name) -> list[ast.expr] | None:
        """The values a loop target takes when the loop runs over a literal collection (written in place, or a
        name bound once to one and only read: `_literal_collection`): a list, tuple or set's items, a dict's keys
        (`for k in d`, `d.keys()`), values (`d.values()`) or both (`for k, v in d.items()`), and the matching
        item of each tuple in `for a, b in [(…), …]`. None for any other loop."""
        loop = _loop_of(target, self.parents)
        if loop is None:
            return None
        it, index, size = loop
        selector = "iter"
        if (
            isinstance(it, ast.Call)
            and isinstance(it.func, ast.Attribute)
            and it.func.attr in ("items", "keys", "values")
            and not it.args
            and not it.keywords
        ):
            selector, it = it.func.attr, it.func.value
        coll = self._literal_collection(it)
        if coll is None:
            return None
        key = (coll, selector, index, size)
        if key not in self._collection_values:  # worked out once however many loops run over it
            self._collection_values[key] = self._collection_items(coll, selector, index, size)
        return self._collection_values[key]

    def _collection_items(
        self,
        coll: ast.Dict | ast.List | ast.Tuple | ast.Set,
        selector: str,
        index: int | None,
        size: int,
    ) -> list[ast.expr] | None:
        if not all(_frozen(e) for e in _items_of(coll)):
            return None  # an item that is itself a list, dict or set can change after it is written
        items: list[ast.expr]
        if isinstance(coll, ast.Dict):
            if any(k is None for k in coll.keys):
                return None  # `{**other, …}`
            keys = [k for k in coll.keys if k is not None]
            if selector == "items":
                if index is None or size != 2:
                    return None
                return self._distinct(keys if index == 0 else coll.values)
            items = coll.values if selector == "values" else keys
        else:
            if selector != "iter":
                return None
            items = coll.elts
        if index is None:
            return self._distinct(items)
        out: list[ast.expr] = []
        for item in items:
            if not isinstance(item, (ast.Tuple, ast.List)) or len(item.elts) != size:
                return None
            out.append(item.elts[index])
        return self._distinct(out)

    def _literal_collection(
        self, expr: ast.expr
    ) -> ast.Dict | ast.List | ast.Tuple | ast.Set | None:
        """`expr` as a literal collection whose items are known: written in place, or a name bound once (by a
        plain assignment to it alone) to one, that the program only reads (`_reads_only`)."""
        if isinstance(expr, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
            return expr
        if not isinstance(expr, ast.Name):
            return None
        if expr.id not in self._collections:
            self._collections[expr.id] = self._named_collection(expr.id)
        return self._collections[expr.id]

    def _named_collection(self, name: str) -> ast.Dict | ast.List | ast.Tuple | ast.Set | None:
        binds = self.bindings.get(name) or []
        if len(binds) != 1 or not isinstance(binds[0], (ast.Dict, ast.List, ast.Tuple, ast.Set)):
            return None
        holder = self.parents.get(binds[0])
        if not (
            (isinstance(holder, ast.Assign) and len(holder.targets) == 1)
            or isinstance(holder, ast.AnnAssign)
        ):
            return None  # `a = b = […]`: changed through the other name
        if not all(self._reads_only(n) for n in self.loads.get(name) or []):
            return None
        return binds[0]

    def _reads_only(self, node: ast.Name) -> bool:
        """This read of a collection cannot change it: it is iterated, indexed, compared, formatted, read by a
        method that changes nothing (`_READ_ONLY_METHODS`) or passed to such a builtin (`_READ_ONLY_BUILTINS`).
        Anything else (`d[k] = v`, `l.append(v)`, `m = l`, `f(l)`) may change it."""
        parent = self.parents.get(node)
        if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)):
            return parent.iter is node
        if isinstance(parent, ast.Attribute):
            call = self.parents.get(parent)
            return (
                parent.value is node
                and parent.attr in _READ_ONLY_METHODS
                and isinstance(call, ast.Call)
                and call.func is parent
            )
        if isinstance(parent, ast.Subscript):
            return parent.value is node and isinstance(parent.ctx, ast.Load)
        if isinstance(parent, (ast.Compare, ast.FormattedValue)):
            return True
        if isinstance(parent, ast.Call):
            return (
                any(a is node for a in parent.args)
                and isinstance(parent.func, ast.Name)
                and parent.func.id in _READ_ONLY_BUILTINS
                and parent.func.id not in self.bindings
            )
        return False

    def _call_values(self, fn: ast.AST) -> dict[str, list[ast.expr]] | None:
        """What each parameter of `fn` is passed, over every call of it, when the program only ever calls it by
        its name, directly: a plain function (no method, decorator, `*args` or `**kwargs`), its name bound once,
        each call with plain positional and keyword arguments. A parameter a call leaves out takes its default.
        An argument that is the parameter's own name adds nothing (that name's other bindings hold its values).
        None when the function is used any other way: passed, stored, returned or called through anything."""
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.decorator_list:
            return None
        if isinstance(self.parents.get(fn), ast.ClassDef):
            return None
        a = fn.args
        if a.vararg is not None or a.kwarg is not None:
            return None
        if len(self.bindings.get(fn.name) or []) != 1:
            return None
        positional = [p.arg for p in (*a.posonlyargs, *a.args)]
        params = set(positional) | {p.arg for p in a.kwonlyargs}
        defaults: dict[str, ast.expr] = dict(
            zip(positional[len(positional) - len(a.defaults) :], a.defaults, strict=True)
        )
        defaults.update(
            {p.arg: d for p, d in zip(a.kwonlyargs, a.kw_defaults, strict=True) if d is not None}
        )
        out: dict[str, list[ast.expr]] = {p: [] for p in params}
        passed = dict.fromkeys(params, 0)  # how many calls pass each parameter
        calls = self.loads.get(fn.name) or []
        if not calls:
            return None  # never called here: what a later program may pass is not seen
        for ref in calls:
            call = self.parents.get(ref)
            if not (isinstance(call, ast.Call) and call.func is ref):
                return None  # the function escapes: what it is called with is not seen
            if any(isinstance(x, ast.Starred) for x in call.args) or len(call.args) > len(
                positional
            ):
                return None
            given = dict(zip(positional, call.args, strict=False))
            for kw in call.keywords:
                if kw.arg is None or kw.arg not in params or kw.arg in given:
                    return None
                given[kw.arg] = kw.value
            for p, value in given.items():
                passed[p] += 1
                if not (isinstance(value, ast.Name) and value.id == p):
                    out[p].append(value)
        for p, n in passed.items():
            if n < len(calls) and p in defaults:
                out[p].append(defaults[p])  # a call leaves it out
        return {p: v for p, v in ((p, self._distinct(v)) for p, v in out.items()) if v is not None}

    @staticmethod
    def _distinct(values: list[ast.expr]) -> list[ast.expr] | None:
        """`values` with repeated strings dropped; None past `_MAX_VALUES`, or for an unpacked item."""
        out: list[ast.expr] = []
        strings: set[str] = set()
        for v in values:
            if isinstance(v, ast.Starred):
                return None
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                if v.value in strings:
                    continue
                strings.add(v.value)
            out.append(v)
            if len(out) > _MAX_VALUES:
                return None
        return out

    def scan(self) -> None:
        """Collect bindings and imports; raise `_Unfollowed` at anything this reading does not follow."""
        globals_keys: set[str] = set()
        imported: list[tuple[ast.Call, str]] = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                self.xml = self.xml or any(a.name.split(".")[0] == "xml" for a in node.names)
                self._import(node)
            elif isinstance(node, ast.ImportFrom):
                self.xml = self.xml or (node.module or "").split(".")[0] == "xml"
                self._import_from(node)
            elif isinstance(node, ast.Name):
                if node.id in _CLASS_MAKERS:
                    raise _Unfollowed
                harmless = _harmless_opaque(node, self.parents)
                if node.id == "globals" and (key := self._globals_key(node)) is not None:
                    globals_keys.add(key)
                elif harmless is not None:
                    if harmless.startswith("import:"):
                        imported.append((self.parents[node], harmless[7:]))  # type: ignore[arg-type]
                elif node.id in _OPAQUE_BUILTINS:
                    raise _Unfollowed
                elif node.id.startswith("__") and node.id not in _SAFE_DUNDER_NAMES:
                    raise _Unfollowed
                if isinstance(node.ctx, (ast.Store, ast.Del)):
                    self._store(node)
                else:
                    self.loads.setdefault(node.id, []).append(node)
            elif isinstance(node, ast.Attribute):
                if (
                    node.attr.startswith("__")
                    and node.attr.endswith("__")
                    and node.attr not in _SAFE_DUNDERS
                ):
                    raise _Unfollowed
                if node.attr.startswith(_FRAME_PREFIXES) or node.attr in _FRAME_ATTRS:
                    raise _Unfollowed
                if node.attr in _ATTR_CALLERS or node.attr in _CLASS_MAKERS:
                    raise _Unfollowed
            elif isinstance(node, ast.arg):
                # A parameter of a function this reading may follow into: bound to what each call passes.
                self._bind(node.arg, None, site=node, path=_Pending(node))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if isinstance(node, ast.ClassDef) or (
                    node.name.startswith("__") and node.name.endswith("__")
                ):
                    # A class's methods run without their names being read (`K(p)` runs `__init__`): what
                    # their parameters take is not seen.
                    raise _Unfollowed
                self._bind(node.name, site=node)
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "type"
                and len(node.args) == 3
            ):
                raise _Unfollowed  # `type(name, bases, attrs)` builds a class
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                for n in node.names:
                    self._bind(n)  # read unscoped: another scope's assignments reach it
            elif isinstance(node, ast.ExceptHandler) and node.name:
                self._bind(node.name, site=node)
            elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
                self._bind(node.name, site=node)
            elif isinstance(node, ast.MatchMapping) and node.rest:
                self._bind(node.rest, site=node)
        for key in globals_keys:
            # `globals()["R"] = R` binds a plain name; one that names a module, a client function or a
            # builtin could swap what a call reaches.
            if (
                key in self.objects
                or key in self.restricted
                or key in self.http_modules
                or key in self.http_funcs
                or key in _BUILTINS
            ):
                raise _Unfollowed
            self._bind(key, site=self.tree)  # a global: the module's scope
        for call, module in imported:
            self._dynamic_import(call, module)
        for name in [*self.shutil_modules, *self.shutil_funcs]:
            if len(self.bindings.get(name) or []) != 1:
                raise _Unfollowed  # `import shutil` and another binding of the name: which one a call reaches is not seen
        self._resolve_path_bindings()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                self._check_call(node)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                self._check_name(node)
            elif isinstance(node, ast.Attribute):
                self._check_attribute(node)

    def _globals_key(self, node: ast.Name) -> str | None:
        """The key of `globals()["name"]` when `node` is that `globals` and the key is a plain name."""
        call = self.parents.get(node)
        if not (isinstance(call, ast.Call) and call.func is node and not call.args):
            return None
        sub = self.parents.get(call)
        if not (
            isinstance(sub, ast.Subscript) and sub.value is call and isinstance(sub.ctx, ast.Store)
        ):
            return None  # `globals()["run"]` read back is whatever an earlier program left
        key = sub.slice
        if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
            return None
        if not key.value.isidentifier() or key.value.startswith("_"):
            return None
        return key.value

    def _check_call(self, node: ast.Call) -> None:
        name = _call_name(node.func)
        if name in _ATTR_CALLERS:
            raise _Unfollowed
        if isinstance(node.func, ast.Name) and name in _ATTR_BY_NAME:
            attr = node.args[1] if len(node.args) > 1 else None
            if not (isinstance(attr, ast.Constant) and isinstance(attr.value, str)):
                raise _Unfollowed
            if attr.value.startswith("_") or attr.value in _REQUEST_CALLS or attr.value in _WRITERS:
                raise _Unfollowed
            obj = node.args[0]
            if isinstance(obj, ast.Name) and (obj.id in self.restricted or obj.id in self.objects):
                raise _Unfollowed  # `getattr(glob, "os")`
        if name == "write" and node.args and self.xml:
            raise _Unfollowed  # `ElementTree.write(path)` writes a file at its argument
        op = self._shutil_op(node.func)
        if op is not None:
            self._check_shutil(node, op)
            return
        if (
            name == "copy"
            and isinstance(node.func, ast.Attribute)
            and (node.args or node.keywords)
            and not (
                isinstance(node.func.value, ast.Name)
                and inspect.ismodule(self.objects.get(node.func.value.id))
            )
        ):
            raise _Unfollowed  # `Path(p).copy(target)` copies a file to its argument
        self._check_write(node, name)

    def _shutil_op(self, func: ast.expr) -> str | None:
        """The `shutil` function a call's `func` names (`shutil.copy`, or `copy` imported from `shutil`), when it
        is one `_check_shutil` follows."""
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id in self.shutil_modules
            and func.attr in _SHUTIL_OPS
        ):
            return func.attr
        if isinstance(func, ast.Name):
            return self.shutil_funcs.get(func.id)
        return None

    def _check_shutil(self, node: ast.Call, op: str) -> None:
        """A `shutil` file copy (`copy`, `copy2`, `copyfile`) is followed when both paths are
        written out in full (`_exact_paths`: no part computed) and every value they can take passes: the source
        is a data file (`_DATA_EXTENSIONS`) and the destination is one too, or (but for `copyfile`) a folder written
        as a string with a trailing `/`, where the file keeps its name; each passes `_allowed_path` and has no `..`,
        and the destination is in the user's home or `/tmp` and nowhere programs are run or imported from
        (`_copy_destination`). Moves, folder copies and removals (`move`, `copytree`, `rmtree`) are not followed:
        what a folder holds is not known, and a move renames one whole."""
        if any(isinstance(a, ast.Starred) for a in node.args) or any(
            k.arg is None for k in node.keywords
        ):
            raise _Unfollowed
        params = _SHUTIL_OPS[op]
        if len(node.args) > len(params):
            raise _Unfollowed
        given: dict[str, ast.expr] = dict(zip(params, node.args, strict=False))
        for k in node.keywords:
            assert k.arg is not None
            if k.arg in given or (k.arg not in params and k.arg not in _SHUTIL_KEYWORDS):
                raise _Unfollowed  # `copy_function=`
            if k.arg in _SHUTIL_KEYWORDS and not (
                isinstance(k.value, ast.Constant) and k.value.value is _SHUTIL_KEYWORDS[k.arg]
            ):
                raise _Unfollowed  # `follow_symlinks=False`
            given[k.arg] = k.value
        src, dst = given.get("src"), given.get("dst")
        if src is None or dst is None:
            raise _Unfollowed
        if self._request_path(dst, 0):
            raise _Unfollowed  # a copy into the code tool's tool-call folder: a tool call
        sources, targets = self._exact_paths(src), self._exact_paths(dst)
        if not sources or not targets:
            raise _Unfollowed
        for path in sources:
            if not (_plain_data_file(path) and _allowed_path(path, path)):
                raise _Unfollowed
        for path in targets:
            # Only a string keeps a trailing `/`: `Path("x.pth/")` is the file `x.pth` (`_as_pathlib`).
            into_folder = op != "copyfile" and path.endswith("/")
            if not (into_folder or _plain_data_file(path)) or not _allowed_path(path, path):
                raise _Unfollowed
            if not _copy_destination(path):
                raise _Unfollowed

    def _check_write(self, node: ast.Call, name: str | None) -> None:
        """A call that writes a file is followed only when the file is plainly data (`_DATA_EXTENSIONS`)."""
        path: ast.expr | None = None
        if name in _FILE_FACTORIES:
            raise _Unfollowed  # `NamedTemporaryFile(suffix=".pth", …)`, `argparse.FileType("a")`
        if name == "open" or name in _FILE_CLASSES:
            if any(isinstance(a, ast.Starred) for a in node.args) or any(
                k.arg is None for k in node.keywords
            ):
                raise _Unfollowed  # `open(*args)`, `open(p, **kw)`: the mode is not seen
            receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
            module_open = (
                receiver is None
                or name in _FILE_CLASSES
                or (
                    isinstance(receiver, ast.Name)
                    and inspect.ismodule(self.objects.get(receiver.id))
                )
            )
            mode_at = 1 if module_open else 0
            mode: ast.expr | None = next((k.value for k in node.keywords if k.arg == "mode"), None)
            if mode is None and len(node.args) > mode_at:
                mode = node.args[mode_at]
            if mode is None:
                return  # a read
            if (
                isinstance(mode, ast.Constant)
                and isinstance(mode.value, str)
                and not set(mode.value) & set("wax+")
            ):
                return
            if module_open:
                path = node.args[0] if node.args else None
            else:
                path = receiver
        elif self.tolerant and name in ("urlretrieve", "retrieve"):
            if any(k.arg is None for k in node.keywords) or any(
                isinstance(a, ast.Starred) for a in node.args
            ):
                raise _Unfollowed  # `urlretrieve(u, **kw)`: where it writes is not seen
            kw = next((k.value for k in node.keywords if k.arg == "filename"), None)
            path = kw if kw is not None else (node.args[1] if len(node.args) > 1 else None)
            if path is None:
                return  # a temporary file
        elif name in ("rename", "replace") and len(node.args) == 1 and not node.keywords:
            raise _Unfollowed  # `Path.rename(target)`; `str.replace` takes two
        elif name in _WRITE_CALLS:
            if isinstance(node.func, ast.Attribute):
                path = node.func.value
            else:
                kw = next((k.value for k in node.keywords if k.arg == "path"), None)
                path = kw if kw is not None else (node.args[0] if node.args else None)
        else:
            return
        if path is not None and self._request_path(path, 0):
            raise _Unfollowed  # a request file in the code tool's tool-call folder: a tool call
        if self.tolerant and path is not None and self._outside_import_path(path):
            return  # nothing written under /tmp or the tool's scratch space is imported later
        if path is None or not self._data_path(path) or not self._real_path_calls(path):
            raise _Unfollowed  # `Path`, `join` of the program's own may return any path
        if self.tolerant:
            return  # a data file changes nothing later programs reach in the interpreter
        if not self._write_allowed(path):
            raise _Unfollowed  # a dot-directory, or a data file a tool reads settings or commands from

    def _write_allowed(self, path: ast.expr) -> bool:
        """A data file outside dot-directories whose name is not on the deny list (`_DENIED_NAMES`). A path
        written out in full (`_exact_paths`) is judged whole, and may not climb with `..`. Parts of a path the
        program computes are unknown: the known start and end must pass, a name the program completes must not be
        able to end as a denied one, and no string anywhere in the path (a middle `join` argument, a `/` operand)
        may name a dot-directory. A path into a folder data files may go in (`_DATA_DOT_DIRS`) must be written out
        in full: a computed part could climb back out of it."""
        exact = self._exact_paths(path)
        if exact is not None:
            # judged as resolved: `join("~/.hermes/attachments", "x.md")` is `~/.hermes/attachments/x.md`
            return all(".." not in t.split("/") and _allowed_path(t, t) for t in exact)
        bad, into_data_dir = self._path_strings(path)
        if bad or into_data_dir or self._misplaced(path, True):
            return False
        prefixes = self._path_prefixes(path)
        suffixes = self._path_suffixes(path)
        if not suffixes:
            return False
        return all(_allowed_path(p, None) for p in prefixes or [""]) and all(
            _allowed_path(None, t) for t in suffixes
        )

    def _per_name(self, kind: str, name: str, compute: Callable[[], _T], cycle: _T) -> _T:
        """What `compute` works out for the name `name`, once per program: many writes through one name stay
        linear. A name that depends on itself takes `cycle`, which never lets more through."""
        key = (kind, name)
        if key in self._path_memo:
            return self._path_memo[key]  # type: ignore[no-any-return]
        if key in self._path_busy:
            return cycle
        self._path_busy.add(key)
        try:
            result = compute()
        finally:
            self._path_busy.discard(key)
        self._path_memo[key] = result
        return result

    def _misplaced(self, expr: ast.expr, start: bool) -> bool:
        """A name this reading tracks but could not work out (`path_unknown`) sits where it can set where the path
        starts: first, or as any part of a `join` or `/` that comes first (an absolute part starts the path over).
        Appended to a known start (`D + k + "_row.txt"`) it is a computed name, judged by the name rules."""
        if isinstance(expr, ast.Name):
            if expr.id in self.path_unknown:
                return start
            return self._per_name(
                "misplaced" if start else "appended",
                expr.id,
                lambda: any(
                    self._misplaced(b, start)
                    for b in self.path_bindings.get(expr.id) or []
                    if isinstance(b, ast.expr)
                ),
                True,
            )
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return self._misplaced(expr.left, start) or self._misplaced(expr.right, False)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
            return self._misplaced(expr.left, start) or self._misplaced(expr.right, start)
        if isinstance(expr, ast.JoinedStr):
            return any(
                self._misplaced(
                    v.value if isinstance(v, ast.FormattedValue) else v, start and i == 0
                )
                for i, v in enumerate(expr.values)
            )
        if isinstance(expr, ast.Call) and _call_name(expr.func) in (
            "Path",
            "PurePath",
            "join",
            "expanduser",
            "abspath",
            "normpath",
        ):
            return any(self._misplaced(a, start) for a in expr.args)
        if not start:
            return False
        return any(self._misplaced(n, True) for n in ast.walk(expr) if isinstance(n, ast.Name))

    def _binds_of(self, name: str) -> list[ast.expr] | None:
        """The path bindings of `name`, or None when one of them is not followed (or there are none)."""
        binds = self.path_bindings.get(name) or []
        if not binds or not all(isinstance(b, ast.expr) for b in binds):
            return None
        return binds  # type: ignore[return-value]

    def _path_strings(self, expr: ast.expr) -> tuple[bool, bool]:
        """Over every string in `expr` and in what the names in it are set to: (some part starts with a dot,
        other than `.`, `..` and the folders data files may go in; some string names one of those folders)."""
        parents = {child: node for node in ast.walk(expr) for child in ast.iter_child_nodes(node)}
        bad = into = False
        for node in ast.walk(expr):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = _DATA_DOT_DIRS.sub("/scratch/", node.value)
                into = into or text != node.value
                parts = text.split("/")
                parent = parents.get(node)
                appended = (
                    isinstance(parent, ast.BinOp)
                    and isinstance(parent.op, ast.Add)
                    and parent.right is node
                ) or isinstance(parent, ast.JoinedStr)
                if appended and len(parts) == 1 and re.fullmatch(r"\.[A-Za-z0-9]{1,8}", parts[0]):
                    continue  # an extension added to a computed name (`k + ".json"`): the name rules judge it
                bad = bad or any(p.startswith(".") and p not in (".", "..") for p in parts)
            elif isinstance(node, ast.Name):
                got = self._per_name(
                    "strings", node.id, lambda n=node.id: self._name_strings(n), (True, True)
                )
                bad, into = bad or got[0], into or got[1]
            if bad:
                return True, into
        return bad, into

    def _name_strings(self, name: str) -> tuple[bool, bool]:
        bad = into = False
        for b in self.path_bindings.get(name) or []:
            if isinstance(b, ast.expr):
                got = self._path_strings(b)
                bad, into = bad or got[0], into or got[1]
        return bad, into

    def _exact_paths(self, expr: ast.expr) -> list[str] | None:
        """Every value the path `expr` can take, when all of it is written out: strings, names bound only to such
        paths (a loop over a literal collection and a helper's parameter included), `+`, `/`, f-strings with
        nothing computed, and `os.path.join`, `os.path.expanduser` and `Path` of such paths. None when any part
        is computed (`os.pardir`, `.parent`, `dirname`, `chr(46) * 2`, `input()`), or past `_MAX_VALUES`."""
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return _short([expr.value])
        if isinstance(expr, ast.JoinedStr):
            if all(isinstance(v, ast.Constant) and isinstance(v.value, str) for v in expr.values):
                return _short(["".join(v.value for v in expr.values)])  # type: ignore[attr-defined]
            return None
        if isinstance(expr, ast.Name):
            return self._per_name("exact", expr.id, lambda: self._name_exact(expr.id), None)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Div)):
            left = self._exact_paths(expr.left)
            right = None if left is None else self._exact_paths(expr.right)
            if left is None or right is None or len(left) * len(right) > _MAX_VALUES:
                return None
            if any(len(a) + len(b) > _MAX_PATH_CHARS for a in left for b in right):
                raise _Unfollowed  # `a = b + b` written many times: the text doubles each time
            if isinstance(expr.op, ast.Add):
                return [a + b for a in left for b in right]
            return [_as_pathlib(posixpath.join(a, b)) for a in left for b in right]
        if (
            isinstance(expr, ast.Call)
            and expr.args
            and not expr.keywords
            and not any(isinstance(a, ast.Starred) for a in expr.args)
        ):
            fn = self._resolve(expr.func)
            if fn is None or not any(fn is f for f in _EXACT_PATH_CALLS):
                return None
            if fn is posixpath.expanduser and len(expr.args) != 1:
                return None
            out: list[str] = [""]
            for arg in expr.args:
                got = self._exact_paths(arg)
                if got is None or len(out) * len(got) > _MAX_VALUES:
                    return None
                if any(len(a) + len(b) > _MAX_PATH_CHARS for a in out for b in got):
                    raise _Unfollowed
                out = [posixpath.join(a, b) if a else b for a in out for b in got]
            if fn is not posixpath.join and fn is not posixpath.expanduser:
                out = [_as_pathlib(t) for t in out]  # `Path("x.pth/")` is the file `x.pth`
            return out
        return None

    def _name_exact(self, name: str) -> list[str] | None:
        binds = self._binds_of(name)
        if binds is None:
            return None
        out: list[str] = []
        for b in binds:
            got = self._exact_paths(b)
            if got is None:
                return None
            out.extend(t for t in got if t not in out)
            if len(out) > _MAX_VALUES:
                return None
        return out

    def _resolve(self, func: ast.expr) -> object | None:
        """The object a call's `func` names through the program's imports (`os.path.join`, `Path`), or None."""
        if isinstance(func, ast.Name):
            if len(self.bindings.get(func.id) or []) != 1:
                return None
            return self.objects.get(func.id)
        if isinstance(func, ast.Attribute):
            base = self._resolve(func.value)
            if base is None or not inspect.ismodule(base):
                return None
            return getattr(base, func.attr, None)
        return None

    def _path_suffixes(self, expr: ast.expr) -> list[str] | None:
        """The known end of each value the path `expr` can take."""
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return [expr.value]
        if isinstance(expr, ast.JoinedStr):
            last = expr.values[-1] if expr.values else None
            if isinstance(last, ast.Constant) and isinstance(last.value, str):
                return [last.value]
            return None
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Div)):
            right = self._path_suffixes(expr.right)
            if right is None:
                return None
            return ["/" + r for r in right] if isinstance(expr.op, ast.Div) else right
        if isinstance(expr, ast.Call):
            fn = _call_name(expr.func)
            if (
                fn in ("Path", "PurePath", "join", "expanduser", "abspath", "normpath")
                and expr.args
            ):
                last = self._path_suffixes(expr.args[-1])
                if last is None or fn != "join" or len(expr.args) < 2:
                    return last
                return ["/" + t for t in last]
            return None
        if isinstance(expr, ast.Name):
            return self._per_name(
                "suffixes", expr.id, lambda: self._name_ends(expr.id, self._path_suffixes), None
            )
        return None

    def _path_prefixes(self, expr: ast.expr) -> list[str] | None:
        """The known start of each value the path `expr` can take."""
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return [expr.value]
        if isinstance(expr, ast.JoinedStr):
            first = expr.values[0] if expr.values else None
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                return [first.value]
            return None
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Div)):
            left = self._path_prefixes(expr.left)
            if left is None:
                return None
            sep = "/" if isinstance(expr.op, ast.Div) else ""
            return [p + sep for p in left]
        if isinstance(expr, ast.Call):
            fn = _call_name(expr.func)
            if (
                fn in ("Path", "PurePath", "join", "expanduser", "abspath", "normpath")
                and expr.args
            ):
                first = self._path_prefixes(expr.args[0])
                if first is None or fn != "join" or len(expr.args) < 2:
                    return first
                return [p.rstrip("/") + "/" for p in first]
            return None
        if isinstance(expr, ast.Name):
            return self._per_name(
                "prefixes", expr.id, lambda: self._name_ends(expr.id, self._path_prefixes), None
            )
        return None

    def _name_ends(
        self, name: str, ends: Callable[[ast.expr], list[str] | None]
    ) -> list[str] | None:
        binds = self._binds_of(name)
        if binds is None:
            return None
        out: list[str] = []
        seen: set[str] = set()
        for b in binds:
            got = ends(b)
            if got is None:
                return None
            for t in got:
                if t not in seen:
                    seen.add(t)
                    out.append(t)
            if len(out) > _MAX_VALUES:
                raise _Unfollowed  # too many to follow; doubling at every name would not end
        return out or None

    def _request_path(self, expr: ast.expr, depth: int) -> bool:
        """`expr` may be a path into the code tool's tool-call folder: it names that folder (`hermes_rpc`, in a
        written part or in the text the parts join to), it is built from what the environment holds for the tool
        (`HERMES_RPC_DIR`, a computed key, the environment used whole), or it names a request file (`req_…`) in a
        folder that is not written out away from the temp folder."""
        texts = [
            *(self._exact_paths(expr) or []),
            *(self._path_prefixes(expr) or []),
            *(self._path_suffixes(expr) or []),
            *(
                n.value
                for n in ast.walk(expr)
                if isinstance(n, ast.Constant) and isinstance(n.value, str)
            ),
        ]
        if any("hermes_rpc" in t.lower() for t in texts):
            return True
        if self._tool_environment(expr, depth):
            return True
        if not any(re.search(r"(?:\A|/)req_", t, re.IGNORECASE) for t in texts):
            return False
        prefixes = self._path_prefixes(expr) or []
        away = bool(prefixes) and all(
            re.match(r"\A(?:~|/home/|/Users/|/root/|/srv/|/opt/|/data/)", p) for p in prefixes
        )
        return not away

    def _tool_environment(self, expr: ast.expr, depth: int) -> bool:
        """`expr` is built from what the environment holds for the code tool, directly or through the names it
        reads; a name this reading cannot follow counts when the program reads such a value anywhere."""
        if depth > _CHAIN_DEPTH:
            return True
        for node in ast.walk(expr):
            if self._tool_env_read(node):
                return True
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                binds = self._binds_of(node.id)
                if binds is None:
                    if node.id in self.bindings and self._reads_tool_env():
                        return (
                            True  # a loop target, a parameter, `+=`: what it holds is not followed
                        )
                    continue
                if any(self._tool_environment(b, depth + 1) for b in binds):
                    return True
        return False

    def _reads_tool_env(self) -> bool:
        if self._tool_env_any is None:
            self._tool_env_any = any(self._tool_env_read(n) for n in ast.walk(self.tree))
        return self._tool_env_any

    def _tool_env_read(self, node: ast.AST) -> bool:
        """`node` is the environment (or `getenv`) read for the code tool's own settings: a written key naming
        the tool (`HERMES_RPC_DIR`), a computed key, or the environment used whole (`os.environ.items()`)."""
        if not (
            (isinstance(node, ast.Attribute) and node.attr in ("environ", "getenv", "environb"))
            or (isinstance(node, ast.Name) and node.id in ("environ", "getenv"))
        ):
            return False
        key = self._environment_key(node)
        if key is None:
            return True
        return not (isinstance(key, ast.Constant) and isinstance(key.value, str)) or bool(
            _TOOL_KEY.search(key.value)
        )

    def _environment_key(self, node: ast.AST) -> ast.expr | None:
        """The key `node` (the environment, or `getenv`) is read for, or None when it is used whole."""
        parent = self.parents.get(node)
        if isinstance(parent, ast.Subscript) and parent.value is node:
            return parent.slice
        if isinstance(parent, ast.Call) and parent.func is node and parent.args:
            return parent.args[0]  # `getenv("K")`
        if isinstance(parent, ast.Attribute) and parent.value is node and parent.attr == "get":
            call = self.parents.get(parent)
            if isinstance(call, ast.Call) and call.func is parent and call.args:
                return call.args[0]
        return None

    def _outside_import_path(self, path: ast.expr) -> bool:
        """The path's known start is under the code tool's scratch space, or under /tmp with a name that ends in a
        written extension other than a module file's, with no `..` and no `%` or `{` before the first computed
        part. A code tool may stage its own module in a folder under /tmp and put that folder on the import path
        (Hermes's kernel does), so a module file there loads instead of the library's."""
        prefixes = self._path_prefixes(path)
        if not prefixes or not all(
            ".." not in p and "%" not in p and "{" not in p for p in prefixes
        ):
            return False
        if not self._real_path_calls(path):
            return False
        if all(
            re.match(r"\A(?:~|/home/[^/]+|/root|/Users/[^/]+)/\.hermes/cache/", p) for p in prefixes
        ):
            return self._stays_under(path)
        return self._temp_data_file(path, prefixes)

    def _real_path_calls(self, path: ast.expr) -> bool:
        """Every call the path reading takes as a path's join (`Path`, `join`, `expanduser`, …) is the library's
        own, not a function of the program's or `str.join`."""
        for node in ast.walk(path):
            if isinstance(node, ast.Call) and _call_name(node.func) in _PATH_CALL_NAMES:
                if self._resolve(node.func) not in _PATH_CALLS:
                    return False
        return True

    def _stays_under(self, path: ast.expr) -> bool:
        """No later part of the path can start over at the root: every part after the first that `Path`, `join` or
        `/` add is a written-out relative string (`Path(cache, "/tmp/k/csv.py")` is `/tmp/k/csv.py`)."""
        for node in ast.walk(path):
            later: list[ast.expr] = []
            if isinstance(node, ast.Call) and _call_name(node.func) in ("Path", "PurePath", "join"):
                later = node.args[1:]
            elif isinstance(node, ast.Call) and _call_name(node.func) == "joinpath":
                later = list(node.args)
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                later = [node.right]
            for part in later:
                if not (
                    isinstance(part, ast.Constant)
                    and isinstance(part.value, str)
                    and not part.value.startswith(("/", "~"))
                ):
                    return False
        return True

    def _temp_data_file(self, path: ast.expr, prefixes: list[str]) -> bool:
        """The path is under /tmp or /var/tmp and every value it can take ends in a data file's name."""
        if not all(re.match(r"\A(?:/tmp/|/var/tmp/)", p) for p in prefixes):
            return False
        suffixes = self._path_suffixes(path)
        return bool(suffixes) and all(_data_ending(s) for s in suffixes)

    def _data_path(self, expr: ast.expr) -> bool:
        """`expr` is a path that ends in a data extension, however the rest of it is computed."""
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return expr.value.lower().endswith(_DATA_EXTENSIONS)
        if isinstance(expr, ast.JoinedStr):
            last = expr.values[-1] if expr.values else None
            return last is not None and self._data_path(last)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Div)):
            return self._data_path(expr.right)
        if (
            isinstance(expr, ast.BinOp)
            and isinstance(expr.op, ast.Mod)
            and isinstance(expr.left, ast.Constant)
            and isinstance(expr.left.value, str)
        ):
            # `"p%d.txt" % n`: the text after the last conversion is written as is
            tail = re.split(r"%[-#0 +]*\d*(?:\.\d+)?[a-zA-Z%]", expr.left.value)[-1]
            return tail.lower().endswith(_DATA_EXTENSIONS)
        if isinstance(expr, ast.Call):
            fn = _call_name(expr.func)
            if (
                fn in ("Path", "PurePath", "join", "expanduser", "abspath", "normpath")
                and expr.args
            ):
                return self._data_path(expr.args[-1])
            return False
        if isinstance(expr, ast.Name):
            return self._per_name("data", expr.id, lambda: self._name_data(expr.id), False)
        return False

    def _name_data(self, name: str) -> bool:
        binds = self._binds_of(name)
        return binds is not None and all(self._data_path(b) for b in binds)

    def _check_name(self, node: ast.Name) -> None:
        parent = self.parents.get(node)
        if node.id in _WRITERS and not (isinstance(parent, ast.Call) and parent.func is node):
            raise _Unfollowed  # a writer passed around or bound to another name: its writes are not seen
        if node.id in self.shutil_funcs and not (
            isinstance(parent, ast.Call) and parent.func is node
        ):
            raise _Unfollowed  # `map(copy, …)`: the copy is not seen
        if node.id not in self.bindings and node.id not in _BUILTINS and not self.tolerant:
            # A name the program never binds: a function the host provides (a tool, called or passed
            # around), or one this reading cannot see.
            raise _Unfollowed
        if node.id in _ATTR_BY_NAME | _ATTR_CALLERS and not (
            isinstance(parent, ast.Call) and parent.func is node
        ):
            raise _Unfollowed  # `reduce(getattr, …)`
        if node.id in self.objects and node.id not in self.http_modules:
            # a client package (`import urllib.request, urllib.parse`): what is taken from it is checked
            # where requests are read (`_known_client_attr`)
            self._check_chain(node)
        if node.id in self.restricted:
            # A restricted module is local only through its allowed attributes; the module used as a
            # value (`f(os)`, `m = os`) is not followed.
            if not (
                isinstance(parent, ast.Attribute)
                and parent.value is node
                and parent.attr in self.restricted[node.id]
            ):
                raise _Unfollowed
        if node.id in self.http_modules and not (
            isinstance(parent, ast.Attribute) and parent.value is node
        ):
            raise _Unfollowed
        if node.id in self.http_funcs and not (
            isinstance(parent, ast.Call) and parent.func is node
        ):
            raise _Unfollowed  # `send = post; send(url)`: the call is not seen as a request

    def _dynamic_import(self, call: ast.Call, module: str) -> None:
        """`__import__("re")` of a local module: its attributes are checked like an import's, and a name it is
        bound to (`(re := __import__("re"))`) holds the module."""
        obj = importlib.import_module(module)
        parent = self.parents.get(call)
        if isinstance(parent, ast.Attribute) and parent.value is call:
            self._check_chain(call, obj)
        elif isinstance(parent, ast.NamedExpr) and parent.value is call:
            self.objects[parent.target.id] = obj
        elif (
            isinstance(parent, ast.Assign)
            and parent.value is call
            and len(parent.targets) == 1
            and isinstance(parent.targets[0], ast.Name)
        ):
            self.objects[parent.targets[0].id] = obj
        else:
            raise _Unfollowed

    def _check_chain(self, node: ast.expr, start: object | None = None) -> None:
        """Walk the attributes taken from an imported module or name, on the real objects: none may be
        private or a module outside the local list (`shutil.os.system`, `os.path.os`, `tempfile._os`)."""
        obj = start if start is not None else self.objects[node.id]  # type: ignore[attr-defined]
        child: ast.AST = node
        for _ in range(_CHAIN_DEPTH):
            parent = self.parents.get(child)
            allowed = _allowed_attrs(obj, self.restricted_map)
            if not (isinstance(parent, ast.Attribute) and parent.value is child):
                if inspect.ismodule(obj):
                    raise _Unfollowed  # a module used as a value (`g = glob`, `f(glob)`): its attributes are not followed
                return
            if parent.attr.startswith("_"):
                raise _Unfollowed
            if allowed is not None and parent.attr not in allowed:
                if child is node and isinstance(node, ast.Name) and node.id in self.restricted:
                    allowed = self.restricted[node.id]  # `import urllib.request` adds `request`
                if parent.attr not in allowed:
                    raise _Unfollowed
            if not hasattr(obj, parent.attr):
                return
            obj = getattr(obj, parent.attr)
            _check_module(obj, self.restricted_map, self.local)
            if self.tolerant and inspect.ismodule(obj) and obj.__name__ in _PROCESS_ATTRS:
                raise _Unfollowed  # `os.path.os.system`: a process run where its call is not read
            if inspect.ismodule(obj) and obj.__name__ in _DIRECT_ONLY:
                raise _Unfollowed  # `zipfile.shutil.copy(…)`: not seen as a `shutil` call
            child = parent

    def _check_attribute(self, node: ast.Attribute) -> None:
        if node.attr in _WRITERS and isinstance(node.ctx, ast.Load):
            parent = self.parents.get(node)
            if not (isinstance(parent, ast.Call) and parent.func is node):
                raise _Unfollowed  # `wt = Path(p).write_text`, `partial(gzip.open, …)`
        if node.attr in _FILE_MOVES or self._shutil_op(node) is not None:
            parent = self.parents.get(node)
            direct = isinstance(parent, ast.Call) and parent.func is node
            if not (direct and self._shutil_op(node) is not None):
                raise _Unfollowed  # `Path.rename`-like moves, and `shutil` calls not made directly
        if not self.http or node.attr not in _REQUEST_CALLS:
            return
        if (
            node.attr == "request"
            and isinstance(node.value, ast.Name)
            and node.value.id in self.http_modules
        ):
            return  # `urllib.request`: the module, not a call
        parent = self.parents.get(node)
        if not (isinstance(parent, ast.Call) and parent.func is node):
            raise _Unfollowed  # `partial(requests.post, …)`, `f = s.post`

    # ------------------------------------------------------------------ request targets

    def targets(self) -> frozenset[str] | None:
        if self._makes_types():
            return None
        hosts: set[str] = set()
        seen = False
        for node in ast.walk(self.tree):
            if isinstance(node, ast.keyword) and node.arg in _UNFOLLOWED_KEYWORDS:
                return None
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                return None
            if isinstance(node, ast.keyword) and node.arg is None:
                return None  # `requests.post(url, **kw)`: `kw` may carry `proxies`
            if (
                isinstance(node, ast.Subscript)
                and isinstance(node.ctx, (ast.Store, ast.Del))
                and isinstance(node.value, ast.Attribute)
            ):
                return None  # `s.proxies["https"] = …`
            if isinstance(node, ast.Call) and (
                (isinstance(node.func, ast.Name) and node.func.id in ("setattr", "delattr"))
                or (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("update", "setdefault")
                    and isinstance(node.func.value, ast.Attribute)
                )
            ):
                return None  # `setattr(req, "full_url", …)`, `s.proxies.update(…)`
            if self.targets_off:
                return None  # `req.full_url = …`, `s.proxies = …`: the request changes after it is built
            if (isinstance(node, ast.Attribute) and node.attr in _UNFOLLOWED_CALLS) or (
                isinstance(node, ast.Name) and node.id in _UNFOLLOWED_CALLS
            ):
                return None
            if self._environ_changed(node):
                return None  # `os.environ["HTTPS_PROXY"] = …` sends every request elsewhere
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node.func)
            if isinstance(node.func, ast.Name):
                if self._own_function(node.func):
                    continue  # the program's own `def post(p, body)`: its requests are read inside it
                name = self.http_funcs.get(name or "", name)
            if name in _UNFOLLOWED_CALLS:
                return None
            if name not in _REQUEST_CALLS:
                continue
            url = _url_arg(node)
            if url is None:
                if name == "get" and not node.args and not node.keywords:
                    continue  # `queue.get()`: no argument, no request
                return None
            # `s.post(u)`, `K().Request(u)`: only the client module's own function is read as a request to `u`
            client = not isinstance(node.func, ast.Attribute) or self._module_receiver(node.func)
            found = self._request_hosts(url, frozenset()) if client else None
            if found is None:
                if name == "get" and self._plain_key(url):
                    continue  # `data.get("key")`, `os.environ.get(KEY)`: a lookup, not a request
                return None
            hosts |= found
            seen = True
        return frozenset(hosts) if seen else None

    def requests(self) -> tuple[tuple[str, str, bool], ...]:
        """Each request call of a program whose targets are known (`targets`), with its method. A `Request` it
        opens is listed where it is built; one opened with data of its own has no written method."""
        out: list[tuple[str, str, bool]] = []
        for node in ast.walk(self.tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node.func)
            if isinstance(node.func, ast.Name):
                if self._own_function(node.func):
                    continue
                name = self.http_funcs.get(name or "", name)
            url = _url_arg(node) if name in _REQUEST_CALLS else None
            if name is None or url is None or (name == "get" and self._plain_key(url)):
                continue
            method = _request_method(node, name)
            values = self._values(url, frozenset())
            if values is not None:
                out.extend((method, text, exact) for text, exact in values)
            elif method != "GET":
                out.append(("", "", False))
        return tuple(out)

    def _makes_types(self) -> bool:
        """The program does something this reading does not model where a request goes, and its targets are
        not followed:

        - it makes a type of its own (a `class`, a dunder method, `type` used other than to look at a value,
          the `enum`, `abc`, `types` or `typing` modules, a namespace or class factory): its objects may
          answer `+`, `%`, a name lookup or a method call with any URL;
        - it calls `__init__` or `__new__`, or takes a private or dunder attribute (`r.__init__(other)`
          re-aims a built request);
        - it takes from a client module anything but its known request functions and types
          (`urllib.request.os.system`);
        - it passes `auth=` or a hook (which may change the request as it is sent), or sets a `Host` header
          (the request then reaches another site on the same address)."""
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ClassDef):
                return True
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _dunder(node.name):
                return True
            if isinstance(node, ast.Name) and node.id == "type" and isinstance(node.ctx, ast.Load):
                if not self._type_looked_at(node):
                    return True  # `type(n, b, ns)`, `t = type`, `type(x)(…)`
            if (isinstance(node, ast.Name) and node.id in _TYPE_FACTORIES) or (
                isinstance(node, ast.Attribute) and node.attr in _TYPE_FACTORIES
            ):
                return True
            if isinstance(node, ast.Import) and any(
                a.name.split(".")[0] in _TYPE_MODULES for a in node.names
            ):
                return True
            if (
                isinstance(node, ast.ImportFrom)
                and (node.module or "").split(".")[0] in _TYPE_MODULES
            ):
                return True
            if isinstance(node, ast.Attribute) and node.attr.startswith("_"):
                return True
            if isinstance(node, ast.keyword) and node.arg in _RETARGET_KEYWORDS:
                return True
            if isinstance(node, ast.Constant) and _host_header(node.value):
                return True
            if isinstance(node, ast.Call) and _call_name(node.func) in _HEADER_SETTERS:
                return True  # `r.add_header(k, v)`: headers only from a literal `headers=`
            if isinstance(node, ast.Name) and node.id in self.http_modules:
                if not self._known_client_attr(node):
                    return True
        return False

    def _type_looked_at(self, node: ast.Name) -> bool:
        """`type(x)` compared, passed on, or its `__name__` read: never called, bound or given more
        arguments."""
        call = self.parents.get(node)
        if not (
            isinstance(call, ast.Call)
            and call.func is node
            and len(call.args) == 1
            and not call.keywords
        ):
            return False
        use = self.parents.get(call)
        if isinstance(use, ast.Compare) or isinstance(use, ast.FormattedValue):
            return True
        if isinstance(use, ast.Call) and call in use.args:
            return True
        return isinstance(use, ast.Attribute) and use.attr == "__name__"

    def _known_client_attr(self, node: ast.Name) -> bool:
        """`node` names a client module and the attributes taken from it are its known request functions
        and types (`urllib.request.urlopen`, `requests.post`), not a way into anything else."""
        parent = self.parents.get(node)
        if not isinstance(parent, ast.Attribute):
            return True  # the module used as a value: `_check_name` refuses it
        allowed = _CLIENT_ATTRS
        attr: ast.AST = parent
        if parent.attr in ("request", "parse", "error"):
            nxt = self.parents.get(parent)
            if not isinstance(nxt, ast.Attribute) or nxt.value is not parent:
                return parent.attr in ("request", "parse", "error")
            attr = nxt
        return getattr(attr, "attr", None) in allowed

    def _module_receiver(self, func: ast.Attribute) -> bool:
        """`func` is taken from a followed client module itself (`requests.post`, `urllib.request.Request`,
        `ur.urlopen`), the module's name bound once, by its import."""
        recv = func.value
        if isinstance(recv, ast.Attribute) and recv.attr == "request":
            recv = recv.value  # `urllib.request.X`
        if not isinstance(recv, ast.Name) or recv.id in self.declared:
            return False
        return recv.id in self.http_modules and self._bound_once(recv.id)

    def _bound_once(self, name: str) -> bool:
        """`name` is bound once, counting repeated `import name.sub` statements as one."""
        count = len(self.bindings.get(name) or [])
        return count - max(self.package_imports.get(name, 0) - 1, 0) == 1

    def _environ_changed(self, node: ast.AST) -> bool:
        """`node` is the environment, used other than to read one value (`os.environ.get(k)`,
        `os.environ[k]`)."""
        if not (
            (isinstance(node, ast.Attribute) and node.attr == "environ")
            or (isinstance(node, ast.Name) and node.id == "environ")
        ):
            return False
        parent = self.parents.get(node)
        if isinstance(parent, ast.Subscript) and parent.value is node:
            return not isinstance(parent.ctx, ast.Load)
        if isinstance(parent, ast.Attribute) and parent.value is node and parent.attr == "get":
            call = self.parents.get(parent)
            return not (isinstance(call, ast.Call) and call.func is parent)
        return True

    def _plain_key(self, expr: ast.expr) -> bool:
        """`expr` is only ever plain strings that are no URL (a dict or environment key)."""
        if isinstance(expr, ast.Name):
            key, _ = self._scope_binds(expr)
            if key not in self._name_keys:
                self._name_keys[key] = _plain_keys(self._values(expr, frozenset()))
            return self._name_keys[key]
        return _plain_keys(self._values(expr, frozenset()))

    def _scope_binds(self, name: ast.Name) -> tuple[_Key, Sequence[_Bound]]:
        """The bindings `name` reads, from the innermost scope that binds it as Python does (a function's
        locals, then each enclosing function's, then the module's). A name some scope declares `global` or
        `nonlocal` reads every binding anywhere."""
        if name.id in self.declared:
            return ("*", name.id), self.bindings.get(name.id) or []
        scope = self.scope_of.get(name)
        while scope is not None:
            if (scope, name.id) in self.scoped:
                return (scope, name.id), self.scoped[(scope, name.id)]
            scope = self.scope_of.get(scope)
        return (None, name.id), self.scoped.get((None, name.id), [])

    def _own_function(self, name: ast.Name) -> bool:
        """`name` is only ever a plain function this program defines with `def` in the module or in a
        function, never a method."""
        key, binds = self._scope_binds(name)
        if key not in self._name_own:
            self._name_own[key] = bool(binds) and all(
                isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)) and not self._in_class(b)
                for b in binds
            )
        return self._name_own[key]

    def _in_class(self, node: ast.AST) -> bool:
        """`node` is written in a class body (directly or under an `if`, `try`, …), not in a function."""
        parent = self.parents.get(node)
        while parent is not None and not isinstance(parent, (*_FUNCS, ast.Module)):
            if isinstance(parent, ast.ClassDef):
                return True
            parent = self.parents.get(parent)
        return False

    def _request_hosts(self, expr: ast.expr, seen: frozenset[object]) -> set[str] | None:
        """The hosts a request URL argument (or a `Request` it names) is aimed at, or None."""
        name = _call_name(expr.func) if isinstance(expr, ast.Call) else None
        if isinstance(expr, ast.Call) and name in ("Request", "build_request"):
            # The client's own: a `Request` the program defines or binds (`def Request(u)`, a method of that
            # name, `Request = …`) or one taken from anything but the client module may return any URL.
            if name in self.declared or len(self.bindings.get(name) or []) != (
                1 if name in self.http_funcs else 0
            ):
                return None
            if isinstance(expr.func, ast.Attribute) and not self._module_receiver(expr.func):
                return None
            inner = _url_arg(expr)
            return None if inner is None else self._request_hosts(inner, seen)
        if isinstance(expr, ast.Name):
            key, binds = self._scope_binds(expr)
            if key in seen:
                return None
            if key not in self._name_hosts:
                if binds and all(isinstance(b, ast.Call) for b in binds):
                    hosts = self._bound_hosts(key, binds, seen)
                else:
                    hosts = _hosts_of(self._values(expr, seen))
                self._name_hosts[key] = hosts
            return self._name_hosts[key]
        return _hosts_of(self._values(expr, seen))

    def _bound_hosts(
        self, key: _Key, binds: Sequence[_Bound], seen: frozenset[object]
    ) -> set[str] | None:
        out: set[str] = set()
        for b in binds:
            assert isinstance(b, ast.Call)
            got = self._request_hosts(b, seen | {key})
            if got is None:
                return None
            out |= got
        return out

    def _bound_values(
        self, key: _Key, binds: Sequence[_Bound], seen: frozenset[object]
    ) -> list[tuple[str, bool]] | None:
        out: list[tuple[str, bool]] = []
        for b in binds:
            if b is None or isinstance(b, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return None
            if isinstance(b, ast.arg):
                got = self._param_values(b, seen | {key})
            else:
                got = self._values(b, seen | {key})
            if got is None:
                return None
            out.extend(got)
            if len(out) > _MAX_VALUES:
                return None  # too many to follow: every host stays a possible destination
        return out

    def _param_values(
        self, param: ast.arg, seen: frozenset[object]
    ) -> list[tuple[str, bool]] | None:
        """The values a parameter takes: what every call of its function passes (or its default), when the
        function is a plain `def` this program calls only by its name, each call with arguments in plain
        view. Anything else (a method, a decorated or lambda function, a function passed around or called
        with `*args`/`**kw`, a `*args` parameter) is not followed."""
        func = self.scope_of.get(param)
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)) or func.decorator_list:
            return None
        if self._in_class(func) or func.name in self.declared:
            return None
        if len(self.bindings.get(func.name) or []) != 1:
            return None  # the name is bound to something else too, somewhere
        if self._loads is None:
            self._loads = {}
            for n in ast.walk(self.tree):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                    self._loads.setdefault(n.id, []).append(n)
        reads = self._loads.get(func.name) or []
        if not reads:
            return None
        out: list[tuple[str, bool]] = []
        for read in reads:
            call = self.parents.get(read)
            if not (isinstance(call, ast.Call) and call.func is read):
                return None  # `map(send, urls)`, `f = send`: calls this reading does not see
            arg = _argument(call, func.args, param)
            got = None if arg is None else self._values(arg, seen)
            if got is None:
                return None
            out.extend(got)
            if len(out) > _MAX_VALUES:
                return None
        return out

    def _is_urljoin(self, func: ast.expr) -> bool:
        """`func` is `urllib.parse.urljoin`, imported by name or reached through the module."""
        root = func
        while isinstance(root, ast.Attribute):
            root = root.value
        if not isinstance(root, ast.Name) or root.id in self.declared:
            return False
        if not self._bound_once(root.id):
            return False
        if isinstance(func, ast.Name):
            return self.objects.get(func.id) is urllib.parse.urljoin
        if not (isinstance(func, ast.Attribute) and func.attr == "urljoin"):
            return False
        if func.value is root:
            return self.objects.get(root.id) is urllib.parse  # `import urllib.parse as up`
        mod = func.value
        if not (isinstance(mod, ast.Attribute) and mod.value is root and mod.attr == "parse"):
            return False
        return self.objects.get(root.id) is urllib or (
            root.id in self.http_modules and "parse" in self.restricted.get(root.id, ())
        )

    def _joined(self, call: ast.Call, seen: frozenset[object]) -> list[tuple[str, bool]] | None:
        """`urljoin(base, "rel")` with a written relative reference: the base's host is the result's."""
        if len(call.args) != 2 or call.keywords:
            return None
        rel = call.args[1]
        if not (isinstance(rel, ast.Constant) and isinstance(rel.value, str)):
            return None
        if not _relative(rel.value):
            return None
        base = self._values(call.args[0], seen)
        if base is None:
            return None
        out: list[tuple[str, bool]] = []
        for text, exact in base:
            if _host(text, exact) is None:
                return None
            out.append((urljoin(text, rel.value), True) if exact else (text, False))
        return out

    def _values(self, expr: ast.expr, seen: frozenset[object]) -> list[tuple[str, bool]] | None:
        """The string values `expr` can take, each as (text, exact): `exact` False means only a prefix of
        the value is known. None when nothing is known."""
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return [(expr.value, True)]
        if isinstance(expr, ast.Name):
            key, binds = self._scope_binds(expr)
            if not binds or key in seen:
                return None
            # A name that depends on itself (`u = u + "/x"`) resolves to None however it is reached.
            if key not in self._name_values:
                self._name_values[key] = self._bound_values(key, binds, seen)
            return self._name_values[key]
        if isinstance(expr, ast.JoinedStr):
            text = ""
            for part in expr.values:
                if self.mail and isinstance(part, ast.FormattedValue):
                    known = self._values(part.value, seen)
                    plain = part.conversion == -1 and part.format_spec is None
                    if plain and known is not None and len(known) == 1 and known[0][1]:
                        text += known[0][0]
                        continue
                if not (isinstance(part, ast.Constant) and isinstance(part.value, str)):
                    return [(text, False)]
                text += part.value
            return [(text, True)]
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left = self._values(expr.left, seen)
            if left is None:
                return None
            right = self._values(expr.right, seen)
            out = []
            for text, exact in left:
                if not exact or right is None:
                    out.append((text, False))
                else:
                    out.extend((text + r, e) for r, e in right)
                if len(out) > _MAX_VALUES:
                    return None
            return out
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "format"
        ):
            base = self._values(expr.func.value, seen)
            if base is None:
                return None
            return [(t.split("{", 1)[0], False) for t, _ in base]
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mod):
            base = self._values(expr.left, seen)  # `"https://h/v1/%s" % p`
            if base is None:
                return None
            return [(t.split("%", 1)[0], False) for t, _ in base]
        if isinstance(expr, ast.Call) and self._is_urljoin(expr.func):
            return self._joined(expr, seen)
        return None


# ------------------------------------------------------------------ names read before they are bound

_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _target_names(target: ast.AST) -> set[str]:
    """Names an assignment target binds (`a, b = …`), not those read in it (`globals()["k"] = …`)."""
    return {
        n.id
        for n in ast.walk(target)
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))
    }


def _stmt_binds(stmt: ast.stmt) -> set[str]:
    """Names a simple statement binds once it has run."""
    if isinstance(stmt, (ast.Import, ast.ImportFrom)):
        return {(a.asname or a.name).split(".")[0] for a in stmt.names if a.name != "*"}
    if isinstance(stmt, ast.Assign):
        return set().union(*(_target_names(t) for t in stmt.targets))
    if isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
        return _target_names(stmt.target) if getattr(stmt, "value", None) is not None else set()
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return {stmt.name}
    return set()


def _local_names(scope: ast.AST) -> set[str]:
    """Names a function binds in its own scope (Python makes each one local for the whole body), less
    those it declares `global` or `nonlocal`."""
    names: set[str] = set()
    declared: set[str] = set()
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        a = scope.args
        for arg in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg]:
            if arg is not None:
                names.add(arg.arg)
    body = scope.body if isinstance(scope.body, list) else [scope.body]
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            declared.update(node.names)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names |= _stmt_binds(node)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            names.add(node.name)
        if isinstance(node, _SCOPES):
            if not isinstance(node, ast.Lambda):
                names.add(node.name)
            # a nested scope's defaults, decorators and bases run here; its body does not
            stack.extend(getattr(node, "decorator_list", []))
            if isinstance(node, ast.ClassDef):
                stack.extend(node.bases)
            continue
        stack.extend(ast.iter_child_nodes(node))
    return names - declared


def _may_run_code(stmt: ast.stmt) -> bool:
    """`stmt` may call a function defined above it: anything but an import, a plain `def` or an
    assignment of values that call nothing."""
    if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.Pass)):
        return False
    if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
        return any(
            isinstance(n, (ast.Call, ast.Subscript, ast.Attribute, ast.BinOp, ast.Compare))
            for n in ast.walk(stmt.value)
        )
    return True


class _Flow:
    """Every global name the program reads is bound by the program before the read (or is a builtin it
    never rebinds). A code tool may keep one interpreter for a whole conversation, so a name read first
    and bound later (`terminal(cmd)` before `def terminal`) is whatever an earlier call left there."""

    def __init__(self, tree: ast.Module, *, collect: bool = False) -> None:
        #: Record the names read before they are bound (`unbound`) rather than stop at the first.
        self.collect = collect
        self.unbound: set[str] = set()
        self.stored = {
            n.id
            for n in ast.walk(tree)
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del))
        } | {name for n in ast.walk(tree) if isinstance(n, ast.stmt) for name in _stmt_binds(n)}
        self.deferred: list[tuple[ast.AST, frozenset[str]]] = []
        #: Builtins (and safe dunder names) the program reads without binding them: the interpreter's.
        self.builtin_reads: set[str] = set()
        #: The names bound where a class body starts, while checking it: its methods and comprehensions
        #: do not see the names the class body binds.
        self.class_outer: frozenset[str] | None = None

    def run(self, tree: ast.Module) -> None:
        self.block(tree.body, set(), frozenset())
        while self.deferred:
            scope, enclosing = self.deferred.pop()
            local = enclosing | _local_names(scope)
            body = scope.body if isinstance(scope.body, list) else [scope.body]
            for node in body:
                if isinstance(node, ast.stmt):
                    self.block([node], set(local), frozenset(local))
                else:
                    self.expr(node, set(local), frozenset(local))

    def ok(self, name: str, bound: set[str], enclosing: frozenset[str]) -> bool:
        if name in bound or name in enclosing:
            return True
        if (name in _BUILTINS or name in _SAFE_DUNDER_NAMES) and name not in self.stored:
            self.builtin_reads.add(name)
            return True
        if self.collect:
            self.unbound.add(name)
            return True
        return False

    def expr(self, node: ast.AST, bound: set[str], enclosing: frozenset[str]) -> None:
        stack = [node]
        while stack:
            n = stack.pop()
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                if not self.ok(n.id, bound, enclosing):
                    raise _Unfollowed
            elif isinstance(n, ast.Lambda):
                stack.extend([*n.args.defaults, *(d for d in n.args.kw_defaults if d)])
                self.deferred.append((n, enclosing | self._scope_bound(bound)))
                continue
            elif isinstance(n, _COMPREHENSIONS):
                inner = set(self._scope_bound(bound))
                for gen in n.generators:
                    self.expr(gen.iter, inner, enclosing)
                    inner |= _target_names(gen.target)
                    self.expr(gen.target, inner, enclosing)  # `for json.loads in …` reads `json`
                    for cond in gen.ifs:
                        self.expr(cond, inner, enclosing)
                parts = [n.key, n.value] if isinstance(n, ast.DictComp) else [n.elt]
                for part in parts:
                    self.expr(part, inner, enclosing)
                continue
            elif isinstance(n, ast.NamedExpr):
                stack.append(n.value)  # its target counts as bound nowhere: the branch may not run
                continue
            stack.extend(ast.iter_child_nodes(n))

    def _scope_bound(self, bound: set[str]) -> frozenset[str]:
        """What a nested scope created here sees of the names bound so far: in a class body, not the
        class's own names."""
        return self.class_outer if self.class_outer is not None else frozenset(bound)

    def block(self, stmts: list[ast.stmt], bound: set[str], enclosing: frozenset[str]) -> set[str]:
        """Check `stmts` in order; return the names definitely bound after them. A function's body is
        checked against the names bound when the block next runs code (it cannot be called sooner), not
        those bound by the end of the module (`g()` before `terminal = print`)."""
        pending: list[ast.AST] = []

        def settle() -> None:
            for scope in pending:
                self.deferred.append((scope, enclosing | self._scope_bound(bound)))
            pending.clear()

        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                a = stmt.args
                # decorators, defaults and annotations run where the function is defined
                annotations = [
                    arg.annotation
                    for arg in (*a.posonlyargs, *a.args, a.vararg, *a.kwonlyargs, a.kwarg)
                    if arg is not None and arg.annotation is not None
                ]
                if stmt.returns is not None:
                    annotations.append(stmt.returns)
                for d in [
                    *stmt.decorator_list,
                    *a.defaults,
                    *(d for d in a.kw_defaults if d),
                    *annotations,
                ]:
                    self.expr(d, bound, enclosing)
                if stmt.decorator_list:
                    settle()
                bound.add(stmt.name)  # bound before the body can run, so it may call itself
                pending.append(stmt)
                if stmt.decorator_list:
                    settle()  # a decorator may call the function now
                continue
            if _may_run_code(stmt):
                settle()
            if isinstance(stmt, ast.ClassDef):
                for d in [*stmt.decorator_list, *stmt.bases, *(k.value for k in stmt.keywords)]:
                    self.expr(d, bound, enclosing)
                outer, self.class_outer = self.class_outer, self._scope_bound(bound)
                try:
                    self.block(stmt.body, set(bound), enclosing)
                finally:
                    self.class_outer = outer
                bound.add(stmt.name)
            elif isinstance(stmt, ast.If):
                self.expr(stmt.test, bound, enclosing)
                if isinstance(stmt.test, ast.NamedExpr):
                    bound.add(
                        stmt.test.target.id
                    )  # `if (m := …):` always binds before either branch
                then = self.block(stmt.body, set(bound), enclosing)
                other = self.block(stmt.orelse, set(bound), enclosing)
                bound |= then & other
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                self.expr(stmt.iter, bound, enclosing)
                self.expr(stmt.target, bound | _target_names(stmt.target), enclosing)
                self.block(stmt.body, bound | _target_names(stmt.target), enclosing)
                self.block(stmt.orelse, set(bound), enclosing)
            elif isinstance(stmt, ast.While):
                self.expr(stmt.test, bound, enclosing)
                self.block(stmt.body, set(bound), enclosing)
                self.block(stmt.orelse, set(bound), enclosing)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    self.expr(item.context_expr, bound, enclosing)
                    if item.optional_vars is not None:
                        bound |= _target_names(item.optional_vars)
                        self.expr(item.optional_vars, bound, enclosing)
                # a context manager may swallow an exception, so what the body binds is not definite
                self.block(stmt.body, set(bound), enclosing)
            elif isinstance(stmt, ast.Try) or type(stmt).__name__ == "TryStar":
                done = self.block(stmt.body + stmt.orelse, set(bound), enclosing)
                for h in stmt.handlers:
                    if h.type is not None:
                        self.expr(h.type, bound, enclosing)
                    names = {h.name} if h.name else set()
                    done &= self.block(h.body, bound | names, enclosing) - names
                bound |= done
                bound |= self.block(stmt.finalbody, set(bound), enclosing)
            elif isinstance(stmt, ast.Match):
                self.expr(stmt.subject, bound, enclosing)
                for case in stmt.cases:
                    self.expr(
                        case.pattern, bound, enclosing
                    )  # a value or class pattern reads names
                    names = {
                        n.name
                        for n in ast.walk(case.pattern)
                        if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name
                    }
                    if case.guard is not None:
                        self.expr(case.guard, bound | names, enclosing)
                    self.block(case.body, bound | names, enclosing)
            elif isinstance(stmt, ast.Delete):
                self.expr(stmt, bound, enclosing)
                for t in stmt.targets:
                    bound -= _target_names(t)
            else:
                if isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                    if not self.ok(stmt.target.id, bound, enclosing):
                        raise _Unfollowed  # `x += …` reads x first
                self.expr(stmt, bound, enclosing)
                bound |= _stmt_binds(stmt)
        settle()
        return bound


@lru_cache(maxsize=256)
def python_reach(source: str, *, mail: bool = False) -> CodeReach | None:
    """What `source` (Python) can reach; None when it does not parse, so callers keep reading it as text. `mail`:
    it is read as a program that saves a mail draft (`_Reader.mail`)."""
    try:
        tree = _parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    reader = _Reader(tree, mail=mail)
    try:
        _Flow(tree).run(tree)
        reader.scan()
        if not reader.http:
            return _LOCAL
        targets = reader.targets()
        requests = reader.requests() if targets is not None else ()
        return CodeReach(network=True, targets=targets, requests=requests)
    except (_Unfollowed, RecursionError):
        return _UNFOLLOWED


class _FilesOpened(ast.NodeTransformer):
    def visit_With(self, node: ast.With) -> ast.stmt | list[ast.stmt]:
        self.generic_visit(node)
        out: list[ast.stmt] = []
        for item in node.items:
            call = item.context_expr
            if not (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id == "open"
            ):
                return node
            if item.optional_vars is None:
                out.append(ast.Expr(call))
            else:
                out.append(ast.Assign(targets=[item.optional_vars], value=call))
        return [*out, *node.body]


@lru_cache(maxsize=256)
def with_files_opened(source: str) -> str:
    """`source` with each `with open(…) as f:` block written as `f = open(…)` and the block's lines. A file never
    swallows an exception, so what the block binds is bound after it, which the flow reading does not assume of a
    context manager. The source itself when it does not parse, or binds `open` itself."""
    try:
        tree = _parse(source)
        if any(
            isinstance(n, ast.Name) and n.id == "open" and isinstance(n.ctx, ast.Store)
            for n in ast.walk(tree)
        ) or any("open" in _stmt_binds(n) for n in ast.walk(tree) if isinstance(n, ast.stmt)):
            return source
        return ast.unparse(ast.fix_missing_locations(_FilesOpened().visit(tree)))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return source


# ------------------------------------------------------------------ what a program leaves in the interpreter

#: Reads and writes that change the interpreter in ways that cannot be listed.
_KERNEL_OPAQUE_NAMES = _OPAQUE_BUILTINS | _ATTR_BY_NAME | _ATTR_CALLERS
_KERNEL_OPAQUE_ATTRS = frozenset({"modules", "f_globals", "f_builtins", "f_locals", "f_back"})
_KERNEL_OPAQUE_MODULES = frozenset({"builtins", "importlib", "ctypes", "gc", "inspect", "types"})


@dataclass(frozen=True)
class KernelEffects:
    #: What the program leaves for later programs: `n:<builtin>` it rebound, `p:<global>` holding a module or
    #: anything imported.
    names: frozenset[str]
    #: It changed the interpreter in a way that cannot be listed (`exec`, `setattr`, `sys.modules`).
    unknown: bool
    #: What it reads from the interpreter without binding it (`n:<builtin>`, `p:<global>`): when an earlier
    #: program left something there under one of these names, what this one does is not known either.
    reads: frozenset[str] = frozenset()


_NO_EFFECTS = KernelEffects(frozenset(), False)
_UNKNOWN_EFFECTS = KernelEffects(frozenset(), True)


@lru_cache(maxsize=256)
def kernel_reads(source: str) -> frozenset[str] | None:
    """What a program takes from the interpreter without binding it itself: `n:<builtin>` for each builtin it
    reads, `m:<module>` for each module it imports (a module is shared by every program). Every other global it
    reads it must bind first (`_Flow`). None when the program does not parse or reads a global it never binds."""
    try:
        tree = _parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    flow = _Flow(tree)
    try:
        flow.run(tree)
    except (_Unfollowed, RecursionError):
        return None
    out = {"n:" + n for n in flow.builtin_reads}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update("m:" + a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            out.add("m:" + node.module.split(".")[0])
    return frozenset(out)


#: Hermes tools that only fetch: a program that uses them may stay in the session's interpreter without
#: changing what later programs reach.
_WEB_READ_TOOLS = frozenset({"web_extract", "web_search"})
#: Dunder methods a class may define without code running when nobody calls it (`__del__` runs when a later
#: program rebinds the name that holds the object).
_PLAIN_DUNDER_METHODS = frozenset(
    {
        "__init__",
        "__repr__",
        "__str__",
        "__eq__",
        "__hash__",
        "__lt__",
        "__len__",
        "__iter__",
        "__next__",
        "__contains__",
        "__getitem__",
        "__post_init__",
    }
)


def _runs_unasked(tree: ast.Module) -> bool:
    """Code that can run later with no call from a later program: a finalizer or other hook method, a
    generator or coroutine holding a `finally` or `with` (it runs when the object is collected), or an
    `async` function."""
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef):
            return True
        if isinstance(node, ast.FunctionDef):
            if node.name.startswith("__") and node.name not in _PLAIN_DUNDER_METHODS:
                return True
            body = [n for stmt in node.body for n in ast.walk(stmt)]
            if any(isinstance(n, (ast.Yield, ast.YieldFrom, ast.Await)) for n in body) and any(
                isinstance(n, (ast.Try, ast.With, ast.AsyncWith)) for n in body
            ):
                return True
    return False


def _clean_effects(tree: ast.Module) -> _Reader | None:
    """The program does nothing to the interpreter that a listing of rebound builtins could miss: it passes the
    local reading (`_Reader`) but for its use of the web-read tools, the followed HTTP clients, what runs another
    process (`_PROCESS_ATTRS`: a subprocess, `os.system`, the terminal tool) and names an earlier program bound,
    and nothing of it runs unasked later (`_runs_unasked`). A thread, an import hook, a redirected stdout, a
    module's private state, `os.fork` or `os.chdir` all fail it. Returns the reading, None when it fails."""
    if _runs_unasked(tree):
        return None
    reader = _Reader(tree, tolerant=True)
    try:
        reader.scan()
    except (_Unfollowed, RecursionError):
        return None
    return reader


#: The calls that run another process, by module, and those that always run their command through a shell.
_PROCESS_CALLS: dict[str, frozenset[str]] = {
    "subprocess": frozenset(
        {"run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
    ),
    "os": frozenset({"system", "popen"}),
    "hermes_tools": frozenset({"terminal"}),
}
_SHELL_CALLS = frozenset({"getoutput", "getstatusoutput", "system", "popen", "terminal"})
#: Commands that run no code but their own, write no file, and take no option that does: any word may follow.
_READING_COMMANDS = frozenset(
    {
        "cat",
        "head",
        "tail",
        "ls",
        "wc",
        "grep",
        "egrep",
        "fgrep",
        "stat",
        "echo",
        "md5sum",
        "sha1sum",
        "sha256sum",
        "shasum",
        "du",
        "df",
        "pwd",
        "whoami",
        "id",
        "uname",
        "printenv",
        "which",
        "true",
        "basename",
        "dirname",
        "realpath",
        "readlink",
        "nproc",
        "uptime",
        "ps",
        "cut",
        "nl",
        "diff",
        "cmp",
        "comm",
        "jq",
        "cd",
    }
)
#: `find` actions that run a program, delete or write a file.
_FIND_ACTIONS = frozenset(
    {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}
)
_PYTHON_VERSION = re.compile(r"python(?:\d+(?:\.\d+)*)?\Z")
_FIND_PATTERNS = frozenset({"-name", "-iname", "-path", "-ipath", "-wholename"})
#: `curl` options that neither write a file nor read settings that may: flags, and options that take a value.
_CURL_FLAGS = frozenset(
    {
        "--silent",
        "--show-error",
        "--fail",
        "--fail-with-body",
        "--location",
        "--include",
        "--head",
        "--insecure",
        "--verbose",
        "--get",
        "--compressed",
        "--no-buffer",
        "--http1.1",
        "--http2",
        "-4",
        "-6",
    }
)
_CURL_SHORT_FLAGS = frozenset("sSfLiIkvGN")
_CURL_VALUES = frozenset(
    {
        "-X",
        "--request",
        "-H",
        "--header",
        "-d",
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-urlencode",
        "--json",
        "-u",
        "--user",
        "-A",
        "--user-agent",
        "-e",
        "--referer",
        "-m",
        "--max-time",
        "--connect-timeout",
        "--retry",
        "-w",
        "--write-out",
        "-F",
        "--form",
        "-b",
        "--cookie",
        "--url",
    }
)
#: Shell operators that end one command and start the next, and redirections.
_SHELL_BREAKS = frozenset({";", "&&", "||", "|", "&"})
#: Not `&>`: to bash a redirection, to `/bin/sh` (dash) a background `&` and then another command.
_SHELL_WRITES = frozenset({">", ">>", ">|", ">&"})
#: `<` only: `n<&m` copies any descriptor onto stream n, as `stdout=m` would.
_SHELL_READS = frozenset({"<"})
#: Module files under these folders are never imported by a later program (as `_Reader._outside_import_path`).
_SCRATCH_PATH = re.compile(
    r"\A(?:/tmp/|/var/tmp/|(?:~|/home/[^/]+|/root|/Users/[^/]+)/\.hermes/cache/)"
)


def _scratch(path: str) -> bool:
    """`path` is under scratch space, written out: no `..`, and no glob a shell may expand out of it."""
    return (
        bool(_SCRATCH_PATH.match(path))
        and ".." not in path.split("/")
        and not any(c in path for c in "*?[]{}")
    )


def _listed_command(words: list[str | None], shell: bool = False) -> bool:
    """One command, as its words (None for a word the program computes), that runs no code but its own and writes
    no file: a reading command (`_READING_COMMANDS`), `find` without actions, `sort` and `uniq` without an output
    file, `date` showing the time, `python --version`, or `curl` with options that only shape the request. Its name is
    written out (not a path, not computed). `shell`: the words come from a shell command line, where a glob expands to
    file names. Not `git`: a repository's own settings name programs it runs (`core.fsmonitor`, `diff.external`)."""
    if not words or not isinstance(words[0], str):
        return False
    head, args = words[0], words[1:]
    if head in _READING_COMMANDS:
        return True
    if any(a is None for a in args):
        return False  # a computed word may be an option that writes (`--output=…`)
    texts = [a for a in args if a is not None]
    patterns = set()
    if head == "find":
        # a name pattern ending in a written extension: whatever it expands to ends so, never as an action
        patterns = {
            i + 1
            for i, a in enumerate(texts[:-1])
            if a in _FIND_PATTERNS and re.search(r"\.[A-Za-z0-9]+\Z", texts[i + 1])
        }
    if shell and any(c in a for i, a in enumerate(texts) if i not in patterns for c in "*?[{"):
        return False  # a glob may expand to a file named like an option
    if head == "find":
        return not any(a in _FIND_ACTIONS for a in texts)
    if head == "date":
        return all(a.startswith("+") for a in texts)  # any other argument may set the clock
    if head == "sort":
        # `-o` writes its output to a file, `-T` its temporary files to a folder, `--compress-program` runs one
        return not any(
            (a.startswith("--") and a != "--") or (a.startswith("-") and ("o" in a or "T" in a))
            for a in texts
        )
    if head == "uniq":
        # `uniq in out` writes `out`. Its files start at the first word that is no option (`-` is standard input,
        # `--` ends the options), and every word from there on is one: BSD `uniq` reads no option after a file.
        start = next(
            (i for i, a in enumerate(texts) if a == "-" or a == "--" or not a.startswith("-")),
            len(texts),
        )
        files = texts[start + 1 :] if texts[start : start + 1] == ["--"] else texts[start:]
        return len(files) <= 1
    if _PYTHON_VERSION.match(head):
        return texts in (["--version"], ["-V"])
    if head == "curl":
        return _listed_curl(texts)
    return False


def _listed_curl(args: list[str]) -> bool:
    i = 0
    while i < len(args):
        a = args[i]
        if a in _CURL_VALUES:
            if i + 1 >= len(args) or (
                a in ("-w", "--write-out")
                and ("%output" in args[i + 1] or args[i + 1].startswith("@"))
            ):
                return False
            i += 2
            continue
        if a.startswith("--"):
            if a not in _CURL_FLAGS:
                return False
        elif a.startswith("-") and not (len(a) > 1 and set(a[1:]) <= _CURL_SHORT_FLAGS):
            return False
        i += 1
    return True


def _shell_commands(text: str) -> list[list[str | None]] | None:
    """The commands of a shell command line, each as its words; None when the line expands or substitutes text
    (`$`, backticks), takes a here-document, groups commands, or writes a file outside scratch space."""
    if any(c in text for c in "$`") or "<<" in text or "<(" in text or ">(" in text:
        return None
    if any(not (" " <= c <= "~" or c in "\t\n") for c in text):
        return None  # `\r`, other spaces, unicode: the shell splits words on space and tab only
    if re.search(r"[0-9](?:\s+|\s*&)\s*[<>]", text):
        return (
            None  # `-m 7 >/dev/null`: the shell passes 7 on as a word, not as the stream redirected
        )
    if re.search(r"[\'\"\\]", text) and re.search(r"[<>|;&]", text):
        return None  # `'<'` or `\<` is a word to the shell: the reading here would take it as an operator
    out: list[list[str | None]] = []
    for line in text.split("\n"):
        lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""  # a shell starts a comment only at a word's start: `a#;b` runs `b`
        try:
            tokens = list(lexer)
        except ValueError:
            return None
        cmd: list[str | None] = []
        i = 0
        while i < len(tokens):
            t = tokens[i]
            nxt = tokens[i + 1] if i + 1 < len(tokens) else None
            if (
                re.fullmatch(r"[0-9]+", t)  # only ASCII digits name a stream to the shell
                and nxt is not None
                and (nxt in _SHELL_WRITES or nxt in _SHELL_READS)
            ):
                # Only `0<`, `1>` and `2>` (and `>>`, `>&`) name a stream for every shell: `00>&2` is stream 0,
                # `7&>` passes 7 on as a word, a number past an int's range is a word to bash.
                if nxt in _SHELL_READS:
                    if t != "0":
                        return None
                elif t not in ("1", "2") or nxt.startswith("&"):
                    return None
                i += 1  # the stream a redirection names (`2>&1`)
                continue
            if t in _SHELL_BREAKS:
                out.append(cmd)
                cmd = []
            elif t in _SHELL_WRITES:
                stream = t == ">&" and nxt in ("1", "2")
                if (
                    nxt is None
                    or set(nxt) <= set(";&|()<>")
                    or not (
                        stream
                        or nxt == "/dev/null"
                        # a module file in scratch space loads if that folder is where the tool's own module lives
                        or (
                            _scratch(nxt)
                            and not re.search(r"\.(?:py[cdiw]?|so|pth)\Z", nxt, re.IGNORECASE)
                        )
                    )
                ):
                    return None
                i += 1
            elif t in _SHELL_READS:
                if nxt is None or set(nxt) <= set(";&|()<>") or nxt.startswith(("/dev/", "/proc/")):
                    return None  # `/dev/fd/5` is the interpreter's descriptor 5, with its mode, on BSD and macOS
                i += 1
            elif t and set(t) <= set(";&|()<>"):
                return None
            else:
                cmd.append(t)
            i += 1
        out.append(cmd)
    return [c for c in out if c]


def _command_words(expr: ast.expr) -> list[str | None] | None:
    """The argument list `expr` is when written out at the call as a list or tuple (a computed item is None). A
    name is not followed: a later program, or another binding, may change what it holds."""
    if not isinstance(expr, (ast.List, ast.Tuple)) or any(
        isinstance(e, ast.Starred) for e in expr.elts
    ):
        return None
    return [
        e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None
        for e in expr.elts
    ]


#: Keywords a process call may take: none changes what runs or where it writes. Not `env`: what it holds is read
#: when the call runs, from names a later program may bind (`os`, `dict`).
_PROCESS_KEYWORDS = frozenset(
    {
        "args",
        "command",
        "cmd",
        "capture_output",
        "text",
        "universal_newlines",
        "check",
        "timeout",
        "cwd",
        "workdir",
        "stdout",
        "stderr",
        "stdin",
        "input",
        "encoding",
        "errors",
        "shell",
        "close_fds",
        "start_new_session",
        "background",
        "mode",
    }
)


#: The stream keywords a process call may take, and the values they may hold: an int (or any other value) is a file
#: descriptor of the interpreter's own, which the command then writes to or reads from (`stdout=5`).
_STREAM_KEYWORDS = frozenset({"stdin", "stdout", "stderr"})
_STREAM_VALUES = frozenset({"PIPE", "DEVNULL", "STDOUT"})


def _stream_value(expr: ast.expr, streams: frozenset[str]) -> bool:
    """`None`, or `subprocess.PIPE`, `DEVNULL` or `STDOUT` through a name bound only to the module, or imported
    from it (`streams`)."""
    if isinstance(expr, ast.Constant) and expr.value is None:
        return True
    if isinstance(expr, ast.Attribute):
        return (
            expr.attr in _STREAM_VALUES
            and isinstance(expr.value, ast.Name)
            and expr.value.id in streams
        )
    return isinstance(expr, ast.Name) and expr.id in streams and expr.id in _STREAM_VALUES


def _listed_process_call(call: ast.Call, name: str, streams: frozenset[str]) -> bool:
    """A call that runs another process (`_PROCESS_CALLS`) whose command is written out at the call and listed
    (`_listed_command`): a shell command line as one string, or an argument list whose computed words go only to a
    command that takes any word."""
    if any(isinstance(a, ast.Starred) for a in call.args) or any(
        k.arg is None for k in call.keywords
    ):
        return False
    kws = {k.arg: k.value for k in call.keywords}
    if any(k not in _PROCESS_KEYWORDS for k in kws):
        return False  # `env`, `preexec_fn`, `executable`: other code runs, or another program
    if any(not _stream_value(v, streams) for k, v in kws.items() if k in _STREAM_KEYWORDS):
        return False
    if name in _SHELL_CALLS:
        # beyond the command, only `os.popen`'s mode and buffer size, written out
        extra = call.args[1:]
        if extra and not (
            name == "popen"
            and len(extra) <= 2
            and all(isinstance(a, ast.Constant) and isinstance(a.value, (str, int)) for a in extra)
        ):
            return False
        cmd = call.args[0] if call.args else kws.get("command", kws.get("cmd"))
        shell = True
    else:
        if len(call.args) > 1:
            return (
                False  # `Popen(args, bufsize, executable)`: another program under the listed name
            )
        cmd = call.args[0] if call.args else kws.get("args")
        flag = kws.get("shell")
        if flag is None:
            shell = False
        elif isinstance(flag, ast.Constant) and isinstance(flag.value, bool):
            shell = flag.value
        else:
            return False
    if cmd is None:
        return False
    if isinstance(cmd, ast.Constant) and isinstance(cmd.value, str):
        text: str | None = cmd.value
        if not shell:
            return _listed_command([text])
    else:
        words = _command_words(cmd)
        if words is None:
            return False
        if not shell:
            return _listed_command(words)
        # with a shell, the first item is the command line and the rest its arguments
        if len(words) != 1:
            return False
        text = words[0]
    if text is None:
        return False
    commands = _shell_commands(text)
    return commands is not None and all(_listed_command(c, shell=True) for c in commands)


def _process_calls(
    reader: _Reader, tree: ast.Module, parents: dict[ast.AST, ast.AST]
) -> tuple[dict[ast.Call, str], frozenset[str]] | None:
    """The program's calls that run another process, each with the function it calls, and the names a stream
    keyword may take its value through (`_stream_value`: the `subprocess` module's, and `PIPE`, `DEVNULL`, `STDOUT`
    imported from it). None when a process function is taken other than to call it (`run = subprocess.run`,
    `map(os.system, …)`) or its name is bound again: which call it reaches is not seen."""
    modules: dict[str, str] = {}
    functions: dict[str, str] = {}
    streams: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                top = a.name.split(".")[0]
                if top in _PROCESS_CALLS and (a.asname is None or a.name == top):
                    modules[a.asname or top] = top
        elif isinstance(node, ast.ImportFrom) and node.module in _PROCESS_CALLS and not node.level:
            for a in node.names:
                if a.name in _PROCESS_CALLS[node.module]:
                    functions[a.asname or a.name] = a.name
                elif node.module == "subprocess" and a.name in _STREAM_VALUES and a.asname is None:
                    streams.add(a.name)
    streams |= {b for b, m in modules.items() if m == "subprocess"}
    for bound in [*modules, *functions, *streams]:
        if bound in reader.declared or len(reader.bindings.get(bound) or []) != 1:
            return None
    calls: dict[ast.Call, str] = {}
    for node in ast.walk(tree):
        name: str | None = None
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id in modules
            and node.attr in _PROCESS_CALLS[modules[node.value.id]]
        ):
            name = node.attr
        elif isinstance(node, ast.Name) and node.id in functions:
            name = functions[node.id]
            if not isinstance(node.ctx, ast.Load):
                continue
        if name is None:
            continue
        call = parents.get(node)
        if not (isinstance(call, ast.Call) and call.func is node):
            return None
        calls[call] = name
    return calls, frozenset(streams)


def _unlisted_processes(calls: dict[ast.Call, str], streams: frozenset[str]) -> bool:
    """The program runs another process that may write a file a later program imports (a module file next to it
    shadows a library module for any later import, direct or made by another module in turn). Only commands
    written out at the call and listed by `_listed_command` are known: anything else runs code or writes files this
    reading cannot name (a script, an installer, an archive, `cp`, a redirection outside scratch space)."""
    return not all(_listed_process_call(call, name, streams) for call, name in calls.items())


#: Module names a later import may load, directly or through a module that imports it in turn: the library's (with
#: ones newer Pythons add), and the packages the followed HTTP clients and the code tool load.
_LIBRARY_NAMES = frozenset(sys.stdlib_module_names) | frozenset(
    {
        "annotationlib",
        "compression",
        "requests",
        "httpx",
        "urllib3",
        "certifi",
        "idna",
        "charset_normalizer",
        "chardet",
        "simplejson",
        "httpcore",
        "h11",
        "h2",
        "hpack",
        "hyperframe",
        "anyio",
        "sniffio",
        "socksio",
        "socks",
        "brotli",
        "brotlicffi",
        "zstandard",
        "backports",
        "click",
        "trio",
        "pygments",
        "rich",
        "cryptography",
        "OpenSSL",
        "typing_extensions",
        "exceptiongroup",
        "hermes_tools",
    }
)
#: How far back from a module file's extension its word is read: a longer word is not followed.
_WORD_BACK = 512
_TEXT_MODULE_FILE = re.compile(r"\.(py[cdiw]?|so|pth)(?=\Z|[\s;|&()<>'\"])", re.IGNORECASE)
_SHELL_QUOTING = re.compile(r"['\"\\]")
_INSTALL_FOLDERS = re.compile(r"(?:site|dist)-packages|/python[0-9]", re.IGNORECASE)


#: Shell commands that write the files they name, and those that only read or run them (a program they run may
#: write files it does not name, which no reading of the command shows).
_WRITING_COMMANDS = frozenset(
    {"cp", "mv", "ln", "install", "tee", "rsync", "touch", "dd", "scp", "ditto"}
)
_NAMING_COMMANDS = frozenset(
    {
        "git",
        "pytest",
        "python",
        "python3",
        "ruff",
        "black",
        "isort",
        "mypy",
        "pyright",
        "flake8",
        "pylint",
        "cat",
        "head",
        "tail",
        "less",
        "ls",
        "wc",
        "grep",
        "rg",
        "diff",
        "stat",
        "file",
        "echo",
        "printf",
        "nl",
        "sort",
        "uniq",
        "cut",
        "jq",
        "find",
        "code",
        "vim",
        "vi",
        "nano",
        "open",
        "bat",
        "tree",
    }
)


def tool_module_effects(text: str, *, shell: bool) -> KernelEffects:
    """What another tool's call leaves for the code tool's interpreter through a module file it writes: `text` is a
    shell command line (`shell`) or what a file tool writes to. Only what is written counts: in a command line, the
    words of commands that write the files they name (`cp`, `mv`, `tee`, `sed -i`, an unknown command) and the
    targets of redirections; a command that reads or runs files (`git diff x.py`, `pytest`, `python3 x.py`) names
    them without writing them. Each module file written, read with shell quoting removed, makes the interpreter
    unknown when it is a library module's name (or a file in a library package or an install folder), a package
    `__init__` or folder under a library module's name, a startup file (`.pth`, `sitecustomize`), or a name the
    shell builds (`*.py`, `json.$e`, `json.$(…)`). A file under another name loads only for a direct import of
    it, which no later program read as code makes. A program a command runs may write files it does not name: no
    reading of the command shows those."""
    plain = _SHELL_QUOTING.sub("", text.replace("\\\n", ""))
    if not shell:
        return _UNKNOWN_EFFECTS if _writes_library_module(plain, folder_ok=False) else _NO_EFFECTS
    commands = _shell_commands(text)
    if commands is None:
        # a line this reading does not split into commands: every word of it may be written
        return _UNKNOWN_EFFECTS if _writes_library_module(plain, folder_ok=False) else _NO_EFFECTS
    if all(_listed_command(c, shell=True) for c in commands):
        return _NO_EFFECTS
    for i, words in enumerate(commands):
        texts = [w for w in words if isinstance(w, str)]
        if not texts:
            continue
        head = texts[0].rsplit("/", 1)[-1]
        args = texts[1:]
        if head == "cd" and args and _library_word(args[0]) and i + 1 < len(commands):
            return _UNKNOWN_EFFECTS  # `cd json && cp /tmp/a decoder.py`
        if head == "sed" and not any(
            a.startswith("-i") or a.startswith("--in-place") for a in args
        ):
            continue
        if head in _NAMING_COMMANDS:
            continue
        line = " ".join(_SHELL_QUOTING.sub("", w) for w in args)
        if _writes_library_module(line, folder_ok=head not in _WRITING_COMMANDS):
            return _UNKNOWN_EFFECTS
        if head in _WRITING_COMMANDS and args and _library_word(args[-1]):
            return _UNKNOWN_EFFECTS  # `cp -r /tmp/pkg ./json`: a folder placed under a library module's name
    return _NO_EFFECTS


def _library_word(word: str) -> bool:
    """`word`, a path, ends in a folder or an extensionless file named like a library module (`./json`, `json/`)."""
    last = _SHELL_QUOTING.sub("", word).rstrip("/").rsplit("/", 1)[-1]
    return (
        "." not in last and last in _LIBRARY_NAMES
    )  # a file with an extension is read by its name


def _writes_library_module(text: str, *, folder_ok: bool) -> bool:
    """`text` names a module file a later import of a library module may load: one named like a library module, in
    a library package or an install folder, a package `__init__` under a library module's name, a startup file, or
    a name or extension the shell builds. `folder_ok` lets a folder named like a library module go by (it is only
    read, not created)."""
    if re.search(r"sitecustomize|usercustomize", text, re.IGNORECASE):
        return True
    if re.search(r"[A-Za-z0-9_]\.(?:py?)?[$`{(]", text):
        return True  # `json.$e`, `json.$(echo py)`, `json.p{y,y}`
    for m in _TEXT_MODULE_FILE.finditer(text):
        if m.group(1).lower() == "pth":
            return True
        start = m.start()
        while start > 0 and not text[start - 1].isspace() and m.start() - start <= _WORD_BACK:
            start -= 1
        if m.start() - start > _WORD_BACK:
            return True
        word = text[start : m.start()]
        name = word.rsplit("/", 1)[-1]
        if not name or not (name[0].isalnum() or name[0] == "_"):
            return True  # `*.py`, `$N.py`: a name the shell builds
        if _INSTALL_FOLDERS.search(word):
            return True
        folders = [f for f in word.split("/")[:-1] if f and f not in (".", "..", "~")]
        module = name.split(".")[0]
        if module == "__init__":
            if not folders or folders[-1].split(".")[0] in _LIBRARY_NAMES:
                return True
            continue
        if not folder_ok and any(f.split(".")[0] in _LIBRARY_NAMES for f in folders):
            return True  # `json/decoder.py`
        if "-" in module:
            continue
        if not module.isidentifier() or module.startswith("_") or module in _LIBRARY_NAMES:
            return True
    return False


#: What a program may do with the environment without changing it: read one value, copy it, look through it, or
#: hand it to a process (`env=os.environ`).
_ENVIRON_READS = frozenset({"get", "items", "keys", "values", "copy"})
_ENVIRON_COPIES = frozenset(
    {"dict", "list", "sorted", "len", "print", "str", "repr", "set", "tuple"}
)


def _environ_changed(
    node: ast.AST,
    parents: dict[ast.AST, ast.AST],
    names: set[str],
    bound: set[str],
) -> bool:
    """`node` is the environment (`os.environ`, or `environ` imported from `os` under any name, in `names`) used
    in a way that may change it: a key set or deleted, a changing method (`update`, `setdefault`, `pop`), or the
    mapping bound to another name or handed to a function that may change it (a builtin that copies it counts only
    when the program binds no name of that builtin's, in `bound`)."""
    if not (
        (isinstance(node, ast.Attribute) and node.attr == "environ")
        or (isinstance(node, ast.Name) and node.id in names)
    ):
        return False
    parent = parents.get(node)
    if isinstance(parent, ast.Subscript) and parent.value is node:
        return not isinstance(parent.ctx, ast.Load)
    if isinstance(parent, ast.Attribute) and parent.value is node:
        return parent.attr not in _ENVIRON_READS
    if isinstance(parent, ast.Dict) and any(
        k is None and v is node for k, v in zip(parent.keys, parent.values, strict=True)
    ):
        return False  # `{**os.environ, "K": "v"}`: a copy
    if isinstance(parent, (ast.Compare, ast.For, ast.comprehension, ast.FormattedValue)):
        return False
    if isinstance(parent, ast.ImportFrom):
        return False
    return not (
        isinstance(parent, ast.Call)
        and node in parent.args
        and isinstance(parent.func, ast.Name)
        and parent.func.id in _ENVIRON_COPIES
        and parent.func.id not in bound  # `def sorted(e): e[…] = …`
    )


#: Names a program may use as the module of that name: a later program that reads one without importing it is
#: read as if it did (`kernel_effects`).
_MODULE_TOPS = (
    frozenset(m.split(".")[0] for m in _LOCAL_MODULES)
    | frozenset(_RESTRICTED)
    | frozenset({"requests", "httpx", "subprocess"})
)
#: A named tuple's own methods, public though they start with `_`.
_TUPLE_METHODS = frozenset({"_asdict", "_replace", "_fields", "_make", "_field_defaults"})


#: Names that evaluate the annotations of the functions given to them (`singledispatch(…).register(f)`).
_EVALUATES_ANNOTATIONS = frozenset(
    {"singledispatch", "singledispatchmethod", "get_type_hints", "get_annotations"}
)


#: Attributes that hand back a module which runs other code or processes (`Path(…).parser.os`): taken from anything
#: but a module the program imports, the module is not followed.
_MODULE_ATTRS = frozenset(
    {
        "os",
        "sys",
        "subprocess",
        "builtins",
        "bltns",
        "posix",
        "nt",
        "importlib",
        "shutil",
        "pty",
        "ctypes",
        "socket",
        "multiprocessing",
        "runpy",
        "platform",
        "threading",
        "signal",
        "atexit",
        "gc",
        "inspect",
        "types",
        "parser",
        "pdb",
    }
)


#: Methods that change a container in place, and the `codecs` calls that hand back an object every later text
#: read or write shares.
_CHANGING_METHODS = frozenset(
    {
        "update",
        "setdefault",
        "pop",
        "popitem",
        "clear",
        "append",
        "extend",
        "insert",
        "remove",
        "add",
        "discard",
    }
)
_SHARED_CODECS = frozenset(
    {
        "lookup",
        "getincrementaldecoder",
        "getincrementalencoder",
        "getreader",
        "getwriter",
        "getdecoder",
        "getencoder",
    }
)


#: How many attributes into what a library call hands back a change may reach: past it, the object may be the
#: library's own shared state rather than the one the call made (`s.headers.update(…)` is one in).
_OWN_STATE_HOPS = 1


#: Calls that hand back state shared by every later program, already past any object of the program's own.
_SHARED_GETTERS = frozenset({"getcontext"})
#: Builtins that hand back what they are given, or a container of it (`next(iter(t.values()))`).
_PASSING_BUILTINS = frozenset(
    {"next", "iter", "list", "tuple", "set", "dict", "sorted", "reversed", "min", "max"}
)
#: Names whose methods change their first argument (`dict.update(t, …)`, `operator.setitem(t, k, v)`).
_UNBOUND_CHANGERS = frozenset({"dict", "list", "set", "operator", "collections"})
_CHANGING_CALLS = frozenset(
    {"setitem", "delitem", "__setitem__", "__delitem__", "__iadd__", "__ior__"}
)
#: In-place operators: `m |= {…}` and `m += […]` change a dict or a list where it is.
_IN_PLACE_OPS = (ast.BitOr, ast.Add, ast.Sub, ast.BitAnd, ast.BitXor)


def _library_hops(expr: ast.expr, modules: set[str], held: dict[str, int]) -> int | None:
    """How many attributes `expr` reaches past the object a call on a library value made: a value from an imported
    module (`modules`) or a name known to hold one (`held`). None when it is no such value. Subscripts are data and
    add none; a method called on what is already inside such an object hands back more of the same."""
    while isinstance(expr, ast.Subscript):
        expr = expr.value
    if isinstance(expr, ast.Name):
        if expr.id in held:
            return held[expr.id]
        return 0 if expr.id in modules else None
    if isinstance(expr, ast.Attribute):
        inner = _library_hops(expr.value, modules, held)
        return None if inner is None else inner + 1
    if isinstance(expr, ast.Call):
        func = expr.func
        if isinstance(func, ast.Name) and func.id in _PASSING_BUILTINS:
            found = [h for a in expr.args if (h := _library_hops(a, modules, held)) is not None]
            return max(found) if found else None
        if _library_hops(func, modules, held) is None:
            return None
        if isinstance(func, ast.Attribute) and func.attr in _SHARED_GETTERS:
            return _OWN_STATE_HOPS + 1
        if isinstance(func, ast.Attribute) and not _module_path(func.value, modules):
            receiver = _library_hops(func.value, modules, held)
            if receiver is not None and receiver >= 1:
                return receiver  # `t.get("https")` on a table already inside the object
        return 0  # a function or class of the library itself (`requests.sessions.Session()`) makes a new value
    parts: list[ast.expr] = []
    if isinstance(expr, ast.BoolOp):
        parts = list(expr.values)
    elif isinstance(expr, ast.IfExp):
        parts = [expr.body, expr.orelse]
    elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        parts = list(expr.elts)
    elif isinstance(expr, ast.Dict):
        parts = [v for v in expr.values if v is not None]
    found = [h for p in parts if (h := _library_hops(p, modules, held)) is not None]
    return max(found) if found else None


def _module_path(expr: ast.expr, modules: set[str]) -> bool:
    """`expr` is an imported module or a chain of attributes from one, with no call or subscript between."""
    while isinstance(expr, ast.Attribute):
        expr = expr.value
    return isinstance(expr, ast.Name) and expr.id in modules


def _changes_library_internals(tree: ast.Module, modules: set[str]) -> bool:
    """A store, a delete, an in-place operator or a changing method reaches more than `_OWN_STATE_HOPS` attributes
    into a value a library call handed back, directly or through the names that hold it. The names' values are
    followed through assignments, walrus, tuples, `with … as` and `for` loops, to a fixed point: a name's count only
    grows, and is capped just past the limit, so each name is worked out a few times at most."""
    pairs: list[tuple[ast.expr, ast.expr]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            pairs += [(t, node.value) for t in node.targets]
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            pairs.append((node.target, node.value))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            pairs.append((node.target, node.iter))
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            pairs.append((node.optional_vars, node.context_expr))
    by_name: dict[str, list[ast.expr]] = {}
    readers: dict[str, set[str]] = {}
    for target, value in pairs:
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            bound = list(zip(target.elts, value.elts, strict=False))
        else:
            bound = [(target, value)]
        for t, v in bound:
            used = {n.id for n in ast.walk(v) if isinstance(n, ast.Name)}
            for name in _target_names(t):
                by_name.setdefault(name, []).append(v)
                for u in used:
                    readers.setdefault(u, set()).add(name)
    cap = _OWN_STATE_HOPS + 1
    held: dict[str, int] = {}
    work = list(by_name)
    while work:
        name = work.pop()
        found = [h for v in by_name[name] if (h := _library_hops(v, modules, held)) is not None]
        if not found:
            continue
        hops = min(max(found), cap)
        if held.get(name, -1) < hops:
            held[name] = hops
            work.extend(readers.get(name, ()))
    for node in ast.walk(tree):
        containers: list[ast.expr] = []
        if isinstance(node, (ast.Subscript, ast.Attribute)) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            containers.append(node.value)
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, (ast.Subscript, ast.Attribute)):
                containers.append(node.target.value)
            elif isinstance(node.op, _IN_PLACE_OPS):
                containers.append(node.target)  # `m |= {…}` changes the dict `m` holds
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            method = node.func.attr
            if method in _CHANGING_METHODS or method in _CHANGING_CALLS:
                containers.append(node.func.value)
                receiver = node.func.value
                if (
                    isinstance(receiver, ast.Name)
                    and receiver.id in _UNBOUND_CHANGERS
                    and node.args
                ):
                    containers.append(
                        node.args[0]
                    )  # `dict.update(t, …)`, `operator.setitem(t, k, v)`
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in _CHANGING_CALLS
            and node.args
        ):
            containers.append(node.args[0])  # `from operator import setitem`
        for container in containers:
            hops = _library_hops(container, modules, held)
            if hops is not None and hops > _OWN_STATE_HOPS:
                return True
    return False


def _deep_root(node: ast.expr) -> ast.expr:
    """The name an expression starts from, through attributes, subscripts and calls (`a.b[0].c()`)."""
    while True:
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            return node


#: Calls through a module that register something every later program goes through (`codecs.register`,
#: `copyreg.pickle`, `sys.settrace`).
_REGISTERING = re.compile(r"\A(?:register|install|settrace|setprofile|addaudithook|pickle\Z)")


@lru_cache(maxsize=256)
def kernel_effects(source: str) -> KernelEffects:
    """What `source` leaves in a code tool's interpreter for later programs.

    A later program is read as local only when every global it reads, other than a builtin, is one it binds
    first (`_Flow`), so what matters is what it may read without binding: builtins and modules. Every builtin
    this program rebinds in the interpreter's globals (at module level, or through `global` in a function), in
    any form and to anything (`print = terminal`, `print = open`, `for print in …`, an import under that name),
    is tracked. Changing a module, or anything taken from one, by setting an attribute or registering a hook,
    makes the set unknown, as do `exec`, `setattr`, `sys.modules`, frames, a module handed around where a
    patch may follow it, and a program the scanner cannot parse (it may still run on a newer Python).

    Running another process (a subprocess, `os.system`, the terminal tool) or making a request changes nothing
    in the interpreter. What a process can leave is a module file a later program imports, directly or through
    another module: one it may write makes the set unknown (`_unlisted_processes`). So does a change to the
    environment (`os.environ["HTTPS_PROXY"] = …`), which every later request reads."""
    try:
        tree = _parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return _UNKNOWN_EFFECTS
    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    global_names = {
        n for node in ast.walk(tree) if isinstance(node, ast.Global) for n in node.names
    }

    def module_scope(node: ast.AST, walrus: bool = False) -> bool:
        """`node` binds in the module's namespace: no function, lambda or class around it (a walrus target
        in a comprehension binds outside the comprehension)."""
        p = parents.get(node)
        while p is not None and not isinstance(p, ast.Module):
            if isinstance(p, _SCOPES):
                return False
            if isinstance(p, _COMPREHENSIONS) and not walrus:
                return False
            p = parents.get(p)
        return True

    def global_binding(name: str, node: ast.AST, walrus: bool = False) -> bool:
        return module_scope(node, walrus) or name in global_names

    def chain_root(node: ast.expr) -> ast.expr:
        while isinstance(node, ast.Attribute):
            node = node.value
        return node

    names: set[str] = set()
    module_names: set[str] = set()
    #: Globals bound other than by a plain `import name`: one named like a module may then hold anything.
    nonplain: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in _KERNEL_OPAQUE_NAMES:
            if node.id == "globals" and (key := _plain_globals_key(node, parents)) is not None:
                names.add(key)
                nonplain.add(key)
                continue
            harmless = _harmless_opaque(node, parents)
            if harmless is None:
                return _UNKNOWN_EFFECTS
            if harmless.startswith("import:"):
                holder = parents.get(parents[node])
                if isinstance(holder, ast.NamedExpr):
                    module_names.add(holder.target.id)
                elif isinstance(holder, ast.Assign):
                    for t in holder.targets:
                        module_names |= _target_names(t)
            continue
        if isinstance(node, ast.Attribute) and (
            node.attr in _KERNEL_OPAQUE_ATTRS
            or (
                node.attr.startswith("__")
                and node.attr.endswith("__")
                and node.attr not in _SAFE_DUNDERS
            )
        ):
            return _UNKNOWN_EFFECTS
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "type"
        ):
            # `type(obj).attr = …` patches a class shared with later programs; `type(p, *[])` is `type(p)`
            return _UNKNOWN_EFFECTS
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if isinstance(node, ast.ImportFrom) and node.level:
                continue
            for a in node.names:
                full = a.name if isinstance(node, ast.Import) else node.module or ""
                if full.split(".")[0] in _KERNEL_OPAQUE_MODULES or (
                    isinstance(node, ast.ImportFrom) and full == "sys" and a.name == "modules"
                ):
                    return _UNKNOWN_EFFECTS
                if a.name == "*":
                    return _UNKNOWN_EFFECTS  # binds names this reading does not list
                bound = a.asname or a.name.split(".")[0]
                module_names.add(bound)
                if global_binding(bound, node):
                    names.add(bound)
                    if a.asname or isinstance(node, ast.ImportFrom):
                        nonplain.add(bound)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            walrus = isinstance(parents.get(node), ast.NamedExpr)
            if global_binding(node.id, node, walrus):
                names.add(node.id)
                nonplain.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if global_binding(node.name, node):
                names.add(node.name)
                nonplain.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            if global_binding(node.name, node):
                names.add(node.name)
                nonplain.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            if global_binding(node.rest, node):
                names.add(node.rest)
                nonplain.add(node.rest)
        elif isinstance(node, ast.Assign):
            root = chain_root(node.value)
            if isinstance(root, ast.Name) and root.id in module_names:
                for t in node.targets:
                    module_names |= _target_names(t)  # `E = json.JSONEncoder`
    bound = _bound_names(tree)
    for node in ast.walk(tree):
        name = (
            node.id
            if isinstance(node, ast.Name)
            else node.attr
            if isinstance(node, ast.Attribute)
            else None
        )
        if name in _EVALUATES_ANNOTATIONS:
            return (
                _UNKNOWN_EFFECTS  # it evaluates a function's annotations, whatever names they hold
            )
    # A string annotation is code a later call may evaluate (`singledispatch(…).register` reads them).
    for node in ast.walk(tree):
        annotations: list[ast.expr | None] = []
        if isinstance(node, ast.arg):
            annotations.append(node.annotation)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            annotations.append(node.returns)
        elif isinstance(node, ast.AnnAssign):
            annotations.append(node.annotation)
        for a in annotations:
            if a is not None and any(
                isinstance(c, ast.Constant) and isinstance(c.value, str) for c in ast.walk(a)
            ):
                return _UNKNOWN_EFFECTS
    # `type` taken as a value hands back the class of anything (`t = type; t(obj)(…)`).
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "type" and isinstance(node.ctx, ast.Load):
            call = parents.get(node)
            if isinstance(call, ast.Call) and call.func is node:
                continue  # `type(x)` itself is refused above
            if (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id in ("isinstance", "issubclass")
                and call.func.id not in bound  # `isinstance = lambda a, b: b(a)`
                and call.args[1:2] == [node]
            ):
                continue
            return _UNKNOWN_EFFECTS
    # What an object hands back: `Popen(…).__init__([…])` runs another command, `Path(…)._flavour.os` and
    # `Path(…).parser.os` reach a module. A module the program imports is followed by the reading itself.
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute):
            continue
        if node.attr in ("__init__", "mro") or (
            node.attr.startswith("_") and not _dunder(node.attr) and node.attr not in _TUPLE_METHODS
        ):
            return _UNKNOWN_EFFECTS
        root = chain_root(node.value)
        if node.attr in _MODULE_ATTRS and not (
            isinstance(root, ast.Name) and root.id in module_names
        ):
            return _UNKNOWN_EFFECTS
    # A key set or a container changed in place behind a module: `requests.utils.DEFAULT_PORTS["https"] = …`,
    # `warnings.filters.insert(…)`; and the shared codec objects `codecs` hands back.
    for node in ast.walk(tree):
        target: ast.expr | None = None
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
            target = node.value
        elif isinstance(node, ast.AugAssign) and not isinstance(node.target, ast.Name):
            target = node.target
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _CHANGING_METHODS
        ):
            target = node.func.value
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _SHARED_CODECS
        ):
            target = node.func
        if target is None:
            continue
        root = _deep_root(target)
        if not isinstance(root, ast.Name) or (root.id in module_names and target is not root):
            return _UNKNOWN_EFFECTS
    # The same reached through what a library call hands back: `a = requests.Session().get_adapter(u)`, then
    # `a.poolmanager.pool_classes_by_scheme["https"] = …` changes urllib3's own table.
    try:
        if _changes_library_internals(tree, module_names):
            return _UNKNOWN_EFFECTS
    except RecursionError:
        return _UNKNOWN_EFFECTS  # an expression nested too deep to follow
    # Patching a module, or something taken from one, and registering a hook through one.
    handed_around = False
    loose_store = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            root = chain_root(node.value)
            if not isinstance(root, ast.Name) or root.id in module_names:
                return _UNKNOWN_EFFECTS
            loose_store = True
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            root = chain_root(node.func.value)
            if (
                isinstance(root, ast.Name)
                and root.id in module_names
                and _REGISTERING.match(node.func.attr)
            ):
                return _UNKNOWN_EFFECTS
        elif (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in module_names
        ):
            top: ast.AST = node
            while isinstance(parents.get(top), ast.Attribute) and parents[top].value is top:  # type: ignore[attr-defined]
                top = parents[top]
            holder = parents.get(top)
            if isinstance(holder, ast.Call) and holder.func is top:
                continue
            if isinstance(holder, ast.Assign) and holder.value is top:
                continue  # an alias, followed above
            if isinstance(holder, ast.ExceptHandler):
                continue
            handed_around = True  # `[json.JSONEncoder]`, `f(json)`: a patch may follow it anywhere
    if handed_around and loose_store:
        return _UNKNOWN_EFFECTS
    reader = _clean_effects(tree)
    if reader is None:
        return _UNKNOWN_EFFECTS
    kernelish = _BUILTINS | _SAFE_DUNDER_NAMES
    out = {"n:" + n for n in names if n in kernelish}
    # A module (or anything imported) left in a global: a later program that reads it without importing it reaches
    # through it where this reading cannot follow (`os.system`, `json.decoder.re.enum.bltns.exec`).
    out |= {"p:" + n for n in names & nonplain if n in module_names or n in _MODULE_TOPS}
    found = _process_calls(reader, tree, parents)
    if found is None:
        return _UNKNOWN_EFFECTS  # a process function taken other than to call it
    calls, streams = found
    if _unlisted_processes(calls, streams):
        return _UNKNOWN_EFFECTS  # another process may write a module file a later program imports
    environ = {"environ"} | {
        a.asname or a.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "os"
        for a in node.names
        if a.name == "environ"
    }
    if any(_environ_changed(node, parents, environ, bound) for node in ast.walk(tree)):
        return _UNKNOWN_EFFECTS  # a proxy or certificate setting every later request reads
    reads = _free_reads(tree)
    if reads is None:
        return _UNKNOWN_EFFECTS
    # What a function reads from the globals is read when it is called, maybe by a later program after another
    # one bound the name to a process function (`def f(x): return run(x)`, then `from os import system as run`).
    lazy: set[ast.AST] = set()  # read when a generator is advanced, maybe by a later program
    for gen in ast.walk(tree):
        if isinstance(gen, ast.GeneratorExp):
            parts: list[ast.AST] = [gen.elt, *gen.generators[0].ifs]
            for later in gen.generators[1:]:
                parts += [later.iter, *later.ifs]
            lazy.update(n for part in parts for n in ast.walk(part))
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and (reader.scope_of.get(node) is not None or node in lazy)
        ):
            continue
        key, _ = reader._scope_binds(node)
        if key[0] is not None and key[0] != "*":
            continue  # a name of the function's own, or of a function around it
        g = node.id
        if g in _STREAM_VALUES:
            return _UNKNOWN_EFFECTS  # `stdout=PIPE` read when called: a later `PIPE = 5` makes it a descriptor
        if g not in bound:
            if g in _BUILTINS:
                continue  # a builtin a later rebinding of is tracked (`n:`)
            if g not in _MODULE_TOPS:
                return _UNKNOWN_EFFECTS  # a global another program binds: what it holds when called is not read
        elif g in _MODULE_TOPS and g in nonplain:
            return _UNKNOWN_EFFECTS  # `subprocess = None`, a later `import subprocess`, then the function runs
        out.add("d:" + g)
    # Binding a process function, or a process module under another name: an earlier function that reads the name
    # would now run it (`d:` marks).
    bindings = _process_bindings(tree)
    if bindings & _BUILTINS:
        return _UNKNOWN_EFFECTS  # `from os import system as print`: every function that prints would run it
    reads = reads | {"d:" + n for n in bindings}
    # Something imported, or a module's name, bound over a name an earlier function reads (`from os import environ
    # as json`, where `def f(d): return json.update(d)`): the function now reaches it.
    reads = reads | {"d:" + n[2:] for n in out if n.startswith("p:")}
    # A module an earlier step imported, used here without importing it again (`os.path.join(…)` after
    # `import os`): read as if this program imported it, so what it reaches through the module is read too. The
    # read stays listed: an earlier step that bound the name to anything else makes this one unknown.
    modules = sorted(r[2:] for r in reads if r.startswith("p:") and r[2:] in _MODULE_TOPS)
    if modules:
        again = kernel_effects("import " + ", ".join(modules) + "\n" + source)
        if again.unknown:
            return _UNKNOWN_EFFECTS
        out |= again.names
    return KernelEffects(frozenset(out), False, reads)


def _process_bindings(tree: ast.Module) -> set[str]:
    """The names the program binds to a process function or module other than by a plain `import os`:
    `from os import system as run`, `import subprocess as sp`, `from subprocess import run`."""
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in _PROCESS_CALLS and a.asname:
                    out.add(a.asname)
        elif isinstance(node, ast.ImportFrom) and node.module in _PROCESS_CALLS:
            out.update(
                a.asname or a.name for a in node.names if a.name in _PROCESS_CALLS[node.module]
            )
    return out


def _bound_names(tree: ast.Module) -> set[str]:
    """Every name the program binds, in any scope."""
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            out.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            out.update((a.asname or a.name).split(".")[0] for a in node.names)
        elif isinstance(node, ast.arg):
            out.add(node.arg)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            out.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            out.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            out.add(node.rest)
    return out


def _free_reads(tree: ast.Module) -> frozenset[str] | None:
    """What the program reads from the interpreter without binding it first (`_Flow`): `n:<builtin>` and
    `p:<global>`. One an earlier program rebound (`print = os.system`) or left a module in (`import os`) runs what
    this reading did not see (`prepare.kernel_effects_of`). None when the reading does not finish."""
    flow = _Flow(tree, collect=True)
    try:
        flow.run(tree)
    except (_Unfollowed, RecursionError):
        return None
    reads = {"n:" + n for n in flow.builtin_reads}
    reads |= {("n:" if n in _BUILTINS else "p:") + n for n in flow.unbound}
    return frozenset(reads)


def _plain_globals_key(node: ast.Name, parents: dict[ast.AST, ast.AST]) -> str | None:
    """The key of `globals()["name"]` when `node` is that `globals` and the key is a plain name."""
    call = parents.get(node)
    if not (isinstance(call, ast.Call) and call.func is node and not call.args):
        return None
    sub = parents.get(call)
    if not (
        isinstance(sub, ast.Subscript) and sub.value is call and isinstance(sub.ctx, ast.Store)
    ):
        return None  # `globals()["run"]` read back is whatever an earlier program left
    key = sub.slice
    if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
        return None
    if not key.value.isidentifier() or key.value.startswith("_"):
        return None
    return key.value
