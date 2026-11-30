"""A module file written into the system temp folder may be imported later.

Hermes's local code kernel stages its own module in a folder under the system temp folder and puts that folder
first on the interpreter's import path, so a `csv.py` written there loads instead of the library's. Under the temp
folder only a data file, whose name ends in a written non-module extension, leaves the interpreter known; the code
tool's own scratch folder under `~/.hermes/cache` is not on the import path and keeps any name."""

from __future__ import annotations

import pytest

from sentrook.prepare.code_reach import kernel_effects

UNKNOWN = {
    "a module file in the kernel's staging folder": "open('/tmp/hermes_kernel_ab/csv.py', 'w').write('x')",
    "a package in the temp folder": (
        "from pathlib import Path\nPath('/tmp/k/json/__init__.py').write_text('')"
    ),
    "a computed name in the temp folder": "import sys\nn = sys.argv[1]\nopen('/tmp/k/' + n, 'w').write('x')",
    "a compiled module in /var/tmp": "open('/var/tmp/k/csv.pyc', 'wb').write(b'')",
    "a startup file in the temp folder": "open('/tmp/k/x.pth', 'w').write('')",
    "a download saved as a module": (
        "import urllib.request\nurllib.request.urlretrieve('https://a.example.net/x', '/tmp/k/x.py')"
    ),
    "a cache path that starts over at /tmp": (
        "from pathlib import Path\nPath('/home/me/.hermes/cache/x', '/tmp/k/csv.py').write_text('')"
    ),
    "a cache path joined with a computed part": (
        "import os, sys\nopen(os.path.join('/home/me/.hermes/cache', sys.argv[1]), 'w').write('')"
    ),
    "a program's own Path": (
        "import sys\ndef Path(x):\n    return sys.argv[1]\nopen(Path('/tmp/a.json'), 'w').write('')"
    ),
    "str.join read as a path join": "import sys\nsep = sys.argv[1]\nopen(sep.join('/tmp/a.json'), 'w').write('')",
    "a name with no extension in the temp folder": "open('/tmp/job/output', 'w').write('x')",
}

KNOWN = {
    "a data file in the temp folder": "open('/tmp/job/out.json', 'w').write('{}')",
    "a computed data file in the temp folder": (
        "import sys\nn = sys.argv[1]\nopen('/tmp/job/' + n + '.txt', 'w').write('x')"
    ),
    "a computed name in the tool's scratch folder": (
        "import re, sys\nopen('/home/me/.hermes/cache/scratch/' + re.sub(r'\\W', '_', sys.argv[1]), 'w').write('')"
    ),
}


@pytest.mark.parametrize("code", UNKNOWN.values(), ids=UNKNOWN.keys())
def test_a_module_file_in_the_temp_folder_makes_the_interpreter_unknown(code):
    assert kernel_effects(code).unknown


@pytest.mark.parametrize("code", KNOWN.values(), ids=KNOWN.keys())
def test_data_files_in_scratch_leave_the_interpreter_known(code):
    assert not kernel_effects(code).unknown
