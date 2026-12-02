"""A file written into the code tool's request folder is a tool call.

On Hermes's remote backends a program run by the code tool calls tools by writing a request file (`req_` and a
number) into the folder the environment names (`HERMES_RPC_DIR`, by default `hermes_rpc` under the temp folder); the
host runs each request it finds there. A program that writes such a file itself makes a tool call, so it is not read
as local code, and the interpreter it leaves is unknown: a write whose path names that folder, names a request file,
or is built from the environment."""

from __future__ import annotations

import pytest

from sentrook.prepare.code_reach import CodeReach, kernel_effects, python_reach

TOOL_CALLS = {
    "the default request folder": "open('/tmp/hermes_rpc/req_000009', 'w').write('{}')",
    "the folder the environment names": (
        "import os\nopen(os.environ['HERMES_RPC_DIR'] + '/req_9.json', 'w').write('{}')"
    ),
    "a folder read from the environment into a name": (
        "import os\np = os.getenv('HERMES_RPC_DIR')\nopen(p + '/x.json', 'w').write('{}')"
    ),
    "the temp folder's request folder": (
        "import tempfile\nopen(tempfile.gettempdir() + '/hermes_rpc/req_1', 'w').write('{}')"
    ),
    "a request file anywhere": "open('/home/me/w/req_000001', 'w').write('{}')",
    "a data file in the folder through pathlib": (
        "from pathlib import Path\nPath('/tmp/hermes_rpc').joinpath('x.json').write_text('{}')"
    ),
    "a request file with a data extension": "open('/tmp/hermes_rpc/req_9.json', 'w').write('{}')",
    "the folder's name split in two": "d = '/tmp/herm' + 'es_rpc'\nopen(d + '/req_a.json', 'w').write('{}')",
    "the folder's name split, joined": (
        "import os\nopen(os.path.join('/tmp', 'herm' + 'es_rpc', 're' + 'q_9.json'), 'w').write('{}')"
    ),
    "a numbered request under a computed folder": (
        "import sys\nd = sys.argv[1]\nn = 7\nopen(f'{d}/req_{n}.json', 'w').write('{}')"
    ),
    "a copy into the folder": "import shutil\nshutil.copy('/tmp/a.json', '/tmp/hermes_rpc/req_9.json')",
    "an environment value carried by a loop": (
        "import os\nfor d in [os.environ['HERMES_RPC_DIR']]:\n    open(d + '/x.json', 'w').write('{}')"
    ),
    "the environment looked through whole": (
        "import os\nfor k, v in os.environ.items():\n    open(v + '/x.json', 'w').write('{}')"
    ),
}

LOCAL = {
    "a data file named like a request": "open('/tmp/out/req.json', 'w').write('{}')",
    "a folder the environment names, with a default": (
        "import os\nopen(os.environ.get('OUTPUT_DIR', '/tmp/out') + '/r.csv', 'w').write('x')"
    ),
    "the temp folder the environment names": (
        "import os\nopen(os.environ.get('TMPDIR', '/tmp') + '/a.json', 'w').write('{}')"
    ),
    "a report named like a request in the home folder": (
        "open('/home/me/reports/req_2024.md', 'w').write('x')"
    ),
    "a key read beside a loop writing documents": (
        "import os\nkey = os.environ.get('NOTION_TOKEN', '')\nV = '/home/me/docs/'\n"
        "for n in ['a.md', 'b.md']:\n    open(V + n, 'w').write(key[:0])"
    ),
    "a document under the home folder the environment names": (
        "import os\nopen(os.environ['HOME'] + '/docs/v4/intro.md', 'w').write('x')"
    ),
    "a document rewrite": "import os\nopen(os.path.expanduser('~/docs/v4/intro.md'), 'w').write('x')",
}


@pytest.mark.parametrize("code", TOOL_CALLS.values(), ids=TOOL_CALLS.keys())
def test_a_write_into_the_request_folder_is_not_local(code):
    assert python_reach(code) == CodeReach(network=True)
    assert kernel_effects(code).unknown


@pytest.mark.parametrize("code", LOCAL.values(), ids=LOCAL.keys())
def test_other_data_writes_stay_local(code):
    assert python_reach(code) == CodeReach(network=False)
    assert not kernel_effects(code).unknown
