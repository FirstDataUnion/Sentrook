"""A store into a library's internals, made through a variable, changes what later programs reach.

A code tool keeps one interpreter per conversation. A value a library call hands back may hold the library's own
shared state a few attributes in (`Session().get_adapter(u).poolmanager.pool_classes_by_scheme` is urllib3's
module-level table). A store, a delete or an in-place change two or more attributes into such a value, directly or
through the names holding it, makes the interpreter unknown. One attribute in (`s.headers.update(…)`,
`r.encoding = …`) is the object's own state, and subscripts into returned data (`json.loads(t)["a"]["b"]`) are data."""

from __future__ import annotations

import pytest

from sentrook.prepare.code_reach import kernel_effects

UNKNOWN = {
    "a store two attributes into a call's result": (
        "import requests\na = requests.Session().get_adapter('https://a.example.net/')\n"
        "a.poolmanager.pool_classes_by_scheme['https'] = 1"
    ),
    "a store through a name holding the table": (
        "import requests\na = requests.Session().get_adapter('https://a.example.net/')\n"
        "m = a.poolmanager.pool_classes_by_scheme\nm['https'] = m['http']"
    ),
    "a store through two names": (
        "import requests\na = requests.Session().get_adapter('https://a.example.net/')\n"
        "p = a.poolmanager\np.pool_classes_by_scheme['https'] = 1"
    ),
    "an in-place change": (
        "import requests\na = requests.Session().get_adapter('https://a.example.net/')\n"
        "a.poolmanager.pool_classes_by_scheme.update(https=1)"
    ),
    "a delete": (
        "import requests\na = requests.Session().get_adapter('https://a.example.net/')\n"
        "del a.poolmanager.pool_classes_by_scheme['https']"
    ),
    "an attribute set two attributes in": "import httpx\nc = httpx.Client()\nc.timeout.pool.x = 1",
    "a table taken through an accessor": (
        "import requests\na = requests.Session().get_adapter('u')\n"
        "c = a.poolmanager.pool_classes_by_scheme.get('https')\nc.ConnectionCls = 1"
    ),
    "a table taken through builtins": (
        "import requests\na = requests.Session().get_adapter('u')\n"
        "c = next(iter(a.poolmanager.pool_classes_by_scheme.values()))\nc.ConnectionCls = 1"
    ),
    "a session taken by with": (
        "import requests\nwith requests.Session() as s:\n    s.get_adapter('u').poolmanager.x['k'] = 1"
    ),
    "an adapter taken by a loop": (
        "import requests\ns = requests.Session()\nfor a in s.adapters.values():\n    a.poolmanager.x['k'] = 1"
    ),
    "an in-place operator on a name holding the table": (
        "import requests\nm = requests.Session().get_adapter('u').poolmanager.pool_classes_by_scheme\n"
        "m |= {'https': 1}"
    ),
    "dict.update called unbound": (
        "import requests\na = requests.Session().get_adapter('u')\n"
        "dict.update(a.poolmanager.pool_classes_by_scheme, https=1)"
    ),
    "operator.setitem": (
        "import operator, requests\na = requests.Session().get_adapter('u')\n"
        "operator.setitem(a.poolmanager.pool_classes_by_scheme, 'https', 1)"
    ),
    "the table kept in a list": (
        "import requests\na = requests.Session().get_adapter('u')\n"
        "L = [a.poolmanager.pool_classes_by_scheme]\nL[0]['https'] = 1"
    ),
    "the table behind an or": (
        "import requests\na = requests.Session().get_adapter('u')\n"
        "m = a.poolmanager.pool_classes_by_scheme or {}\nm['https'] = 1"
    ),
    "names bound in a cycle": (
        "import requests\nx = None\ny = None\nz = None\nx = y\ny = z\nz = x\n"
        "x = requests.Session().get_adapter('u')\nz.t['k'] = 1\ny.poolmanager.t['k'] = 1"
    ),
    "the shared decimal context": "import decimal\nc = decimal.getcontext()\nc.prec = 3",
    "a name bound in a tuple": (
        "import requests\na = requests.Session().get_adapter('https://a.example.net/')\n"
        "m, n = a.poolmanager.pool_classes_by_scheme, 1\nm['https'] = 1"
    ),
}

KNOWN = {
    "a response's own attribute": (
        "import requests\nr = requests.get('https://a.example.net/x')\nr.encoding = 'utf-8'\nprint(r.text)"
    ),
    "a session's own headers": (
        "import requests\ns = requests.Session()\ns.headers.update({'Accept': 'application/json'})\n"
        "s.headers['X-A'] = 'b'"
    ),
    "nested data": "import json\nd = json.loads('{}')\nd['a']['b']['c'] = 1\nd['a']['b'].update(x=1)",
    "a session made through a submodule": (
        "import requests\ns = requests.sessions.Session()\ns.headers.update({'A': 'b'})"
    ),
    "nested data looped over": "import json\nfor row in json.loads('[]'):\n    row['a']['b'] = 1",
    "the program's own objects": "rows = [[1], [2]]\nrows[0].append(3)\nT = {'a': {'b': []}}\nT['a']['b'].append(1)",
}


@pytest.mark.parametrize("code", UNKNOWN.values(), ids=UNKNOWN.keys())
def test_a_store_into_library_internals_makes_the_interpreter_unknown(code):
    assert kernel_effects(code).unknown


@pytest.mark.parametrize("code", KNOWN.values(), ids=KNOWN.keys())
def test_an_object_s_own_state_and_data_stay_known(code):
    assert not kernel_effects(code).unknown


def test_a_long_chain_of_names_fails_closed_without_error():
    chain = "\n".join(f"a{i} = a{i + 1}" for i in range(3000))
    code = f"import requests\n{chain}\na3000 = requests.Session().get_adapter('u')\na0.poolmanager.x['k'] = 1"
    assert kernel_effects(code).unknown
