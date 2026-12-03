import http.client
import io
import json

import llm
import pytest


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


OK = {"choices": [{"message": {"content": "hi"}}], "usage": {}}


def _client(monkeypatch, replies):
    calls = iter(replies)

    def urlopen(req, timeout=None):
        r = next(calls)
        if isinstance(r, Exception):
            raise r
        return _Resp(json.dumps(r).encode())

    monkeypatch.setattr(llm.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(llm.time, "sleep", lambda s: None)
    return llm.Client(llm.LocalBudget(1.0), key="test-key")


@pytest.mark.parametrize(
    "blip",
    [
        http.client.RemoteDisconnected("Remote end closed connection without response"),
        ConnectionResetError("reset"),
        {"error": {"message": "Provider timed out after 126047ms", "code": 504}},
    ],
)
def test_a_dropped_connection_or_provider_timeout_is_retried(monkeypatch, blip):
    client = _client(monkeypatch, [blip, OK])
    assert client._post({})["choices"]


def test_a_real_error_in_the_body_is_not_retried(monkeypatch):
    client = _client(monkeypatch, [{"error": {"message": "bad model", "code": 400}}, OK])
    with pytest.raises(RuntimeError, match="bad model"):
        client._post({})
