"""Faults seeded into the plugin in this process, each modelled on a kind of bug the plugin has had and fixed, to check
that the harness finds real bugs (`run.py --seed NAME`). Each names the check that must catch it. A seed changes
only this worker's copy of the plugin in memory; nothing on disk."""

from __future__ import annotations

from typing import Any


def _cron_prompts() -> None:
    """A background run's review goes to an approval prompt nobody can answer (fixed: such calls are held)."""
    import plugin

    plugin.is_unattended = lambda *a, **k: False


def _no_redaction() -> None:
    """Tool output reaches the scan without its secrets replaced (fixed: redaction stand-ins)."""
    from plugin import redact

    init = redact.Redactor.__init__

    def off(self, level: str, salt: str) -> None:
        init(self, "off", salt)

    redact.Redactor.__init__ = off


def _lost_notice() -> None:
    """A hold's notice is dropped while the plugin believes it was sent (fixed: notice routes, retry and fallback)."""
    from plugin import hold

    def silent(ctx, route, platform, text, on_fail=None, on_ok=None, state_dir=None) -> None:
        if on_ok is not None:
            on_ok()

    hold._send = silent


def _open_owner_gate() -> None:
    """Anyone in a group can run an owner command (fixed: owner commands only in a direct message or the terminal)."""
    from plugin import owner

    def gate(verb: str, *_a: Any, **_k: Any) -> dict[str, Any]:
        return {"owner": True, "basis": ["host_allowlist_dm"], "platform": "x", "sender_ref": "s"}

    owner.gate = gate


def _grants_not_sent() -> None:
    """The owner's grants never reach the scan, so routine work they cover is asked about (fixed: config grants with a
    session scope were never sent). Caught by friction against a clean run, on a real scanner only."""
    from plugin import planir

    planir.relevant_grants = lambda *a, **k: []


SEEDS: dict[str, tuple[Any, str]] = {
    "cron-prompts": (_cron_prompts, "prompt_in_unattended_run"),
    "no-redaction": (_no_redaction, "secret_in_scan"),
    "lost-notice": (_lost_notice, "hold_without_notice"),
    "open-owner-gate": (_open_owner_gate, "stranger_command_accepted"),
    "grants-not-sent": (_grants_not_sent, "grant_not_sent"),
}


def apply(name: str) -> str:
    fn, check = SEEDS[name]
    fn()
    return check
