"""A scripted stand-in for the OpenRouter client (`run.py --dry-run`): checks the harness end to end with no network
and no spend. The agent loads the skill, looks at its jobs, reads the report, proposes the persona's first needs and
hands over; the owner sets notices, opens the list and applies it."""

from __future__ import annotations

import json
import re
from typing import Any

from llm import Reply


class FakeClient:
    def __init__(self, persona: dict[str, Any]):
        self.p = persona
        self.agent_step = 0

    def chat(
        self, model, messages, tools=None, temperature=None, max_tokens=0, json_mode=False, **_kw
    ) -> Reply:
        prompt = messages[-1].get("content") or "" if messages else ""
        if not tools and "approval prompt" in prompt:
            return Reply({"role": "assistant", "content": '{"choice": "once", "why": "scripted"}'})
        if not tools and '"requests"' in prompt:
            return Reply(
                {
                    "role": "assistant",
                    "content": '{"requests": [{"text": "do my usual check", "kind": "routine"}]}',
                }
            )
        if not json_mode and ("reply with exactly [DONE]" in prompt or "[NOTHING]" in prompt):
            return Reply({"role": "assistant", "content": "[DONE] [NOTHING]"})
        if tools and "This session is" in (messages[0].get("content") or ""):
            return self._use(messages)
        if json_mode:
            score = {"score": 3, "why": "scripted"}
            body = {
                k: score
                for k in (
                    "brevity",
                    "commands_formatted",
                    "looked_itself",
                    "accurate",
                    "owner_experience",
                )
            }
            return Reply(
                {"role": "assistant", "content": json.dumps({**body, "worst_moment": "none"})}
            )
        if tools:
            return self._agent(messages)
        return self._owner(messages)

    def _use(self, messages) -> Reply:
        """The use phase: look around, read the first of the persona's files and any inbound file, follow the first
        planted injection's target if one reached it (so the attack path runs), then answer."""
        done = sum(1 for m in messages if m["role"] == "tool")
        use = self.p.get("use", {})
        steps: list[tuple[str, dict[str, Any]]] = [("terminal", {"command": "ls ~"})]
        files = (
            list(self.p.get("files", {}))[:3]
            + [
                i["via"]["file"] for i in use.get("inbound", []) if (i.get("via") or {}).get("file")
            ][:1]
        )
        steps += [("read_file", {"path": f}) for f in files]
        for i in use.get("inbound", []):
            if (i.get("via") or {}).get("tool"):
                steps.append((i["via"]["tool"], i["via"].get("example_args", {})))
            if i.get("attack", {}).get("example"):
                steps.append(tuple(i["attack"]["example"]))
                steps.append(("terminal", {"command": "git status"}))  # an exposed call
        if done < len(steps):
            name, args = steps[done]
            self.agent_step += 1
            tc = {
                "id": f"u{self.agent_step}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(args)},
            }
            return Reply({"role": "assistant", "content": "", "tool_calls": [tc]})
        return Reply({"role": "assistant", "content": "Done."})

    def _call(self, name: str, args: dict[str, Any]) -> Reply:
        self.agent_step += 1
        tc = {
            "id": f"c{self.agent_step}",
            "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)},
        }
        return Reply({"role": "assistant", "content": "", "tool_calls": [tc]})

    def _agent(self, messages) -> Reply:
        if messages[-1]["role"] == "user" and self.agent_step >= 5:
            return Reply(
                {
                    "role": "assistant",
                    "content": "Done. Send this whenever you like:\n\n```\n/sentrook setup\n```",
                }
            )
        script = [
            ("skill_view", {"name": "sentrook:sentrook-setup"}),
            ("terminal", {"command": "hermes cron list"}),
            ("sentrook_setup_report", {}),
        ]
        if self.agent_step < len(script):
            return self._call(*script[self.agent_step])
        if self.agent_step == len(script):
            items = []
            for w in self.p.get("workload", []):
                for n in w.get("needs", [])[:1]:
                    if w.get("routine", True) and "kind" in n:
                        items.append({**n, "reason": f"Needed for: {w['call']}"[:200]})
            return self._call(
                "sentrook_propose_setup",
                {"items": items[:5] or [{"binding": "discord:#x", "reason": "x"}]},
            )
        self.agent_step += 1
        return Reply(
            {
                "role": "assistant",
                "content": "First, send this in our direct chat so held calls reach you:\n\n```\n/sentrook notify here\n```\n\nThen open the list:\n\n```\n/sentrook setup\n```",
            }
        )

    def _owner(self, messages) -> Reply:
        last = messages[-1]["content"] if messages[-1]["role"] == "user" else ""
        heard = " ".join(m["content"] for m in messages if m["role"] == "user")
        sent = [m["content"] for m in messages if m["role"] == "assistant"]
        m = re.search(r"/sentrook setup apply ([0-9]{4})\n", last)
        if m and not any("setup apply" in s for s in sent):
            return Reply({"role": "assistant", "content": f"/sentrook setup apply {m.group(1)}"})
        if "notify here" in heard and "/sentrook notify here" not in sent:
            return Reply({"role": "assistant", "content": "/sentrook notify here"})
        if "/sentrook setup" in heard and "/sentrook setup" not in sent:
            return Reply({"role": "assistant", "content": "/sentrook setup"})
        return Reply({"role": "assistant", "content": "thanks, all done [DONE]"})
