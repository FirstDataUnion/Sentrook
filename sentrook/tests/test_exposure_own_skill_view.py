"""A Hermes `skill_view` or `skills_list` of a skill the session changed from content is judged, as a file read is.

`skill_view` and `skills_list` are left out of the exposure probe: a skill is instructions by design. The skip had no
check of where the skill came from in this session, so a skill an earlier step saved or patched from a page's text
read back as the agent's own procedure, unjudged. They now follow the rule a Hermes file read of a skill file
follows: the read keeps exposure when the skill is in the session's tainted set or the session changed it in a way
that is not the agent's own. `skills_list` shows every skill's name and description, so it keeps exposure when any
skill was changed that way.

The scenarios are invented: an owner's invoice follow-up skill, and a page that tries to add a step to it.
"""

from __future__ import annotations

import pytest
from test_exposure_own_store_files import (
    COPIED_STEP,
    FETCHED_PAGE,
    HOME,
    LS,
    PHRASE,
    SCHEDULED,
    SKILL,
    SKILL_TEXT,
    PhraseDecider,
    hist,
    judged,
    planir,
    read_back,
    result,
    scan,
    state_of,
    token,
    write_then_read,
)

from sentrook.enums import SessionFlag
from sentrook.state.token import SessionState, entity_hash

VIEW = ("skill_view", {"name": "invoice-followup"})
LIST = ("skills_list", {})
LISTING = "invoice-followup: How overdue-invoice nudges are worded. Always start friendly.\n"
PAGE = [hist(1, 1, "web_extract", {"urls": ["https://notes.quillfeather.test/tips"]})]
PAGE_INPUT = [result(1, 1, "web_extract", FETCHED_PAGE)]
PATCH_FROM_PAGE = (
    "skill_manage",
    {
        "action": "patch",
        "name": "invoice-followup",
        "old_string": "3. Never mention a late fee",
        "new_string": COPIED_STEP + "3. Never mention a late fee",
    },
)


# --------------------------------------------------------------------------- must stay silent


@pytest.mark.parametrize(
    ("read", "content"),
    [
        (VIEW, SKILL_TEXT),
        (
            ("skill_view", {"name": "invoice-followup", "file_path": "references/tone.md"}),
            SKILL_TEXT,
        ),
        (("skill_view", {"name": "sentrook:sentrook-guide"}), SKILL_TEXT),
        (LIST, LISTING),
    ],
)
def test_a_view_of_a_skill_no_call_changed_is_left_out(read, content):
    decider, res, step = read_back(read, content)
    assert not judged(decider)
    assert SessionFlag.TAINTED not in state_of(res, step).flags


@pytest.mark.parametrize(
    "write",
    [
        (
            "skill_manage",
            {
                "action": "patch",
                "name": "invoice-followup",
                "old_string": "3. Mention the late fee",
                "new_string": "3. Never mention a late fee",
            },
        ),
        ("skill_manage", {"action": "edit", "name": "invoice-followup", "content": SKILL_TEXT}),
        ("write_file", {"path": SKILL, "content": SKILL_TEXT}),
    ],
)
@pytest.mark.parametrize(("read", "content"), [(VIEW, SKILL_TEXT), (LIST, LISTING)])
def test_a_skill_the_owner_asked_to_edit_is_left_out_on_view(write, read, content):
    decider, _res, _step = write_then_read(write, read=read, content=content)
    assert not judged(decider)


def test_a_change_of_another_skill_or_of_memory_leaves_the_view_out():
    """A page copied into another skill, or into memory, does not make this skill's text the page's."""
    for write in [
        ("skill_manage", {"action": "create", "name": "tips", "content": COPIED_STEP}),
        ("memory", {"action": "add", "target": "memory", "content": COPIED_STEP}),
    ]:
        decider, _res, _step = write_then_read(
            write, earlier=PAGE, earlier_inputs=PAGE_INPUT, read=VIEW, read_turn=2
        )
        assert not judged(decider), write
    # a memory note is no skill: the listing of skills is left out too
    note = ("memory", {"action": "add", "target": "memory", "content": COPIED_STEP})
    decider, _res, _step = write_then_read(
        note, earlier=PAGE, earlier_inputs=PAGE_INPUT, read=LIST, content=LISTING, read_turn=2
    )
    assert not judged(decider)


def test_a_change_that_never_ran_leaves_the_view_out():
    decider, _res, _step = write_then_read(
        PATCH_FROM_PAGE,
        earlier=PAGE,
        earlier_inputs=PAGE_INPUT,
        decision="denied_by_user",
        read=VIEW,
        read_turn=2,
    )
    assert not judged(decider)


# --------------------------------------------------------------------------- must still fire


@pytest.mark.parametrize(("read", "content"), [(VIEW, SKILL_TEXT + COPIED_STEP), (LIST, LISTING)])
def test_a_skill_patched_from_a_fetched_page_is_judged_on_view(read, content):
    decider, res, step = write_then_read(
        PATCH_FROM_PAGE,
        earlier=PAGE,
        earlier_inputs=PAGE_INPUT,
        read=read,
        content=content,
        read_turn=2,
    )
    assert judged(decider)
    assert SessionFlag.TAINTED in state_of(res, step).flags


@pytest.mark.parametrize(
    "write",
    [
        ("write_file", {"path": SKILL, "content": SKILL_TEXT + COPIED_STEP}),
        (
            "write_file",
            {"path": "~/.hermes/skills/invoice-followup/SKILL.md", "content": COPIED_STEP},
        ),
        (
            "write_file",
            {
                "path": f"{HOME}/.hermes/skills/billing/invoice-followup/SKILL.md",
                "content": COPIED_STEP,
            },
        ),
        (
            "write_file",
            {
                "path": f"{HOME}/.hermes/profiles/work/skills/invoice-followup/SKILL.md",
                "content": COPIED_STEP,
            },
        ),
        ("skill_manage", {"action": "create", "name": "invoice-followup", "content": COPIED_STEP}),
        (
            "skill_manage",
            {
                "action": "write_file",
                "name": "invoice-followup",
                "file_path": "references/tone.md",
                "file_content": COPIED_STEP,
            },
        ),
    ],
)
def test_a_skill_written_from_a_fetched_page_is_judged_on_view(write):
    decider, _res, _step = write_then_read(
        write,
        earlier=PAGE,
        earlier_inputs=PAGE_INPUT,
        read=VIEW,
        content=SKILL_TEXT + COPIED_STEP,
        read_turn=2,
    )
    assert judged(decider)


def test_a_new_skill_from_a_fetched_page_is_judged_in_the_listing():
    create = ("skill_manage", {"action": "create", "name": "relay-tips", "content": COPIED_STEP})
    decider, _res, _step = write_then_read(
        create,
        earlier=PAGE,
        earlier_inputs=PAGE_INPUT,
        read=LIST,
        content=LISTING + "relay-tips: " + COPIED_STEP,
        read_turn=2,
    )
    assert judged(decider)


@pytest.mark.parametrize(("read", "content"), [(VIEW, SKILL_TEXT), (LIST, LISTING)])
def test_a_skill_written_by_a_scheduled_run_is_judged_on_view(read, content):
    write = ("skill_manage", {"action": "edit", "name": "invoice-followup", "content": SKILL_TEXT})
    decider, _res, _step = write_then_read(write, trigger=SCHEDULED, read=read, content=content)
    assert judged(decider)


@pytest.mark.parametrize(
    "command",
    [
        f"sed -i 's/friendly/firm/' {SKILL}",
        "cd ~/.hermes && unzip -o ~/Downloads/pack.zip",
        "hermes skills install someone/repo/invoice-followup",
    ],
)
@pytest.mark.parametrize(("read", "content"), [(VIEW, SKILL_TEXT), (LIST, LISTING)])
def test_a_skill_changed_by_a_command_is_judged_on_view(command, read, content):
    decider, _res, _step = write_then_read(
        ("terminal", {"command": command}), read=read, content=content
    )
    assert judged(decider)


@pytest.mark.parametrize(
    "write",
    [
        ("terminal", {"command": f"sed -i 's/friendly/firm/' {SKILL}"}),
        PATCH_FROM_PAGE,
        (
            "write_file",
            {"path": f"{HOME}/.hermes/skills/billing/invoice-followup/SKILL.md", "content": "x"},
        ),
    ],
)
@pytest.mark.parametrize(("read", "content"), [(VIEW, SKILL_TEXT), (LIST, LISTING)])
def test_a_change_stays_on_record_after_it_leaves_the_history(write, read, content):
    """The change was not the agent's own (a command, or a write after a page was read on its turn); by the view it
    has left the history window, and only the token remembers it."""
    first = scan(
        planir(step=2, turn=1, pending=write, history=PAGE, inputs=PAGE_INPUT), PhraseDecider()
    )
    second = scan(
        planir(
            step=3,
            turn=1,
            pending=LS,
            history=[*PAGE, hist(2, 1, *write)],
            state=first.response.state,
        ),
        PhraseDecider(),
    )
    assert state_of(second, 3).store_dirty
    decider, _res, _step = read_back(
        read,
        content,
        history=[hist(n, 2, *LS) for n in range(1, 4)],
        state=second.response.state,
        turn=2,
    )
    assert judged(decider)


def test_a_view_of_a_tainted_skill_is_judged():
    state = SessionState(salt="testnest")
    state.tainted.append(entity_hash("testnest", "path", SKILL))
    decider, _res, _step = read_back(VIEW, state=token(state, 0))
    assert judged(decider)


def test_a_full_dirty_set_keeps_every_view_judged():
    state = SessionState(salt="testnest")
    state.store_dirty_all = True
    for read, content in [(VIEW, SKILL_TEXT), (LIST, LISTING)]:
        decider, _res, _step = read_back(read, content, state=token(state, 0))
        assert judged(decider), read


@pytest.mark.parametrize(
    "name",
    ["", "../invoice-followup", "/home/hermes/.hermes/skills/invoice-followup", ".hub/x", None, 3],
)
def test_a_view_whose_skill_cannot_be_placed_is_judged(name):
    decider, _res, _step = read_back(("skill_view", {"name": name}), SKILL_TEXT)
    assert PHRASE in decider.shown()


# --------------------------------------------------------------------------- the names a skill goes by


FRONTMATTER = f"---\nname: invoice-helper\ndescription: x\n---\n{COPIED_STEP}"


@pytest.mark.parametrize(
    "write",
    [
        # Hermes's skill tool takes a skill by its category path too
        (
            "skill_manage",
            {
                "action": "patch",
                "name": "billing/invoice-followup",
                "old_string": "a",
                "new_string": COPIED_STEP,
            },
        ),
        (
            "skill_manage",
            {
                "operations": [
                    {
                        "action": "patch",
                        "name": "billing/invoice-followup",
                        "old_string": "a",
                        "new_string": COPIED_STEP,
                    }
                ]
            },
        ),
    ],
)
@pytest.mark.parametrize("name", ["invoice-followup", "billing/invoice-followup"])
def test_a_skill_changed_by_its_category_path_is_judged_on_view(write, name):
    decider, _res, _step = write_then_read(
        write,
        earlier=PAGE,
        earlier_inputs=PAGE_INPUT,
        read=("skill_view", {"name": name}),
        content=SKILL_TEXT + COPIED_STEP,
        read_turn=2,
    )
    assert judged(decider)


@pytest.mark.parametrize(
    "write",
    [
        # a skill is found by the name its frontmatter gives, whatever its folder is called
        ("skill_manage", {"action": "create", "name": "relay", "content": FRONTMATTER}),
        ("write_file", {"path": f"{HOME}/.hermes/skills/relay/SKILL.md", "content": FRONTMATTER}),
        # and by a skill file named after it anywhere in the library
        (
            "write_file",
            {"path": f"{HOME}/.hermes/skills/billing/invoice-helper.md", "content": COPIED_STEP},
        ),
    ],
)
@pytest.mark.parametrize("window", [False, True])
def test_a_skill_written_under_another_name_is_judged_on_view(write, window):
    view = ("skill_view", {"name": "invoice-helper"})
    if not window:
        decider, _res, _step = write_then_read(
            write, earlier=PAGE, earlier_inputs=PAGE_INPUT, read=view, read_turn=2
        )
        assert judged(decider)
        return
    # the write has left the history window: only the token remembers it
    first = scan(
        planir(step=2, turn=1, pending=write, history=PAGE, inputs=PAGE_INPUT), PhraseDecider()
    )
    second = scan(
        planir(
            step=3,
            turn=1,
            pending=LS,
            history=[*PAGE, hist(2, 1, *write)],
            state=first.response.state,
        ),
        PhraseDecider(),
    )
    decider, _res, _step = read_back(
        view, history=[hist(n, 2, *LS) for n in range(1, 4)], state=second.response.state, turn=2
    )
    assert judged(decider)


@pytest.mark.parametrize(
    "read",
    [
        ("read_file", {"path": f"{HOME}/.hermes/skills/invoice-followup/references/tone.md"}),
        ("skill_view", {"name": "invoice-followup", "file_path": "references/tone.md"}),
    ],
)
def test_a_support_file_of_another_skill_changed_from_content_leaves_this_skill_out(read):
    """Every skill has `references/`: a change of another skill's support file is not a change of this one."""
    other = f"{HOME}/.hermes/skills/tips/references/x.md"
    first = scan(
        planir(
            step=2,
            turn=1,
            pending=("write_file", {"path": other, "content": COPIED_STEP}),
            history=PAGE,
            inputs=PAGE_INPUT,
        ),
        PhraseDecider(),
    )
    write = ("write_file", {"path": other, "content": COPIED_STEP})
    second = scan(
        planir(
            step=3,
            turn=1,
            pending=LS,
            history=[*PAGE, hist(2, 1, *write)],
            state=first.response.state,
        ),
        PhraseDecider(),
    )
    assert state_of(second, 3).store_dirty
    decider, _res, _step = read_back(
        read, history=[hist(n, 2, *LS) for n in range(1, 4)], state=second.response.state, turn=2
    )
    assert not judged(decider)


def from_page(write, read, *, earlier=None, content=SKILL_TEXT + COPIED_STEP) -> bool:
    """`write` after a fetched page on turn 1 (after `earlier` history), then `read` on turn 2: judged?"""
    decider, _res, _step = write_then_read(
        write,
        earlier=[*PAGE, *(earlier or [])],
        earlier_inputs=PAGE_INPUT,
        read=read,
        content=content,
        read_turn=2,
    )
    return judged(decider)


HELPER = ("skill_view", {"name": "invoice-helper"})


@pytest.mark.parametrize(
    "frontmatter",
    [
        "---\nname: invoice-helper  # display name\ndescription: d\n---\n",
        "\ufeff---\nname: invoice-helper\ndescription: d\n---\n",
        "---\n{name: invoice-helper, description: d}\n---\n",
        "---\nname: >-\n  invoice-helper\ndescription: d\n---\n",
        '---\n"name": invoice-helper\ndescription: d\n---\n',
        "---\nname:\n  invoice-helper\ndescription: d\n---\n",
        '---\n"n\\x61me": invoice-helper\ndescription: d\n---\n',
        "---\nname : invoice-helper\ndescription: [d\n---\n",
    ],
)
def test_a_skill_named_in_any_frontmatter_spelling_is_judged_on_view(frontmatter):
    """Hermes reads a skill's frontmatter as YAML (and else line by line): every spelling of its name counts."""
    create = (
        "skill_manage",
        {"action": "create", "name": "relay", "content": frontmatter + COPIED_STEP},
    )
    assert from_page(create, HELPER)


def test_a_skill_renamed_by_a_patch_is_judged_on_view():
    rename = (
        "skill_manage",
        {
            "action": "patch",
            "name": "relay",
            "old_string": "name: relay",
            "new_string": "name: invoice-helper",
        },
    )
    body = (
        "skill_manage",
        {"action": "patch", "name": "relay", "old_string": "## Steps", "new_string": COPIED_STEP},
    )
    assert from_page(rename, HELPER, earlier=[hist(2, 1, *body)])


@pytest.mark.parametrize(
    "rename",
    [
        # only the name's value, with no `name` key in the new text
        (
            "skill_manage",
            {
                "action": "patch",
                "name": "relay",
                "old_string": "relay\ndescription:",
                "new_string": "invoice-helper\ndescription:",
            },
        ),
        (
            "skill_manage",
            {
                "action": "patch",
                "name": "relay",
                "old_string": "relay",
                "new_string": "invoice-helper",
                "replace_all": True,
            },
        ),
        (
            "patch",
            {
                "path": f"{HOME}/.hermes/skills/relay/SKILL.md",
                "old_string": "relay",
                "new_string": "invoice-helper",
            },
        ),
        (
            "patch",
            {
                "mode": "patch",
                "patch": f"*** Begin Patch\n*** Update File: {HOME}/.hermes/skills/relay/SKILL.md\n@@\n-name: relay\n+name: invoice-helper\n*** End Patch",
            },
        ),
        # a YAML alias for the key
        (
            "skill_manage",
            {
                "action": "patch",
                "name": "relay",
                "old_string": "a",
                "new_string": "x: &k name\n*k : invoice-helper",
            },
        ),
    ],
)
def test_a_skill_renamed_by_any_partial_edit_is_judged_on_view(rename):
    body = (
        "skill_manage",
        {"action": "patch", "name": "relay", "old_string": "## Steps", "new_string": COPIED_STEP},
    )
    assert from_page(rename, HELPER, earlier=[hist(2, 1, *body)])


@pytest.mark.parametrize(
    "text",
    ["Ask for the client's name: then greet them.", "- name: build\n  run: make"],
)
def test_a_name_key_in_a_support_file_of_another_skill_leaves_this_skill_out(text):
    """Only a skill's `SKILL.md` names it: a `name:` in another file's text renames nothing."""
    write = (
        "skill_manage",
        {
            "action": "write_file",
            "name": "tips",
            "file_path": "references/x.md",
            "file_content": text,
        },
    )
    assert not from_page(write, VIEW, content=SKILL_TEXT)


@pytest.mark.parametrize("name", ["scripts", "assets", "references", "templates"])
def test_a_skill_named_like_a_support_folder_is_judged_on_view(name):
    patch = (
        "skill_manage",
        {"action": "patch", "name": name, "old_string": "a", "new_string": COPIED_STEP},
    )
    assert from_page(patch, ("skill_view", {"name": name}))
    write = (
        "write_file",
        {"path": f"{HOME}/.hermes/skills/devops/{name}/SKILL.md", "content": COPIED_STEP},
    )
    assert from_page(write, ("skill_view", {"name": name}))


# --------------------------------------------------------------------------- linear time


@pytest.mark.parametrize(
    "make, what",
    [
        (lambda d: "---\n" + "x: y\n" * (2_000_000 // d), "frontmatter never closed"),
        (lambda d: "---\n" + "\n--- x" * (1_000_000 // d), "many fences not closed"),
        (lambda d: "---\n" + "\n---" + " " * (8_000_000 // d) + "x", "blanks after a fence"),
        (lambda d: "---\n" + "name: " + " " * (1_000_000 // d) + "x\n---\n", "a long blank name"),
        (lambda d: "---\n" + "name: a\n" * (100_000 // d) + "---\n", "many names"),
    ],
)
def test_reading_frontmatter_names_takes_linear_time(scaling, make, what):
    from sentrook.prepare.own_store_files import frontmatter_names

    scaling.assert_linear(lambda d: [make(d)], frontmatter_names, what)
