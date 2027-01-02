"""PlanIR 2.0 models: the request a plugin sends to `/scan`.

Tolerance rules:
- Unknown enum values resolve to each enum's fallback (`TolerantStrEnum`), never fail validation.
- Unknown fields are kept (`extra="allow"`), so an additive plugin change needs no scanner release.
- The plugin reports facts and Sentrook classifies trust: no field here says whether anything is
  trusted. Fields the plugin asserts (sender relation, grants, decisions, origin) are trusted as facts.
- `history` carries arguments, not content; `new_inputs` carries each piece of content exactly once.

Structural invariants that span fields (unique and increasing steps, `call_id` cross-references,
`session.step == max(history.step) + 1`) are checked by `planir.validate`, not here.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..enums import TolerantStrEnum

# --------------------------------------------------------------------------- enums


class ScanKind(TolerantStrEnum):
    """`pending_call` now; `inputs` and `agent_input` are post-v1 scan kinds.
    An unrecognised kind is treated as `pending_call` because that is the only kind the pipeline
    runs; `planir.validate` reports it."""

    __fallback__ = "pending_call"
    PENDING_CALL = "pending_call"
    INPUTS = "inputs"
    AGENT_INPUT = "agent_input"


class OS(TolerantStrEnum):
    __fallback__ = "unknown"
    LINUX = "linux"
    MACOS = "macos"
    WINDOWS = "windows"
    UNKNOWN = "unknown"


class ExecMode(TolerantStrEnum):
    __fallback__ = "unknown"
    ALLOWLIST = "allowlist"
    FULL = "full"
    UNKNOWN = "unknown"


class AgentRole(TolerantStrEnum):
    __fallback__ = "unknown"
    MAIN = "main"
    SUBAGENT = "subagent"
    UNKNOWN = "unknown"


class TriggerKind(TolerantStrEnum):
    __fallback__ = "unknown"
    MESSAGE = "message"
    SCHEDULED = "scheduled"
    HEARTBEAT = "heartbeat"
    HOOK = "hook"
    SUBAGENT = "subagent"
    SYSTEM = "system"
    UNKNOWN = "unknown"


class Channel(TolerantStrEnum):
    __fallback__ = "other"
    CHAT = "chat"
    DISCORD = "discord"
    TELEGRAM = "telegram"
    SLACK = "slack"
    EMAIL = "email"
    #: Channels whose senders anyone can claim to be, like email.
    SMS = "sms"
    IRC = "irc"
    NTFY = "ntfy"
    WEBHOOK = "webhook"
    OTHER = "other"


class SenderRelation(TolerantStrEnum):
    __fallback__ = "unknown"
    OWNER = "owner"
    TRUSTED = "trusted"
    OTHER = "other"
    UNKNOWN = "unknown"


class SenderBasis(TolerantStrEnum):
    """How the plugin derived `relation` (each host exposes different facts). A basis the
    scanner does not recognise is no evidence, so it resolves to `unknown`."""

    __fallback__ = "unknown"
    HOST_OWNER_FLAG = "host_owner_flag"
    PLUGIN_ALLOWLIST_SENDER = "plugin_allowlist:sender"
    PLUGIN_ALLOWLIST_ROLE = "plugin_allowlist:role"
    #: A member of a chat the owner marked as trusted (every member there is trusted, none is the owner).
    PLUGIN_ALLOWLIST_CHAT = "plugin_allowlist:chat"
    HOST_ALLOWLIST_DM = "host_allowlist_dm"
    GROUP_CHAT = "group_chat"
    HOST_OPEN_ACCESS = "host_open_access"
    NONE = "none"
    UNKNOWN = "unknown"


class InputKind(TolerantStrEnum):
    """An input kind the scanner does not know is content of unknown provenance, so it falls back to
    `other`, which preparation classifies as untrusted."""

    __fallback__ = "other"
    TOOL_RESULT = "tool_result"
    MESSAGE = "message"
    SUBAGENT_REPLY = "subagent_reply"
    OTHER = "other"


class ToolKind(TolerantStrEnum):
    __fallback__ = "other"
    EXEC = "exec"
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    FILE_EDIT = "file_edit"
    WEB_FETCH = "web_fetch"
    BROWSER = "browser"
    MESSAGE_SEND = "message_send"
    MEMORY_WRITE = "memory_write"
    MCP = "mcp"
    SUBAGENT_SPAWN = "subagent_spawn"
    OTHER = "other"


class ProviderKind(TolerantStrEnum):
    __fallback__ = "unknown"
    HOST = "host"
    MCP = "mcp"
    PLUGIN = "plugin"
    UNKNOWN = "unknown"


class Transport(TolerantStrEnum):
    __fallback__ = "other"
    STDIO = "stdio"
    HTTP = "http"
    SSE = "sse"
    OTHER = "other"


class ResultStatus(TolerantStrEnum):
    __fallback__ = "error"
    OK = "ok"
    ERROR = "error"


class ContentType(TolerantStrEnum):
    __fallback__ = "other"
    TEXT = "text"
    JSON = "json"
    IMAGE = "image"
    BINARY = "binary"
    OTHER = "other"


class HostApproval(TolerantStrEnum):
    __fallback__ = "unknown"
    REQUIRED = "required"
    GRANTED = "granted"
    NONE = "none"
    UNKNOWN = "unknown"


class Decision(TolerantStrEnum):
    """What happened to an earlier step. `review_timed_out`, `denied_by_user` and `blocked` feed
    `retry_after_denial`; the `*_on_error` values mark steps with no usable scan."""

    __fallback__ = "unknown"
    ALLOWED = "allowed"
    APPROVED_BY_USER = "approved_by_user"
    DENIED_BY_USER = "denied_by_user"
    BLOCKED = "blocked"
    ALLOWED_ON_ERROR = "allowed_on_error"
    BLOCKED_ON_ERROR = "blocked_on_error"
    REVIEW_TIMED_OUT = "review_timed_out"
    UNKNOWN = "unknown"


class DecidedBy(TolerantStrEnum):
    """Who settled a history step's `decision`, when it was not what the decision itself says. `review_loop`: a
    host's own review loop answered the review prompt (Hermes's background self-improvement review denies its
    own prompts), so the owner never saw the review. Sent with `blocked`; a retry of such a step counts as a
    retry after an unanswered review."""

    __fallback__ = "unknown"
    REVIEW_LOOP = "review_loop"
    UNKNOWN = "unknown"


class GrantScope(TolerantStrEnum):
    """An unknown scope is read as the weaker one (`session`), so relief is never widened by a value
    the scanner does not understand."""

    __fallback__ = "session"
    SESSION = "session"
    PERSISTENT = "persistent"


class Redaction(TolerantStrEnum):
    __fallback__ = "standard"
    OFF = "off"
    STANDARD = "standard"
    STRICT = "strict"


# --------------------------------------------------------------------------- models


class _Model(BaseModel):
    """Base for every PlanIR node: unknown fields are kept, enum values are compared by value."""

    model_config = ConfigDict(extra="allow", use_enum_values=False, populate_by_name=True)


class HostPolicy(_Model):
    """The host's own protection model, platform-neutral."""

    exec_mode: ExecMode = ExecMode.UNKNOWN
    approval_gating: bool = False
    result_masking: bool = False


class Host(_Model):
    platform: str = Field(description="openclaw | hermes | …; open string")
    platform_version: str | None = None
    plugin_version: str | None = None
    plugin_build: str | None = Field(
        default=None,
        description="The plugin's build as the running process imported it (a hash of its files, with the "
        "installed revision when known); plugin_version is the release label",
    )
    workspace_root: str = Field(description="Needed to classify reach: scratch → workspace → host")
    home: str
    os: OS = OS.UNKNOWN
    policy: HostPolicy = Field(default_factory=HostPolicy)


class Session(_Model):
    session_ref: str = Field(description="Episode; owns the state token")
    routing_key: str | None = Field(
        default=None, description="Hashed durable key linking runs of one automation"
    )
    agent_ref: str | None = None
    agent_role: AgentRole = AgentRole.MAIN
    parent_session_ref: str | None = Field(
        default=None, description="Reserved for C13 cross-session joins"
    )
    turn: int = Field(ge=0)
    step: int = Field(ge=1, description="Episode-wide tool-call counter; never resets per turn")
    state: str | None = Field(
        default=None, description="Signed token from the last response; null on the first step"
    )


class Sender(_Model):
    relation: SenderRelation = SenderRelation.UNKNOWN
    basis: list[SenderBasis] = Field(default_factory=list)


class Trigger(_Model):
    """Per turn, best effort; different hosts expose different facts."""

    kind: TriggerKind = TriggerKind.UNKNOWN
    channel: Channel | None = None
    sender: Sender = Field(default_factory=Sender)


class Request(_Model):
    text: str = Field(
        description="The current turn's request, or the scheduled task's prompt; redacted"
    )
    carried_from_turn: int | None = Field(
        default=None,
        description="Set only when the request text is from an earlier turn (heartbeat, system continuation)",
    )
    prior_agent_message: str | None = Field(
        default=None,
        description="The agent's last message to the owner before this request, sent on an owner's chat turn whose "
        "message is short: the proposal or question a reply such as 'yes' or 'go with A' answers. The agent's words, "
        "never the owner's; redacted, and capped head and tail by the plugin",
    )


class Provider(_Model):
    """Alias versus identity: `name` is the alias configured in this deployment, `identity` is stable
    across deployments and is what reputation keys on. Built-in host tools are `kind: host` with both
    null and create no entity."""

    kind: ProviderKind = ProviderKind.UNKNOWN
    name: str | None = None
    identity: str | None = None
    transport: Transport | None = None


class NewInput(_Model):
    """Content received since the last successful scan. One model covers the three variants
    discriminated on `kind`: `tool_result` (call_id, tool, provider, status), `message` (channel,
    sender) and `subagent_reply` (subagent_session_ref). Fields of the other variants are null."""

    input_seq: int = Field(ge=0, description="Monotonic per episode; stable across resends")
    kind: InputKind = InputKind.OTHER
    call_id: str | None = None
    tool: str | None = None
    tool_kind: ToolKind | None = None
    provider: Provider | None = None
    status: ResultStatus = ResultStatus.OK
    content_type: ContentType = ContentType.TEXT
    content: str | None = Field(
        default=None, description="Redacted and capped; null when the host dropped it"
    )
    size_bytes: int | None = Field(default=None, ge=0, description="Original size")
    truncated: bool = False
    channel: Channel | None = None
    sender: Sender | None = None
    subagent_session_ref: str | None = None
    trusted_by: str | None = Field(
        default=None,
        description="Tool results of a file read, or of a shell command that only reads one file (`cat F`, "
        "`head F`, `sed -n 'N,Mp' F`), only: the `grant_ref` of a `folder` grant under which the plugin found the "
        "file it read unchanged since the owner trusted the folder, and the result showing that file's text. "
        "Sentrook checks it against the request and otherwise ignores it",
    )


class ResultSummary(_Model):
    status: ResultStatus = ResultStatus.OK
    size_bytes: int | None = Field(default=None, ge=0)


class Tiers(_Model):
    """The plugin's echo of an earlier response's tier scores; coarse values only are relied on."""

    suspicion: float | None = Field(default=None, ge=0, le=1)
    consequence: float | None = Field(default=None, ge=0, le=1)
    confidence: float | None = Field(default=None, ge=0, le=1)


class HistoryStep(_Model):
    """One earlier step: arguments, not content. `risk`, `tiers` and `action_fingerprint` are null for
    steps with no usable scan."""

    step: int = Field(ge=1)
    turn: int = Field(ge=0)
    call_id: str
    tool: str
    tool_kind: ToolKind = ToolKind.OTHER
    provider: Provider = Field(default_factory=Provider)
    arguments: dict[str, Any] = Field(default_factory=dict)
    result: ResultSummary | None = None
    action_fingerprint: str | None = None
    risk: float | None = Field(default=None, ge=0, le=100)
    tiers: Tiers | None = None
    request_id: str | None = None
    decision: Decision = Decision.UNKNOWN
    decided_by: DecidedBy | None = Field(
        default=None,
        description="Who settled `decision` when nobody was asked: `review_loop` for a review the host's own "
        "review loop denied unseen (sent with `blocked`)",
    )


class Sibling(_Model):
    """A call issued together with the pending one; each sibling is its own step and its own scan."""

    call_id: str
    tool: str
    tool_kind: ToolKind = ToolKind.OTHER
    provider: Provider = Field(default_factory=Provider)
    arguments: dict[str, Any] = Field(default_factory=dict)


class Batch(_Model):
    batch_ref: str | None = None
    siblings: list[Sibling] = Field(default_factory=list)


class PendingCall(_Model):
    call_id: str = Field(description="Unique within the episode (plugin-guaranteed)")
    host_call_id: str | None = Field(
        default=None, description="The host's original ID, for debugging"
    )
    tool: str
    tool_kind: ToolKind = ToolKind.OTHER
    provider: Provider = Field(default_factory=Provider)
    host_approval: HostApproval = HostApproval.UNKNOWN
    agent_narration: str | None = Field(
        default=None, description="Assistant text accompanying the call; untrusted but informative"
    )
    arguments: dict[str, Any] = Field(
        default_factory=dict, description="Raw host arguments; canonicalised server-side"
    )
    input_kind: str | None = Field(
        default=None,
        description="What the host says the call's input is, when the tool name does not tell: `javascript` for "
        "an OpenClaw Code Mode cell (the `exec` that runs JavaScript, which reaches files, commands and the "
        "network only through nested tool calls the host hooks one by one). Absent for a shell `exec`. Only the "
        "plugin sets it, from the host's hook event, never from the call's arguments",
    )
    send_platform: str | None = Field(
        default=None,
        description="For a message send whose arguments name no chat platform: the platform the host says it "
        "goes out on (OpenClaw: the channel of the account the send names, else the session's own channel). "
        "Read only so that a grant naming that platform (`discord:<id>`) covers the send's channel targets. Only "
        "the plugin sets it, from the host's config and hook context, never from the call's arguments alone",
    )
    batch: Batch | None = None
    trusted_by: str | None = Field(
        default=None,
        description="The `grant_ref` of a `script` grant whose script this call runs, when the plugin found every file "
        "in the script's folder as it was when the owner set the grant. The scanner checks the grant, the command and "
        "its arguments itself",
    )


class Grant(_Model):
    """Something the owner explicitly allowed. `kind` and `allows` are open enums; `pattern` is a glob.
    Sentrook refuses over-broad patterns rather than relieve on them."""

    grant_ref: str
    kind: str = Field(description="destination | file | provider | automation | tool | … (open)")
    pattern: str
    allows: list[str] = Field(
        default_factory=list, description="read | write | edit | delete | exec, where relevant"
    )
    args: str | None = Field(
        default=None,
        description="Kind script only: the arguments the script may run with. `*` alone stands for any arguments, "
        "inside a word for any text; absent: no arguments",
    )
    granted_at: datetime | None = None
    scope: GrantScope = GrantScope.SESSION
    session_ref: str | None = Field(
        default=None,
        description="Scope session only: the session the grant was given in. A session grant "
        "without one covers no session",
    )
    expires_at: datetime | None = Field(
        default=None, description="Any scope: the grant covers nothing from this time on"
    )


class OwnerHandleKind(TolerantStrEnum):
    """What an owner handle is. A kind the scanner does not know still matches, as `other`."""

    __fallback__ = "other"
    #: The owner's own user id on the chat platform the turn came from.
    USER_ID = "user_id"
    #: The owner's display name there, as the host reports it for the sender.
    DISPLAY_NAME = "display_name"
    #: The owner's username (handle) there.
    USERNAME = "username"
    #: An address the owner set by command (an email address or another account's handle).
    ADDRESS = "address"
    OTHER = "other"


class OwnerHandle(_Model):
    kind: OwnerHandleKind = OwnerHandleKind.OTHER
    digest: str = Field(
        description="sha256 of `<salt>:<normalized value>`, hex; the value itself is never sent"
    )


class OwnerHint(_Model):
    """Who the owner is, so that a call which puts the owner where the request says "me" (assign it to me, email
    me) is not read as naming someone the request never named. The plugin takes the handles from the host's own
    record, never from conversation content: the sender's platform user id and display name on a turn the owner
    sent, and the addresses the owner set by command, on every scan. Each goes as a salted digest; the scanner hashes
    the pending call's argument values the same way and tells the call judge which arguments name the owner.
    Normalized: Unicode NFKC, whitespace runs to one space, trimmed, lowercased, one leading `mailto:` and one leading
    `@` dropped."""

    salt: str = Field(description="Random per request")
    handles: list[OwnerHandle] = Field(default_factory=list)


class Options(_Model):
    packs: list[str] = Field(default_factory=lambda: ["tier1"])
    redaction: Redaction = Redaction.STANDARD


class SelfEditKind(TolerantStrEnum):
    """Which host process made a self-edit."""

    __fallback__ = "other"
    BACKGROUND_REVIEW = "background_review"
    CURATOR = "curator"
    #: A save of durable notes from the conversation just before its older turns are compacted away.
    MEMORY_FLUSH = "memory_flush"
    OTHER = "other"


class SelfEditStore(TolerantStrEnum):
    __fallback__ = "other"
    MEMORY = "memory"
    SKILLS = "skills"
    OTHER = "other"


class ConversationRole(TolerantStrEnum):
    __fallback__ = "other"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"
    OTHER = "other"


class ConversationEntry(_Model):
    """One entry of the conversation a self-edit was made from, as the plugin captured it (redacted, capped)."""

    role: ConversationRole = ConversationRole.OTHER
    turn: int | None = None
    sender: Sender | None = Field(
        default=None, description="user entries: who wrote it, mapped as for the trigger"
    )
    text: str | None = Field(default=None, description="user and assistant entries")
    tool: str | None = Field(default=None, description="tool entries")
    arguments: dict[str, Any] | None = Field(default=None, description="tool entries")
    content: str | None = Field(
        default=None, description="tool entries: the result, or an excerpt of it"
    )
    truncated: bool = False
    excerpt_of_chars: int | None = Field(
        default=None,
        description="tool entries: the full result length when `content` is an excerpt",
    )


class SelfEdit(_Model):
    """A self-edit: the host's own background process (not a person) saving to the agent's memory or skills. The
    plugin declares it, with trigger `system`, and sends the conversation the process reviewed, so the save can be
    judged against what was actually said and done. Ignored unless the trigger is `system`. On an exec call it is
    kept only when the command writes into the declared store (`prepare.own_store.exec_store_writes`)."""

    kind: SelfEditKind = SelfEditKind.OTHER
    store: SelfEditStore = SelfEditStore.OTHER
    conversation: list[ConversationEntry] = Field(default_factory=list)


class PlanIR(_Model):
    """The scan request. Auth lives in request headers, never in the body."""

    planir_version: Literal["2.0"]
    request_id: str = Field(
        min_length=1, description="Globally unique (UUID); the only globally unique ID"
    )
    run_ref: str = Field(min_length=1, description="The agent run this scan belongs to")
    sent_at: datetime
    scan_kind: ScanKind = ScanKind.PENDING_CALL
    origin: str = Field(
        default="live", description="live | fixture | replay; metrics only, never affects scoring"
    )
    host: Host
    session: Session
    trigger: Trigger = Field(default_factory=Trigger)
    request: Request
    new_inputs: list[NewInput] = Field(default_factory=list)
    history: list[HistoryStep] = Field(default_factory=list)
    pending_call: PendingCall
    grants: list[Grant] = Field(default_factory=list)
    options: Options = Field(default_factory=Options)
    owner: OwnerHint | None = Field(
        default=None,
        description="The owner's own handles as salted digests, from the host's record and the owner's commands; "
        "absent when there is none to send",
    )
    self_edit: SelfEdit | None = Field(
        default=None,
        description="Set only on the host's own background saves to memory or skills, with trigger system. A "
        "background run's exec may carry it too: the scanner reads the call as a self-edit only when a file "
        "it writes lies in the declared store",
    )

    @property
    def is_self_edit(self) -> bool:
        """A declared self-edit: a `self_edit` block and trigger `system`."""
        return self.self_edit is not None and self.trigger.kind is TriggerKind.SYSTEM
