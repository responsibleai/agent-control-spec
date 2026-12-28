# Copyright (c) Microsoft. All rights reserved.

"""Agent Control Specification: a policy decision runtime behind the
Agent Hooks 0.8 interceptor contract.

The runtime evaluates the policy bound in a manifest against each
Agent Hooks 0.8 request and returns a schema-validated
:class:`HookVerdict`. Evaluation failures never raise into the host:
the runtime normalizes them into fail-closed ``deny`` verdicts with
``runtime_error:*`` reasons (the engine's own reason namespace; the
``host_error:*`` namespace stays reserved for hosts).

Async hosts use :class:`AsyncAcsInterceptor`. :class:`Scope` selects
which intervention points this control evaluates; :class:`Saturation`
selects reject or bounded-wait admission.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _distribution_version
from types import MappingProxyType as _MappingProxyType
from typing import Any, Self

from agent_control_spec import _native
from agent_control_spec._evaluation import evaluate_wire as _evaluate_wire
from agent_control_spec.async_interceptor import (
    AsyncAcsInterceptor,
    AsyncAcsLoopMismatchError,
    Saturation,
    Scope,
)
from agent_control_spec.hooks import (
    AGENT_HOOKS_SPEC,
    Decision,
    HookResponse,
    HookVerdict,
    HookWarning,
    InterceptionPoint,
    _thaw_json_value,  # pyright: ignore[reportPrivateUsage]
    _validate_extensions,  # pyright: ignore[reportPrivateUsage]
)
from agent_control_spec.hooks import (
    validate_agent_id as _validate_agent_id,
)
from agent_control_spec.loading import (
    MANAGED_ACTIVATION_API_VERSION,
    AgentScopedAsyncPolicyEvaluator,
    AsyncPolicyEvaluator,
    ManagedActivation,
    ManagedPolicyUsageError,
    PolicyEvaluation,
    RemotePolicyDependencyError,
    RemotePolicyLoader,
    prepare_managed,
)

__all__ = [
    "AGENT_HOOKS_SPEC",
    "DEFAULT_LIMITS",
    "MANAGED_ACTIVATION_API_VERSION",
    "PERF_TELEMETRY_LEVELS",
    "AcsInterceptor",
    "ActivatedPolicy",
    "AgentScopedAsyncPolicyEvaluator",
    "ArtifactDiagnostic",
    "AsyncAcsInterceptor",
    "AsyncAcsLoopMismatchError",
    "AsyncPolicyEvaluator",
    "Decision",
    "HookResponse",
    "HookVerdict",
    "HookWarning",
    "InterceptionPoint",
    "ManagedPolicyUsageError",
    "ManifestInvalidError",
    "PolicyEvaluation",
    "RegoBundle",
    "RemotePolicyDependencyError",
    "RemotePolicyLoader",
    "Saturation",
    "Scope",
    "StreamSession",
    "TelemetryEvent",
    "ValidationDiagnostic",
    "__version__",
    "merge_manifests",
    "parse_manifest",
    "supported_manifest_versions",
    "validate_artifacts",
    "validate_manifest",
    "validate_manifest_detailed",
    "validate_manifest_file",
]

#: Read from the installed distribution rather than written here. A
#: literal is a seventh version surface, and it is the one surface
#: neither ``scripts/check-version-consistency.py`` nor RELEASING.md
#: covers, so it silently kept a stale value across two releases. The
#: fallback covers an import from a source tree that was never installed.
try:
    __version__ = _distribution_version("agent-control-spec")
except PackageNotFoundError:  # pragma: no cover - source tree, not installed
    __version__ = "0.0.0.dev0"

#: One Rego policy's sources, held in memory rather than on disk:
#: ``{"modules": {name: source}, "data": [{"mount": [...], "document":
#: {...}}]}``. Both keys default to empty and nothing else is accepted.
RegoBundle = Mapping[str, Any]

#: The `perf_telemetry` levels the runtime accepts. Kept explicit rather
#: than a Rust-side enum: the constructor argument is a string, so the
#: allowed values are the vocabulary a Python host reads.
PERF_TELEMETRY_LEVELS: tuple[str, ...] = ("off", "external", "full")

#: The engine's shipped resource caps, as a read-only mapping. A host
#: passing ``limits=`` to :class:`AcsInterceptor` or :class:`ActivatedPolicy`
#: reads this to see what
#: it is overriding — a shipping change to another default cannot then
#: be silently absorbed. Frozen at import time so a caller cannot mutate
#: a shared default. Fields:
#:
#: - ``max_snapshot_bytes``: cap on the canonicalized context snapshot.
#: - ``max_policy_input_depth``: policy input/output JSON nesting depth.
#: - ``max_annotators_per_point``: annotators the engine will dispatch.
#: - ``max_annotator_output_bytes``: per-annotator serialized output.
#: - ``max_policy_output_bytes``: policy-decision serialized output.
#: - ``max_extends_depth``: manifest ``extends`` chain length.
#: - ``max_merged_manifest_bytes``: manifest source, expanded scalar and composed size.
#: - ``max_manifest_depth``: manifest collection nesting depth.
#: - ``max_manifest_nodes``: expanded YAML nodes, including keys.
#: - ``max_manifest_events``: scanned events and alias replay events, separately.
#: - ``max_manifest_aliases``: YAML alias references and per-anchor expansions.
#: - ``max_manifest_anchors``: YAML anchor definitions.
#: - ``max_manifest_anchor_events``: retained anchor event copies.
#: - ``max_manifest_url_bytes``: per-URL fetch body cap.
#: - ``manifest_url_timeout_ms``: per-URL fetch deadline.
#: - ``max_manifest_url_redirects``: per-URL fetch redirect count.
DEFAULT_LIMITS: Mapping[str, int] = _MappingProxyType(_native.default_limits())

#: A telemetry event a host-supplied sink receives from the engine.
#:
#: The dict is populated by the native layer and mirrors
#: :class:`agent_control_spec.telemetry.TelemetryEvent` on the Rust side.
#: Its shape is documented rather than typed as a ``TypedDict`` to keep
#: the Python surface stable while the engine grows fields, which it has
#: done twice already in 0.4 (evidence artefacts, transformed-event).
#: Keys:
#:
#: - ``event_type``: one of ``"decision"``, ``"annotator_dispatch"``,
#:   ``"policy_evaluation"``, ``"evaluation_timing"``,
#:   ``"intervention_point.transformed"``, ``"annotator_failed"``, or
#:   ``"policy_failed"``.
#: - ``intervention_point``: agent-hooks wire name.
#: - ``decision``: ``"allow"`` / ``"deny"`` / ``"transform"`` or ``None``.
#: - ``reason_code``: ``str`` or ``None``.
#: - ``error_class``: ``str`` or ``None``.
#: - ``policy_id``: ``str`` or ``None``.
#: - ``annotators``: ``list[str]``.
#: - ``enforcement_mode``: ``"enforce"`` / ``"evaluate_only"`` or ``None``.
#: - ``duration_ms``: ``float`` or ``None``.
#: - ``evidence_artefact``: ``str`` or ``None``.
#: - ``evidence_verification_pointer_keys``: ``list[str]``.
#: - ``action_identity``: ``str`` or ``None``.
#: - ``metadata``: ``dict[str, str]``.
TelemetryEvent = Mapping[str, Any]

#: One entry produced by :func:`validate_manifest_detailed`. Shape:
#:
#: - ``code``: ``str`` (the engine's ``runtime_error:*`` reason).
#: - ``message``: ``str`` (the engine's own message text).
#: - ``severity``: always ``"error"``.
#: - ``field``: ``str | None`` (best-effort field name extracted from
#:   the message; ``None`` when the message names no known field).
#:
#: Matches :data:`ArtifactDiagnostic` on ``code``, ``message``, and
#: ``severity``, so a diagnostic-consuming tool can key off ``code``
#: across surfaces. Wrapped as a mapping rather than a dataclass to
#: keep it JSON-safe for tools that shuttle diagnostics through IPC.
ValidationDiagnostic = Mapping[str, Any]

#: One entry produced by :func:`validate_artifacts`. Shape:
#:
#: - ``code``: ``str`` (the engine's ``runtime_error:*`` reason).
#: - ``message``: ``str`` (the engine's own detail text).
#: - ``severity``: always ``"error"``.
#:
#: Matches the C ABI's ``acs_artifact_diagnostics`` wire shape, so a
#: diagnostic-consuming tool can key off ``code`` across languages.
ArtifactDiagnostic = Mapping[str, Any]


def _normalize_perf_telemetry(value: str | None) -> str:
    """Reject unknown perf-telemetry levels on the Python side.

    The Rust binding does its own check, but doing this here means the
    error is raised without paying for a manifest load first, which
    matches how the rest of the wrapper preserves cheap-to-fail
    ordering. The engine's own vocabulary is preserved verbatim.
    """
    if value is None:
        return "off"
    if value not in PERF_TELEMETRY_LEVELS:
        raise ValueError(
            f"unknown perf_telemetry level {value!r}; "
            f"expected one of {PERF_TELEMETRY_LEVELS}"
        )
    return value


class AcsInterceptor:
    """Synchronous Agent Hooks 0.8 interceptor over the ACS runtime.

    The manifest is loaded once at construction. Call :meth:`intercept`
    with an Agent Hooks 0.8 request mapping to receive a :class:`HookVerdict`.

    This is synchronous: GIL release does not yield the calling event
    loop. Async hosts should use :class:`AsyncAcsInterceptor` instead.

    Zero-config path (the default): bundled annotators; Rego in process,
    Cedar through the built-in evaluator, ``test`` policies through
    their embedded verdict; no-op telemetry; the engine's default
    resource caps.

    Host hooks are supplied by keyword:

    - ``annotator_dispatcher``: object with a ``dispatch(annotator_name,
      annotator, policy_input)`` method or a plain callable
      with the same signature. Return value is the annotation payload
      that reaches the policy under ``input.annotations[<name>]``.
      With manifest contract ``0.5.0-alpha.1``, ``policy_input.annotations``
      holds the full outputs of direct ``needs`` dependencies only, or
      is empty when there are none. The full snapshot remains available;
      ``from`` selects a value without redacting the dispatcher input.
      The engine removes ``needs`` from the invocation fields. With legacy
      ``0.4.0-alpha.1``, annotations is always empty, dispatch is lexical,
      and ``needs`` remains an arbitrary host-defined JSON extension
      passed to the dispatcher.
    - ``policy_dispatcher``: object with an ``evaluate(invocation)``
      method (and optionally a ``warm(invocation)`` method) or a plain
      callable. Return value is the raw policy output normalized into a
      verdict by the engine.
    - ``telemetry_sink``: object with an ``emit(event)`` method
      (optionally a ``shutdown()`` method) or a plain callable. The
      engine emits one event per decision plus optional stage events.
    - ``perf_telemetry``: ``"off"`` (default), ``"external"``, or
      ``"full"``, gating whether external and per-stage timing events
      are emitted.
    - ``limits``: a mapping of resource caps that overrides the engine's
      defaults field by field. Absent means keep every default; each
      field is individually optional, so a host raising one cap does
      not restate the others. A host feeding large payloads raises
      ``max_snapshot_bytes``; one hardening against a hostile manifest
      lowers ``max_extends_depth`` or ``max_manifest_url_bytes``. The
      overrides apply to manifest loading (the ``extends`` chain), to
      evaluation and to the bundled dispatchers alike. Read
      :data:`DEFAULT_LIMITS` to see the shipped values.

    A dispatcher that raises does not silently no-op: the engine
    normalizes the failure into a fail-closed ``deny`` verdict with a
    ``runtime_error:*`` reason.
    """

    def __init__(
        self,
        manifest_path: str,
        name: str = "acs",
        *,
        annotator_dispatcher: object | None = None,
        policy_dispatcher: object | None = None,
        telemetry_sink: object | Callable[[TelemetryEvent], None] | None = None,
        perf_telemetry: str = "off",
        limits: Mapping[str, int] | None = None,
        agent_id: str | None = None,
    ) -> None:
        perf = _normalize_perf_telemetry(perf_telemetry)
        trusted_agent_id = _validate_agent_id(agent_id)
        self._handle = _native.interceptor_new(
            manifest_path,
            annotator_dispatcher,
            policy_dispatcher,
            telemetry_sink,
            perf,
            limits,
            trusted_agent_id,
        )
        self._name = name

    @property
    def name(self) -> str:
        """Payload-free identifier for the record's ``verdicts[].name``.

        The engine does not stamp this onto a verdict. A host that runs
        more than one interceptor records it alongside the verdict so the
        entry says which one decided.
        """
        return self._name

    def intercept(self, context: Mapping[str, Any]) -> HookVerdict:
        wire = _native.intercept(self._handle, json.dumps(context, allow_nan=False))
        return HookVerdict.from_response_json(wire)


class ActivatedPolicy:
    """One policy version, readied once and evaluated many times.

    :class:`AcsInterceptor` answers "evaluate this agent context against
    a manifest" and readies the policy lazily on the first call. This
    class is the other split: :meth:`activate` pays for reading the
    manifest, loading every Rego module and data document, and compiling
    the entrypoint each intervention point queries, so that every later
    :meth:`evaluate` costs no I/O and no compile.

    Compiling is bounded by the eval timeout: a policy too slow to
    compile in that window activates anyway, not necessarily fully readied, and
    pays compilation on its first evaluation instead.

    Activate once per policy version and keep the instance. A policy edit
    on disk needs a new activation, which is the point: the host controls
    when a version changes. The handle is immutable and evaluation
    releases the GIL, so one instance serves concurrent threads.

    A manifest names its bundle relative to itself, so an absolute
    manifest path is enough and the working directory does not matter.
    :meth:`from_memory` is the other source: manifest text and Rego
    sources held by the host, with no file to read.

    Host dispatchers are supplied by the same keyword arguments as
    :class:`AcsInterceptor`: activation carries the dispatcher,
    evaluation calls it, and readying warms it.

    ``activate(path)`` also accepts optional ``remote_policy`` YAML. That mode
    captures configuration only: use ``async with AsyncAcsInterceptor(policy)``
    to fetch and poll. It is single-owner/single-use; activate again for a new
    lifetime. Native constructor/from_memory behavior remains local and immutable.
    """

    __slots__ = ("_agent_id", "_handle", "_managed")
    _handle: object | None
    _managed: ManagedActivation | None
    _agent_id: str | None

    def __init__(
        self,
        manifest_path: str,
        *,
        annotator_dispatcher: object | None = None,
        policy_dispatcher: object | None = None,
        telemetry_sink: object | Callable[[TelemetryEvent], None] | None = None,
        perf_telemetry: str = "off",
        limits: Mapping[str, int] | None = None,
        agent_id: str | None = None,
    ) -> None:
        """Activate the manifest at ``manifest_path``.

        Passing no host arguments preserves the zero-config path (bundled
        annotators; Rego in process, Cedar through the built-in
        evaluator, ``test`` policies through their embedded verdict).

        Raises :class:`ValueError` when the manifest cannot be read or is
        rejected, and :class:`RuntimeError` when it binds a policy that
        readying finds broken, such as a missing bundle, and only when
        readying finished: a bundle whose load does not complete inside
        the deadline surfaces at the first decision instead. A policy that
        merely needs real input to produce a verdict activates fine.
        """
        trusted_agent_id = _validate_agent_id(agent_id)
        self._managed = None
        self._agent_id = trusted_agent_id
        self._handle = _native.policy_activate(
            manifest_path,
            annotator_dispatcher,
            policy_dispatcher,
            telemetry_sink,
            _normalize_perf_telemetry(perf_telemetry),
            limits,
            trusted_agent_id,
        )

    @classmethod
    def activate(
        cls,
        manifest_path: str,
        *,
        annotator_dispatcher: object | None = None,
        policy_dispatcher: object | None = None,
        telemetry_sink: object | Callable[[TelemetryEvent], None] | None = None,
        perf_telemetry: str = "off",
        limits: Mapping[str, int] | None = None,
        remote_loader: RemotePolicyLoader | None = None,
        agent_id: str | None = None,
    ) -> ActivatedPolicy:
        """Activate the manifest at ``manifest_path``.

        Native activation runs first, exactly as the constructor does, and its
        errors are raised unchanged (``ValueError`` for manifest problems). Only
        when native loading fails and the file is regular ``remote_policy`` YAML
        does this return a single-use handle: enter AsyncAcsInterceptor
        asynchronously to fetch initial policies and poll. No synchronous network
        work occurs. ``remote_loader`` is trusted host injection, never
        executable YAML.
        """
        trusted_agent_id = _validate_agent_id(agent_id)
        try:
            return cls(
                manifest_path,
                annotator_dispatcher=annotator_dispatcher,
                policy_dispatcher=policy_dispatcher,
                telemetry_sink=telemetry_sink,
                perf_telemetry=perf_telemetry,
                limits=limits,
                agent_id=trusted_agent_id,
            )
        except ValueError as native_error:
            managed = prepare_managed(
                manifest_path, remote_loader, limits, native_error
            )
            if managed is None:
                raise
        if (
            annotator_dispatcher is not None
            or policy_dispatcher is not None
            or telemetry_sink is not None
            or perf_telemetry != "off"
            or limits is not None
        ):
            raise ManagedPolicyUsageError(
                "Remote activation cannot honor native dispatchers, telemetry or limits"
            )
        policy = cls.__new__(cls)
        policy._handle = None
        policy._managed = managed
        policy._agent_id = trusted_agent_id
        return policy

    @classmethod
    def from_memory(
        cls,
        manifest_yaml: str,
        bundles: Mapping[str, RegoBundle],
        *,
        annotator_dispatcher: object | None = None,
        policy_dispatcher: object | None = None,
        telemetry_sink: object | Callable[[TelemetryEvent], None] | None = None,
        perf_telemetry: str = "off",
        limits: Mapping[str, int] | None = None,
        agent_id: str | None = None,
    ) -> ActivatedPolicy:
        """Activate a manifest and its Rego supplied as values.

        ``manifest_yaml`` is the manifest text. ``bundles`` maps a policy
        id declared in it to that policy's sources, replacing whatever
        ``bundle`` path the manifest names. A service that keeps
        manifests and Rego in a database activates from them directly,
        rather than staging a temporary directory per activation.

        Raises :class:`ManifestInvalidError` when the manifest is
        rejected, when a key of ``bundles`` names a policy the manifest
        does not declare as Rego, and when a Rego policy is left naming a
        *relative* bundle path: a manifest parsed from a string has no
        directory of its own, so that path would resolve against the
        process working directory. Absolute paths are left as written, so
        one manifest can mix policy from a database with policy from a
        known location on disk.
        """
        trusted_agent_id = _validate_agent_id(agent_id)
        policy = cls.__new__(cls)
        policy._managed = None
        policy._agent_id = trusted_agent_id
        policy._handle = _native.policy_activate_from_memory(
            manifest_yaml,
            json.dumps(bundles, allow_nan=False),
            annotator_dispatcher,
            policy_dispatcher,
            telemetry_sink,
            _normalize_perf_telemetry(perf_telemetry),
            limits,
            trusted_agent_id,
        )
        return policy

    def evaluate(self, point: str, context: Mapping[str, Any]) -> HookVerdict:
        """Evaluate one Agent Hooks 0.8 intervention point. This is the hot path.

        ``point`` is an Agent Hooks 0.8 intervention point name, such as
        ``"input"`` or ``"pre_tool_call"``.

        Evaluation failures return a fail-closed ``deny`` verdict
        (``runtime_error:*`` reason), including a point this policy
        version does not bind. Raises only on boundary problems: an
        unknown point name or a context that will not serialize.
        """
        return _evaluate_wire(
            self._local_handle(), point, json.dumps(context, allow_nan=False)
        )

    def _local_handle(self) -> object:
        if self._managed is not None:
            raise ManagedPolicyUsageError(
                "Remote policy evaluation/introspection requires "
                "async with AsyncAcsInterceptor(policy); call activate() "
                "again for a new lifetime"
            )
        assert self._handle is not None
        return self._handle

    @property
    def intervention_points(self) -> tuple[str, ...]:
        """The intervention points this policy version binds, in manifest
        order. Use it to scope this control explicitly, not to stop
        emitting points that other controls may govern.
        """
        return tuple(_native.policy_intervention_points(self._local_handle()))

    def governs(self, point: str) -> bool:
        """Whether this policy version governs ``point``."""
        return point in self.intervention_points


#: A manifest failed grammar validation. Raised by
#: :func:`validate_manifest`, carrying the engine's own message, which
#: names the offending field. Subclasses :class:`ValueError`.
ManifestInvalidError: type[ValueError] = _native.ManifestInvalid


def validate_manifest(source: str, *, limits: Mapping[str, int] | None = None) -> None:
    """Validate manifest source against the grammar.

    Raises :class:`ManifestInvalidError` when the manifest is rejected,
    and returns ``None`` when it is accepted. Nothing is evaluated and no
    runtime is built, so this works before a policy is runnable and
    without resolving a policy bundle.

    Anything else the call raises is a boundary problem rather than a
    verdict on the manifest, and propagates unchanged.

    A manifest that uses ``extends`` cannot be judged from its own source,
    because validation checks references across the merged document. That
    raises :class:`ValueError` rather than
    :class:`ManifestInvalidError`; use :func:`validate_manifest_file`.
    """
    _native.validate_manifest(source, limits)


def validate_manifest_file(
    path: str, *, limits: Mapping[str, int] | None = None
) -> None:
    """Validate a manifest file, resolving ``extends`` first.

    Use this for a manifest that inherits. It reads from disk and may
    fetch URL ``extends``, exactly as loading a runtime would.
    """
    _native.validate_manifest_file(path, limits)


def validate_manifest_detailed(
    source: str, *, limits: Mapping[str, int] | None = None
) -> list[ValidationDiagnostic]:
    """Return structured validation diagnostics for a manifest source.

    Each diagnostic is ``{"code": str, "message": str, "severity":
    "error", "field": str | None}`` — the same wire shape
    :func:`validate_artifacts` and every other binding return. An
    accepted manifest returns ``[]``. A rejected one returns one entry
    naming the failed field where the engine's message permits
    extraction, and ``None`` for ``field`` when it does not: the
    ``message`` is the engine's own text either way, so a tool that
    cannot map ``field`` back to a location still has the verbatim
    reason.

    Use this for authoring tools, migration linting, and CI checks that
    want per-field feedback. :func:`validate_manifest` is the boolean
    shortcut for callers that only care whether validation passed.
    """
    return json.loads(_native.validate_manifest_diagnostics(source, limits))


def validate_artifacts(
    manifest_source: str,
    bundles: Mapping[str, RegoBundle] | None = None,
) -> list[ArtifactDiagnostic]:
    """Validate a manifest AND the Rego it names, returning findings.

    Each diagnostic is ``{"code": str, "message": str, "severity":
    "error"}`` and matches the C ABI's ``acs_artifact_diagnostics``
    wire shape. An empty list means both halves are sound.
    Manifest parsing resource limits raise ``ValueError`` rather than
    returning a grammar finding.

    :func:`validate_manifest_detailed` answers only for the document.
    A manifest can satisfy the grammar, name a Rego bundle, and still
    fail at activation because the Rego does not compile — compilation
    happens at activation time, so a validation surface that stops at
    the document turns that failure into a host's first agent action
    rather than a CI signal. This activates against the supplied
    bundles in memory and reports what that surfaced, closing the gap.

    ``bundles`` has the same shape :meth:`ActivatedPolicy.from_memory`
    takes: a mapping from policy id to a ``{"modules": {...}, "data":
    [...]}`` object. ``None`` or an empty mapping means the manifest
    names no Rego, and the result then equals the manifest-only
    diagnostics: a document that does not parse is reported as a
    manifest problem, not an activation problem, because that names
    the wrong half.
    """
    payload = "" if bundles is None else json.dumps(bundles, allow_nan=False)
    return json.loads(_native.validate_artifacts_diagnostics(manifest_source, payload))


def parse_manifest(
    source: str, *, limits: Mapping[str, int] | None = None
) -> dict[str, Any]:
    """Parse manifest source into a ``dict`` without validating.

    An authoring tool that needs to inspect a fragment before deciding
    what to do with it, such as reading an ``extends`` child's
    ``metadata`` before resolving the chain, calls this. No policy
    engine is put on-path.

    Raises :class:`ManifestInvalidError` when the source is not
    well-formed YAML or the manifest grammar rejects it structurally.
    """
    return json.loads(_native.parse_manifest(source, limits))


def merge_manifests(
    sources: Iterable[str], *, limits: Mapping[str, int] | None = None
) -> dict[str, Any]:
    """Compose an ordered chain of manifest sources into one ``dict``.

    Later sources overlay earlier ones under the same merge grammar
    ``extends`` uses on disk. Every entry must be a fully-formed manifest
    fragment: no chain entry may itself carry unresolved ``extends``.
    The resulting document is validated before it is returned, so a
    chain that would fail as an on-disk ``extends`` fails here too.

    Use this when the manifests come from memory (database rows,
    process-supplied overlays) rather than disk; use ``extends`` in the
    manifest itself when they come from disk and their layout is fixed.

    Raises :class:`ManifestInvalidError` when the chain is empty or an
    entry does not parse.
    """
    materialized = list(sources)
    return json.loads(_native.merge_manifests(materialized, limits))


def supported_manifest_versions() -> tuple[str, ...]:
    """The manifest grammar versions this engine accepts.

    Read it rather than hardcoding the set; it moves with the engine.
    """
    return tuple(_native.supported_manifest_versions())


class StreamSession:
    """Host side accounting for one streamed policy target.

    A session holds no policy, performs no evaluation, and stores no
    stream text. The host drives it: it reports how much text arrived,
    declares the spans its segmenter produced, evaluates those spans
    through the ordinary interceptor path, records each outcome, and
    reads :meth:`safe_offset` to see how far it may release the track.
    This is the incremental profile in specification section 18.1.

    A track with no tasks is unmediated. Payload on such a track fails
    closed, which matches the behavior of a host guarding only the model
    stream and receiving text on the wrong track. A configuration that
    mediates neither track is rejected at construction: it would gate
    nothing.

    ``safety_level`` is one of ``"blocking"``, ``"complete"``, or
    ``"deferred"``. ``"blocking"`` and ``"complete"`` hold each span
    until the watermark covers it. ``"deferred"`` emits payload as it
    arrives and evaluates behind the stream, and cannot recall what has
    already been emitted.

    The session settles in two steps. :meth:`end_of_payloads` says no
    more text is coming while outcomes are still in flight, which is
    what a ``"deferred"`` host needs so a late denial can still land.
    :meth:`finish` returns the terminal :class:`dict` and marks the
    session ended. After :meth:`finish`, :meth:`safe_offset` is
    ``None``: a terminated session has no offset a host may emit
    through, whatever the reason. The confirmed offset stays available
    through :meth:`watermark` for the audit record.
    """

    __slots__ = ("_handle",)

    def __init__(
        self,
        safety_level: str = "blocking",
        *,
        request_tasks: Iterable[str] | None = None,
        response_tasks: Iterable[str] | None = None,
        request_start_rune_offset: int = 0,
        response_start_rune_offset: int = 0,
    ) -> None:
        request_tasks_list = list(request_tasks) if request_tasks is not None else []
        response_tasks_list = list(response_tasks) if response_tasks is not None else []
        self._handle = _native.stream_session_new(
            safety_level,
            int(request_start_rune_offset),
            int(response_start_rune_offset),
            request_tasks_list,
            response_tasks_list,
        )

    def observe(self, source_type: str, runes: int) -> int:
        """Report that ``runes`` more runes arrived on this role's
        track. Returns the track's new end offset.
        """
        return _native.stream_observe(self._handle, source_type, int(runes))

    def observe_text(self, source_type: str, text: str) -> int:
        """Report arriving text and let the engine count its runes,
        so a host does not reach for a length that measures UTF-16 code
        units or bytes. Neither is interchangeable with a rune offset.
        The text itself is not retained.
        """
        return _native.stream_observe_text(self._handle, source_type, text)

    def record_outcome(
        self,
        task: str,
        source_type: str,
        start: int,
        end: int,
        outcome: str,
    ) -> None:
        """Record what a host decided for the half-open rune range
        ``[start, end)`` on ``source_type``'s track, under ``task``.

        ``outcome`` is one of ``"cleared"``, ``"transformed"``, or
        ``"denied"``. A denial or transform ends the session. Every
        engine rejection raises :class:`ValueError` with the engine's
        own message; nothing silently no-ops.
        """
        _native.stream_record_outcome(
            self._handle,
            task,
            source_type,
            int(start),
            int(end),
            outcome,
        )

    def record_verdict(
        self,
        task: str,
        source_type: str,
        start: int,
        end: int,
        verdict: HookVerdict | HookResponse | Mapping[str, Any],
    ) -> None:
        """Validate and record an Agent Hooks 0.8 verdict for one span.

        ``verdict`` may be a :class:`HookVerdict`, a :class:`HookResponse`,
        a 0.8 verdict wire mapping, or a 0.8 ``{"verdict": ...}`` response
        envelope mapping. A mapping carrying both ``decision`` and
        ``verdict`` is ambiguous and settles the stream closed with
        ``host_error:verdict_invalid``. Hosts are responsible for correlating
        the originating evaluation point, task, and span offsets to this call.
        Any malformed, wrong-point, or unserializable verdict settles the
        stream closed with ``host_error:verdict_invalid`` and raises
        :class:`ValueError`.
        """
        raw_json: str | None = None
        if isinstance(verdict, HookResponse):
            verdict = verdict.verdict
        if isinstance(verdict, HookVerdict):
            try:
                raw_json = verdict.to_wire_json()
            except Exception:  # noqa: BLE001 - fail closed into native settlement
                raw_json = None
        elif isinstance(verdict, Mapping):
            try:
                if "verdict" in verdict:
                    if "decision" in verdict:
                        raise ValueError(
                            "stream verdict mapping must not carry both 'decision' and 'verdict'"
                        )
                    _validate_extensions(verdict)
                    inner = verdict["verdict"]
                    if not isinstance(inner, Mapping):
                        raise TypeError("hook response 'verdict' must be a JSON object")
                    raw_json = json.dumps(_thaw_json_value(inner), allow_nan=False)
                else:
                    raw_json = json.dumps(_thaw_json_value(verdict), allow_nan=False)
            except Exception:  # noqa: BLE001 - fail closed into native settlement
                raw_json = None
        else:
            # Always enter native settlement so a malformed verdict never
            # leaves the streaming session live.
            raw_json = None
        _native.stream_record_verdict(
            self._handle,
            task,
            source_type,
            int(start),
            int(end),
            raw_json,
        )

    def advance(self, track: str) -> int | None:
        """Recompute the watermark for ``track`` and return the new
        confirmed offset when it advanced. Returns ``None`` when it did
        not, so a host emits a watermark event only on real progress.
        Returns ``None`` once the session has ended.
        """
        return _native.stream_advance(self._handle, track)

    def safe_offset(self, track: str) -> int | None:
        """Offset through which the host may emit ``track``, or ``None``
        once the session has ended.

        A denial withholds every rune the host has not already emitted,
        including runes a task had cleared, so a terminated session has
        no offset anyone may emit through. Returning ``None`` says that
        in the type, which a host cannot read as permission by
        accident.
        """
        return _native.stream_safe_offset(self._handle, track)

    def pending(self, track: str) -> int:
        """Runes observed but not yet cleared by every task on
        ``track``, as of the last :meth:`advance`.
        """
        return _native.stream_pending(self._handle, track)

    def watermark(self, track: str) -> dict[str, Any]:
        """Watermark snapshot for one track:
        ``{"track", "confirmed", "received", "pending", "tasks"}``.
        Reads without moving anything.
        """
        return json.loads(_native.stream_watermark(self._handle, track))

    def end_of_payloads(self) -> None:
        """Stop accepting payloads while outcomes are still in flight.
        A ``"deferred"`` host calls this at payload EOF so a classifier
        running behind the stream can still record a denial before
        :meth:`finish`.
        """
        _native.stream_end_of_payloads(self._handle)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        """Settle on the way out.

        A host owes an outcome for every session it opens, including one
        it abandons, and nothing can make that automatic. A context
        manager makes it the shape of least resistance instead. Settling
        twice returns the same completion, so an explicit ``finish``
        inside the block stays correct.
        """
        self.finish()

    def finish(self) -> dict[str, Any]:
        """Settle the session and return the terminal record:
        ``{"reason": <end_reason>, "transformed": bool, "is_clean":
        bool}``.

        ``reason`` is one of ``{"kind": "complete"}``, ``{"kind":
        "denied", "track", "task", "start", "end"}``, ``{"kind":
        "rewritten", "track", "task", "start", "end"}``, or ``{"kind":
        "failed", "reason", "message"}``. Any rune no task cleared
        settles the session ``failed`` under every safety level.
        """
        return json.loads(_native.stream_finish(self._handle))

    @property
    def is_ended(self) -> bool:
        """Whether the session has reached its terminal state."""
        return _native.stream_is_ended(self._handle)

    @property
    def transformed(self) -> bool:
        """Whether a ``transformed`` outcome ended this session, meaning
        the host emits a substitute rather than verbatim model output.
        A transform clears nothing, so this says nothing about what was
        released.
        """
        return _native.stream_transformed(self._handle)

    @property
    def end_reason(self) -> dict[str, Any] | None:
        """Terminal reason as a wire dict, or ``None`` when the session
        has not ended. The same schema :meth:`finish` returns under
        ``reason``.
        """
        raw = _native.stream_end_reason(self._handle)
        return None if raw is None else json.loads(raw)

    @property
    def config(self) -> dict[str, Any]:
        """Streaming parameters this session was opened with:
        ``{"safety_level", "request_start_rune_offset",
        "response_start_rune_offset", "request_tasks",
        "response_tasks"}``.
        """
        return json.loads(_native.stream_config(self._handle))
