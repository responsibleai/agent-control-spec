// Copyright (c) Microsoft. All rights reserved.

// Host extension points and manifest tooling.
//
// The engine takes an annotator dispatcher, a policy dispatcher, a
// telemetry sink and a perf level. The zero-config constructors pick
// defaults for all four, which is right for a host that wants a policy
// decision and nothing else. A host that classifies through its own
// service, evaluates through its own engine, or records its own audit
// trail supplies them here.

using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using ResponsibleAI.AgentHooks;

namespace AgentControlSpec;

/// <summary>How much timing detail the engine records.</summary>
public enum PerfTelemetry
{
    /// <summary>Record nothing.</summary>
    Off,

    /// <summary>Record the time spent outside the engine.</summary>
    External,

    /// <summary>Record every phase.</summary>
    Full,
}

/// <summary>One finding about a manifest.</summary>
/// <param name="Code">The engine's reason code.</param>
/// <param name="Message">What is wrong, in the engine's words.</param>
/// <param name="Severity">How bad it is.</param>
/// <param name="Field">
/// The manifest field the message names, or null when it names none.
/// An authoring tool renders the finding against this.
/// </param>
public sealed record ManifestDiagnostic(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("message")] string Message,
    [property: JsonPropertyName("severity")] string Severity,
    [property: JsonPropertyName("field")] string? Field = null);

/// <summary>
/// Classifies one annotation on the host's behalf.
/// </summary>
/// <param name="annotatorName">The annotator the manifest bound.</param>
/// <param name="invocationJson">
/// The invocation fields. The engine removes <c>needs</c> for manifest
/// contract <c>0.5.0-alpha.1</c>; legacy <c>0.4.0-alpha.1</c> passes it
/// through as an arbitrary host-defined JSON extension.
/// </param>
/// <param name="policyInputJson">
/// With manifest contract <c>0.5.0-alpha.1</c>, <c>annotations</c> holds
/// the full outputs of direct <c>needs</c> dependencies only, or is empty
/// when there are none. The full snapshot remains available; <c>from</c>
/// selects a value without redacting the dispatcher input. With legacy
/// <c>0.4.0-alpha.1</c>, annotations is always empty and dispatch is lexical.
/// </param>
/// <returns>The annotation value as JSON.</returns>
/// <remarks>
/// Throwing fails the evaluation closed. An annotation that could not be
/// produced must not read as an annotation that found nothing.
/// </remarks>
public delegate string AnnotatorDispatcher(
    string annotatorName, string invocationJson, string policyInputJson);

/// <summary>Evaluates one prepared policy invocation on the host's behalf.</summary>
/// <param name="invocationJson">The prepared invocation, tagged by engine type.</param>
/// <returns>The policy output as JSON.</returns>
public delegate string PolicyDispatcher(string invocationJson);

/// <summary>Receives one telemetry event as JSON.</summary>
/// <remarks>A sink cannot fail an evaluation, so it has no error channel.</remarks>
public delegate void TelemetrySink(string eventJson);

/// <summary>Manifest reading and validation for authoring and tooling.</summary>
public static class AcsManifestTools
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    /// <summary>
    /// Parse and validate manifest text and return it as JSON.
    /// </summary>
    public static string Parse(string yaml) => Native.ManifestParse(yaml);

    /// <summary>Parse and validate text with explicit manifest resource limits.</summary>
    public static string Parse(string yaml, IReadOnlyDictionary<string, ulong> limits)
    {
        ArgumentNullException.ThrowIfNull(yaml);
        ArgumentNullException.ThrowIfNull(limits);
        return Native.ManifestParse(yaml, JsonSerializer.Serialize(limits));
    }

    /// <summary>
    /// Compose a chain of manifest documents into one, outermost base
    /// first. This is the overlay case: a base policy plus the deltas an
    /// environment layers on it.
    /// </summary>
    public static string Merge(IEnumerable<string> yamls) =>
        Native.ManifestMerge(JsonSerializer.Serialize(yamls.ToArray()));

    /// <summary>Compose manifest text with explicit manifest resource limits.</summary>
    public static string Merge(IEnumerable<string> yamls, IReadOnlyDictionary<string, ulong> limits)
    {
        ArgumentNullException.ThrowIfNull(yamls);
        ArgumentNullException.ThrowIfNull(limits);
        return Native.ManifestMerge(JsonSerializer.Serialize(yamls.ToArray()), JsonSerializer.Serialize(limits));
    }

    /// <summary>
    /// Validate manifest text and return every finding. An empty list
    /// means valid.
    /// </summary>
    /// <remarks>
    /// <see cref="AcsManifest.Validate"/> answers yes or no by throwing,
    /// which a linter cannot render against a document. This returns the
    /// findings instead. Manifest parsing resource limits still throw
    /// <see cref="AgentControlSpecNativeException"/>.
    /// </remarks>
    public static IReadOnlyList<ManifestDiagnostic> Diagnostics(string yaml) =>
        JsonSerializer.Deserialize<List<ManifestDiagnostic>>(Native.ManifestDiagnostics(yaml), Json)
        ?? throw new AgentControlSpecNativeException("diagnostics did not deserialize");

    /// <summary>
    /// Validate a manifest together with the Rego it names, and return
    /// every finding. An empty list means both halves are sound.
    /// </summary>
    /// <param name="manifestYaml">The manifest source.</param>
    /// <param name="bundles">
    /// Policy id to in-memory Rego bundle, the same shape
    /// <see cref="AcsPolicy.ActivateFromMemory"/> takes. Null means the
    /// manifest names no Rego, and the answer then equals
    /// <see cref="Diagnostics"/>.
    /// </param>
    /// <remarks>
    /// <see cref="Diagnostics"/> answers only for the document. A manifest
    /// can name a bundle, satisfy the grammar, and still fail at
    /// activation because the Rego does not compile. Compilation happens
    /// at activation, so this activates in memory and reports what that
    /// surfaced, which moves the failure from a host's first agent action
    /// to its CI.
    /// Manifest parsing resource limits throw
    /// <see cref="AgentControlSpecNativeException"/> rather than returning findings.
    /// </remarks>
    public static IReadOnlyList<ManifestDiagnostic> ValidateArtifacts(
        string manifestYaml, string? bundles = null) =>
        JsonSerializer.Deserialize<List<ManifestDiagnostic>>(
            Native.ArtifactDiagnostics(manifestYaml, bundles), Json)
        ?? throw new AgentControlSpecNativeException("diagnostics did not deserialize");
}

/// <summary>
/// An interceptor wired to host-supplied extension points.
///
/// Anything left null keeps the bundled default for that slot, so a host
/// overrides only what it needs.
/// </summary>
/// <example>
/// <code>
/// using var interceptor = AcsHostInterceptor.FromPath(
///     "manifest.yaml",
///     annotator: (name, invocation, input) =&gt; Classify(input));
/// </code>
/// </example>
public sealed class AcsHostInterceptor : IInterceptor, IHookInterceptor, IDisposable
{
    // The callback delegates are rooted by the handle, which releases
    // them only after the native interceptor is freed. Dropping them
    // earlier is the classic way to turn a working callback into an
    // intermittent crash under load.
    private readonly Evaluation _evaluation;

    private AcsHostInterceptor(InterceptorHandle handle, int maxConcurrency, string? agentId) =>
        _evaluation = new Evaluation(handle, this, maxConcurrency, agentId);

    private delegate IntPtr NativeAnnotator(
        IntPtr ctx, IntPtr name, IntPtr invocation, IntPtr input, out IntPtr errOut);

    private delegate IntPtr NativePolicy(IntPtr ctx, IntPtr invocation, out IntPtr errOut);

    private delegate void NativeTelemetry(IntPtr ctx, IntPtr eventJson);

    private delegate void NativeFree(IntPtr ctx, IntPtr value);

    private static string Read(IntPtr p) => Marshal.PtrToStringUTF8(p) ?? string.Empty;

    /// <summary>Build an interceptor with host-supplied extension points.</summary>
    /// <param name="manifestPath">Manifest to load.</param>
    /// <param name="annotator">Host classifier, or null for the bundled annotators.</param>
    /// <param name="policy">Host policy engine, or null for the bundled dispatchers.</param>
    /// <param name="telemetry">Host telemetry sink, or null to record nothing.</param>
    /// <param name="perfTelemetry">How much timing detail to record.</param>
    /// <param name="limits">
    /// Resource caps as JSON, overriding the engine's defaults field by
    /// field. Null keeps every default. A host feeding large payloads
    /// raises <c>max_snapshot_bytes</c>; one hardening against a hostile
    /// manifest lowers <c>max_extends_depth</c> or
    /// <c>manifest_url_timeout_ms</c>. The caps bound manifest loading
    /// (the <c>extends</c> chain), evaluation and the bundled
    /// dispatchers alike.
    /// </param>
    /// <param name="maxConcurrency">
    /// Evaluations allowed in flight at once; a call past the cap is denied
    /// without evaluation. Must be at least 1.
    /// </param>
    /// <param name="agentId">
    /// Optional trusted agent identifier injected into the engine snapshot as
    /// <c>agent.id</c> for Cedar principal resolution.
    /// </param>
    public static AcsHostInterceptor FromPath(
        string manifestPath,
        AnnotatorDispatcher? annotator = null,
        PolicyDispatcher? policy = null,
        TelemetrySink? telemetry = null,
        PerfTelemetry perfTelemetry = PerfTelemetry.Off,
        string? limits = null,
        int maxConcurrency = AcsInterceptor.DefaultMaxConcurrency,
        string? agentId = null)
    {
        Evaluation.CheckMaxConcurrency(maxConcurrency);
        AcsVerdictAdapter.ValidateAgentId(agentId);
        var pinned = new List<Delegate>();

        // Freed by the native side through this callback, so the string a
        // host callback returns never crosses allocators.
        NativeFree free = (_, value) => Marshal.FreeCoTaskMem(value);
        pinned.Add(free);

        IntPtr annotatorPtr = IntPtr.Zero;
        if (annotator is not null)
        {
            NativeAnnotator shim = (IntPtr _, IntPtr name, IntPtr invocation, IntPtr input, out IntPtr err) =>
            {
                err = IntPtr.Zero;
                try
                {
                    return Marshal.StringToCoTaskMemUTF8(
                        annotator(Read(name), Read(invocation), Read(input)));
                }
                catch (Exception e)
                {
                    err = Marshal.StringToCoTaskMemUTF8(e.Message);
                    return IntPtr.Zero;
                }
            };
            pinned.Add(shim);
            annotatorPtr = Marshal.GetFunctionPointerForDelegate(shim);
        }

        IntPtr policyPtr = IntPtr.Zero;
        if (policy is not null)
        {
            NativePolicy shim = (IntPtr _, IntPtr invocation, out IntPtr err) =>
            {
                err = IntPtr.Zero;
                try
                {
                    return Marshal.StringToCoTaskMemUTF8(policy(Read(invocation)));
                }
                catch (Exception e)
                {
                    err = Marshal.StringToCoTaskMemUTF8(e.Message);
                    return IntPtr.Zero;
                }
            };
            pinned.Add(shim);
            policyPtr = Marshal.GetFunctionPointerForDelegate(shim);
        }

        IntPtr telemetryPtr = IntPtr.Zero;
        if (telemetry is not null)
        {
            NativeTelemetry shim = (IntPtr _, IntPtr payload) =>
            {
                // A sink that throws must not fail the action it merely
                // describes, and an exception here would cross the
                // native boundary.
                try
                {
                    telemetry(Read(payload));
                }
                catch
                {
                    // Intentionally swallowed: see above.
                }
            };
            pinned.Add(shim);
            telemetryPtr = Marshal.GetFunctionPointerForDelegate(shim);
        }

        var handle = Native.InterceptorNewWithHooks(
            manifestPath,
            annotatorPtr, IntPtr.Zero,
            policyPtr, IntPtr.Zero,
            telemetryPtr, IntPtr.Zero,
            Marshal.GetFunctionPointerForDelegate(free),
            perfTelemetry.ToString().ToLowerInvariant(),
            limits);

        handle.Pin(pinned);
        return new AcsHostInterceptor(handle, maxConcurrency, agentId);
    }

    /// <inheritdoc />
    public Task<AgentStartupHookResponse> OnAgentStartupAsync(
        AgentStartupRequest request, CancellationToken cancellationToken = default) =>
        _evaluation.InterceptTypedAsync<AgentStartupRequest, AgentStartupHookResponse>(
            InterceptionPoint.AgentStartup, request, cancellationToken);

    /// <inheritdoc />
    public Task<InputHookResponse> OnInputAsync(
        AgentInputRequest request, CancellationToken cancellationToken = default) =>
        _evaluation.InterceptTypedAsync<AgentInputRequest, InputHookResponse>(
            InterceptionPoint.Input, request, cancellationToken);

    /// <inheritdoc />
    public Task<PreModelHookResponse> OnPreModelCallAsync(
        PreModelCallRequest request, CancellationToken cancellationToken = default) =>
        _evaluation.InterceptTypedAsync<PreModelCallRequest, PreModelHookResponse>(
            InterceptionPoint.PreModelCall, request, cancellationToken);

    /// <inheritdoc />
    public Task<PostModelHookResponse> OnPostModelCallAsync(
        PostModelCallRequest request, CancellationToken cancellationToken = default) =>
        _evaluation.InterceptTypedAsync<PostModelCallRequest, PostModelHookResponse>(
            InterceptionPoint.PostModelCall, request, cancellationToken);

    /// <inheritdoc />
    public Task<PreToolHookResponse> OnPreToolCallAsync(
        PreToolCallRequest request, CancellationToken cancellationToken = default) =>
        _evaluation.InterceptTypedAsync<PreToolCallRequest, PreToolHookResponse>(
            InterceptionPoint.PreToolCall, request, cancellationToken);

    /// <inheritdoc />
    public Task<PostToolHookResponse> OnPostToolCallAsync(
        PostToolCallRequest request, CancellationToken cancellationToken = default) =>
        _evaluation.InterceptTypedAsync<PostToolCallRequest, PostToolHookResponse>(
            InterceptionPoint.PostToolCall, request, cancellationToken);

    /// <inheritdoc />
    public Task<OutputHookResponse> OnOutputAsync(
        AgentOutputRequest request, CancellationToken cancellationToken = default) =>
        _evaluation.InterceptTypedAsync<AgentOutputRequest, OutputHookResponse>(
            InterceptionPoint.Output, request, cancellationToken);

    /// <inheritdoc />
    public Task<AgentShutdownHookResponse> OnAgentShutdownAsync(
        AgentShutdownRequest request, CancellationToken cancellationToken = default) =>
        _evaluation.InterceptTypedAsync<AgentShutdownRequest, AgentShutdownHookResponse>(
            InterceptionPoint.AgentShutdown, request, cancellationToken);

    /// <summary>Evaluate one wire <see cref="HookCall"/>.</summary>
    /// <remarks>
    /// The engine and the host delegates run on a thread of their own, so
    /// a delegate must be safe to call from any thread, and an awaiting
    /// agent-hooks emitter can enforce its timeout. Cancelling
    /// <paramref name="cancellationToken"/> ends the wait, not the engine call
    /// or the delegate it is inside; once <c>maxConcurrency</c> evaluations are
    /// in flight, further calls return a deny with
    /// <c>runtime_error:acs_async_capacity_exceeded</c> without evaluating.
    /// </remarks>
    public Task<HookOutcome> InterceptAsync(HookCall call, CancellationToken cancellationToken = default) =>
        _evaluation.InterceptRawAsync(call, cancellationToken);

    /// <summary>
    /// Marks the interceptor closed. A call already in flight on another
    /// thread finishes first; the native free runs when the last such call
    /// returns, and the callback delegates are released after it. Later
    /// calls throw <see cref="ObjectDisposedException"/>.
    /// </summary>
    public void Dispose() => _evaluation.Dispose();
}
