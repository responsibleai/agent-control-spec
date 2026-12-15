// Copyright (c) Microsoft. All rights reserved.

// Agent Control Specification — .NET wrapper.
//
// ACS is a stateless policy decision runtime that plugs into
// agent-hooks as an interceptor: a host registers AcsInterceptor with
// its agent-hooks emitter; on every emission the engine runs the
// manifest-bound evaluation pipeline (annotators -> policy dispatcher
// -> normalization) and returns the resulting verdict. Every failure
// path is fail-closed: a deny whose reason carries the engine's
// runtime_error:* namespace.
//
// The interception contract - points, requests, hook responses, host
// obligations - is defined by Agent Hooks 0.8 and consumed from the
// ResponsibleAI.AgentHooks package.

using ResponsibleAI.AgentHooks;

namespace AgentControlSpec;

/// <summary>Wraps the ACS engine as an Agent Hooks 0.8 interceptor.</summary>
public sealed class AcsInterceptor : IInterceptor, IHookInterceptor, IDisposable
{
    /// <summary>
    /// Evaluations <see cref="InterceptAsync"/> or any typed hook method may
    /// have in flight at once unless <see cref="FromPath"/> is given another
    /// cap. The Python async adapter uses the same default.
    /// </summary>
    public const int DefaultMaxConcurrency = 8;

    private readonly Evaluation _evaluation;

    private AcsInterceptor(InterceptorHandle handle, int maxConcurrency, string? agentId) =>
        _evaluation = new Evaluation(handle, this, maxConcurrency, agentId);

    /// <summary>
    /// Build an interceptor from a manifest path using the zero-config
    /// dispatchers: bundled annotators; Rego policies in process,
    /// Cedar through the built-in evaluator, test policies through
    /// their embedded verdict. Custom policies require a host
    /// dispatcher and fail closed under this construction.
    /// </summary>
    /// <param name="manifestPath">Manifest to load.</param>
    /// <param name="name">Payload-free identifier for the record's verdicts[].name, or null for the engine's.</param>
    /// <param name="maxConcurrency">
    /// Evaluations allowed in flight at once; a call past the cap is denied
    /// without evaluation. Must be at least 1.
    /// </param>
    /// <param name="agentId">
    /// Optional trusted agent identifier injected into the engine snapshot as
    /// <c>agent.id</c> for Cedar principal resolution (Agent Hooks 0.8 omits
    /// <c>agent</c> from wire requests).
    /// </param>
    public static AcsInterceptor FromPath(
        string manifestPath,
        string? name = null,
        int maxConcurrency = DefaultMaxConcurrency,
        string? agentId = null)
    {
        Evaluation.CheckMaxConcurrency(maxConcurrency);
        AcsVerdictAdapter.ValidateAgentId(agentId);
        var interceptor = new AcsInterceptor(Native.InterceptorNew(manifestPath), maxConcurrency, agentId);
        if (name is not null)
            Native.SetName(interceptor._evaluation.Handle, name);
        return interceptor;
    }

    /// <summary>Payload-free identifier for the record's verdicts[].name.</summary>
    public string Name
    {
        get
        {
            _evaluation.ThrowIfDisposed();
            return Native.Name(_evaluation.Handle);
        }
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

    /// <summary>
    /// Evaluate one wire <see cref="HookCall"/>. Evaluation failures return a
    /// fail-closed deny verdict (<c>runtime_error:*</c> reason); this method
    /// throws only on boundary problems and on cancellation.
    /// </summary>
    public Task<HookOutcome> InterceptAsync(HookCall call, CancellationToken cancellationToken = default) =>
        _evaluation.InterceptRawAsync(call, cancellationToken);

    /// <summary>
    /// Marks the interceptor closed. A call already in flight on another
    /// thread finishes first; the native free runs when the last such call
    /// returns. Later calls throw <see cref="ObjectDisposedException"/>.
    /// </summary>
    public void Dispose() => _evaluation.Dispose();
}
