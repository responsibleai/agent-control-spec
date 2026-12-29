// Copyright (c) Microsoft. All rights reserved.

// One policy version, readied once and evaluated many times.
//
// AcsInterceptor answers "evaluate this agent context against a
// manifest", and readies the policy lazily on the first emission. A
// host that pins a policy version and serves traffic against it wants
// the opposite split: pay for reading and compiling the bundle once, at
// a moment of its choosing, then evaluate a named intervention point
// with nothing left to set up. That is what this surface is.
//
//     using var policy = AcsPolicy.Activate("manifest.yaml");
//     policy.Evaluate(InterceptionPoint.Input, contextJson);
//     policy.Evaluate(InterceptionPoint.PreToolCall, contextJson);

using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using ResponsibleAI.AgentHooks;

namespace AgentControlSpec;

/// <summary>Entry point for activating a policy version.</summary>
/// <remarks>
/// Activation is deliberately the expensive call and evaluation the
/// cheap one, so a host controls when a policy version changes rather
/// than discovering it mid-traffic.
/// </remarks>
public static class AcsPolicy
{
    /// <summary>
    /// Activates the manifest at <paramref name="manifestPath"/>,
    /// readying every policy it binds.
    /// </summary>
    /// <remarks>
    /// Reads the manifest, loads every policy bundle and data document,
    /// and compiles the entrypoint each intervention point queries. Do
    /// this once per policy version and keep the result;
    /// <see cref="ActivatedPolicy.Evaluate(InterceptionPoint, string)"/>
    /// then costs no I/O and no compile.
    /// <para>
    /// Compiling is bounded by the eval timeout. A policy too slow to
    /// compile in that window activates anyway, not necessarily fully readied,
    /// and pays compilation on its first decision instead.
    /// </para>
    /// <para>
    /// A manifest names its bundle relative to itself, so the path given
    /// here is the only thing that has to be right; the host's working
    /// directory does not matter.
    /// </para>
    /// </remarks>
    /// <param name="manifestPath">Path to the manifest.</param>
    /// <exception cref="AgentControlSpecNativeException">
    /// The manifest could not be read, parsed, or readied. The message is
    /// the engine's own. A broken policy is reported only when readying
    /// finished: a bundle whose load does not complete inside the deadline
    /// surfaces at the first evaluation instead.
    /// </exception>
    public static ActivatedPolicy Activate(string manifestPath, string? agentId = null)
    {
        ArgumentNullException.ThrowIfNull(manifestPath);
        AcsVerdictAdapter.ValidateAgentId(agentId);
        return ActivatedPolicy.FromHandle(Native.PolicyActivate(manifestPath), agentId);
    }

    /// <summary>
    /// Activates a manifest and its Rego, both held in memory rather
    /// than read from disk.
    /// </summary>
    /// <remarks>
    /// For a host that keeps policy in a database: activating from
    /// values skips staging a temporary directory per activation.
    /// Otherwise identical to <see cref="Activate(string)"/>, including
    /// that this is the expensive call and
    /// <see cref="ActivatedPolicy.Evaluate(InterceptionPoint, string)"/>
    /// stays free of I/O and compilation. Hold the returned policy for
    /// the life of the policy version rather than activating per
    /// request.
    /// <para>
    /// A Rego policy left naming a relative <c>bundle</c> path is
    /// rejected. A manifest parsed from text has no directory of its
    /// own, so such a path would resolve against the process working
    /// directory and load a policy nobody chose. Write it absolute to
    /// keep it.
    /// </para>
    /// </remarks>
    /// <param name="manifestYaml">The manifest itself, as YAML.</param>
    /// <param name="bundles">
    /// Policy id to the modules and data documents that policy
    /// evaluates, replacing whatever <c>bundle</c> path the manifest
    /// names. Null or empty activates the manifest as written.
    /// </param>
    /// <exception cref="AgentControlSpecNativeException">
    /// The manifest could not be parsed or readied, or a bundle names a
    /// policy the manifest does not declare as Rego. Carries the same
    /// readying qualification as <see cref="Activate(string)"/>.
    /// </exception>
    public static ActivatedPolicy ActivateFromMemory(
        string manifestYaml,
        IReadOnlyDictionary<string, RegoBundle>? bundles = null,
        string? agentId = null)
    {
        ArgumentNullException.ThrowIfNull(manifestYaml);
        AcsVerdictAdapter.ValidateAgentId(agentId);
        var bundlesJson = bundles is null || bundles.Count == 0
            ? null
            : JsonSerializer.Serialize(bundles, RegoBundle.SerializerOptions);
        return ActivatedPolicy.FromHandle(
            Native.PolicyActivateFromMemory(manifestYaml, bundlesJson),
            agentId);
    }
}

/// <summary>A Rego policy set the host holds in memory.</summary>
/// <remarks>
/// Cheap to build: it carries the module text and nothing compiled, so
/// the cost of a policy version is paid in
/// <see cref="AcsPolicy.ActivateFromMemory"/>, not here. Hold the
/// activated policy, not this.
/// </remarks>
public sealed class RegoBundle
{
    internal static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver { Modifiers = { ConfigureDataDocument } },
    };

    private static void ConfigureDataDocument(JsonTypeInfo typeInfo)
    {
        if (typeInfo.Type != typeof(RegoDataDocument))
            return;

        var name = JsonNamingPolicy.SnakeCaseLower.ConvertName(nameof(RegoDataDocument.Document));
        typeInfo.Properties.Single(property => property.Name == name).ShouldSerialize =
            static (entry, _) => ((RegoDataDocument)entry).HasDocument;
    }

    /// <summary>Rego module source by module name.</summary>
    /// <remarks>
    /// The name is what a load failure quotes, so name modules the way
    /// the host stores them rather than inventing paths.
    /// </remarks>
    public IDictionary<string, string> Modules { get; init; } =
        new Dictionary<string, string>();

    /// <summary>Data documents and where each mounts under <c>data</c>.</summary>
    public IList<RegoDataDocument> Data { get; init; } = new List<RegoDataDocument>();
}

/// <summary>One data document and its mount point.</summary>
/// <remarks>
/// On disk the mount point comes from the file's directory relative to
/// the bundle root. Nothing implies it in memory, so it is stated.
/// </remarks>
public sealed class RegoDataDocument
{
    private JsonNode? _document;
    internal bool HasDocument { get; private set; }

    /// <summary>
    /// Path under <c>data</c>, outermost segment first. Empty mounts at
    /// the data root.
    /// </summary>
    public IList<string> Mount { get; init; } = new List<string>();

    /// <summary>
    /// The JSON document. Assign <see langword="null"/> to supply JSON null.
    /// Leaving this property unset fails activation.
    /// </summary>
    public JsonNode? Document
    {
        get => _document;
        init
        {
            _document = value;
            HasDocument = true;
        }
    }
}

/// <summary>An immutable, ready-to-evaluate policy version.</summary>
/// <remarks>
/// Safe to share across threads: evaluation holds no wrapper state, and
/// the engine's activated policy is itself immutable and concurrently
/// evaluable. Disposal is safe against evaluations already in flight
/// and safe to repeat.
/// </remarks>
public sealed class ActivatedPolicy : IDisposable
{
    private readonly ActivatedPolicyHandle _handle;
    private readonly IReadOnlyList<InterceptionPoint> _points;
    private readonly string? _agentId;

    private ActivatedPolicy(ActivatedPolicyHandle handle, string? agentId)
    {
        _handle = handle;
        _agentId = agentId;
        // Read once: the bound set is fixed for the life of a policy
        // version, so re-crossing the boundary per query would buy
        // nothing.
        _points = ReadInterventionPoints(handle);
    }

    internal static ActivatedPolicy FromHandle(ActivatedPolicyHandle handle, string? agentId = null)
    {
        try
        {
            return new ActivatedPolicy(handle, agentId);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>
    /// The intervention points this policy version binds. Use it to skip
    /// emitting points the policy does not govern.
    /// </summary>
    public IReadOnlyList<InterceptionPoint> InterventionPoints => _points;

    /// <summary>Whether this policy version governs <paramref name="point"/>.</summary>
    public bool Governs(InterceptionPoint point) => _points.Contains(point);

    /// <summary>
    /// Evaluates one intervention point against a context snapshot. This
    /// is the hot path.
    /// </summary>
    /// <remarks>
    /// Evaluation failures return a fail-closed deny verdict with a
    /// <c>runtime_error:*</c> reason; this method throws only on
    /// boundary problems. A point the policy does not bind is one such
    /// failure rather than an exception: it denies with
    /// <c>runtime_error:intervention_point_unknown</c>. Check
    /// <see cref="Governs"/> first if the host would rather not emit at
    /// all there.
    /// </remarks>
    /// <param name="point">The intervention point to evaluate.</param>
    /// <param name="contextJson">
    /// A trusted, host-prepared ACS snapshot as a JSON object, not an untrusted
    /// Agent Hooks request. If no host agent ID was configured, snapshot
    /// identity is unchanged. For incoming hook data, use the typed overload.
    /// </param>
    /// <exception cref="ObjectDisposedException">The policy was disposed.</exception>
    /// <exception cref="AgentControlSpecNativeException">
    /// The context is not a JSON object, or the boundary failed.
    /// </exception>
    public HookVerdict Evaluate(InterceptionPoint point, string contextJson)
    {
        ArgumentNullException.ThrowIfNull(contextJson);
        ObjectDisposedException.ThrowIf(_handle.IsClosed, this);
        var wireName = InterceptionPointMetadata.Get(point).WireName;
        var engineJson = AcsVerdictAdapter.PrepareEngineContextJson(contextJson, _agentId);
        var wire = Native.PolicyEvaluate(_handle, wireName, engineJson);
        return AcsVerdictAdapter.ToHookVerdict(point, wire);
    }

    /// <summary>
    /// Evaluates the intervention point a typed Agent Hooks 0.8 request declares.
    /// </summary>
    /// <param name="request">The typed request.</param>
    public HookVerdict Evaluate<TRequest>(TRequest request)
        where TRequest : class, IAgentContext
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_handle.IsClosed, this);
        var wireRequest = HookSerializer.Serialize(request);
        var pointName = wireRequest["interception_point"]?.GetValue<string>();
        if (!InterceptionPointMetadata.TryParse(pointName, out var point))
        {
            throw new AgentControlSpecNativeException(
                $"request carries unknown interception_point '{pointName ?? "<null>"}'");
        }
        var engineJson = AcsVerdictAdapter.PrepareEngineContext(wireRequest, point, _agentId);
        var wire = Native.PolicyEvaluate(_handle, InterceptionPointMetadata.Get(point).WireName, engineJson);
        return AcsVerdictAdapter.ToHookVerdict(point, wire);
    }

    private static IReadOnlyList<InterceptionPoint> ReadInterventionPoints(
        ActivatedPolicyHandle handle)
    {
        var names = JsonSerializer.Deserialize<string[]>(
            Native.PolicyInterventionPoints(handle)) ?? [];
        var points = new List<InterceptionPoint>(names.Length);
        foreach (var name in names)
        {
            // A point this build of agent-hooks does not know is the
            // engine being ahead of the binding, not a corrupt manifest.
            if (InterceptionPointMetadata.TryParse(name, out var point))
            {
                points.Add(point);
            }
        }
        return points;
    }

    public void Dispose() => _handle.Dispose();
}
