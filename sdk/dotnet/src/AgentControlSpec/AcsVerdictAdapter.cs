// Copyright (c) Microsoft. All rights reserved.

// Boundary adapter between the ACS Rust engine's AGENT-HOOKS-0.1 wire
// verdict JSON and ResponsibleAI.AgentHooks 0.8 typed hook responses
// and HookVerdict projections.
//
// Every translation error fails closed as a non-liftable deny carrying
// `runtime_error:policy_output_invalid`, so an incompatible engine output
// never silently degrades into permission or a host_error:verdict_invalid.

using System.Text.Json;
using System.Text.Json.Nodes;
using ResponsibleAI.AgentHooks;

namespace AgentControlSpec;

internal static class AcsVerdictAdapter
{
    private const string PolicyOutputInvalidReason = "runtime_error:policy_output_invalid";
    private const string CapacityExceededReason = "runtime_error:acs_async_capacity_exceeded";
    private const int EvidenceMaxBytes = 10_240;

    private readonly record struct PathSegment(string? Member, int Index)
    {
        public bool IsMember => Member is not null;
    }

    internal static void ValidateAgentId(string? agentId)
    {
        if (agentId is not null && string.IsNullOrWhiteSpace(agentId))
        {
            throw new ArgumentException(
                "agentId must not be empty or whitespace when provided.",
                nameof(agentId));
        }
    }

    /// <summary>
    /// Prepares a cloned JSON snapshot for the native engine from an Agent
    /// Hooks 0.8 request. Always strips untrusted request-supplied
    /// <c>agent</c> and <c>envelope.agent</c> members (spec §4.1, §4.5) and
    /// injects only the host-configured <paramref name="agentId"/> as a fresh
    /// <c>agent</c> object so request data can never choose the Cedar
    /// principal or smuggle extra <c>agent.*</c> attributes.
    /// </summary>
    internal static string PrepareEngineContext(
        JsonObject wireRequest,
        InterceptionPoint? point,
        string? agentId)
    {
        var snapshot = (JsonObject)wireRequest.DeepClone();
        if (point is { } p)
        {
            snapshot["interception_point"] = InterceptionPointMetadata.Get(p).WireName;
        }
        ApplyTrustedIdentity(snapshot, agentId);
        return snapshot.ToJsonString();
    }

    internal static string PrepareEngineContextJson(string contextJson, string? agentId)
    {
        if (agentId is null)
            return contextJson;

        JsonNode? parsed;
        try
        {
            parsed = JsonNode.Parse(contextJson);
        }
        catch (JsonException e)
        {
            throw new AgentControlSpecNativeException($"context_json does not parse: {e.Message}");
        }

        if (parsed is not JsonObject obj)
        {
            throw new AgentControlSpecNativeException("context_json must be a JSON object");
        }

        ApplyTrustedIdentity(obj, agentId);
        return obj.ToJsonString();
    }

    // Identity is host configuration, never request data (Agent Hooks 0.8 §4.1, §4.5).
    private static void ApplyTrustedIdentity(JsonObject snapshot, string? agentId)
    {
        snapshot.Remove("agent");
        if (snapshot["envelope"] is JsonObject envelope)
        {
            envelope.Remove("agent");
        }
        if (agentId is not null)
        {
            snapshot["agent"] = new JsonObject { ["id"] = agentId };
        }
    }

    internal static JsonObject CapacityExceededWireResponse(int maxConcurrency) =>
        WrapVerdict(BuildFailClosedDeny(
            CapacityExceededReason,
            $"ACS interceptor already has {maxConcurrency} evaluation(s) in flight (maxConcurrency); this call was denied without evaluation"));

    internal static TResponse CapacityExceededTypedResponse<TResponse>(int maxConcurrency) =>
        HookSerializer.Deserialize<TResponse>(CapacityExceededWireResponse(maxConcurrency));

    /// <summary>
    /// Converts the native engine's verdict JSON string into a v0.8 wire
    /// hook response object (<c>{ "verdict": ... }</c>) validated for
    /// <paramref name="point"/>.
    /// </summary>
    internal static JsonObject ToWireResponse(
        InterceptionPoint point,
        JsonObject? wireRequest,
        string engineVerdictJson)
    {
        var engineVerdict = ParseEngineVerdict(engineVerdictJson);
        var (wrapped, _) = TranslateAndValidate(point, wireRequest, engineVerdict);
        return wrapped;
    }

    /// <summary>
    /// Converts the native engine's verdict JSON string into the strongly
    /// typed v0.8 hook response for <paramref name="point"/>.
    /// </summary>
    internal static TResponse ToTypedResponse<TResponse>(
        InterceptionPoint point,
        JsonObject wireRequest,
        string engineVerdictJson)
    {
        var engineVerdict = ParseEngineVerdict(engineVerdictJson);
        var (wrapped, _) = TranslateAndValidate(point, wireRequest, engineVerdict);
        try
        {
            return HookSerializer.Deserialize<TResponse>(wrapped);
        }
        catch (Exception e) when (e is JsonException or HookException)
        {
            return HookSerializer.Deserialize<TResponse>(WrapVerdict(BuildFailClosedDeny(
                PolicyOutputInvalidReason,
                $"verdict does not match {typeof(TResponse).Name}: {e.Message}")));
        }
    }

    /// <summary>
    /// Converts the native engine's verdict JSON string into a
    /// <see cref="HookVerdict"/> for direct policy evaluation.
    /// </summary>
    internal static HookVerdict ToHookVerdict(
        InterceptionPoint point,
        string? contextJson,
        string engineVerdictJson)
    {
        var engineVerdict = ParseEngineVerdict(engineVerdictJson);
        JsonObject? requestObject = null;
        if (contextJson is not null)
        {
            try
            {
                requestObject = JsonNode.Parse(contextJson) as JsonObject;
            }
            catch (JsonException)
            {
                requestObject = null;
            }
        }

        var (_, v08Verdict) = TranslateAndValidate(point, requestObject, engineVerdict);
        return ProjectHookVerdict(v08Verdict);
    }

    private static (JsonObject Wrapped, JsonObject Verdict) TranslateAndValidate(
        InterceptionPoint point,
        JsonObject? wireRequest,
        JsonObject engineVerdict)
    {
        var v08Verdict = TranslateVerdict(point, wireRequest, engineVerdict);
        var wrapped = WrapVerdict(v08Verdict);

        // Enforce the generated point response contract, I-JSON metadata domain
        // (§4.4), and evidence byte ceiling (§5.3) before returning so a policy
        // verdict never escapes as a continuable host_error:verdict_invalid.
        if (!TryValidateResponseShape(point, wrapped, out var detail))
        {
            var deny = BuildFailClosedDeny(
                PolicyOutputInvalidReason,
                $"verdict does not match {InterceptionPointMetadata.Get(point).ResponseSchema}: {detail}");
            return (WrapVerdict(deny), deny);
        }

        if (!TryValidateIJsonAndEvidence(point, v08Verdict, out var gateDetail))
        {
            var deny = BuildFailClosedDeny(PolicyOutputInvalidReason, gateDetail!);
            return (WrapVerdict(deny), deny);
        }

        return (wrapped, v08Verdict);
    }

    private static bool TryValidateIJsonAndEvidence(
        InterceptionPoint point,
        JsonObject v08Verdict,
        out string? error)
    {
        error = null;
        try
        {
            var metadata = (JsonObject)v08Verdict.DeepClone();
            if (ReadOptionalString(metadata, "decision") == "transform"
                && metadata["transform"] is JsonObject replacement
                && InterceptionPointMetadata.Get(point).TransformTarget is { } target)
            {
                replacement.Remove(target.Member);
            }
            _ = JsonCanonicalizer.Canonicalize(metadata);

            if (v08Verdict["evidence"] is { } evidence)
            {
                var canonicalEvidence = JsonCanonicalizer.Canonicalize(evidence);
                if (System.Text.Encoding.UTF8.GetByteCount(canonicalEvidence) > EvidenceMaxBytes)
                {
                    error = $"evidence canonical size exceeds {EvidenceMaxBytes} bytes";
                    return false;
                }
            }

            return true;
        }
        catch (Exception e) when (e is HookException or JsonException)
        {
            error = $"verdict metadata is outside the I-JSON domain: {e.Message}";
            return false;
        }
    }

    private static JsonObject ParseEngineVerdict(string engineVerdictJson) =>
        JsonNode.Parse(engineVerdictJson) as JsonObject
        ?? throw new AgentControlSpecNativeException("engine returned a non-object verdict");

    private static JsonObject WrapVerdict(JsonObject verdict) =>
        new() { ["verdict"] = verdict };

    private static JsonObject BuildFailClosedDeny(string reason, string message) =>
        new()
        {
            ["decision"] = "deny",
            ["reason"] = reason,
            ["message"] = message,
        };

    private static JsonObject TranslateVerdict(
        InterceptionPoint point,
        JsonObject? wireRequest,
        JsonObject engineVerdict)
    {
        var decision = ReadOptionalString(engineVerdict, "decision");
        if (decision is not ("allow" or "deny" or "transform"))
        {
            return BuildFailClosedDeny(
                PolicyOutputInvalidReason,
                $"engine returned unsupported decision '{decision ?? "<null>"}'");
        }

        // Enforce v0.8 §11/§11.1 reserved prefix rules before handing the
        // verdict to a v0.8 emitter: host_error:* on top-level reason and
        // both host_error:* and host_warning:* on warnings are reserved.
        var topReason = ReadOptionalString(engineVerdict, "reason");
        if (topReason is not null && topReason.StartsWith("host_error:", StringComparison.Ordinal))
        {
            return BuildFailClosedDeny(
                PolicyOutputInvalidReason,
                "policy verdict carries reserved host_error: reason prefix");
        }

        if (engineVerdict["warnings"] is JsonArray warningsArray)
        {
            foreach (var item in warningsArray)
            {
                if (item is JsonObject warningObj)
                {
                    var warnReason = ReadOptionalString(warningObj, "reason");
                    if (warnReason is not null &&
                        (warnReason.StartsWith("host_error:", StringComparison.Ordinal) ||
                         warnReason.StartsWith("host_warning:", StringComparison.Ordinal)))
                    {
                        return BuildFailClosedDeny(
                            PolicyOutputInvalidReason,
                            "policy verdict warning carries reserved host_error: or host_warning: prefix");
                    }
                }
            }
        }

        var translated = new JsonObject
        {
            ["decision"] = decision,
        };

        CopyOptionalNode(engineVerdict, translated, "reason");
        CopyOptionalNode(engineVerdict, translated, "message");
        CopyOptionalNode(engineVerdict, translated, "warnings");
        CopyOptionalNode(engineVerdict, translated, "evidence");
        CopyOptionalNode(engineVerdict, translated, "result_labels");

        if (decision == "deny")
        {
            if (engineVerdict["approval"] is JsonObject approval)
            {
                translated["approval"] = approval.DeepClone();
            }
            return translated;
        }

        if (decision == "allow")
        {
            return translated;
        }

        // decision == "transform": convert ACS 0.1 path-based transform
        // { "path": "$target...", "value": ... } into v0.8 whole-target
        // replacement { "<TransformTarget.Member>": <replacement> }.
        var metadata = InterceptionPointMetadata.Get(point);
        if (metadata.TransformTarget is not { } targetSpec)
        {
            return BuildFailClosedDeny(
                PolicyOutputInvalidReason,
                $"transforms are forbidden at interception point '{metadata.WireName}'");
        }

        if (engineVerdict["transform"] is not JsonObject transformObj)
        {
            return BuildFailClosedDeny(
                PolicyOutputInvalidReason,
                "transform verdict is missing transform object");
        }

        var path = ReadOptionalString(transformObj, "path");
        if (path is null)
        {
            return BuildFailClosedDeny(
                PolicyOutputInvalidReason,
                "transform verdict is missing path");
        }

        // agent_hooks::Transform uses skip_serializing_if = "Value::is_null",
        // so an omitted `value` member from the engine represents JSON null.
        transformObj.TryGetPropertyValue("value", out var valueNode);

        if (!TryBuildWholeTargetReplacement(targetSpec, wireRequest, engineVerdict["policy_target_segments"] as JsonArray,
            path, valueNode, out var replacement, out var error))
        {
            return BuildFailClosedDeny(PolicyOutputInvalidReason, error!);
        }

        translated["transform"] = new JsonObject
        {
            [targetSpec.Member] = replacement,
        };
        return translated;
    }

    private static bool TryBuildWholeTargetReplacement(
        TransformTarget targetSpec,
        JsonObject? wireRequest,
        JsonArray? selector,
        string path,
        JsonNode? valueNode,
        out JsonNode? replacement,
        out string? error)
    {
        replacement = null;
        if (!TryParseTargetPath(path, out var edit))
        {
            error = $"invalid transform path '{path}'";
            return false;
        }

        // ACS edits are relative to the selected value, not the Hooks member.
        error = "policy target is missing or outside the writable member";
        if (selector is null || selector.Count < targetSpec.Path.Length)
            return false;

        var segments = new List<PathSegment>();
        for (var i = 0; i < selector.Count; i++)
        {
            if (selector[i] is not JsonValue part)
                return false;
            if (i < targetSpec.Path.Length)
            {
                if (!part.TryGetValue(out string? field) || field != targetSpec.Path[i])
                    return false;
            }
            else if (part.TryGetValue(out string? name) && name is not null)
                segments.Add(new PathSegment(name, -1));
            else if (part.TryGetValue(out int index) && index >= 0)
                segments.Add(new PathSegment(null, index));
            else
                return false;
        }
        error = null;
        segments.AddRange(edit);
        if (segments.Count == 0)
        {
            replacement = valueNode?.DeepClone();
            return true;
        }

        if (wireRequest is null || !TryResolveRequestTarget(wireRequest, targetSpec.Path, out var currentTarget))
        {
            error = $"request is missing transform target '{string.Join(".", targetSpec.Path)}'";
            return false;
        }

        var clonedTarget = currentTarget?.DeepClone();
        if (!TryApplySegments(clonedTarget, segments, valueNode?.DeepClone(), out error))
        {
            return false;
        }

        replacement = clonedTarget;
        return true;
    }

    private static bool TryResolveRequestTarget(
        JsonObject request,
        IReadOnlyList<string> path,
        out JsonNode? target)
    {
        JsonNode? current = request;
        for (var i = 0; i < path.Count; i++)
        {
            if (current is not JsonObject obj || !obj.TryGetPropertyValue(path[i], out current))
            {
                target = null;
                return false;
            }
        }

        target = current;
        return true;
    }

    // Exact AGENT-HOOKS-0.1 §5.2 transform path grammar:
    // `$target` followed by zero or more `.ident`, `["ident"]`, or `[index]`
    // segments.
    private static bool TryParseTargetPath(string path, out List<PathSegment> segments)
    {
        segments = [];
        if (!path.StartsWith("$target", StringComparison.Ordinal))
        {
            return false;
        }
        var rest = path.AsSpan("$target".Length);

        var i = 0;
        while (i < rest.Length)
        {
            if (rest[i] == '.')
            {
                i++;
                var start = i;
                while (i < rest.Length && IsMemberChar(rest[i]))
                    i++;
                if (i == start)
                    return false;
                segments.Add(new PathSegment(rest[start..i].ToString(), -1));
            }
            else if (rest[i] == '[')
            {
                i++;
                if (i < rest.Length && rest[i] == '"')
                {
                    i++;
                    var start = i;
                    while (i < rest.Length && rest[i] != '"')
                    {
                        if (!IsMemberChar(rest[i]))
                            return false;
                        i++;
                    }
                    if (i + 1 >= rest.Length || rest[i] != '"' || rest[i + 1] != ']')
                        return false;
                    segments.Add(new PathSegment(rest[start..i].ToString(), -1));
                    i += 2;
                }
                else
                {
                    var start = i;
                    while (i < rest.Length && char.IsAsciiDigit(rest[i]))
                        i++;
                    if (i == start || i >= rest.Length || rest[i] != ']')
                        return false;
                    if (!int.TryParse(rest[start..i], out var idx) || idx < 0)
                        return false;
                    segments.Add(new PathSegment(null, idx));
                    i++;
                }
            }
            else
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsMemberChar(char c) =>
        char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-';

    private static bool TryApplySegments(
        JsonNode? root,
        List<PathSegment> segments,
        JsonNode? value,
        out string? error)
    {
        error = null;
        var current = root;
        for (var i = 0; i < segments.Count - 1; i++)
        {
            var seg = segments[i];
            if (seg.IsMember)
            {
                if (current is not JsonObject obj || !obj.TryGetPropertyValue(seg.Member!, out current))
                {
                    error = $"transform path member '{seg.Member}' does not exist on target";
                    return false;
                }
            }
            else
            {
                if (current is not JsonArray arr || seg.Index < 0 || seg.Index >= arr.Count)
                {
                    error = $"transform path index [{seg.Index}] is out of bounds on target";
                    return false;
                }
                current = arr[seg.Index];
            }
        }

        var last = segments[^1];
        if (last.IsMember)
        {
            if (current is not JsonObject obj || !obj.ContainsKey(last.Member!))
            {
                error = $"transform path member '{last.Member}' does not exist on target";
                return false;
            }
            obj[last.Member!] = value;
            return true;
        }
        else
        {
            if (current is not JsonArray arr || last.Index < 0 || last.Index >= arr.Count)
            {
                error = $"transform path index [{last.Index}] is out of bounds on target";
                return false;
            }
            arr[last.Index] = value;
            return true;
        }
    }

    private static bool TryValidateResponseShape(
        InterceptionPoint point,
        JsonObject wrappedResponse,
        out string? error)
    {
        error = null;
        try
        {
            object _ = point switch
            {
                InterceptionPoint.AgentStartup => HookSerializer.Deserialize<AgentStartupHookResponse>(wrappedResponse),
                InterceptionPoint.Input => HookSerializer.Deserialize<InputHookResponse>(wrappedResponse),
                InterceptionPoint.PreModelCall => HookSerializer.Deserialize<PreModelHookResponse>(wrappedResponse),
                InterceptionPoint.PostModelCall => HookSerializer.Deserialize<PostModelHookResponse>(wrappedResponse),
                InterceptionPoint.PreToolCall => HookSerializer.Deserialize<PreToolHookResponse>(wrappedResponse),
                InterceptionPoint.PostToolCall => HookSerializer.Deserialize<PostToolHookResponse>(wrappedResponse),
                InterceptionPoint.Output => HookSerializer.Deserialize<OutputHookResponse>(wrappedResponse),
                InterceptionPoint.AgentShutdown => HookSerializer.Deserialize<AgentShutdownHookResponse>(wrappedResponse),
                _ => throw new ArgumentOutOfRangeException(nameof(point), point, null),
            };
            return true;
        }
        catch (Exception e) when (e is JsonException or HookException)
        {
            error = e.Message;
            return false;
        }
    }

    private static HookVerdict ProjectHookVerdict(JsonObject v08Verdict)
    {
        var decisionStr = ReadOptionalString(v08Verdict, "decision");
        var decision = decisionStr switch
        {
            "allow" => VerdictDecision.Allow,
            "deny" => VerdictDecision.Deny,
            "transform" => VerdictDecision.Transform,
            _ => VerdictDecision.Deny,
        };

        var reason = ReadOptionalString(v08Verdict, "reason");
        var message = ReadOptionalString(v08Verdict, "message");

        var warnings = new List<WarningProjection>();
        if (v08Verdict["warnings"] is JsonArray warningsArray)
        {
            foreach (var item in warningsArray)
            {
                if (item is JsonObject obj)
                {
                    warnings.Add(new WarningProjection
                    {
                        Reason = ReadOptionalString(obj, "reason"),
                        Message = ReadOptionalString(obj, "message"),
                    });
                }
            }
        }

        var resultLabels = new List<string>();
        if (v08Verdict["result_labels"] is JsonArray labelsArray)
        {
            foreach (var item in labelsArray)
            {
                if (item is JsonValue v && v.TryGetValue(out string? label))
                {
                    resultLabels.Add(label);
                }
            }
        }

        VerdictEvidence? evidence = null;
        if (v08Verdict["evidence"] is JsonObject evidenceObj)
        {
            evidence = HookSerializer.Deserialize<VerdictEvidence>(evidenceObj);
        }

        var isLiftable = decision == VerdictDecision.Deny && v08Verdict["approval"] is JsonObject;
        var raw = JsonSerializer.SerializeToElement(v08Verdict);

        return new HookVerdict(
            decision,
            reason,
            message,
            warnings,
            resultLabels,
            evidence,
            isLiftable,
            raw);
    }

    private static string? ReadOptionalString(JsonObject obj, string propertyName) =>
        obj[propertyName] is JsonValue value && value.TryGetValue(out string? s) ? s : null;

    private static void CopyOptionalNode(JsonObject source, JsonObject target, string propertyName)
    {
        if (source.TryGetPropertyValue(propertyName, out var node) && node is not null)
        {
            target[propertyName] = node.DeepClone();
        }
    }
}
