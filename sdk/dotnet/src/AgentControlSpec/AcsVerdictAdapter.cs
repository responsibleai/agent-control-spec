// Copyright (c) Microsoft. All rights reserved.

using System.Text.Json;
using System.Text.Json.Nodes;
using ResponsibleAI.AgentHooks;

namespace AgentControlSpec;

internal static class AcsVerdictAdapter
{
    private const string PolicyOutputInvalidReason = "runtime_error:policy_output_invalid";
    private const string CapacityExceededReason = "runtime_error:acs_async_capacity_exceeded";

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
        InterceptionPoint point,
        string? agentId)
    {
        var snapshot = (JsonObject)wireRequest.DeepClone();
        snapshot["interception_point"] = InterceptionPointMetadata.Get(point).WireName;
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
        BuildDenyResponse(
            CapacityExceededReason,
            $"ACS interceptor already has {maxConcurrency} evaluation(s) in flight (maxConcurrency); this call was denied without evaluation");

    internal static TResponse CapacityExceededTypedResponse<TResponse>(int maxConcurrency) =>
        HookSerializer.Deserialize<TResponse>(CapacityExceededWireResponse(maxConcurrency));

    internal static JsonObject ToWireResponse(InterceptionPoint point, string responseJson)
    {
        var response = ParseResponse(responseJson);
        try
        {
            object _ = point switch
            {
                InterceptionPoint.AgentStartup => HookSerializer.Deserialize<AgentStartupHookResponse>(response),
                InterceptionPoint.Input => HookSerializer.Deserialize<InputHookResponse>(response),
                InterceptionPoint.PreModelCall => HookSerializer.Deserialize<PreModelHookResponse>(response),
                InterceptionPoint.PostModelCall => HookSerializer.Deserialize<PostModelHookResponse>(response),
                InterceptionPoint.PreToolCall => HookSerializer.Deserialize<PreToolHookResponse>(response),
                InterceptionPoint.PostToolCall => HookSerializer.Deserialize<PostToolHookResponse>(response),
                InterceptionPoint.Output => HookSerializer.Deserialize<OutputHookResponse>(response),
                InterceptionPoint.AgentShutdown => HookSerializer.Deserialize<AgentShutdownHookResponse>(response),
                _ => throw new ArgumentOutOfRangeException(nameof(point), point, null),
            };
            return response;
        }
        catch (Exception e) when (e is JsonException or HookException)
        {
            return BuildDenyResponse(
                PolicyOutputInvalidReason,
                $"native verdict does not match {InterceptionPointMetadata.Get(point).ResponseSchema}: {e.Message}");
        }
    }

    internal static TResponse ToTypedResponse<TResponse>(string responseJson)
    {
        var response = ParseResponse(responseJson);
        try
        {
            return HookSerializer.Deserialize<TResponse>(response);
        }
        catch (Exception e) when (e is JsonException or HookException)
        {
            return HookSerializer.Deserialize<TResponse>(BuildDenyResponse(
                PolicyOutputInvalidReason,
                $"native verdict does not match {typeof(TResponse).Name}: {e.Message}"));
        }
    }

    internal static HookVerdict ToHookVerdict(InterceptionPoint point, string responseJson)
    {
        var response = ToWireResponse(point, responseJson);
        if (response["verdict"] is not JsonObject verdict)
            throw new AgentControlSpecNativeException("native response has no verdict object");

        var decision = ReadOptionalString(verdict, "decision") switch
        {
            "allow" => VerdictDecision.Allow,
            "deny" => VerdictDecision.Deny,
            "transform" => VerdictDecision.Transform,
            _ => throw new AgentControlSpecNativeException("native response has an invalid verdict decision"),
        };

        var warnings = new List<WarningProjection>();
        if (verdict["warnings"] is JsonArray warningsArray)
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
        if (verdict["result_labels"] is JsonArray labelsArray)
        {
            foreach (var item in labelsArray)
            {
                if (item is JsonValue v && v.TryGetValue(out string? label))
                    resultLabels.Add(label);
            }
        }

        return new HookVerdict(
            decision,
            ReadOptionalString(verdict, "reason"),
            ReadOptionalString(verdict, "message"),
            warnings,
            resultLabels,
            verdict["evidence"] is JsonObject evidence ? HookSerializer.Deserialize<VerdictEvidence>(evidence) : null,
            decision == VerdictDecision.Deny && verdict["approval"] is JsonObject,
            JsonSerializer.SerializeToElement(verdict));
    }

    private static JsonObject ParseResponse(string responseJson) =>
        JsonNode.Parse(responseJson) as JsonObject
        ?? throw new AgentControlSpecNativeException("engine returned a non-object hook response");

    private static JsonObject BuildDenyResponse(string reason, string message) =>
        new()
        {
            ["verdict"] = new JsonObject
            {
                ["decision"] = "deny",
                ["reason"] = reason,
                ["message"] = message,
            },
        };

    private static string? ReadOptionalString(JsonObject obj, string propertyName) =>
        obj[propertyName] is JsonValue value && value.TryGetValue(out string? s) ? s : null;
}
