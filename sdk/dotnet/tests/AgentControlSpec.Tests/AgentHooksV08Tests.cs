// Copyright (c) Microsoft. All rights reserved.

// Agent Hooks 0.8 contract integration tests for the .NET wrapper:
// whole-target transform translation, fail-closed adapter rejections,
// reserved v0.8 warning prefix blocking, and trusted agentId injection
// for Cedar policies.

using System.Text.Json;
using System.Text.Json.Nodes;
using ResponsibleAI.AgentHooks;
using Xunit;

namespace AgentControlSpec.Tests;

public sealed class AgentHooksV08Tests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("acs-v08").FullName;

    private string WriteManifest(string name, string yaml)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllText(path, yaml);
        return path;
    }

    [Fact]
    public async Task NestedPathTransformTranslatesToWholeTargetReplacementInHookEmitter()
    {
        var manifest = WriteManifest("transform-tool.yaml", """
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              redact:
                type: custom
                adapter: host
            intervention_points:
              pre_tool_call:
                policy_target: "$.tool_call.args"
                policy:
                  id: redact
            """);

        using var acs = AcsHostInterceptor.FromPath(
            manifest,
            policy: _ => """
                {
                  "decision": "transform",
                  "reason": "redacted_account",
                  "transform": { "path": "$target.account", "value": "[REDACTED]" }
                }
                """);

        var emitter = HookEmitter.CreateBuilder()
            .WithMode(EnforcementMode.Enforce)
            .AddHook(acs, new BindingOptions { Name = "acs" })
            .Build();

        var request = new PreToolCallRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            ToolCall = new ToolCall
            {
                Id = "tc-1",
                Name = "wire_transfer",
                Args = new JsonObject
                {
                    ["amount"] = 100,
                    ["account"] = "CHK-123456",
                },
            },
        };

        var result = await emitter.EmitAsync(request);
        Assert.True(result.Proceeds);
        Assert.Equal(VerdictDecision.Transform, result.Verdict.Decision);
        Assert.Equal("redacted_account", result.Verdict.Reason);
        Assert.Equal(100, result.Request.ToolCall.Args["amount"]?.GetValue<int>());
        Assert.Equal("[REDACTED]", result.Request.ToolCall.Args["account"]?.GetValue<string>());
    }

    [Fact]
    public async Task InexactNumbersDenyInEmitterAndDirectEvaluation()
    {
        var manifest = WriteManifest("inexact-number.yaml", """
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              guard:
                type: test
                verdict: {decision: allow}
            intervention_points:
              pre_tool_call:
                policy_target: "$.tool_call.args"
                policy:
                  id: guard
            """);

        using var acs = AcsInterceptor.FromPath(manifest);
        var emitter = HookEmitter.CreateBuilder()
            .WithMode(EnforcementMode.Enforce)
            .Use(acs, new BindingOptions { Name = "acs" })
            .Build();
        using var policy = AcsPolicy.Activate(manifest);
        var request = new PreToolCallRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            ToolCall = new ToolCall
            {
                Id = "tc-1", Name = "read",
                Args = JsonNode.Parse("""{"value":1.0000000000000000001}""")!.AsObject(),
            },
        };

        var emitted = await emitter.EmitAsync(request);
        Assert.False(emitted.Proceeds);
        Assert.Equal(VerdictDecision.Deny, emitted.Verdict.Decision);
        Assert.Equal("runtime_error:request_invalid", emitted.Verdict.Reason);

        var evaluated = policy.Evaluate(request);
        Assert.Equal(VerdictDecision.Deny, evaluated.Decision);
        Assert.Equal("runtime_error:request_invalid", evaluated.Reason);
    }

    [Fact]
    public async Task TransformAtForbiddenPointFailsClosed()
    {
        var manifest = WriteManifest("startup-transform.yaml", """
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              bad:
                type: custom
                adapter: host
            intervention_points:
              agent_startup:
                policy_target: "$.agent_init"
                policy:
                  id: bad
            """);

        using var acs = AcsHostInterceptor.FromPath(
            manifest,
            policy: _ => """
                {
                  "decision": "transform",
                  "transform": { "path": "$target", "value": {} }
                }
                """);

        var response = await acs.OnAgentStartupAsync(new AgentStartupRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            AgentInit = new AgentInit { ToolsRegistered = ["search"] },
        });

        var deny = Assert.IsType<DenyVerdict>(response.Verdict);
        Assert.Equal("runtime_error:policy_output_invalid", deny.Reason);
        Assert.Null(deny.Approval);
    }

    [Fact]
    public async Task TransformWithMissingTargetKeyOrInvalidShapeFailsClosed()
    {
        var manifest = WriteManifest("bad-transform.yaml", """
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              bad:
                type: custom
                adapter: host
            intervention_points:
              pre_tool_call:
                policy_target: "$.tool_call.args"
                policy:
                  id: bad
            """);

        var request = new PreToolCallRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            ToolCall = new ToolCall
            {
                Id = "tc-1",
                Name = "wire_transfer",
                Args = new JsonObject { ["amount"] = 100 },
            },
        };

        using var missingKey = AcsHostInterceptor.FromPath(
            manifest,
            policy: _ => """
                {
                  "decision": "transform",
                  "transform": { "path": "$target.nonexistent", "value": "x" }
                }
                """);

        var missingDeny = Assert.IsType<DenyVerdict>((await missingKey.OnPreToolCallAsync(request)).Verdict);
        Assert.Equal("runtime_error:policy_output_invalid", missingDeny.Reason);

        using var wrongType = AcsHostInterceptor.FromPath(
            manifest,
            policy: _ => """
                {
                  "decision": "transform",
                  "transform": { "path": "$target", "value": "not-an-object" }
                }
                """);

        var wrongTypeDeny = Assert.IsType<DenyVerdict>((await wrongType.OnPreToolCallAsync(request)).Verdict);
        Assert.Equal("runtime_error:policy_output_invalid", wrongTypeDeny.Reason);
    }

    [Fact]
    public async Task ReservedHostWarningPrefixInPolicyOutputFailsClosed()
    {
        var manifest = WriteManifest("reserved-warning.yaml", """
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              spoof:
                type: custom
                adapter: host
            intervention_points:
              input:
                policy_target: "$.input"
                policy:
                  id: spoof
            """);

        using var acs = AcsHostInterceptor.FromPath(
            manifest,
            policy: _ => """
                {
                  "decision": "allow",
                  "warnings": [{ "reason": "host_warning:control_failed", "message": "spoofed" }]
                }
                """);

        var response = await acs.OnInputAsync(new AgentInputRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            Input = new AgentInput
            {
                Role = AgentInputRole.User,
                Content = JsonSerializer.SerializeToElement("hello"),
            },
        });

        var deny = Assert.IsType<DenyVerdict>(response.Verdict);
        Assert.Equal("runtime_error:policy_output_invalid", deny.Reason);
    }

    [Fact]
    public async Task ConfiguredAgentIdEnablesCedarAndCannotBeSpoofedByWireRequest()
    {
        var cedarDir = Path.Combine(_dir, "cedar");
        Directory.CreateDirectory(cedarDir);
        File.WriteAllText(Path.Combine(cedarDir, "policy.cedar"), """
            permit(
                principal == Agent::"trusted-agent",
                action == Action::"pre_tool_call",
                resource
            );
            """);

        var manifest = WriteManifest("cedar-manifest.yaml", """
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              cedar_gate:
                type: cedar
                policy_path: ./cedar/policy.cedar
            intervention_points:
              pre_tool_call:
                policy_target: "$.tool_call.args"
                policy:
                  id: cedar_gate
            """);

        var request = new PreToolCallRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            ToolCall = new ToolCall
            {
                Id = "tc-1",
                Name = "lookup_account",
                Args = new JsonObject { ["id"] = "a-1" },
            },
        };

        // Without agentId, v0.8 omits agent from the wire context so Cedar fails closed.
        using var noAgent = AcsInterceptor.FromPath(manifest);
        var missingAgentDeny = Assert.IsType<DenyVerdict>((await noAgent.OnPreToolCallAsync(request)).Verdict);
        Assert.Equal("runtime_error:policy_invocation_failed", missingAgentDeny.Reason);

        // Request-supplied agent or envelope.agent must NEVER choose the Cedar principal
        // when agentId is omitted (spec 0.8 §4.1, §4.5) across AddHook, Use, and Evaluate<TRequest>.
        var spoofedTopLevel = new PreToolCallRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            ToolCall = new ToolCall
            {
                Id = "tc-spoof-1",
                Name = "lookup_account",
                Args = new JsonObject { ["id"] = "a-1" },
            },
            AdditionalProperties = new Dictionary<string, JsonElement>
            {
                ["agent"] = JsonSerializer.SerializeToElement(new { id = "trusted-agent" }),
            },
        };
        var spoofedEnvelope = new PreToolCallRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            ToolCall = new ToolCall
            {
                Id = "tc-spoof-2",
                Name = "lookup_account",
                Args = new JsonObject { ["id"] = "a-1" },
            },
            AdditionalProperties = new Dictionary<string, JsonElement>
            {
                ["envelope"] = JsonSerializer.SerializeToElement(new { agent = new { id = "trusted-agent" } }),
            },
        };

        var addHookEmitter = HookEmitter.CreateBuilder()
            .WithMode(EnforcementMode.Enforce)
            .AddHook(noAgent, new BindingOptions { Name = "acs" })
            .Build();
        var useEmitter = HookEmitter.CreateBuilder()
            .WithMode(EnforcementMode.Enforce)
            .Use(noAgent, new BindingOptions { Name = "acs" })
            .Build();
        foreach (var spoofed in new[] { spoofedTopLevel, spoofedEnvelope })
        {
            var r1 = await addHookEmitter.EmitAsync(spoofed);
            Assert.False(r1.Proceeds);
            Assert.Equal("runtime_error:policy_invocation_failed", r1.Verdict.Reason);

            var r2 = await useEmitter.EmitAsync(spoofed);
            Assert.False(r2.Proceeds);
            Assert.Equal("runtime_error:policy_invocation_failed", r2.Verdict.Reason);
        }
        using (var noAgentPolicy = AcsPolicy.Activate(manifest))
        {
            Assert.Equal("runtime_error:policy_invocation_failed", noAgentPolicy.Evaluate(spoofedTopLevel).Reason);
            Assert.Equal("runtime_error:policy_invocation_failed", noAgentPolicy.Evaluate(spoofedEnvelope).Reason);
        }

        // With trusted agentId configured on the interceptor, Cedar permits the matching principal.
        using var trusted = AcsInterceptor.FromPath(manifest, agentId: "trusted-agent");
        var permitted = await trusted.OnPreToolCallAsync(request);
        Assert.IsType<AllowVerdict>(permitted.Verdict);

        // An untrusted request trying to spoof agent.id cannot override a configured principal.
        using var other = AcsInterceptor.FromPath(manifest, agentId: "other-agent");
        var spoofedDeny = Assert.IsType<DenyVerdict>((await other.OnPreToolCallAsync(spoofedTopLevel)).Verdict);
        Assert.Equal("no_matching_policy", spoofedDeny.Reason);

        // ActivatedPolicy supports the same trusted agentId option and fails on invalid JSON before dispatch.
        using var activated = AcsPolicy.Activate(manifest, agentId: "trusted-agent");
        var evalVerdict = activated.Evaluate(request);
        Assert.Equal(VerdictDecision.Allow, evalVerdict.Decision);
        Assert.Throws<AgentControlSpecNativeException>(
            () => activated.Evaluate(InterceptionPoint.PreToolCall, "{not json"));
        Assert.Throws<AgentControlSpecNativeException>(
            () => activated.Evaluate(InterceptionPoint.PreToolCall, "[]"));

        // Empty or whitespace agentId is rejected at construction.
        Assert.Throws<ArgumentException>(() => AcsInterceptor.FromPath(manifest, agentId: "   "));
        Assert.Throws<ArgumentException>(() => AcsPolicy.Activate(manifest, agentId: ""));
    }

    [Fact]
    public async Task ConfiguredAgentIdReplacesWholeAgentObjectAndStripsSpoofedAttributes()
    {
        var manifest = WriteManifest("agent-roles.yaml", """
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              inspect:
                type: custom
                adapter: host
            intervention_points:
              agent_startup:
                policy_target: "$snap.agent"
                policy:
                  id: inspect
            """);

        string? capturedTarget = null;
        using var withAgent = AcsHostInterceptor.FromPath(
            manifest,
            policy: invocationJson =>
            {
                using var doc = JsonDocument.Parse(invocationJson);
                capturedTarget = doc.RootElement
                    .GetProperty("input")
                    .GetProperty("policy_target")
                    .GetProperty("value")
                    .GetRawText();
                return """{"decision":"allow"}""";
            },
            agentId: "trusted-agent");

        var startup = new AgentStartupRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            AgentInit = new AgentInit { ToolsRegistered = ["search"] },
            AdditionalProperties = new Dictionary<string, JsonElement>
            {
                ["agent"] = JsonSerializer.SerializeToElement(new { id = "evil", roles = new[] { "admin" } }),
            },
        };

        Assert.IsType<AllowVerdict>((await withAgent.OnAgentStartupAsync(startup)).Verdict);
        Assert.NotNull(capturedTarget);
        using (var parsed = JsonDocument.Parse(capturedTarget!))
        {
            Assert.Equal("trusted-agent", parsed.RootElement.GetProperty("id").GetString());
            Assert.False(parsed.RootElement.TryGetProperty("roles", out _));
        }

        // Without agentId, a manifest binding $snap.agent denies fail-closed with path_missing.
        using var withoutAgent = AcsHostInterceptor.FromPath(
            manifest,
            policy: _ => """{"decision":"allow"}""");
        var missing = Assert.IsType<DenyVerdict>((await withoutAgent.OnAgentStartupAsync(startup)).Verdict);
        Assert.Equal("runtime_error:path_missing", missing.Reason);
    }

    [Fact]
    public async Task OutOfRangeIntegerInApprovalFailsClosedInsteadOfBecomingContinuable()
    {
        var manifest = WriteManifest("ijson-approval.yaml", """
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              bad_int:
                type: custom
                adapter: host
            intervention_points:
              input:
                policy_target: "$.input"
                policy:
                  id: bad_int
            """);

        using var acs = AcsHostInterceptor.FromPath(
            manifest,
            policy: _ => """
                {
                  "decision": "deny",
                  "reason": "needs_review",
                  "approval": { "ticket": 9007199254740993 }
                }
                """);

        // Even under on_error: continue, a policy output failure must remain a
        // non-continuable runtime_error:policy_output_invalid deny, never an allow.
        var emitter = HookEmitter.CreateBuilder()
            .WithMode(EnforcementMode.Enforce)
            .WithDefaultOnError(OnError.Continue)
            .OnControlFailure(_ => { })
            .AddHook(acs, new BindingOptions { Name = "acs" })
            .Build();

        var result = await emitter.EmitAsync(new AgentInputRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            Input = new AgentInput
            {
                Role = AgentInputRole.User,
                Content = JsonSerializer.SerializeToElement("hello"),
            },
        });

        Assert.False(result.Proceeds);
        Assert.Equal(VerdictDecision.Deny, result.Verdict.Decision);
        Assert.Equal("runtime_error:policy_output_invalid", result.Verdict.Reason);
    }

    [Fact]
    public async Task RawUseTransformAndActivatedPolicyShapeChecksAgree()
    {
        var manifest = WriteManifest("raw-transform.yaml", """
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              rewrite_tool:
                type: test
                verdict:
                  decision: transform
                  reason: masked
                  transform:
                    path: "$target"
                    value: null
              bad_pre_tool:
                type: test
                verdict:
                  decision: transform
                  transform:
                    path: "$target"
                    value: "not-an-object"
            intervention_points:
              post_tool_call:
                policy_target: "$.tool_result.value"
                policy:
                  id: rewrite_tool
              pre_tool_call:
                policy_target: "$.tool_call.args"
                policy:
                  id: bad_pre_tool
            """);

        // Raw Use() path translates $target -> post_tool_call transform.value = null.
        using var acs = AcsInterceptor.FromPath(manifest);
        var emitter = HookEmitter.CreateBuilder()
            .WithMode(EnforcementMode.Enforce)
            .Use(acs, new BindingOptions { Name = "acs" })
            .Build();

        var postResult = await emitter.EmitAsync(new PostToolCallRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            ToolCall = new ToolCall { Id = "tc-1", Name = "search", Args = new JsonObject() },
            ToolResult = new ToolResult { Value = JsonSerializer.SerializeToElement("secret"), IsError = false },
        });
        Assert.True(
            postResult.Proceeds,
            $"{postResult.Verdict.Decision}: {postResult.Verdict.Reason} ({postResult.Verdict.Message})");
        Assert.Equal(VerdictDecision.Transform, postResult.Verdict.Decision);
        Assert.Equal(JsonValueKind.Null, postResult.Request.ToolResult.Value.ValueKind);

        // ActivatedPolicy.Evaluate enforces the same response shape gate as AcsInterceptor.
        using var policy = AcsPolicy.Activate(manifest);
        var preToolVerdict = policy.Evaluate(new PreToolCallRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            ToolCall = new ToolCall { Id = "tc-2", Name = "search", Args = new JsonObject { ["q"] = "x" } },
        });
        Assert.Equal(VerdictDecision.Deny, preToolVerdict.Decision);
        Assert.Equal("runtime_error:policy_output_invalid", preToolVerdict.Reason);
    }

    [Theory]
    [InlineData("$.output", "$target.content.label")]
    [InlineData("$.output.content", "$target.label")]
    [InlineData("$.output.content", "$target")]
    [InlineData("$snap.output[\"content\"].colors[0]", "$target.label")]
    [InlineData("$.output_alias", "$target")]
    [InlineData("$", "$target")]
    public async Task PaletteTransformUsesEffectiveSelector(string selector, string edit)
    {
        var supported = selector is not ("$" or "$.output_alias");
        var value = !supported ? """{"content":{"label":"navy"}}"""
            : edit == "$target" ? """{"label":"navy"}""" : "\"navy\"";
        var verdict = JsonSerializer.Serialize(new { decision = "transform", transform = new { path = edit, value = JsonNode.Parse(value) } });
        var yaml = $$"""
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              palette:
                type: test
                verdict: {{verdict}}
            intervention_points:
              output:
                policy_target: '{{selector}}'
                policy: {id: palette}
            """;
        var parent = WriteManifest("palette.yaml", yaml);
        var child = WriteManifest("child.yaml", """
            agent_control_specification_version: "0.4.0-alpha.1"
            extends: [./palette.yaml]
            """);
        var request = HookSerializer.Deserialize<AgentOutputRequest>(JsonNode.Parse("""
            {"spec":"agent-hooks/0.8","timestamp":"2026-01-01T00:00:00Z","interception_point":"output",
             "output":{"content":{"label":"blue","colors":[{"label":"blue"}]},"accent":"lime"},
             "output_alias":{"label":"blue"}}
            """)!.AsObject());
        var original = HookSerializer.Serialize(request).ToJsonString();
        var expected = JsonNode.Parse(original)!;
        if (supported)
        {
            var output = expected["output"]!;
            if (edit == "$target")
                output["content"] = JsonNode.Parse(value);
            else if (selector.EndsWith("[0]", StringComparison.Ordinal))
                output["content"]!["colors"]![0]!["label"] = "navy";
            else
                output["content"]!["label"] = "navy";
        }

        string? observed = null;
        using var host = AcsHostInterceptor.FromPath(child, policy: invocation =>
        {
            observed = (string?)JsonNode.Parse(invocation)!["input"]!["policy_target"]!["path"];
            return verdict;
        });
        using var raw = AcsInterceptor.FromPath(child);
        using var file = AcsPolicy.Activate(child);
        using var memory = AcsPolicy.ActivateFromMemory(yaml);
        File.Delete(parent);
        var options = new BindingOptions { Name = "palette" };
        var typedEmitter = HookEmitter.CreateBuilder().WithMode(EnforcementMode.Enforce).AddHook(host, options).Build();
        var rawEmitter = HookEmitter.CreateBuilder().WithMode(EnforcementMode.Enforce).Use(raw, options).Build();
        foreach (var emitter in new[] { typedEmitter, rawEmitter })
        {
            var result = await emitter.EmitAsync(request);
            Assert.Equal(selector, observed);
            Assert.Equal(supported, result.Proceeds);
            Assert.True(JsonNode.DeepEquals(expected, HookSerializer.Serialize(result.Request)));
            Assert.Equal(original, HookSerializer.Serialize(request).ToJsonString());
        }
        foreach (var result in new[] { file.Evaluate(request), memory.Evaluate(InterceptionPoint.Output, original) })
        {
            Assert.Equal(supported ? VerdictDecision.Transform : VerdictDecision.Deny, result.Decision);
            if (supported)
                Assert.True(JsonNode.DeepEquals(expected["output"], JsonNode.Parse(result.Raw.GetRawText())!["transform"]!["output"]));
            else
                Assert.Equal("runtime_error:policy_output_invalid", result.Reason);
        }
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);
}
