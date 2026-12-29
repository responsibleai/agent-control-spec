// Copyright (c) Microsoft. All rights reserved.

// The wrapper contract: manifest-bound evaluation surfaces as
// agent-hooks verdicts, fail-closed on every failure path, and the
// interceptor registers cleanly with an agent-hooks emitter.

using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using ResponsibleAI.AgentHooks;
using Xunit;

namespace AgentControlSpec.Tests;

public sealed class AcsInterceptorTests
{
    private static readonly string Manifest =
        Path.Combine(AppContext.BaseDirectory, "fixtures", "manifest.yaml");

    private static AgentInputRequest InputRequest(string text) => new()
    {
        Timestamp = DateTimeOffset.UtcNow,
        Input = new AgentInput
        {
            Role = AgentInputRole.User,
            Content = JsonSerializer.SerializeToElement(text),
        },
    };

    private static PreToolCallRequest PreToolRequest(string id, string name, JsonObject args) => new()
    {
        Timestamp = DateTimeOffset.UtcNow,
        ToolCall = new ToolCall { Id = id, Name = name, Args = args },
    };

    private static PostToolCallRequest PostToolRequest(string id, string name, JsonObject args, string value) => new()
    {
        Timestamp = DateTimeOffset.UtcNow,
        ToolCall = new ToolCall { Id = id, Name = name, Args = args },
        ToolResult = new ToolResult { Value = JsonSerializer.SerializeToElement(value), IsError = false },
    };

    private static AgentOutputRequest OutputRequest(string text) => new()
    {
        Timestamp = DateTimeOffset.UtcNow,
        Output = new AgentOutput { Content = JsonSerializer.SerializeToElement(text) },
    };

    [Fact]
    public async Task AllowPolicyPermitsInput()
    {
        using var acs = AcsInterceptor.FromPath(Manifest);
        var response = await acs.OnInputAsync(InputRequest("hello"));
        Assert.IsType<AllowVerdict>(response.Verdict);
    }

    [Fact]
    public async Task DenyPolicyBlocksToolCallWithReason()
    {
        using var acs = AcsInterceptor.FromPath(Manifest);
        var response = await acs.OnPreToolCallAsync(
            PreToolRequest("t1", "search", new JsonObject { ["q"] = "x" }));
        var deny = Assert.IsType<DenyVerdict>(response.Verdict);
        Assert.Equal("blocked_by_policy", deny.Reason);
        Assert.Null(deny.Approval);
    }

    [Fact]
    public async Task ApprovalCarryingDenyIsLiftable()
    {
        using var acs = AcsInterceptor.FromPath(Manifest);
        var response = await acs.OnOutputAsync(OutputRequest("final answer"));
        var deny = Assert.IsType<DenyVerdict>(response.Verdict);
        Assert.Equal("requires_human", deny.Reason);
        Assert.NotNull(deny.Approval);
    }

    [Fact]
    public async Task DisposeIsIdempotentAndInterceptAfterItIsRejected()
    {
        var acs = AcsInterceptor.FromPath(Manifest);
        acs.Dispose();
        acs.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(
            async () => await acs.OnInputAsync(InputRequest("hello")));
        Assert.Throws<ObjectDisposedException>(() => acs.Name);
    }

    [Fact]
    public async Task DisposeDuringConcurrentInterceptDoesNotFreeUnderACallInFlight()
    {
        // The failure this would catch is a use-after-free, which shows
        // up as a crashed test host rather than a failed assertion.
        var acs = AcsInterceptor.FromPath(Manifest);
        using var started = new CountdownEvent(8);

        var readers = Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
        {
            started.Signal();
            for (var i = 0; i < 500; i++)
            {
                try
                {
                    await acs.OnInputAsync(InputRequest("hello"));
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
            }
        })).ToArray();

        started.Wait();
        acs.Dispose();
        await Task.WhenAll(readers);
    }

    [Fact]
    public async Task EngineFailureFailsClosedAsRuntimeErrorDeny()
    {
        using var acs = AcsInterceptor.FromPath(Manifest);
        var response = await acs.OnPostToolCallAsync(
            PostToolRequest("t1", "search", new JsonObject { ["q"] = "x" }, "r"));
        var deny = Assert.IsType<DenyVerdict>(response.Verdict);
        Assert.StartsWith("runtime_error:", deny.Reason);
    }

    [Fact]
    public void UnreadableManifestIsAConstructionError()
    {
        var ex = Assert.Throws<AgentControlSpecNativeException>(
            () => AcsInterceptor.FromPath("/nonexistent/manifest.yaml"));
        Assert.Contains("manifest", ex.Message);
    }

    // A custom policy answered by a host dispatcher: nothing is read from
    // disk during evaluation, so the directory can go once the interceptor
    // is built.
    private static string WriteBlockingManifest(string dir)
    {
        var manifest = Path.Combine(dir, "manifest.yaml");
        File.WriteAllText(manifest, """
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              gate:
                type: custom
                adapter: host
            intervention_points:
              input:
                policy_target: "$.input"
                policy:
                  id: gate
              pre_tool_call:
                policy_target: "$.tool_call.args"
                policy:
                  id: gate
            """);
        return manifest;
    }

    [Fact]
    public async Task CancellationStopsTheWaitNotTheEvaluation()
    {
        // The token ends the caller's wait. It cannot reach into native
        // code, so the dispatcher the engine is inside keeps running, the
        // interceptor stays alive under it, and the call finishes once the
        // dispatcher returns.
        var dir = Directory.CreateTempSubdirectory("acs-cancel").FullName;
        try
        {
            using var inDispatcher = new ManualResetEventSlim();
            using var release = new ManualResetEventSlim();
            using var finished = new ManualResetEventSlim();
            var calls = 0;
            var interceptor = AcsHostInterceptor.FromPath(
                WriteBlockingManifest(dir),
                policy: _ =>
                {
                    Interlocked.Increment(ref calls);
                    inDispatcher.Set();
                    release.Wait(TimeSpan.FromSeconds(10));
                    finished.Set();
                    return """{"decision":"allow"}""";
                });
            var req = InputRequest("hello");

            // Cancel only once the dispatcher is known to be blocked, so
            // the test measures the wait ending and not a work item that
            // never started.
            using var cts = new CancellationTokenSource();
            var call = interceptor.OnInputAsync(req, cts.Token);
            Assert.True(inDispatcher.Wait(TimeSpan.FromSeconds(10)), "the dispatcher never ran");
            var sw = Stopwatch.StartNew();
            cts.Cancel();
            var cancelled = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
            sw.Stop();

            Assert.Equal(cts.Token, cancelled.CancellationToken);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"cancellation took {sw.Elapsed}");
            Assert.False(finished.IsSet, "the dispatcher returned before the token fired");

            // A token already cancelled never reaches the engine.
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                async () => await interceptor.OnInputAsync(req, new CancellationToken(canceled: true)));
            Assert.Equal(1, Volatile.Read(ref calls));

            release.Set();
            Assert.True(finished.Wait(TimeSpan.FromSeconds(10)), "the abandoned call did not finish");
            interceptor.Dispose();
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task CancellationDuringContextSerializationSkipsEvaluation()
    {
        var dir = Directory.CreateTempSubdirectory("acs-cancel-snapshot").FullName;
        try
        {
            using var cts = new CancellationTokenSource();
            var calls = 0;
            using var interceptor = AcsHostInterceptor.FromPath(
                WriteBlockingManifest(dir),
                policy: _ =>
                {
                    Interlocked.Increment(ref calls);
                    return """{"decision":"allow"}""";
                },
                maxConcurrency: 1);

            var options = new JsonSerializerOptions { TypeInfoResolver = new DefaultJsonTypeInfoResolver() };
            options.Converters.Add(new CancelOnWriteConverter(cts));
            var wireRequest = HookSerializer.Serialize(InputRequest("cancelled"));
            wireRequest["input"]!["content"] = JsonValue.Create(
                "cancelled", (JsonTypeInfo<string>)options.GetTypeInfo(typeof(string)));
            var call = new HookCall(InterceptionPoint.Input, wireRequest, TimeSpan.FromSeconds(10));
            Assert.False(cts.IsCancellationRequested);

            var cancelled = await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => interceptor.InterceptAsync(call, cts.Token));

            Assert.Equal(cts.Token, cancelled.CancellationToken);
            var next = await interceptor.InterceptAsync(
                new HookCall(
                    InterceptionPoint.Input,
                    HookSerializer.Serialize(InputRequest("next")),
                    TimeSpan.FromSeconds(10)));
            var responded = Assert.IsType<HookOutcome.Responded>(next);
            Assert.Equal("allow", responded.Body["verdict"]?["decision"]?.GetValue<string>());
            Assert.Equal(1, Volatile.Read(ref calls));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task CancellationDuringTypedRequestSerializationSkipsEvaluation()
    {
        var dir = Directory.CreateTempSubdirectory("acs-cancel-typed-snapshot").FullName;
        try
        {
            using var cts = new CancellationTokenSource();
            var calls = 0;
            using var interceptor = AcsHostInterceptor.FromPath(
                WriteBlockingManifest(dir),
                policy: _ =>
                {
                    Interlocked.Increment(ref calls);
                    return """{"decision":"allow"}""";
                },
                maxConcurrency: 1);

            var args = new JsonObject
            {
                ["q"] = JsonValue.Create(new CancelOnRead(cts)),
            };
            var req = PreToolRequest("t1", "search", args);
            Assert.False(cts.IsCancellationRequested);

            var cancelled = await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => interceptor.OnPreToolCallAsync(req, cts.Token));

            Assert.Equal(cts.Token, cancelled.CancellationToken);
            var next = await interceptor.OnPreToolCallAsync(
                PreToolRequest("t2", "search", new JsonObject { ["q"] = "next" }));
            Assert.IsType<AllowVerdict>(next.Verdict);
            Assert.Equal(1, Volatile.Read(ref calls));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private sealed class CancelOnWriteConverter(CancellationTokenSource cts) : JsonConverter<string>
    {
        public override string Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options) =>
            throw new NotSupportedException();

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
        {
            cts.Cancel();
            writer.WriteStringValue(value);
        }
    }

    private sealed class CancelOnRead(CancellationTokenSource cts)
    {
        public string Value
        {
            get
            {
                cts.Cancel();
                return "cancelled";
            }
        }
    }

    [Fact]
    public void MaxConcurrencyMustBeAtLeastOne()
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            () => AcsInterceptor.FromPath(Manifest, maxConcurrency: 0));
        Assert.Throws<ArgumentOutOfRangeException>(
            () => AcsHostInterceptor.FromPath(Manifest, maxConcurrency: -1));
    }

    [Fact]
    public async Task RegistersWithAnAgentHooksEmitterEndToEnd()
    {
        using var acs = AcsInterceptor.FromPath(Manifest, name: "acs");
        var emitter = HookEmitter.CreateBuilder()
            .WithMode(EnforcementMode.Enforce)
            .AddHook(acs, new BindingOptions { Name = "acs" })
            .Build();

        var allowed = await emitter.EmitAsync(InputRequest("hello"));
        Assert.True(allowed.Proceeds);
        Assert.Equal(VerdictDecision.Allow, allowed.Verdict.Decision);

        var denied = await emitter.EmitAsync(
            PreToolRequest("t1", "search", new JsonObject { ["q"] = "x" }));
        Assert.False(denied.Proceeds);
        Assert.Equal(VerdictDecision.Deny, denied.Verdict.Decision);
        Assert.Equal("blocked_by_policy", denied.Verdict.Reason);
        Assert.Equal(0, denied.Record.DecidedBy);
        Assert.Equal("jcs-sha256", denied.Record.IdentityProvider);
    }

    [Fact]
    public async Task RegistersAsRawHookInterceptorWithAnAgentHooksEmitter()
    {
        using var acs = AcsInterceptor.FromPath(Manifest, name: "acs");
        var emitter = HookEmitter.CreateBuilder()
            .WithMode(EnforcementMode.Enforce)
            .Use(acs, new BindingOptions { Name = "acs" })
            .Build();

        var allowed = await emitter.EmitAsync(InputRequest("hello"));
        Assert.True(allowed.Proceeds);
        Assert.Equal(VerdictDecision.Allow, allowed.Verdict.Decision);

        var denied = await emitter.EmitAsync(
            PreToolRequest("t1", "search", new JsonObject { ["q"] = "x" }));
        Assert.False(denied.Proceeds);
        Assert.Equal(VerdictDecision.Deny, denied.Verdict.Decision);
        Assert.Equal("blocked_by_policy", denied.Verdict.Reason);
    }
}
