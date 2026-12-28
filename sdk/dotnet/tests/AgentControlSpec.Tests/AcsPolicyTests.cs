// Copyright (c) Microsoft. All rights reserved.

// The activated-policy contract: a policy version readied once, then
// evaluated by name, concurrently, until the host releases it.

using System.Text.Json;
using System.Text.Json.Nodes;
using ResponsibleAI.AgentHooks;
using Xunit;

namespace AgentControlSpec.Tests;

public sealed class AcsPolicyTests
{
    private static readonly string Manifest =
        Path.Combine(AppContext.BaseDirectory, "fixtures", "manifest.yaml");

    private static string Context(InterceptionPoint point) => point switch
    {
        InterceptionPoint.Input => HookSerializer.Serialize(new AgentInputRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            Input = new AgentInput
            {
                Role = AgentInputRole.User,
                Content = JsonSerializer.SerializeToElement("hello"),
            },
        }).ToJsonString(),
        InterceptionPoint.Output => HookSerializer.Serialize(new AgentOutputRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            Output = new AgentOutput
            {
                Content = JsonSerializer.SerializeToElement("final answer"),
            },
        }).ToJsonString(),
        InterceptionPoint.PreToolCall => HookSerializer.Serialize(new PreToolCallRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            ToolCall = new ToolCall
            {
                Id = "t1",
                Name = "search",
                Args = new JsonObject { ["q"] = "x" },
            },
        }).ToJsonString(),
        InterceptionPoint.AgentStartup => HookSerializer.Serialize(new AgentStartupRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            AgentInit = new AgentInit { ToolsRegistered = ["search"] },
        }).ToJsonString(),
        _ => throw new ArgumentOutOfRangeException(nameof(point)),
    };

    [Fact]
    public void ActivateThenEvaluateReturnsAVerdict()
    {
        using var policy = AcsPolicy.Activate(Manifest);

        var allowed = policy.Evaluate(InterceptionPoint.Input, Context(InterceptionPoint.Input));
        Assert.Equal(VerdictDecision.Allow, allowed.Decision);

        var denied = policy.Evaluate(
            InterceptionPoint.PreToolCall, Context(InterceptionPoint.PreToolCall));
        Assert.Equal(VerdictDecision.Deny, denied.Decision);
        Assert.Equal("blocked_by_policy", denied.Reason);

        var typedAllowed = policy.Evaluate(new AgentInputRequest
        {
            Timestamp = DateTimeOffset.UtcNow,
            Input = new AgentInput
            {
                Role = AgentInputRole.User,
                Content = JsonSerializer.SerializeToElement("hello"),
            },
        });
        Assert.Equal(VerdictDecision.Allow, typedAllowed.Decision);
    }

    [Fact]
    public void InterventionPointsAreTheOnesTheManifestBinds()
    {
        using var policy = AcsPolicy.Activate(Manifest);

        Assert.Equal(
            new[]
            {
                InterceptionPoint.Input,
                InterceptionPoint.PreToolCall,
                InterceptionPoint.PostToolCall,
                InterceptionPoint.Output,
            }.Order(),
            policy.InterventionPoints.Order());
        Assert.True(policy.Governs(InterceptionPoint.Input));
        Assert.False(policy.Governs(InterceptionPoint.AgentStartup));
    }

    [Fact]
    public void UnboundPointFailsClosedRatherThanThrowing()
    {
        using var policy = AcsPolicy.Activate(Manifest);

        var verdict = policy.Evaluate(
            InterceptionPoint.AgentStartup, Context(InterceptionPoint.AgentStartup));

        Assert.Equal(VerdictDecision.Deny, verdict.Decision);
        Assert.StartsWith("runtime_error:", verdict.Reason);
    }

    [Fact]
    public void UnreadableManifestIsAnActivationError()
    {
        var ex = Assert.Throws<AgentControlSpecNativeException>(
            () => AcsPolicy.Activate("/nonexistent/manifest.yaml"));
        Assert.Contains("manifest", ex.Message);
    }

    [Fact]
    public void DisposeIsIdempotentAndEvaluationAfterItIsRejected()
    {
        var policy = AcsPolicy.Activate(Manifest);
        policy.Dispose();
        policy.Dispose();

        Assert.Throws<ObjectDisposedException>(
            () => policy.Evaluate(InterceptionPoint.Input, Context(InterceptionPoint.Input)));
    }

    [Fact]
    public void ContextMustBeAJsonObject()
    {
        using var policy = AcsPolicy.Activate(Manifest);

        var ex = Assert.Throws<AgentControlSpecNativeException>(
            () => policy.Evaluate(InterceptionPoint.Input, "[]"));
        Assert.Contains("object", ex.Message);
    }

    [Fact]
    public void ConcurrentEvaluationIsSafeAndAgrees()
    {
        // The engine's activated policy is Send + Sync, so one handle
        // serves every thread. What this guards is the wrapper: no
        // shared mutable state, and no torn read of the handle.
        using var policy = AcsPolicy.Activate(Manifest);
        var input = Context(InterceptionPoint.Input);
        var toolCall = Context(InterceptionPoint.PreToolCall);

        const int Threads = 32;
        const int PerThread = 64;
        Parallel.For(0, Threads, new ParallelOptions { MaxDegreeOfParallelism = Threads }, _ =>
        {
            for (var i = 0; i < PerThread; i++)
            {
                Assert.Equal(
                    VerdictDecision.Allow,
                    policy.Evaluate(InterceptionPoint.Input, input).Decision);
                Assert.Equal(
                    VerdictDecision.Deny,
                    policy.Evaluate(InterceptionPoint.PreToolCall, toolCall).Decision);
            }
        });
    }

    [Fact]
    public async Task DisposeDuringConcurrentEvaluationDoesNotFreeUnderACallInFlight()
    {
        // The failure this would catch is a use-after-free, which shows
        // up as a crashed test host rather than a failed assertion.
        var policy = AcsPolicy.Activate(Manifest);
        var input = Context(InterceptionPoint.Input);
        using var started = new CountdownEvent(8);

        var readers = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            started.Signal();
            for (var i = 0; i < 500; i++)
            {
                try
                {
                    policy.Evaluate(InterceptionPoint.Input, input);
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
            }
        })).ToArray();

        started.Wait();
        policy.Dispose();
        await Task.WhenAll(readers);
    }
}
