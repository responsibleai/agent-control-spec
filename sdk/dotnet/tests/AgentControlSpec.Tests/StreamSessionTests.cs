// Copyright (c) Microsoft. All rights reserved.

// Streaming reaches .NET through the C ABI, so these run the real engine.
// They are the .NET half of a suite that asserts the same scenarios in
// every supported language.

using System.Linq;
using System.Text.Json;
using AgentControlSpec;
using ResponsibleAI.AgentHooks;
using Xunit;

namespace AgentControlSpec.Tests;

public sealed class StreamSessionTests
{
    [Fact]
    public void AClearedSpanReleasesUpToItsEnd()
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);

        Assert.Equal(5, session.ObserveText(StreamSourceType.ModelGenerated, "hello"));
        Assert.Equal(0, session.SafeOffset(StreamTrack.Response));

        session.RecordOutcome("pii", StreamSourceType.ModelGenerated, 0, 5, SegmentOutcome.Cleared);

        Assert.Equal(5, session.Advance(StreamTrack.Response));
        Assert.Equal(5, session.SafeOffset(StreamTrack.Response));
        Assert.Equal(0, session.Pending(StreamTrack.Response));

        var completion = session.Finish();
        Assert.Equal("complete", completion.Reason.Kind);
        Assert.True(completion.IsClean);
        Assert.False(completion.Transformed);
    }

    [Fact]
    public void ARefusalEndsTheSessionAndStillReportsHowFarItGot()
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);
        session.ObserveText(StreamSourceType.ModelGenerated, "hello world");
        session.RecordOutcome("pii", StreamSourceType.ModelGenerated, 0, 5, SegmentOutcome.Cleared);
        session.Advance(StreamTrack.Response);
        Assert.Equal(5, session.SafeOffset(StreamTrack.Response));

        session.RecordOutcome("pii", StreamSourceType.ModelGenerated, 5, 11, SegmentOutcome.Denied);

        Assert.True(session.IsEnded);
        Assert.Null(session.SafeOffset(StreamTrack.Response));

        // The audit path: the offset the stream reached survives settlement.
        Assert.Equal(5, session.Watermark(StreamTrack.Response).Confirmed);

        var reason = session.EndReason;
        Assert.NotNull(reason);
        Assert.Equal("denied", reason!.Kind);
        Assert.Equal("pii", reason.Task);
        Assert.Equal("response", reason.Track);
        Assert.False(session.Finish().IsClean);
    }

    [Fact]
    public void EveryTaskMustClearASpanBeforeItReleases()
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii", "harm"]);
        session.ObserveText(StreamSourceType.ModelGenerated, "hello");

        session.RecordOutcome("pii", StreamSourceType.ModelGenerated, 0, 5, SegmentOutcome.Cleared);
        Assert.Null(session.Advance(StreamTrack.Response));
        Assert.Equal(0, session.SafeOffset(StreamTrack.Response));

        session.RecordOutcome("harm", StreamSourceType.ModelGenerated, 0, 5, SegmentOutcome.Cleared);
        Assert.Equal(5, session.Advance(StreamTrack.Response));
        Assert.Equal(5, session.SafeOffset(StreamTrack.Response));
    }

    [Fact]
    public void ObserveTextCountsRunesNotUtf16CodeUnits()
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);

        // One astral-plane scalar. .NET stores it as two UTF-16 code units,
        // so a host counting string.Length would release twice what was
        // evaluated.
        const string Emoji = "\U0001F600";
        Assert.Equal(2, Emoji.Length);
        Assert.Equal(1, session.ObserveText(StreamSourceType.ModelGenerated, Emoji));
    }

    [Fact]
    public void APayloadOnAnUnmediatedTrackIsRefused()
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);

        // No task mediates the request track, so nothing would ever clear
        // text sent there. The engine refuses the payload rather than
        // releasing it unevaluated.
        var error = Assert.Throws<AgentControlSpecNativeException>(() =>
            session.ObserveText(StreamSourceType.UserRequest, "hi"));
        Assert.Contains("unmediated", error.Message);
        Assert.Empty(session.Watermark(StreamTrack.Request).Tasks);
    }

    [Fact]
    public void TheTwoTracksAccountIndependently()
    {
        using var session = new StreamSession(
            SafetyLevel.Blocking, requestTasks: ["pii"], responseTasks: ["pii"]);

        session.ObserveText(StreamSourceType.UserRequest, "abc");
        session.ObserveText(StreamSourceType.ModelGenerated, "defghi");

        session.RecordOutcome("pii", StreamSourceType.UserRequest, 0, 3, SegmentOutcome.Cleared);
        session.Advance(StreamTrack.Request);

        Assert.Equal(3, session.SafeOffset(StreamTrack.Request));
        Assert.Equal(0, session.SafeOffset(StreamTrack.Response));
        Assert.Equal(6, session.Watermark(StreamTrack.Response).Received);
    }

    [Fact]
    public void AResumedStreamStartsFromItsRecordedOffsets()
    {
        using var session = new StreamSession(
            SafetyLevel.Blocking, responseTasks: ["pii"], responseStartRuneOffset: 10);

        Assert.Equal(10, session.Config.ResponseStartRuneOffset);
        session.ObserveText(StreamSourceType.ModelGenerated, "abc");
        Assert.Equal(13, session.Watermark(StreamTrack.Response).Received);
    }

    [Fact]
    public void ARewriteIsTerminalAndReportsItself()
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);
        session.ObserveText(StreamSourceType.ModelGenerated, "hello");

        session.RecordOutcome("pii", StreamSourceType.ModelGenerated, 0, 5, SegmentOutcome.Transformed);

        Assert.True(session.IsEnded);
        Assert.True(session.Transformed);
        Assert.Equal("rewritten", session.EndReason!.Kind);
        Assert.Null(session.SafeOffset(StreamTrack.Response));
    }

    [Theory]
    [InlineData("{decision: allow}", "complete")]
    [InlineData("{decision: deny, reason: blocked}", "denied")]
    [InlineData("{decision: deny, reason: blocked, approval: {}}", "denied")]
    [InlineData("{decision: transform, transform: {path: '$target', value: navy}}", "rewritten")]
    public void AHookVerdictFeedsBackWithoutLegacyJson(string policyVerdict, string expectedEnd)
    {
        using var policy = AcsPolicy.ActivateFromMemory($$"""
            agent_control_specification_version: "0.4.0-alpha.1"
            policies:
              gate:
                type: test
                verdict: {{policyVerdict}}
            intervention_points:
              post_model_call:
                policy_target: "$.response.content"
                policy: {id: gate}
            """);
        var verdict = policy.Evaluate(new PostModelCallRequest
        {
            Timestamp = DateTimeOffset.UnixEpoch,
            Model = new ModelInfo { Id = "demo" },
            Response = new ModelResponse
            {
                Content = JsonSerializer.SerializeToElement("hello"),
                ToolCalls = [],
                FinishReason = "stop",
            },
        });
        if (policyVerdict.Contains("approval", StringComparison.Ordinal))
            Assert.True(verdict.IsLiftable);
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);
        session.ObserveText(StreamSourceType.ModelGenerated, "hello");

        session.RecordVerdict("pii", StreamSourceType.ModelGenerated, 0, 5, verdict);

        int? released = expectedEnd == "complete" ? 5 : null;
        Assert.Equal(released, session.Advance(StreamTrack.Response));
        Assert.Equal(released, session.SafeOffset(StreamTrack.Response));
        Assert.Equal(expectedEnd, session.Finish().Reason.Kind);
    }

    [Theory]
    [InlineData(VerdictDecision.Allow, null)]
    [InlineData(VerdictDecision.Allow, """{"decision":"deny","reason":"blocked"}""")]
    [InlineData(VerdictDecision.Allow, """{"decision":"allow","warnings":[{"reason":"runtime_error:invalid"}]}""")]
    [InlineData(VerdictDecision.Allow, """{"decision":"deny","decision":"allow"}""")]
    [InlineData(VerdictDecision.Allow, """{"decision":"allow","approval":{}}""")]
    [InlineData(VerdictDecision.Transform, """{"decision":"transform"}""")]
    [InlineData(VerdictDecision.Transform, """{"decision":"transform","transform":{"path":"$target","value":"navy"}}""")]
    public void AnInvalidHookVerdictSettlesWithoutClearing(
        VerdictDecision decision, string? json)
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii", "safety"]);
        session.ObserveText(StreamSourceType.ModelGenerated, "hello");
        session.RecordOutcome("pii", StreamSourceType.ModelGenerated, 0, 5, SegmentOutcome.Cleared);
        var raw = json is null ? default : JsonSerializer.Deserialize<JsonElement>(json);
        var verdict = new HookVerdict(decision, null, null, [], [], null, false, raw);

        Assert.Throws<AgentControlSpecNativeException>(() =>
            session.RecordVerdict("safety", StreamSourceType.ModelGenerated, 0, 5, verdict));
        Assert.Null(session.Advance(StreamTrack.Response));
        Assert.Null(session.SafeOffset(StreamTrack.Response));
        Assert.Equal(0, session.Watermark(StreamTrack.Response).Confirmed);
        Assert.Equal("host_error:verdict_invalid", session.Finish().Reason.Reason);
    }

    [Fact]
    public void AHostAuthoredDenyStillWithholdsTheSpan()
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["safety"]);
        session.ObserveText(StreamSourceType.ModelGenerated, "hello");
        var raw = JsonSerializer.Deserialize<JsonElement>(
            """{"decision":"deny","reason":"host_error:interceptor_timeout"}""");
        var verdict = new HookVerdict(VerdictDecision.Deny, "host_error:interceptor_timeout",
            null, [], [], null, false, raw);

        session.RecordVerdict("safety", StreamSourceType.ModelGenerated, 0, 5, verdict);

        Assert.Null(session.SafeOffset(StreamTrack.Response));
        Assert.Equal("denied", session.Finish().Reason.Kind);
    }

    [Fact]
    public void AnUnknownTaskIsRefusedRatherThanIgnored()
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);
        session.ObserveText(StreamSourceType.ModelGenerated, "hello");

        Assert.Throws<AgentControlSpecNativeException>(() =>
            session.RecordOutcome("nope", StreamSourceType.ModelGenerated, 0, 5, SegmentOutcome.Cleared));
    }

    [Fact]
    public void ASessionThatEvaluatesNothingIsRefused()
    {
        Assert.Throws<AgentControlSpecNativeException>(() => new StreamSession(SafetyLevel.Blocking));
    }

    [Fact]
    public void AnOutcomeReachingUnobservedTextIsRefused()
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);
        session.ObserveText(StreamSourceType.ModelGenerated, "hi");

        Assert.Throws<AgentControlSpecNativeException>(() =>
            session.RecordOutcome("pii", StreamSourceType.ModelGenerated, 0, 99, SegmentOutcome.Cleared));
    }

    [Fact]
    public void ACallAfterDisposeIsRefusedRatherThanReadingFreedMemory()
    {
        var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);
        session.ObserveText(StreamSourceType.ModelGenerated, "hi");
        session.Dispose();

        // The engine's null check cannot catch this. The pointer is not
        // null, only dead, so the handle has to refuse before the call.
        Assert.Throws<ObjectDisposedException>(
            () => session.ObserveText(StreamSourceType.ModelGenerated, "more"));
    }

    [Fact]
    public void TwoThreadsOnOneSessionDoNotLoseObservedRunes()
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);
        const int Each = 5_000;

        var threads = Enumerable.Range(0, 2).Select(_ => new Thread(() =>
        {
            for (var i = 0; i < Each; i++)
            {
                session.Observe(StreamSourceType.ModelGenerated, 1);
            }
        })).ToList();

        foreach (var thread in threads) thread.Start();
        foreach (var thread in threads) thread.Join();

        // A lost observe shortens the received offset, which releases
        // text no task evaluated.
        Assert.Equal(Each * 2, session.Watermark(StreamTrack.Response).Received);
    }

    [Fact]
    public void TextHoldingNulIsRefusedRatherThanTruncated()
    {
        using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);

        // U+0000 is a scalar a model can emit. Marshalled as
        // NUL-terminated UTF-8 it would truncate, and the engine would
        // count 1 where 4 runes arrived.
        Assert.Throws<ArgumentException>(
            () => session.ObserveText(StreamSourceType.ModelGenerated, "a\0bc"));
    }
}
