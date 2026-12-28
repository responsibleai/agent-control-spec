#!/usr/bin/env bash
# Copyright (c) Microsoft. All rights reserved.

# Prove a packed ResponsibleAI.AgentControlSpec really works.
#
# The managed assembly reaches the engine through
# agent_control_spec_ffi. A package that omits the native library still
# restores, still compiles against, and still passes any test run from a
# checkout that happens to have the library on its loader path. It fails
# only in a consumer's process, on the first call.
#
# So this builds a throwaway console app outside the repository,
# restores the packed artifact from a local feed, and calls manifest,
# evaluation and streaming APIs. No LD_LIBRARY_PATH, no engine
# build, nothing from the checkout on the loader path.
#
# published_artifacts.py covers all four languages. This stays separate
# because the release workflow runs it against the artifact it is about
# to push, where the other languages are not in scope.
#
# Usage: dotnet_package.sh <feed-directory> <package-version>

set -euo pipefail

FEED="${1:?usage: dotnet_package.sh <feed-directory> <package-version>}"
VERSION="${2:?usage: dotnet_package.sh <feed-directory> <package-version>}"

# Local restore accepts some dependency bounds that NuGet.org rejects on
# upload: build metadata and single-part prereleases not starting with a letter.
python3 - "$FEED/ResponsibleAI.AgentControlSpec.$VERSION.nupkg" <<'PY'
import sys
import xml.etree.ElementTree as ET
from string import ascii_letters
from zipfile import ZipFile

with ZipFile(sys.argv[1]) as package:
    with package.open("ResponsibleAI.AgentControlSpec.nuspec") as nuspec:
        manifest = ET.parse(nuspec)

for dependency in manifest.findall("./{*}metadata/{*}dependencies//{*}dependency"):
    for bound in dependency.get("version", "").strip("[]()").split(","):
        bound = bound.strip()
        _, _, label = bound.partition("-")
        if "+" in bound or (label and "." not in label and label[0] not in ascii_letters):
            raise SystemExit(f"NuGet.org rejects {dependency.attrib['id']} dependency bound {bound!r}")
PY

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cat >"$WORK/NuGet.config" <<XML
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="$FEED" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="local">
      <package pattern="ResponsibleAI.AgentControlSpec" />
    </packageSource>
    <packageSource key="nuget.org">
      <package pattern="*" />
    </packageSource>
  </packageSourceMapping>
</configuration>
XML

dotnet new console --no-restore -o "$WORK/app" >/dev/null
cat >"$WORK/app/Program.cs" <<'CS'
using AgentControlSpec;
using ResponsibleAI.AgentHooks;
using System.Runtime.InteropServices;
using System.Text.Json;

// A plain entry point: proves the native library resolved at all.
var versions = AcsManifest.SupportedVersions();
if (versions.Count == 0)
{
    throw new InvalidOperationException("no supported manifest versions");
}

var native = NativeLibrary.Load("agent_control_spec_ffi", typeof(AcsManifest).Assembly, null);
try
{
    foreach (var symbol in new[]
    {
        "acs_intercept", "acs_intercept_with_target",
        "acs_policy_evaluate", "acs_policy_evaluate_with_target",
        "acs_stream_session_record_verdict",
    })
    {
        if (NativeLibrary.TryGetExport(native, symbol, out _))
        {
            throw new InvalidOperationException($"the packaged library exports legacy entry point {symbol}");
        }
    }
}
finally
{
    NativeLibrary.Free(native);
}

const string palette = """
    agent_control_specification_version: "0.4.0-alpha.1"
    policies:
      palette:
        type: test
        verdict: {decision: transform, transform: {path: "$target.label", value: navy}}
    intervention_points:
      output: {policy_target: "$.output.content", policy: {id: palette}}
    """;
File.WriteAllText("palette.yaml", palette);
using var hook = AcsInterceptor.FromPath("palette.yaml");
using var policy = AcsPolicy.ActivateFromMemory(palette);
var request = new AgentOutputRequest {
    Timestamp = DateTimeOffset.UnixEpoch,
    Output = new AgentOutput { Content = JsonSerializer.SerializeToElement(new { label = "blue" }) }
};
var response = HookSerializer.Serialize(await hook.OnOutputAsync(request));
var verdict = policy.Evaluate(request);
var transform = verdict.Raw.GetProperty("transform");
if ((string?)response["verdict"]?["transform"]?["output"]?["content"]?["label"] != "navy" ||
    transform.GetProperty("output").GetProperty("content").GetProperty("label").GetString() != "navy")
{
    throw new InvalidOperationException("selected palette transform did not reach output.content");
}

// The streaming session: proves the engine was built with the feature
// its consumers cannot enable for themselves.
using var streamPolicy = AcsPolicy.ActivateFromMemory("""
    agent_control_specification_version: "0.4.0-alpha.1"
    policies:
      rewrite: {type: rego, query: data.stream.verdict}
    intervention_points:
      post_model_call: {policy_target: "$.response.content", policy: {id: rewrite}}
    """, new Dictionary<string, RegoBundle>
{
    ["rewrite"] = new RegoBundle
    {
        Modules = new Dictionary<string, string>
        {
            ["stream.rego"] = """
                package stream
                default verdict := {"decision": "deny"}
                verdict := {"decision": "transform", "transform": {"path": "$target", "value": "navy"}} if {
                    input.policy_target.value == "hello"
                }
                verdict := {"decision": "allow"} if input.policy_target.value == "navy"
                """,
        },
    },
});
PostModelCallRequest ModelRequest(JsonElement content) => new()
{
    Timestamp = DateTimeOffset.UnixEpoch,
    Model = new ModelInfo { Id = "demo" },
    Response = new ModelResponse
    {
        Content = content,
        ToolCalls = [],
        FinishReason = "stop",
    },
};
var streamVerdict = streamPolicy.Evaluate(ModelRequest(JsonSerializer.SerializeToElement("hello")));
using var session = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);
if (session.ObserveText(StreamSourceType.ModelGenerated, "hello") != 5)
{
    throw new InvalidOperationException("observe_text did not count five runes");
}

session.RecordVerdict("pii", StreamSourceType.ModelGenerated, 0, 5, streamVerdict);
if (session.SafeOffset(StreamTrack.Response) is not null || session.Finish().Reason.Kind != "rewritten")
{
    throw new InvalidOperationException("the 0.8 rewrite did not end the stream without releasing the original text");
}

var replacement = streamVerdict.Raw.GetProperty("transform").GetProperty("response").GetProperty("content");
if (streamPolicy.Evaluate(ModelRequest(replacement)).Decision != VerdictDecision.Allow)
{
    throw new InvalidOperationException("the whole replacement was not cleared by the policy");
}

using var wrongPoint = new StreamSession(SafetyLevel.Blocking, responseTasks: ["pii"]);
wrongPoint.ObserveText(StreamSourceType.ModelGenerated, "hello");
try
{
    wrongPoint.RecordVerdict("pii", StreamSourceType.ModelGenerated, 0, 5, verdict);
    throw new InvalidOperationException("an output transform was accepted for a post-model span");
}
catch (AgentControlSpecNativeException)
{
    if (wrongPoint.SafeOffset(StreamTrack.Response) is not null ||
        wrongPoint.Finish().Reason.Reason != "host_error:verdict_invalid")
    {
        throw new InvalidOperationException("the wrong-point verdict did not settle the stream");
    }
}

Console.WriteLine("package verified: 0.8 evaluation and streaming work without legacy exports");
CS

(
  cd "$WORK/app"
  # Never prove a different build that happens to be cached at this version.
  export NUGET_PACKAGES="$WORK/packages"
  dotnet add package ResponsibleAI.AgentControlSpec --version "[$VERSION]"
  dotnet run --nologo
)
