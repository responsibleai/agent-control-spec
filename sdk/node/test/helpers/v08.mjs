// Copyright (c) Microsoft. All rights reserved.

const DEFAULT_TIMESTAMP = "2026-01-01T00:00:00Z";
const SPEC = "agent-hooks/0.8";

export class V08ContextBuilder {
  input(content = "hello", role = "user") {
    return {
      spec: SPEC,
      timestamp: DEFAULT_TIMESTAMP,
      interception_point: "input",
      input: { role, content },
    };
  }

  output(content = "final answer") {
    return {
      spec: SPEC,
      timestamp: DEFAULT_TIMESTAMP,
      interception_point: "output",
      output: { content },
    };
  }

  preToolCall(callId = "t1", name = "search", args = {}) {
    return {
      spec: SPEC,
      timestamp: DEFAULT_TIMESTAMP,
      interception_point: "pre_tool_call",
      tool_call: { id: callId, name, args },
    };
  }

  postToolCall(callId = "t1", name = "search", args = {}, value = "r", isError = false) {
    return {
      spec: SPEC,
      timestamp: DEFAULT_TIMESTAMP,
      interception_point: "post_tool_call",
      tool_call: { id: callId, name, args },
      tool_result: { value, is_error: isError },
    };
  }

  preModelCall(model = "test-model", messages = [{ role: "user", content: "hello" }]) {
    const modelObj = typeof model === "string" ? { id: model } : model;
    return {
      spec: SPEC,
      timestamp: DEFAULT_TIMESTAMP,
      interception_point: "pre_model_call",
      model: modelObj,
      messages,
    };
  }

  postModelCall(model = "test-model", content = "ok", toolCalls = [], finishReason = "stop") {
    const modelObj = typeof model === "string" ? { id: model } : model;
    return {
      spec: SPEC,
      timestamp: DEFAULT_TIMESTAMP,
      interception_point: "post_model_call",
      model: modelObj,
      response: { content, tool_calls: toolCalls, finish_reason: finishReason },
    };
  }
}

export function withTimeout(promise, ms) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      resolve({ decision: "deny", reason: "host_error:interceptor_timeout" });
    }, ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}
