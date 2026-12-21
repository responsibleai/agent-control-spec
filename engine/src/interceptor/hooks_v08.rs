// Copyright (c) Microsoft. All rights reserved.

use crate::{wire, ActivatedPolicy, InterceptionPoint, JsonValue, RuntimeError};
use agent_hooks::v08::{BindingOptions, HookEmitterBuilder, RawHookCall, RawHookOutcome};
use serde_json::json;
#[cfg(feature = "tokio")]
use std::sync::atomic::Ordering;
use std::sync::{atomic::AtomicBool, Arc};
#[cfg(feature = "tokio")]
use std::time::Duration;
use std::time::Instant;

#[cfg(feature = "tokio")]
const MAX_IN_FLIGHT: usize = 8;

pub(crate) fn register_hooks(
    policy: ActivatedPolicy,
    builder: HookEmitterBuilder,
    agent_id: Option<&str>,
    name: &str,
) -> Result<HookEmitterBuilder, RuntimeError> {
    if agent_id.is_some_and(|id| id.trim().is_empty()) {
        return Err(RuntimeError::ManifestInvalid(
            "Agent Hooks agent_id must not be empty or whitespace".into(),
        ));
    }
    let agent_id: Option<Arc<str>> = agent_id.map(Arc::from);
    #[cfg(feature = "tokio")]
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));

    let options = BindingOptions {
        name: Some(name.into()),
        ..BindingOptions::default()
    };
    Ok(builder.on_raw(None, options, move |call| {
        let policy = policy.clone();
        let agent_id = agent_id.clone();
        #[cfg(feature = "tokio")]
        let slots = Arc::clone(&slots);
        async move {
            #[cfg(feature = "tokio")]
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let deadline = match call.timeout_ms {
                    Some(ms) => {
                        let Some(end) = Instant::now().checked_add(Duration::from_millis(ms))
                        else {
                            return wire::deny_hook_response(
                                "runtime_error:acs_async_deadline_invalid",
                                "ACS hook deadline exceeds the supported clock range",
                            )
                            .into();
                        };
                        Some(end)
                    }
                    None => None,
                };
                let Ok(slot) = slots.try_acquire_owned() else {
                    return wire::deny_hook_response(
                        "runtime_error:acs_async_capacity_exceeded",
                        "ACS hook binding has reached its concurrent evaluation limit",
                    )
                    .into();
                };
                let cancelled = Arc::new(AtomicBool::new(false));
                let worker_cancelled = Arc::clone(&cancelled);
                let worker = handle.spawn_blocking(move || {
                    let _slot = slot;
                    evaluate_hook(
                        &policy,
                        call,
                        agent_id.as_deref(),
                        Some(&worker_cancelled),
                        deadline,
                    )
                });
                let _cancel_on_drop = CancelOnDrop {
                    cancelled,
                    abort: worker.abort_handle(),
                };
                return match worker.await {
                    Ok(outcome) => outcome,
                    Err(error) if error.is_cancelled() => RawHookOutcome::Cancelled,
                    Err(_) => RawHookOutcome::Failed,
                };
            }
            if call.timeout_ms.is_some() {
                return wire::deny_hook_response(
                    "runtime_error:acs_async_executor_unavailable",
                    "a timed ACS hook requires the tokio feature and an active Tokio runtime",
                )
                .into();
            }
            evaluate_hook(&policy, call, agent_id.as_deref(), None, None)
        }
    }))
}

// Abort queued work; a running worker owns its slot and checks the signal
// before admitting each dispatcher call.
#[cfg(feature = "tokio")]
struct CancelOnDrop {
    cancelled: Arc<AtomicBool>,
    abort: tokio::task::AbortHandle,
}

#[cfg(feature = "tokio")]
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.abort.abort();
    }
}

fn evaluate_hook(
    policy: &ActivatedPolicy,
    call: RawHookCall,
    agent_id: Option<&str>,
    cancellation: Option<&AtomicBool>,
    deadline: Option<Instant>,
) -> RawHookOutcome {
    let request = call.request.as_raw_str();
    let Ok(point) = call.point.as_str().parse::<InterceptionPoint>() else {
        return RawHookOutcome::Failed;
    };
    let mut snapshot = match call.request.to_value() {
        Ok(JsonValue::Object(snapshot)) => snapshot,
        Ok(_) => return wire::serialize_invalid_hook_request("expected a JSON object").into(),
        Err(error) => return wire::serialize_invalid_hook_request(error.message()).into(),
    };

    snapshot.remove("agent");
    if let Some(JsonValue::Object(envelope)) = snapshot.get_mut("envelope") {
        envelope.remove("agent");
    }
    if let Some(id) = agent_id {
        snapshot.insert("agent".into(), json!({"id": id}));
    }

    let Some(result) = policy.runtime().evaluate_point_with_budget(
        point,
        JsonValue::Object(snapshot),
        cancellation,
        deadline,
    ) else {
        return if deadline.is_some_and(|end| Instant::now() >= end) {
            RawHookOutcome::TimedOut
        } else {
            RawHookOutcome::Cancelled
        };
    };
    let response = wire::serialize_hook_response(call.point, result, request);
    if deadline.is_some_and(|end| Instant::now() >= end) {
        return RawHookOutcome::TimedOut;
    }
    match response {
        Ok(response) => RawHookOutcome::RawJson(response),
        Err(_) => RawHookOutcome::Invalid,
    }
}
