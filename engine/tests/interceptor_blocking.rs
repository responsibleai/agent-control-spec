// Copyright (c) Microsoft. All rights reserved.

//! The agent-hooks emitter bounds an interceptor with `tokio::time::timeout`,
//! which can only fire when the interceptor's future yields. With the
//! `tokio` feature the ACS interceptor evaluates on `spawn_blocking`, so a
//! dispatcher that blocks past the deadline costs a worker thread, not the
//! emission: the emitter records `host_error:interceptor_timeout` on time
//! and the system fails closed.
//!
//! Without the feature this file compiles to nothing, like the streaming
//! suites. CI runs with `--all-features`.

#![cfg(feature = "tokio")]

use agent_control_spec::{
    AcsInterceptor, ActivatedPolicy, AnnotatorDispatcher, AnnotatorInvocation, JsonValue, Manifest,
    PolicyDispatcher, PreparedPolicyInvocation, Runtime, RuntimeError, TelemetryEvent,
    TelemetryEventType, TelemetrySink,
};
use agent_hooks::{
    v08::{HookEmitter, HookEmitterBuilder, RawEmitResult},
    AgentContext, AgentContextBuilder, Decision, EnforcementMode, InterceptionEmitter, Interceptor,
    SpecVersion,
};
use serde_json::json;
use std::{
    sync::{mpsc, Arc, Mutex},
    thread::{self, ThreadId},
    time::{Duration, Instant},
};

/// The emitter deadline under test.
const DEADLINE: Duration = Duration::from_millis(50);

/// How long a gated dispatcher waits for release before returning on its
/// own. Long enough that an emission which waited for it is unmistakable,
/// short enough that a broken yield fails the test instead of hanging it.
const BACKSTOP: Duration = Duration::from_secs(5);

/// An emission that took this long waited for the dispatcher.
const TOO_SLOW: Duration = Duration::from_secs(1);

/// A policy dispatcher that blocks until the test releases it, or until
/// the backstop passes, then allows. It reports the thread it ran on, so
/// a test can tell the worker path from the inline one, and the report
/// doubles as proof that an abandoned evaluation still ran to the end.
struct GatedDispatcher {
    gate: Mutex<mpsc::Receiver<()>>,
    finished: mpsc::Sender<ThreadId>,
}

impl GatedDispatcher {
    fn new() -> (Arc<Self>, mpsc::Sender<()>, mpsc::Receiver<ThreadId>) {
        let (release, gate) = mpsc::channel();
        let (finished, ran_on) = mpsc::channel();
        let dispatcher = Arc::new(Self {
            gate: Mutex::new(gate),
            finished,
        });
        (dispatcher, release, ran_on)
    }
}

impl PolicyDispatcher for GatedDispatcher {
    fn evaluate(&self, _invocation: &PreparedPolicyInvocation) -> Result<JsonValue, RuntimeError> {
        // A release or a dropped sender both end the wait. Only the
        // backstop is a timeout, and the verdict still returns after it.
        let _ = self.gate.lock().unwrap().recv_timeout(BACKSTOP);
        let _ = self.finished.send(thread::current().id());
        Ok(json!({"decision": "allow"}))
    }
}

struct NoAnnotators;

impl AnnotatorDispatcher for NoAnnotators {
    fn dispatch(
        &self,
        _annotator_name: &str,
        _annotator: &AnnotatorInvocation,
        _preliminary_policy_input: &JsonValue,
    ) -> Result<JsonValue, RuntimeError> {
        Ok(json!({}))
    }
}

/// A host-supplied policy: the one kind of dispatcher the engine cannot
/// bound itself.
const MANIFEST: &str = r#"
agent_control_specification_version: 0.4.0-alpha.1
policies:
  gated:
    type: custom
    adapter: gated
intervention_points:
  pre_tool_call:
    policy:
      id: gated
    policy_target: $snap.tool_call.args
"#;

fn runtime(dispatcher: Arc<dyn PolicyDispatcher>) -> Runtime {
    let manifest = Manifest::from_yaml_str(MANIFEST).expect("manifest");
    Runtime::new(manifest, Arc::new(NoAnnotators), dispatcher).expect("runtime")
}

/// A well-formed envelope: the emitter validates it before any
/// interceptor runs, so a bare object would be denied as
/// `host_error:context_invalid` before the dispatcher is reached.
fn context() -> AgentContext {
    AgentContextBuilder::new(SpecVersion::V0_1, "demo-agent", "acs-tests", "session-1")
        .pre_tool_call("tc-1", "wire_transfer", json!({"amount": 1}))
}

fn bounded_emitter(interceptor: AcsInterceptor) -> InterceptionEmitter {
    let mut emitter = InterceptionEmitter::new(SpecVersion::V0_1, EnforcementMode::Enforce, None);
    emitter.set_timeout(DEADLINE);
    emitter.register(Box::new(interceptor));
    emitter
}

/// Asserts the emission failed closed on the emitter's deadline, then
/// releases the worker and checks the abandoned evaluation still ran to
/// the end, on another thread.
fn assert_timed_out(
    record: &agent_hooks::InterceptionRecord,
    elapsed: Duration,
    release: &mpsc::Sender<()>,
    ran_on: &mpsc::Receiver<ThreadId>,
) {
    let _ = release.send(());
    assert_eq!(record.verdict.decision, Decision::Deny);
    assert_eq!(
        record.verdict.reason.as_deref(),
        Some("host_error:interceptor_timeout")
    );
    assert!(
        elapsed < TOO_SLOW,
        "the emission waited for the dispatcher instead of timing out: {elapsed:?}"
    );
    let worker = ran_on
        .recv_timeout(BACKSTOP)
        .expect("the abandoned evaluation runs to completion");
    assert_ne!(
        worker,
        thread::current().id(),
        "the evaluation ran on the calling thread"
    );
}

/// On a current-thread runtime this proves the yield: an inline
/// evaluation would hold the only thread, and the timer could not run
/// until the dispatcher returned.
#[tokio::test]
async fn emitter_timeout_fires_while_the_dispatcher_blocks() {
    let (dispatcher, release, ran_on) = GatedDispatcher::new();
    let mut emitter = bounded_emitter(AcsInterceptor::new(runtime(dispatcher)));

    let mut ctx = context();
    let started = Instant::now();
    let record = emitter.emit_unchecked(&mut ctx).await;
    let elapsed = started.elapsed();

    assert_timed_out(&record, elapsed, &release, &ran_on);
}

/// An interceptor over an activated policy shares the activation, and
/// must take the same worker path.
#[tokio::test]
async fn activated_policy_interceptor_yields_to_the_emitter_timeout() {
    let (dispatcher, release, ran_on) = GatedDispatcher::new();
    let policy = ActivatedPolicy::activate(runtime(dispatcher)).expect("activation");
    let mut emitter = bounded_emitter(policy.interceptor());

    let mut ctx = context();
    let started = Instant::now();
    let record = emitter.emit_unchecked(&mut ctx).await;
    let elapsed = started.elapsed();

    assert_timed_out(&record, elapsed, &release, &ran_on);
}

const V08_CONTEXT: &str = r#"{
    "spec":"agent-hooks/0.8","interception_point":"pre_tool_call","timestamp":"2026-01-01T00:00:00Z",
    "tool_call":{"id":"tc-1","name":"read","args":{"name":"demo"}}
}"#;

fn manual_v08_timeout() -> (HookEmitterBuilder, tokio::sync::watch::Sender<bool>) {
    let (expire, timer) = tokio::sync::watch::channel(false);
    let builder = HookEmitter::builder().with_timeout_timer(move |_| {
        let mut timer = timer.clone();
        async move {
            timer.wait_for(|elapsed| *elapsed).await.unwrap();
        }
    });
    (builder, expire)
}

async fn start_v08_call(
    emitter: &HookEmitter,
) -> impl std::future::Future<Output = RawEmitResult> + '_ {
    use std::{future::Future, task::Poll};
    let mut emission = Box::pin(emitter.emit_raw(V08_CONTEXT));
    std::future::poll_fn(|cx| {
        assert!(emission.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    emission
}

async fn drain_blocking_queue() {
    tokio::time::timeout(BACKSTOP, tokio::task::spawn_blocking(|| ()))
        .await
        .expect("blocking queue drains")
        .expect("worker completes");
}

#[test]
fn v08_timeout_keeps_the_running_slot_and_cancels_the_queued_evaluations() {
    struct TrackStarts {
        gated: Arc<GatedDispatcher>,
        started: tokio::sync::mpsc::UnboundedSender<()>,
    }

    impl PolicyDispatcher for TrackStarts {
        fn evaluate(
            &self,
            invocation: &PreparedPolicyInvocation,
        ) -> Result<JsonValue, RuntimeError> {
            self.started.send(()).unwrap();
            self.gated.evaluate(invocation)
        }
    }

    let executor = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    executor.block_on(async {
        let (gated, release, _finished) = GatedDispatcher::new();
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let policy =
            ActivatedPolicy::activate(runtime(Arc::new(TrackStarts { gated, started }))).unwrap();
        let (builder, expire) = manual_v08_timeout();
        let emitter = policy
            .register_hooks(builder, None)
            .unwrap()
            .build()
            .unwrap();

        let running = start_v08_call(&emitter).await;
        tokio::time::timeout(BACKSTOP, starts.recv())
            .await
            .expect("evaluation starts")
            .expect("start notice");
        expire.send(true).unwrap();
        let timed_out = running.await;
        assert!(!timed_out.proceeds);
        assert_eq!(
            timed_out.verdict.reason.as_deref(),
            Some("host_error:interceptor_timeout")
        );

        expire.send(false).unwrap();
        let mut queued = Vec::new();
        for _ in 0..7 {
            queued.push(start_v08_call(&emitter).await);
        }
        let full = tokio::time::timeout(BACKSTOP, emitter.emit_raw(V08_CONTEXT))
            .await
            .expect("a full binding denies without waiting");
        assert!(!full.proceeds);
        assert_eq!(
            full.verdict.reason.as_deref(),
            Some("runtime_error:acs_async_capacity_exceeded")
        );

        expire.send(true).unwrap();
        for emission in queued {
            let outcome = emission.await;
            assert!(!outcome.proceeds);
            assert_eq!(
                outcome.verdict.reason.as_deref(),
                Some("host_error:interceptor_timeout")
            );
        }
        release.send(()).unwrap();
        // Drain the single blocking worker behind the queued evaluations.
        drain_blocking_queue().await;
        assert!(matches!(
            starts.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));

        expire.send(false).unwrap();
        release.send(()).unwrap();
        let next = tokio::time::timeout(BACKSTOP, emitter.emit_raw(V08_CONTEXT))
            .await
            .expect("a new evaluation is admitted");
        assert!(next.proceeds, "{:?}", next.verdict);
    });
}

#[test]
fn v08_timeout_stops_dispatching_after_a_running_annotator() {
    struct TrackStages {
        release: Mutex<mpsc::Receiver<()>>,
        stages: tokio::sync::mpsc::UnboundedSender<String>,
    }

    impl AnnotatorDispatcher for TrackStages {
        fn dispatch(
            &self,
            name: &str,
            _: &AnnotatorInvocation,
            _: &JsonValue,
        ) -> Result<JsonValue, RuntimeError> {
            self.stages.send(name.to_owned()).unwrap();
            if name == "first" {
                self.release.lock().unwrap().recv_timeout(BACKSTOP).unwrap();
            }
            Ok(json!({"label": "ok"}))
        }
    }

    impl PolicyDispatcher for TrackStages {
        fn evaluate(&self, _: &PreparedPolicyInvocation) -> Result<JsonValue, RuntimeError> {
            self.stages.send("policy".into()).unwrap();
            Ok(json!({"decision": "allow"}))
        }
    }

    impl TelemetrySink for TrackStages {
        fn emit(&self, event: TelemetryEvent) {
            if event.event_type == TelemetryEventType::Decision {
                self.stages.send("decision".into()).unwrap();
            }
        }
    }

    let executor = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    executor.block_on(async {
        for with_second in [true, false] {
            let mut manifest =
                format!("{MANIFEST}    annotations:\n      first:\n        from: $target.name\n");
            if with_second {
                manifest.push_str("      second:\n        from: $target.name\n");
            }
            manifest.push_str(
                "annotators:\n  first: {type: classifier}\n  second: {type: classifier}\n",
            );
            let (release, gate) = mpsc::channel();
            let (stages, mut recorded) = tokio::sync::mpsc::unbounded_channel();
            let tracker = Arc::new(TrackStages {
                release: Mutex::new(gate),
                stages,
            });
            let runtime = Runtime::with_telemetry(
                Manifest::from_yaml_str(&manifest).unwrap(),
                tracker.clone(),
                tracker.clone(),
                tracker,
            )
            .unwrap();
            let (builder, expire) = manual_v08_timeout();
            let emitter = ActivatedPolicy::activate(runtime)
                .unwrap()
                .register_hooks(builder, None)
                .unwrap()
                .build()
                .unwrap();

            let abandoned = start_v08_call(&emitter).await;
            assert_eq!(
                tokio::time::timeout(BACKSTOP, recorded.recv())
                    .await
                    .expect("first annotator starts")
                    .as_deref(),
                Some("first")
            );
            expire.send(true).unwrap();
            let outcome = abandoned.await;
            assert!(!outcome.proceeds);
            assert_eq!(
                outcome.verdict.reason.as_deref(),
                Some("host_error:interceptor_timeout")
            );
            release.send(()).unwrap();
            drain_blocking_queue().await;
            let late: Vec<_> = std::iter::from_fn(|| recorded.try_recv().ok()).collect();
            assert!(late.is_empty(), "cancelled evaluation continued: {late:?}");

            expire.send(false).unwrap();
            release.send(()).unwrap();
            let next = tokio::time::timeout(BACKSTOP, emitter.emit_raw(V08_CONTEXT))
                .await
                .expect("a new evaluation is admitted");
            assert!(next.proceeds, "{:?}", next.verdict);
            let stages: Vec<_> = std::iter::from_fn(|| recorded.try_recv().ok()).collect();
            let expected: &[&str] = if with_second {
                &["first", "second", "policy", "decision"]
            } else {
                &["first", "policy", "decision"]
            };
            assert_eq!(stages, expected);
        }
    });
}

#[cfg(feature = "default-dispatchers")]
#[test]
fn v08_endpoint_deadline_drains_the_worker_without_a_response() {
    use agent_control_spec::dispatchers::{default_annotator_dispatcher, BindingPolicyDispatcher};
    use std::{io::ErrorKind, net::TcpListener};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let manifest = Manifest::from_yaml_str(&format!(
        r#"
agent_control_specification_version: 0.4.0-alpha.1
policies:
  gate: {{type: test, verdict: {{decision: allow}}}}
annotators:
  first: {{type: endpoint, url: "http://{endpoint}", timeout_ms: 20000}}
intervention_points:
  pre_tool_call:
    policy: {{id: gate}}
    policy_target: $snap.tool_call.args
    annotations:
      first: {{from: $target.name}}
"#
    ))
    .unwrap();
    let executor = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let policy = ActivatedPolicy::activate_with(
        manifest,
        default_annotator_dispatcher(),
        Arc::new(BindingPolicyDispatcher::new()),
    )
    .unwrap();
    executor.block_on(async {
        let emitter = policy
            .register_hooks(HookEmitter::builder().with_default_timeout_ms(1000), None)
            .unwrap()
            .build()
            .unwrap();
        let call = start_v08_call(&emitter).await;
        let socket = tokio::time::timeout(BACKSTOP, async {
            loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Err(error) => panic!("accept annotation request: {error}"),
                }
            }
        })
        .await
        .expect("the real endpoint received a connection");
        let outcome = call.await;
        assert!(!outcome.proceeds);
        assert_eq!(
            outcome.verdict.reason.as_deref(),
            Some("host_error:interceptor_timeout")
        );

        // The socket stays open and sends no response. This worker can only
        // run after the in-flight HTTP call has given up its blocking thread.
        drain_blocking_queue().await;
        drop(socket);
    });
}

/// A host that calls the interceptor itself gets the same yield, so its
/// own `tokio::time::timeout` works too.
#[tokio::test]
async fn a_direct_caller_can_bound_intercept_with_a_timeout() {
    let (dispatcher, release, ran_on) = GatedDispatcher::new();
    let interceptor = AcsInterceptor::new(runtime(dispatcher));
    let ctx = context();

    let started = Instant::now();
    let outcome = tokio::time::timeout(DEADLINE, interceptor.intercept(&ctx)).await;
    let elapsed = started.elapsed();
    let _ = release.send(());

    assert!(outcome.is_err(), "the timeout did not fire: {outcome:?}");
    assert!(
        elapsed < TOO_SLOW,
        "the call waited for the dispatcher instead of timing out: {elapsed:?}"
    );
    let worker = ran_on
        .recv_timeout(BACKSTOP)
        .expect("the abandoned evaluation runs to completion");
    assert_ne!(worker, thread::current().id());
}

/// With no deadline the worker path must return the dispatcher's own
/// verdict, and must have run it on another thread.
#[tokio::test]
async fn evaluation_runs_on_a_worker_and_returns_the_dispatcher_verdict() {
    let (dispatcher, release, ran_on) = GatedDispatcher::new();
    release.send(()).expect("the dispatcher holds the gate");
    let mut emitter = InterceptionEmitter::new(SpecVersion::V0_1, EnforcementMode::Enforce, None);
    emitter.register(Box::new(AcsInterceptor::new(runtime(dispatcher))));

    let mut ctx = context();
    let record = emitter.emit_unchecked(&mut ctx).await;

    assert_eq!(record.verdict.decision, Decision::Allow);
    assert_eq!(record.verdict.reason, None);
    let worker = ran_on.try_recv().expect("the dispatcher ran");
    assert_ne!(worker, thread::current().id());
}

/// Outside a tokio runtime there is no worker to hand the call to, so
/// the interceptor evaluates inline on the calling thread and still
/// returns the dispatcher's verdict. This is what a host on another
/// executor gets, and what every engine test that drives the interceptor
/// without `#[tokio::test]` relies on.
#[test]
fn without_a_runtime_evaluation_runs_inline() {
    let (dispatcher, release, ran_on) = GatedDispatcher::new();
    release.send(()).expect("the dispatcher holds the gate");
    let interceptor = AcsInterceptor::new(runtime(dispatcher));
    let ctx = context();

    let verdict = block_on(interceptor.intercept(&ctx));

    assert_eq!(verdict.decision, Decision::Allow);
    assert_eq!(
        ran_on.try_recv().expect("the dispatcher ran"),
        thread::current().id(),
        "with no runtime on the thread the evaluation must stay inline"
    );
}

/// Minimal executor, as in `activation.rs`: enough to drive the one async
/// surface here with no runtime on the thread.
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    let mut context = Context::from_waker(Waker::noop());
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => thread::yield_now(),
        }
    }
}
