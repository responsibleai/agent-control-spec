// Copyright (c) Microsoft. All rights reserved.

// Python native binding over the Agent Control Specification runtime.
//
// Deliberately thin, mirroring the Node binding: construct a runtime
// from a manifest (zero-config dispatchers), evaluate one context,
// return the verdict as wire JSON. Evaluation failures never surface
// as Python exceptions — the runtime normalizes them into fail-closed
// `deny` verdicts with `runtime_error:*` reasons. Exceptions on this
// boundary mean a boundary problem only (unreadable manifest,
// non-object context JSON).

use agent_control_spec::annotation::{AnnotatorDispatcher, AnnotatorInvocation};
use agent_control_spec::dispatchers::{
    default_annotator_dispatcher_with_limits, BindingPolicyDispatcher,
};
use agent_control_spec::policy::PreparedPolicyInvocation;
use agent_control_spec::runtime::PolicyDispatcher;
use agent_control_spec::telemetry::{NoopTelemetrySink, TelemetryEvent, TelemetrySink};
use agent_control_spec::wire::{self, HookBoundaryError, HookIdentity, MissingPointBehavior};
use agent_control_spec::{
    ActivatedPolicy, InMemoryRegoBundle, InterceptionPoint, Limits, Manifest, Runtime,
    RuntimeError, SafetyLevel, SegmentOutcome, StreamError, StreamSession, StreamSessionConfig,
    StreamSourceType, StreamSpan, StreamTrack, SUPPORTED_VERSIONS,
};
use pyo3::create_exception;
use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyMapping, PyString};
use serde_json::{Map, Value};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------
// Host-supplied dispatchers, telemetry, and perf-telemetry level.
//
// These wrappers hold a `Py<PyAny>` and adapt a Python object into the
// engine's `AnnotatorDispatcher`, `PolicyDispatcher`, or `TelemetrySink`
// trait. The engine calls them from its evaluation path, so failures
// raised on the Python side must become `RuntimeError` on the Rust side:
// the engine then normalizes them into fail-closed `runtime_error:*`
// verdicts and never treats a raising dispatcher as "no annotation".
//
// `Py<PyAny>` is `Send + Sync` in pyo3; the wrappers acquire the GIL
// inside each callback for the actual Python call.
// ---------------------------------------------------------------------

/// Convert a `serde_json::Value` into a Python object using only the
/// standard container types, so a host dispatcher receives plain
/// `dict`/`list`/`str`/`bool`/`int`/`float`/`None` values.
fn json_to_py<'py>(py: Python<'py>, value: &Value) -> PyResult<Bound<'py, PyAny>> {
    match value {
        Value::Null => Ok(py.None().into_bound(py)),
        Value::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any())
            } else if let Some(f) = n.as_f64() {
                Ok(PyFloat::new(py, f).into_any())
            } else {
                // Neither i64/u64/f64 accepted the number, which means an
                // arbitrary-precision integer serde_json exposed only as
                // string. Round-trip through JSON to preserve the value.
                let s = n.to_string();
                Ok(PyString::new(py, &s).into_any())
            }
        }
        Value::String(s) => Ok(PyString::new(py, s).into_any()),
        Value::Array(items) => {
            let list = PyList::empty(py);
            for item in items {
                list.append(json_to_py(py, item)?)?;
            }
            Ok(list.into_any())
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (key, value) in map {
                dict.set_item(key, json_to_py(py, value)?)?;
            }
            Ok(dict.into_any())
        }
    }
}

/// Convert a Python object into a `serde_json::Value`. Used to accept a
/// host dispatcher's return value, and structured with the same
/// vocabulary that `json_to_py` produces so a callback that echoes its
/// input round-trips.
fn py_to_json(value: &Bound<'_, PyAny>) -> PyResult<Value> {
    if value.is_none() {
        return Ok(Value::Null);
    }
    if let Ok(b) = value.cast::<PyBool>() {
        return Ok(Value::Bool(b.is_true()));
    }
    if let Ok(i) = value.cast::<PyInt>() {
        if let Ok(v) = i.extract::<i64>() {
            return Ok(Value::from(v));
        }
        if let Ok(v) = i.extract::<u64>() {
            return Ok(Value::from(v));
        }
        // An integer outside i64 and u64 has no JSON number the engine
        // accepts. Retyping it as a string would hand the policy a value
        // the dispatcher never returned, so it is an error instead.
        return Err(PyValueError::new_err(
            "dispatcher returned an integer outside the 64-bit range",
        ));
    }
    if let Ok(f) = value.cast::<PyFloat>() {
        let v = f.value();
        // `serde_json::Number::from_f64` rejects NaN/Inf, matching the
        // JSON grammar the engine's inputs assume elsewhere.
        return serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| PyValueError::new_err("dispatcher returned a non-finite float"));
    }
    if let Ok(s) = value.cast::<PyString>() {
        // Strict: a lone surrogate is not encodable, and replacing it
        // with U+FFFD would rewrite what the dispatcher returned.
        return s
            .to_str()
            .map(|text| Value::String(text.to_owned()))
            .map_err(|_| {
                PyValueError::new_err("dispatcher returned a string that is not encodable as UTF-8")
            });
    }
    if let Ok(list) = value.cast::<PyList>() {
        let mut out = Vec::with_capacity(list.len());
        for item in list.iter() {
            out.push(py_to_json(&item)?);
        }
        return Ok(Value::Array(out));
    }
    if let Ok(dict) = value.cast::<PyDict>() {
        let mut out = Map::new();
        for (key, val) in dict.iter() {
            let key_str = key
                .cast::<PyString>()
                .map_err(|_| {
                    PyValueError::new_err("dispatcher returned a dict with a non-string key")
                })?
                .to_str()
                .map_err(|_| {
                    PyValueError::new_err(
                        "dispatcher returned a dict key that is not encodable as UTF-8",
                    )
                })?
                .to_owned();
            out.insert(key_str, py_to_json(&val)?);
        }
        return Ok(Value::Object(out));
    }
    // Fall through: reject anything that is not a plain JSON-compatible
    // Python value. Silent conversion via `str()` would hide contract
    // violations in host code.
    Err(PyValueError::new_err(format!(
        "dispatcher returned a value that does not fit the JSON grammar: {}",
        value.get_type().name()?
    )))
}

/// Turn a `PyErr` raised inside a host dispatcher into a Rust
/// `RuntimeError` variant. Distinct variant per role, so the engine's
/// normalized `runtime_error:*` reason names the pipeline stage that
/// failed rather than a generic bucket.
fn py_err_to_annotation_failure(annotator_name: &str, err: PyErr) -> RuntimeError {
    RuntimeError::AnnotationFailed(format!("host annotator '{annotator_name}' raised: {err}"))
}

fn py_err_to_policy_failure(err: PyErr) -> RuntimeError {
    RuntimeError::PolicyInvocationFailed(format!("host policy dispatcher raised: {err}"))
}

/// Call a Python callable, preferring a named method when `callback`
/// exposes one. The old 0.3.1b1 API accepted objects with a `dispatch`
/// method; a plain callable is admitted too so hosts can use a small
/// lambda for tests.
fn call_py_method<'py>(
    py: Python<'py>,
    callback: &Py<PyAny>,
    method: &str,
    args: Vec<Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let bound = callback.bind(py);
    let py_tuple = pyo3::types::PyTuple::new(py, args)?;
    if let Ok(func) = bound.getattr(method) {
        return func.call1(py_tuple);
    }
    // No named method: treat the object itself as callable. `.call1` is
    // itself an attribute lookup, so a non-callable object surfaces its
    // own error rather than a fabricated one.
    bound.call1(py_tuple)
}

/// Adapter from an `AnnotatorDispatcher` call to a Python object.
struct PyAnnotatorDispatcher {
    callback: Py<PyAny>,
}

impl AnnotatorDispatcher for PyAnnotatorDispatcher {
    fn dispatch(
        &self,
        annotator_name: &str,
        annotator: &AnnotatorInvocation,
        preliminary_policy_input: &Value,
    ) -> Result<Value, RuntimeError> {
        Python::attach(|py| {
            let invocation = serde_json::to_value(annotator).map_err(|err| {
                RuntimeError::AnnotationFailed(format!(
                    "host annotator '{annotator_name}': failed to serialize invocation: {err}"
                ))
            })?;
            let invocation_py = json_to_py(py, &invocation)
                .map_err(|err| py_err_to_annotation_failure(annotator_name, err))?;
            let prelim_py = json_to_py(py, preliminary_policy_input)
                .map_err(|err| py_err_to_annotation_failure(annotator_name, err))?;
            let name_py = PyString::new(py, annotator_name).into_any();

            let result = call_py_method(
                py,
                &self.callback,
                "dispatch",
                vec![name_py, invocation_py, prelim_py],
            )
            .map_err(|err| py_err_to_annotation_failure(annotator_name, err))?;

            py_to_json(&result).map_err(|err| {
                RuntimeError::AnnotationFailed(format!(
                    "host annotator '{annotator_name}' returned a non-JSON value: {err}"
                ))
            })
        })
    }
}

/// Adapter from a `PolicyDispatcher` call to a Python object. Accepts an
/// object with `evaluate` (and optionally `warm`) or a plain callable.
struct PyPolicyDispatcher {
    callback: Py<PyAny>,
}

impl PolicyDispatcher for PyPolicyDispatcher {
    fn evaluate(&self, invocation: &PreparedPolicyInvocation) -> Result<Value, RuntimeError> {
        Python::attach(|py| {
            let invocation_json = serde_json::to_value(invocation).map_err(|err| {
                RuntimeError::PolicyInvocationFailed(format!(
                    "failed to serialize policy invocation for host dispatcher: {err}"
                ))
            })?;
            let invocation_py =
                json_to_py(py, &invocation_json).map_err(py_err_to_policy_failure)?;

            let result = call_py_method(py, &self.callback, "evaluate", vec![invocation_py])
                .map_err(py_err_to_policy_failure)?;

            py_to_json(&result).map_err(|err| {
                RuntimeError::PolicyInvocationFailed(format!(
                    "host policy dispatcher returned a non-JSON value: {err}"
                ))
            })
        })
    }

    fn warm(&self, invocation: &PreparedPolicyInvocation) -> Result<(), RuntimeError> {
        // `warm` is best-effort per the trait contract, and a host that
        // does not expose it is not obliged to. Skip silently rather than
        // charging every host with implementing an optimization hook.
        Python::attach(|py| {
            let bound = self.callback.bind(py);
            let func = match bound.getattr("warm") {
                Ok(func) => func,
                Err(_) => return Ok(()),
            };
            let invocation_json = serde_json::to_value(invocation).map_err(|err| {
                RuntimeError::PolicyInvocationFailed(format!(
                    "failed to serialize policy invocation for host warm: {err}"
                ))
            })?;
            let invocation_py =
                json_to_py(py, &invocation_json).map_err(py_err_to_policy_failure)?;
            let args = pyo3::types::PyTuple::new(py, vec![invocation_py])
                .map_err(py_err_to_policy_failure)?;
            func.call1(args).map_err(py_err_to_policy_failure)?;
            Ok(())
        })
    }
}

/// Adapter from a `TelemetrySink` call to a Python object.
struct PyTelemetrySink {
    callback: Py<PyAny>,
}

impl TelemetrySink for PyTelemetrySink {
    fn emit(&self, event: TelemetryEvent) {
        // `emit` returns `()` in the trait, so a Python-side raise is
        // swallowed here after being converted to a printed exception:
        // telemetry is out-of-band by design and must not corrupt a
        // decision that already succeeded. The engine calls `emit` after
        // it has settled a verdict.
        //
        // The wire shape lives in `wire::telemetry_event_json`, so a
        // sink written for another SDK sees the same fields. The
        // binding only translates the JSON into plain Python
        // containers.
        Python::attach(|py| {
            let event_json = wire::telemetry_event_json(&event);
            let event_py = match json_to_py(py, &event_json) {
                Ok(value) => value,
                Err(err) => {
                    err.write_unraisable(py, Some(self.callback.bind(py).as_any()));
                    return;
                }
            };
            if let Err(err) = call_py_method(py, &self.callback, "emit", vec![event_py]) {
                err.write_unraisable(py, Some(self.callback.bind(py).as_any()));
            }
        });
    }

    fn shutdown(&self) {
        Python::attach(|py| {
            let bound = self.callback.bind(py);
            if let Ok(func) = bound.getattr("shutdown") {
                let args = pyo3::types::PyTuple::empty(py);
                if let Err(err) = func.call1(args) {
                    err.write_unraisable(py, Some(bound.as_any()));
                }
            }
        });
    }
}

fn resolve_annotator_dispatcher_with_limits(
    dispatcher: Option<Py<PyAny>>,
    limits: Limits,
) -> Arc<dyn AnnotatorDispatcher> {
    match dispatcher {
        Some(callback) => Arc::new(PyAnnotatorDispatcher { callback }),
        None => default_annotator_dispatcher_with_limits(limits),
    }
}

fn resolve_policy_dispatcher_with_limits(
    dispatcher: Option<Py<PyAny>>,
    limits: Limits,
) -> Arc<dyn PolicyDispatcher> {
    match dispatcher {
        Some(callback) => Arc::new(PyPolicyDispatcher { callback }),
        None => Arc::new(BindingPolicyDispatcher::with_limits(limits)),
    }
}

fn resolve_telemetry_sink(sink: Option<Py<PyAny>>) -> Option<Arc<dyn TelemetrySink>> {
    sink.map(|callback| {
        let arc: Arc<dyn TelemetrySink> = Arc::new(PyTelemetrySink { callback });
        arc
    })
}

/// The engine's default resource caps as a mapping. A host that raises
/// one cap on the way to `interceptor_new` reads this to see what it is
/// overriding, so a shipping change to another default cannot be
/// silently absorbed.
fn limits_defaults_map<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
    let rendered = wire::limits_json(&Limits::default());
    let dict = PyDict::new(py);
    // `wire::limits_json` returns a JSON object with every documented
    // field. Iterate it into a PyDict so the surface stays in one place.
    let Value::Object(fields) = rendered else {
        return Err(PyRuntimeError::new_err(
            "wire::limits_json returned a non-object value",
        ));
    };
    for (key, value) in fields {
        dict.set_item(key, json_to_py(py, &value)?)?;
    }
    Ok(dict)
}

/// Read a limits override:
///
/// - `None` (absent) means keep every default.
/// - Each field is individually optional; an absent field keeps its own
///   default, so a host raising one cap does not restate the others.
/// - A field present but not a non-negative integer is a hard ERROR, not
///   a silently-kept default. A host that asked for a smaller bound and
///   got the larger one would believe it was protected when it was not.
/// - An unknown/misspelled field is refused rather than silently
///   ignored: a cap the host believes it set but did not set is the
///   same defect as one silently widened.
///
/// Field-by-field acceptance and the misspelled-key refusal live in the
/// core (`wire::limits_from_json`); this function's only job is to turn
/// a Python mapping into `serde_json::Value` and translate the error
/// back into `PyErr`.
fn resolve_limits(limits: Option<Py<PyAny>>) -> PyResult<Limits> {
    let Some(value) = limits else {
        return Ok(Limits::default());
    };

    Python::attach(|py| -> PyResult<Limits> {
        let bound = value.bind(py);
        if bound.is_none() {
            return Ok(Limits::default());
        }
        // Accept any Mapping (dict, MappingProxyType, custom mapping).
        // Reject non-mappings loudly rather than silently ignoring the
        // caller's intent; that is a TypeError, not a manifest verdict.
        let mapping: Bound<'_, PyMapping> = bound
            .cast::<PyMapping>()
            .map_err(|_| PyTypeError::new_err("limits must be a Mapping[str, int] or None"))?
            .clone();

        // Convert the mapping into a serde_json Object and hand it to
        // the core. Only string keys are admitted here (limits fields
        // are named strings); any other key type is a boundary error.
        let mut object = Map::new();
        let items = mapping.items()?;
        for entry in items.iter() {
            let pair: Bound<'_, PyAny> = entry;
            let key_any = pair.get_item(0)?;
            let val_any = pair.get_item(1)?;
            let key_str = key_any
                .cast::<PyString>()
                .map_err(|_| PyTypeError::new_err("limits key must be a string identifying a cap"))?
                .to_string_lossy()
                .into_owned();
            // `py_to_json` refuses non-JSON-shaped values and is what
            // dispatchers already round-trip through, so a `True`
            // becomes `Value::Bool(true)`, which the core then refuses
            // as non-integer.
            let val_json = py_to_json(&val_any)?;
            object.insert(key_str, val_json);
        }

        wire::limits_from_json(&Value::Object(object))
            .map_err(|e| PyValueError::new_err(format!("{e}")))
    })
}

fn hook_boundary_err(error: HookBoundaryError) -> PyErr {
    match error {
        HookBoundaryError::Serialization(detail) => PyRuntimeError::new_err(detail),
        other => PyValueError::new_err(other.to_string()),
    }
}

#[pyclass(frozen)]
struct RuntimeHandle {
    runtime: Runtime,
    agent_id: Option<String>,
}

/// Build a runtime handle from a manifest path.
///
/// Passing no host arguments preserves the zero-config path: bundled
/// annotators, `BindingPolicyDispatcher` for Rego/Cedar/test policies,
/// no-op telemetry, `PerfTelemetry::Off`, and the engine's default
/// resource caps. Host-supplied callbacks, a `perf_telemetry` other
/// than "off", a `limits` mapping, and a trusted `agent_id` replace them.
#[pyfunction]
#[pyo3(signature = (
    manifest_path,
    annotator_dispatcher = None,
    policy_dispatcher = None,
    telemetry_sink = None,
    perf_telemetry = "off",
    limits = None,
    agent_id = None,
))]
#[allow(clippy::too_many_arguments)]
fn interceptor_new(
    py: Python<'_>,
    manifest_path: &str,
    annotator_dispatcher: Option<Py<PyAny>>,
    policy_dispatcher: Option<Py<PyAny>>,
    telemetry_sink: Option<Py<PyAny>>,
    perf_telemetry: &str,
    limits: Option<Py<PyAny>>,
    agent_id: Option<String>,
) -> PyResult<RuntimeHandle> {
    wire::validate_agent_id(agent_id.as_deref()).map_err(hook_boundary_err)?;
    let manifest_path = manifest_path.to_string();
    let perf = wire::parse_perf_telemetry(perf_telemetry)
        .map_err(|e| PyValueError::new_err(format!("{e}")))?;
    let telemetry = resolve_telemetry_sink(telemetry_sink);
    // Reads Python, so it happens before the GIL is dropped.
    let limits = resolve_limits(limits)?;
    let annotations = resolve_annotator_dispatcher_with_limits(annotator_dispatcher, limits);
    let policy = resolve_policy_dispatcher_with_limits(policy_dispatcher, limits);
    let telemetry_arc: Arc<dyn TelemetrySink> =
        telemetry.unwrap_or_else(|| Arc::new(NoopTelemetrySink));
    // Loading reads the manifest from disk and follows its `extends`
    // chain, which may fetch over the network. Construction is once per
    // host rather than once per request, but a stalled interpreter is a
    // stalled interpreter, and the sibling `policy_activate` already
    // drops the GIL for the same reason.
    let runtime = py.detach(move || {
        let manifest = Manifest::from_path_with_limits(&manifest_path, limits)
            .map_err(|e| PyValueError::new_err(format!("{e}")))?;
        Runtime::with_telemetry_perf_and_limits(
            manifest,
            annotations,
            policy,
            telemetry_arc,
            perf,
            limits,
        )
        .map_err(|e| PyRuntimeError::new_err(format!("{e}")))
    })?;
    Ok(RuntimeHandle { runtime, agent_id })
}

/// Evaluate one Agent Hooks 0.8 request object and return the schema-validated
/// `{ "verdict": ... }` response as wire JSON.
#[pyfunction]
fn intercept(py: Python<'_>, handle: &RuntimeHandle, context_json: &str) -> PyResult<String> {
    let prepared = wire::parse_hook_request(context_json, None).map_err(hook_boundary_err)?;
    let agent_id = handle.agent_id.clone();
    // Evaluation and 0.8 response projection must not hold the GIL.
    py.detach(move || {
        wire::evaluate_hook_request(
            prepared,
            HookIdentity::StripAndInject(agent_id.as_deref()),
            MissingPointBehavior::FailClosedDeny,
            |_point, snapshot| handle.runtime.evaluate(&snapshot),
        )
    })
    .map_err(hook_boundary_err)
}

// Fully qualified, so the type's `__module__` is importable. A bare
// `_native` makes the class unpicklable, which breaks marshalling the
// error across a process boundary.
create_exception!(
    agent_control_spec._native,
    ManifestInvalid,
    PyValueError,
    "The engine rejected a manifest."
);

/// Validate manifest source against the grammar, without building a
/// runtime.
///
/// Authoring and migration tools need this answer before a policy is
/// runnable, and building a runtime would additionally require the
/// bundled dispatchers and, for Rego, a loadable policy bundle. Fails
/// closed with the engine's own error text.
#[pyfunction]
#[pyo3(signature = (source, limits=None))]
fn validate_manifest(source: &str, limits: Option<Py<PyAny>>) -> PyResult<()> {
    // A dedicated type, so the wrapper never has to infer whether a
    // ValueError came from the grammar or from argument conversion.
    let manifest = Manifest::parse_yaml_str_with_limits(source, resolve_limits(limits)?)
        .map_err(manifest_error)?;
    if !manifest.extends.is_empty() {
        // `validate` checks references across the merged document, so
        // judging this fragment alone would reject it for something its
        // parent defines. That is not a verdict on the manifest, so it
        // must not surface as one.
        return Err(PyValueError::new_err(
            "manifest extends other manifests; validation needs the merged \
             document. Use validate_manifest_file, which resolves the chain.",
        ));
    }
    manifest
        .validate()
        .map_err(|e| ManifestInvalid::new_err(format!("{e}")))
}

fn manifest_error(error: RuntimeError) -> PyErr {
    match error {
        error @ RuntimeError::ManifestInvalid(_) => ManifestInvalid::new_err(format!("{error}")),
        other => PyValueError::new_err(format!("{other}")),
    }
}

/// Validate a manifest file, resolving `extends` first.
///
/// This is the entry point for a manifest that inherits, and it reads
/// from disk and may fetch URL `extends`, exactly as loading a runtime
/// would.
#[pyfunction]
#[pyo3(signature = (path, limits=None))]
fn validate_manifest_file(path: &str, limits: Option<Py<PyAny>>) -> PyResult<()> {
    Manifest::from_path_with_limits(path, resolve_limits(limits)?)
        .map(|_| ())
        .map_err(|e| match e {
            // Only a grammar rejection is a verdict on the document.
            // Everything else, including a breached resource limit and any
            // variant added later, is a boundary problem.
            RuntimeError::ManifestInvalid(detail) => ManifestInvalid::new_err(detail),
            other => PyValueError::new_err(format!("{other}")),
        })
}

/// The manifest grammar versions this engine accepts.
#[pyfunction]
fn supported_manifest_versions() -> Vec<String> {
    SUPPORTED_VERSIONS
        .iter()
        .map(|v| (*v).to_string())
        .collect()
}

/// Parse a single manifest source into a JSON string representation.
///
/// Returns the manifest as JSON so a Python wrapper `json.loads` it into a
/// `dict`. `parse_manifest` neither validates nor merges: an authoring
/// tool that needs to inspect a fragment (an `extends` child, for
/// example) can do so without dragging a policy engine on-path.
///
/// A malformed manifest raises `ManifestInvalid`, exactly as
/// `validate_manifest` does, so a caller does not have to distinguish
/// grammar failures by exception class.
#[pyfunction]
#[pyo3(signature = (source, limits=None))]
fn parse_manifest(source: &str, limits: Option<Py<PyAny>>) -> PyResult<String> {
    let manifest = Manifest::parse_yaml_str_with_limits(source, resolve_limits(limits)?)
        .map_err(manifest_error)?;
    serde_json::to_string(&manifest)
        .map_err(|e| PyRuntimeError::new_err(format!("manifest serialization failed: {e}")))
}

/// Compose an ordered chain of manifests into one merged JSON document.
///
/// Later entries overlay earlier ones under the same merge grammar that
/// `extends` uses on disk, and the result is validated before it is
/// returned: a chain that would fail as an on-disk `extends` fails here.
/// Each entry must be a fully-formed manifest fragment (no chain entry
/// may itself carry unresolved `extends`).
///
/// Empty chains and chains whose entries do not parse raise
/// `ManifestInvalid`.
#[pyfunction]
#[pyo3(signature = (sources, limits=None))]
fn merge_manifests(sources: Vec<String>, limits: Option<Py<PyAny>>) -> PyResult<String> {
    let refs: Vec<&str> = sources.iter().map(String::as_str).collect();
    let manifest = Manifest::from_yaml_chain_with_limits(&refs, resolve_limits(limits)?)
        .map_err(manifest_error)?;
    serde_json::to_string(&manifest)
        .map_err(|e| PyRuntimeError::new_err(format!("merged manifest serialization failed: {e}")))
}

/// Structured validation diagnostics as a JSON array string.
///
/// Returned entries have the unified wire shape
/// `{"code": str, "message": str, "severity": "error", "field": str |
/// None}`, owned by `agent_control_spec::wire::diagnostic_json`. The
/// engine's validation surface reports one failure at a time, so a
/// successful validation returns `[]` and every failed one returns a
/// single-entry list. Wrapping in a list leaves room for a batch
/// validation to grow into the same shape without a breaking rename.
///
/// A manifest that uses `extends` returns a single diagnostic pointing
/// the caller at file-based validation, matching `validate_manifest`.
#[pyfunction]
#[pyo3(signature = (source, limits=None))]
fn validate_manifest_diagnostics(source: &str, limits: Option<Py<PyAny>>) -> PyResult<String> {
    let findings: Vec<Value> =
        match Manifest::parse_yaml_str_with_limits(source, resolve_limits(limits)?) {
            Ok(manifest) => {
                if !manifest.extends.is_empty() {
                    let msg = "manifest extends other manifests; validation needs the merged \
                           document. Use validate_manifest_file or merge_manifests, both of \
                           which resolve the chain.";
                    vec![wire::diagnostic_json(&RuntimeError::ManifestInvalid(
                        msg.to_string(),
                    ))]
                } else {
                    match manifest.validate() {
                        Ok(()) => Vec::new(),
                        Err(e @ RuntimeError::ManifestInvalid(_)) => {
                            vec![wire::diagnostic_json(&e)]
                        }
                        Err(other) => {
                            return Err(PyValueError::new_err(format!("{other}")));
                        }
                    }
                }
            }
            Err(e @ RuntimeError::ManifestInvalid(_)) => vec![wire::diagnostic_json(&e)],
            Err(other) => {
                return Err(PyValueError::new_err(format!("{other}")));
            }
        };
    serde_json::to_string(&findings)
        .map_err(|e| PyRuntimeError::new_err(format!("diagnostics serialization failed: {e}")))
}

/// Structured artifact diagnostics as a JSON array string.
///
/// Validates the manifest AND compiles the Rego it names against
/// `bundles_json` — the same shape `policy_activate_from_memory`
/// takes — and reports every failure the pair surfaced. Each entry
/// has the wire shape
/// `{"code": str, "message": str, "severity": "error"}`, matching the
/// C ABI's `acs_artifact_diagnostics`. `validate_manifest_diagnostics`
/// answers only for the document: a manifest can name a bundle,
/// satisfy the grammar, and still fail at activation because the Rego
/// does not compile. This activates in memory and reports what that
/// surfaced, which moves the failure from a host's first agent action
/// to its CI.
///
/// The manifest is checked first and on its own: a document that
/// does not parse would otherwise be reported as an activation
/// failure, which names the wrong half. NULL/empty `bundles_json`
/// means the manifest names no Rego, so the answer then equals what
/// `validate_manifest_diagnostics` returns.
#[pyfunction]
fn validate_artifacts_diagnostics(manifest_yaml: &str, bundles_json: &str) -> PyResult<String> {
    let bundles: std::collections::BTreeMap<String, InMemoryRegoBundle> =
        if bundles_json.trim().is_empty() {
            std::collections::BTreeMap::new()
        } else {
            serde_json::from_str(bundles_json)
                .map_err(|e| PyValueError::new_err(format!("bundles do not parse: {e}")))?
        };
    // Mirror the C ABI's ordering exactly: parse first, validate
    // second, activate third. Each step's failure short-circuits so a
    // manifest that does not parse is never reported as an activation
    // failure. The diagnostic shape is owned by the core so every
    // binding renders artifact findings the same way.
    let findings = match Manifest::from_yaml_str(manifest_yaml) {
        Err(e @ RuntimeError::ManifestInvalid(_)) => vec![wire::diagnostic_json(&e)],
        Err(other) => return Err(PyValueError::new_err(format!("{other}"))),
        Ok(manifest) => match manifest.validate() {
            Err(e) => vec![wire::diagnostic_json(&e)],
            Ok(()) => match ActivatedPolicy::activate_from_memory(manifest_yaml, bundles) {
                Ok(_) => Vec::new(),
                Err(e) => vec![wire::diagnostic_json(&e)],
            },
        },
    };
    serde_json::to_string(&findings)
        .map_err(|e| PyRuntimeError::new_err(format!("diagnostics serialization failed: {e}")))
}

// ---------------------------------------------------------------------
// Activated policy: one policy version, readied once, evaluated many
// times.
//
// `interceptor_new`/`intercept` answer "evaluate this agent context
// against a manifest", and ready the policy lazily on the first call. A
// host that pins a policy version and serves traffic against it wants
// the opposite split: pay for reading and compiling the bundle once, at
// a moment of its choosing, then evaluate a named intervention point
// with nothing left to set up. These entry points are that split, and
// mirror `policyActivate`/`policyEvaluate` in the Node binding and
// `acs_policy_*` in the C ABI.
// ---------------------------------------------------------------------

#[pyclass(frozen)]
struct PolicyHandle {
    policy: ActivatedPolicy,
    agent_id: Option<String>,
}

/// Activate the manifest at `manifest_path`, readying every policy it
/// binds.
///
/// Passing no host arguments preserves the zero-config activation.
/// Host-supplied dispatchers replace the bundled ones; they are used
/// for readying (via `PolicyDispatcher::warm`) as well as for every
/// later evaluation, so a policy compile pays its cost here and not on
/// the first decision.
///
/// Readying is bounded by the eval timeout. A policy too slow to ready
/// inside it activates anyway and pays that cost on its first
/// evaluation instead.
#[pyfunction]
#[pyo3(signature = (
    manifest_path,
    annotator_dispatcher = None,
    policy_dispatcher = None,
    telemetry_sink = None,
    perf_telemetry = "off",
    limits = None,
    agent_id = None,
))]
#[allow(clippy::too_many_arguments)]
fn policy_activate(
    py: Python<'_>,
    manifest_path: &str,
    annotator_dispatcher: Option<Py<PyAny>>,
    policy_dispatcher: Option<Py<PyAny>>,
    telemetry_sink: Option<Py<PyAny>>,
    perf_telemetry: &str,
    limits: Option<Py<PyAny>>,
    agent_id: Option<String>,
) -> PyResult<PolicyHandle> {
    wire::validate_agent_id(agent_id.as_deref()).map_err(hook_boundary_err)?;
    let manifest_path = manifest_path.to_string();
    let telemetry =
        resolve_telemetry_sink(telemetry_sink).unwrap_or_else(|| Arc::new(NoopTelemetrySink));
    let perf = wire::parse_perf_telemetry(perf_telemetry)
        .map_err(|e| PyValueError::new_err(format!("{e}")))?;
    let limits = resolve_limits(limits)?;
    let annotations = resolve_annotator_dispatcher_with_limits(annotator_dispatcher, limits);
    let policy = resolve_policy_dispatcher_with_limits(policy_dispatcher, limits);
    // Activation is the expensive call and touches no Python object, so
    // it must not hold the GIL: a host activating a new policy version
    // in a background thread would otherwise stall every request thread
    // for the whole bundle load and compile.
    let policy = py.detach(move || {
        let manifest = Manifest::from_path_with_limits(&manifest_path, limits)
            .map_err(|e| PyValueError::new_err(format!("{e}")))?;
        let runtime = Runtime::with_telemetry_perf_and_limits(
            manifest,
            annotations,
            policy,
            telemetry,
            perf,
            limits,
        )
        .map_err(|e| PyRuntimeError::new_err(format!("{e}")))?;
        ActivatedPolicy::activate(runtime).map_err(|e| PyRuntimeError::new_err(format!("{e}")))
    })?;
    Ok(PolicyHandle { policy, agent_id })
}

/// Activate a manifest and its Rego, both supplied as values rather
/// than read from disk.
///
/// `manifest_yaml` is the manifest text. `bundles_json` is a JSON
/// object mapping a policy id declared in it to that policy's modules
/// and data documents, replacing whatever `bundle` path the manifest
/// names. A host holding both in a database activates from them
/// directly, instead of staging a temporary directory per activation.
///
/// A Rego policy left naming a relative `bundle` or data path is rejected: a
/// manifest parsed from a string has no directory of its own, so the
/// path would resolve against the process working directory.
///
/// Passing host dispatchers replaces the bundled ones, exactly as in
/// [`policy_activate`].
#[pyfunction]
#[pyo3(signature = (
    manifest_yaml,
    bundles_json,
    annotator_dispatcher = None,
    policy_dispatcher = None,
    telemetry_sink = None,
    perf_telemetry = "off",
    limits = None,
    agent_id = None,
))]
#[allow(clippy::too_many_arguments)]
fn policy_activate_from_memory(
    py: Python<'_>,
    manifest_yaml: &str,
    bundles_json: &str,
    annotator_dispatcher: Option<Py<PyAny>>,
    policy_dispatcher: Option<Py<PyAny>>,
    telemetry_sink: Option<Py<PyAny>>,
    perf_telemetry: &str,
    limits: Option<Py<PyAny>>,
    agent_id: Option<String>,
) -> PyResult<PolicyHandle> {
    wire::validate_agent_id(agent_id.as_deref()).map_err(hook_boundary_err)?;
    let bundles: std::collections::BTreeMap<String, InMemoryRegoBundle> =
        serde_json::from_str(bundles_json)
            .map_err(|e| PyValueError::new_err(format!("bundles do not parse: {e}")))?;
    let manifest_yaml = manifest_yaml.to_string();
    let telemetry =
        resolve_telemetry_sink(telemetry_sink).unwrap_or_else(|| Arc::new(NoopTelemetrySink));
    let perf = wire::parse_perf_telemetry(perf_telemetry)
        .map_err(|e| PyValueError::new_err(format!("{e}")))?;
    let limits = resolve_limits(limits)?;
    let annotations = resolve_annotator_dispatcher_with_limits(annotator_dispatcher, limits);
    let policy = resolve_policy_dispatcher_with_limits(policy_dispatcher, limits);
    // Same reason as `policy_activate`: loading and compiling touches no
    // Python object and must not stall other threads.
    let policy = py.detach(move || {
        ActivatedPolicy::activate_from_memory_with_telemetry_perf_and_limits(
            &manifest_yaml,
            bundles,
            annotations,
            policy,
            telemetry,
            perf,
            limits,
        )
        .map_err(|e| match e {
            RuntimeError::ManifestInvalid(detail) => ManifestInvalid::new_err(detail),
            other => PyRuntimeError::new_err(format!("{other}")),
        })
    })?;
    Ok(PolicyHandle { policy, agent_id })
}

/// Evaluate one Agent Hooks 0.8 intervention point against an activated
/// policy and return the schema-validated `{ "verdict": ... }` response as
/// wire JSON.
///
/// `point` is an Agent Hooks 0.8 interception point name, such as ``input``
/// or ``pre_tool_call``. `context_json` is the 0.8 request object.
///
/// A policy that does not bind `point` does not raise: it fails closed
/// with a ``runtime_error:*`` deny, exactly as every other evaluation
/// failure does. An unknown point name or malformed JSON is a boundary
/// problem and raises.
#[pyfunction]
fn policy_evaluate(
    py: Python<'_>,
    handle: &PolicyHandle,
    point: &str,
    context_json: &str,
) -> PyResult<String> {
    let prepared =
        wire::parse_hook_request(context_json, Some(point)).map_err(hook_boundary_err)?;
    let policy = handle.policy.clone();
    let agent_id = handle.agent_id.clone();
    // Evaluation and 0.8 projection are pure Rust over data already copied out
    // of Python, so the GIL is released for the full call.
    py.detach(move || {
        wire::evaluate_hook_request(
            prepared,
            HookIdentity::StripAndInject(agent_id.as_deref()),
            MissingPointBehavior::BoundaryError,
            |v08_point, snapshot| {
                let parsed: InterceptionPoint = v08_point
                    .as_str()
                    .parse()
                    .expect("Agent Hooks 0.8 point matches InterceptionPoint");
                policy.evaluate(parsed, snapshot)
            },
        )
    })
    .map_err(hook_boundary_err)
}

/// The intervention points this policy version binds, in manifest
/// order, as agent-hooks wire names.
#[pyfunction]
fn policy_intervention_points(handle: &PolicyHandle) -> Vec<String> {
    handle
        .policy
        .intervention_points()
        .iter()
        .map(|point| point.to_string())
        .collect()
}

// ---------------------------------------------------------------------
// Streaming session: host side accounting for the incremental stream
// profile in specification section 18.1.
//
// A `StreamSession` holds no policy, performs no evaluation, and stores
// no stream text. The host drives it: reports arrived text, declares
// spans, records what its policy decided for them, and asks which
// prefix it may release. Every function here is a thin projection over
// the engine's typed accounting. Enum wire names come from the engine's
// own `as_str`/`parse` methods, so the two cannot drift.
//
// State lives behind a `Mutex` because Python threads share the handle
// and every mutating method borrows exclusively. Reads take the same
// lock, which is what the engine's `&self` methods want anyway. The
// lock is uncontended in the common single-threaded flow, and its cost
// is negligible next to the JSON conversion of a settled reason.
// ---------------------------------------------------------------------

#[pyclass(frozen)]
struct StreamSessionHandle {
    inner: Mutex<StreamSession>,
}

// A poisoned `Mutex` means a previous mutating call panicked while
// holding the lock. Nothing in the engine's session accounting panics
// on well-formed input, so this cannot arise on a healthy contract.
// The wrapper still refuses to keep operating on a session in an
// unknown state: it lifts the poisoned guard and surfaces a runtime
// error rather than pretending the session is usable.
fn locked<T>(guard: std::sync::LockResult<T>) -> PyResult<T> {
    guard.map_err(|_| PyRuntimeError::new_err("streaming session mutex was poisoned"))
}

// A `StreamError` from the engine is always a boundary rejection: the
// host handed a value the contract does not admit, or asked for an
// operation the session cannot honor. `ValueError` is the mapping the
// binding uses, so the boundary reports one exception class regardless
// of which check caught it. This is the sole streaming adapter kept
// here: like the FFI's `wire_track` / `wire_outcome`, it translates the
// error type across the boundary rather than reimplementing what a
// wire value means.
fn stream_err(error: StreamError) -> PyErr {
    PyValueError::new_err(format!("{error}"))
}

fn json_string(value: &Value) -> PyResult<String> {
    serde_json::to_string(value)
        .map_err(|e| PyRuntimeError::new_err(format!("stream JSON serialization failed: {e}")))
}

/// Open a streaming session. Field meanings mirror
/// `StreamSessionConfig` in the engine.
#[pyfunction]
#[pyo3(signature = (
    safety_level,
    request_start_rune_offset,
    response_start_rune_offset,
    request_tasks,
    response_tasks,
))]
fn stream_session_new(
    safety_level: &str,
    request_start_rune_offset: u32,
    response_start_rune_offset: u32,
    request_tasks: Vec<String>,
    response_tasks: Vec<String>,
) -> PyResult<StreamSessionHandle> {
    let safety_level = SafetyLevel::parse(safety_level).map_err(stream_err)?;
    let config = StreamSessionConfig {
        safety_level,
        request_start_rune_offset,
        response_start_rune_offset,
        request_tasks,
        response_tasks,
    };
    let session = StreamSession::new(config).map_err(stream_err)?;
    Ok(StreamSessionHandle {
        inner: Mutex::new(session),
    })
}

/// Report that `runes` more runes arrived on this role's track. Returns
/// the track's new end offset.
#[pyfunction]
fn stream_observe(handle: &StreamSessionHandle, source_type: &str, runes: u32) -> PyResult<u32> {
    let source_type = StreamSourceType::parse(source_type).map_err(stream_err)?;
    let mut session = locked(handle.inner.lock())?;
    session.observe(source_type, runes).map_err(stream_err)
}

/// Report arriving text and let the engine count its runes, so a host
/// does not reach for a length that measures UTF-16 code units or bytes.
#[pyfunction]
fn stream_observe_text(
    handle: &StreamSessionHandle,
    source_type: &str,
    text: &str,
) -> PyResult<u32> {
    let source_type = StreamSourceType::parse(source_type).map_err(stream_err)?;
    let mut session = locked(handle.inner.lock())?;
    session.observe_text(source_type, text).map_err(stream_err)
}

/// Record what a host decided for one span under one task. The span is
/// built from `source_type` and the half-open rune range
/// `[start, end)`.
#[pyfunction]
fn stream_record_outcome(
    handle: &StreamSessionHandle,
    task: &str,
    source_type: &str,
    start: u32,
    end: u32,
    outcome: &str,
) -> PyResult<()> {
    let source_type = StreamSourceType::parse(source_type).map_err(stream_err)?;
    let outcome = SegmentOutcome::parse(outcome).map_err(stream_err)?;
    let span = StreamSpan::new(source_type, start, end).map_err(stream_err)?;
    let mut session = locked(handle.inner.lock())?;
    session
        .record_outcome(task, &span, outcome)
        .map_err(stream_err)
}

/// Validate and record an Agent Hooks 0.8 verdict object for one span under
/// one task. Passing `None` or a malformed verdict settles the session closed
/// with `host_error:verdict_invalid` and raises `ValueError`.
#[pyfunction]
#[pyo3(signature = (handle, task, source_type, start, end, verdict_json = None))]
fn stream_record_verdict(
    handle: &StreamSessionHandle,
    task: &str,
    source_type: &str,
    start: u32,
    end: u32,
    verdict_json: Option<&str>,
) -> PyResult<()> {
    let source_type = StreamSourceType::parse(source_type).map_err(stream_err)?;
    let span = StreamSpan::new(source_type, start, end).map_err(stream_err)?;
    let mut session = locked(handle.inner.lock())?;
    session
        .record_verdict_v08(task, &span, verdict_json)
        .map_err(stream_err)
}

/// Recompute the watermark for `track` and return the new confirmed
/// offset when it advanced.
#[pyfunction]
fn stream_advance(handle: &StreamSessionHandle, track: &str) -> PyResult<Option<u32>> {
    let track = StreamTrack::parse(track).map_err(stream_err)?;
    let mut session = locked(handle.inner.lock())?;
    Ok(session.advance(track))
}

/// Offset through which the host may emit this track, or `None` once
/// the session has ended.
#[pyfunction]
fn stream_safe_offset(handle: &StreamSessionHandle, track: &str) -> PyResult<Option<u32>> {
    let track = StreamTrack::parse(track).map_err(stream_err)?;
    let session = locked(handle.inner.lock())?;
    Ok(session.safe_offset(track))
}

/// Runes observed but not yet cleared by every task on this track.
#[pyfunction]
fn stream_pending(handle: &StreamSessionHandle, track: &str) -> PyResult<u32> {
    let track = StreamTrack::parse(track).map_err(stream_err)?;
    let session = locked(handle.inner.lock())?;
    Ok(session.pending(track))
}

/// Watermark snapshot for one track, as wire JSON.
#[pyfunction]
fn stream_watermark(handle: &StreamSessionHandle, track: &str) -> PyResult<String> {
    let track_kind = StreamTrack::parse(track).map_err(stream_err)?;
    let session = locked(handle.inner.lock())?;
    let watermark = session.watermark(track_kind);
    json_string(&wire::watermark_json(track_kind, watermark))
}

/// Stop accepting payloads while outcomes are still in flight. A
/// `Deferred` host calls this at payload EOF so a classifier running
/// behind the stream can still record a denial before `finish`.
#[pyfunction]
fn stream_end_of_payloads(handle: &StreamSessionHandle) -> PyResult<()> {
    let mut session = locked(handle.inner.lock())?;
    session.end_of_payloads();
    Ok(())
}

/// Settle the session and return the wire-JSON completion:
/// `{"reason": <end_reason>, "transformed": bool, "is_clean": bool}`.
#[pyfunction]
fn stream_finish(handle: &StreamSessionHandle) -> PyResult<String> {
    let mut session = locked(handle.inner.lock())?;
    let completion = session.finish();
    json_string(&wire::completion_json(&completion))
}

/// Whether the session has reached its terminal state.
#[pyfunction]
fn stream_is_ended(handle: &StreamSessionHandle) -> PyResult<bool> {
    let session = locked(handle.inner.lock())?;
    Ok(session.is_ended())
}

/// Whether a `transformed` outcome ended this session, meaning the host
/// emits a substitute rather than verbatim model output.
#[pyfunction]
fn stream_transformed(handle: &StreamSessionHandle) -> PyResult<bool> {
    let session = locked(handle.inner.lock())?;
    Ok(session.transformed())
}

/// Terminal reason as wire JSON, or `None` when the session has not
/// ended.
#[pyfunction]
fn stream_end_reason(handle: &StreamSessionHandle) -> PyResult<Option<String>> {
    let session = locked(handle.inner.lock())?;
    match session.end_reason() {
        Some(reason) => json_string(&wire::end_reason_json(reason)).map(Some),
        None => Ok(None),
    }
}

/// Streaming parameters this session was opened with, as wire JSON.
#[pyfunction]
fn stream_config(handle: &StreamSessionHandle) -> PyResult<String> {
    let session = locked(handle.inner.lock())?;
    let config = session.config();
    json_string(&wire::stream_config_json(config))
}

/// The engine's default resource caps as a `dict[str, int]`. A host
/// that raises one cap reads this to see what it is overriding.
#[pyfunction]
fn default_limits(py: Python<'_>) -> PyResult<Py<PyDict>> {
    Ok(limits_defaults_map(py)?.unbind())
}

/// Bound parser backtracking and AST depth before entering Regorus. In 0.12,
/// nested array/comprehension alternatives can reparse the same text many times,
/// and long reference chains are not covered by its expression-depth guard.
fn check_authoring_complexity(source: &str) -> PyResult<()> {
    let mut quote = None;
    let mut escaped = false;
    let mut comment = false;
    let mut word = false;
    let mut depth = 0_u32;
    let mut operations = 0_u32;
    let mut work = 0_u32;
    for byte in source.bytes() {
        // Charge literal/comment bytes too: backtracking may rescan them.
        work += 1 << depth;
        if work > 262_144 {
            return Err(PyValueError::new_err(
                "Rego authoring source exceeds parsing complexity budget",
            ));
        }
        if comment {
            comment = byte != b'\n';
            continue;
        }
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if delimiter == b'"' && byte == b'\\' {
                escaped = true;
            } else if byte == delimiter {
                quote = None;
            }
            continue;
        }
        let word_byte = byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80;
        if word_byte && !word {
            // Include identifiers/keywords: repeated `in` can also construct
            // a deep AST without adding parentheses or punctuation.
            operations += 1;
        }
        word = word_byte;
        match byte {
            b'#' => comment = true,
            b'"' | b'`' => quote = Some(byte),
            b'[' | b'{' | b'(' => {
                depth += 1;
                operations += 1;
                if depth > 12 {
                    return Err(PyValueError::new_err(
                        "Rego authoring nesting exceeds 12 levels",
                    ));
                }
            }
            b']' | b'}' | b')' => depth = depth.saturating_sub(1),
            b'.' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'!' | b'<' | b'>' | b'='
            | b':' => operations += 1,
            _ => {}
        }
        if operations > 1024 {
            return Err(PyValueError::new_err(
                "Rego authoring source exceeds 1024 structural tokens",
            ));
        }
    }
    Ok(())
}

/// Parse one source string without loading files, compiling, or evaluating it.
/// The serialized AST is Regorus-version-specific, not part of the ACS wire contract.
#[pyfunction]
fn parse_rego_ast(py: Python<'_>, source: &str) -> PyResult<String> {
    if source.len() > 65_536 {
        return Err(PyValueError::new_err(
            "Rego authoring source exceeds 65536 bytes",
        ));
    }
    check_authoring_complexity(source)?;
    let source = source.to_owned();
    py.detach(move || {
        let mut engine = regorus::Engine::new();
        engine
            .add_policy("authoring.rego".into(), source)
            .map_err(|err| PyValueError::new_err(format!("invalid Rego source: {err}")))?;
        let ast = engine
            .get_ast_as_json()
            .map_err(|err| PyRuntimeError::new_err(format!("AST serialization failed: {err}")))?;
        if ast.len() > 8 * 1024 * 1024 {
            return Err(PyValueError::new_err("Rego authoring AST exceeds 8 MiB"));
        }
        Ok(ast)
    })
}

/// Validate a policy-internal `$target` transform path using the authoritative
/// Agent Hooks parser (Python authoring support, not a wire capability).
#[pyfunction]
fn validate_transform_path(path: &str) -> PyResult<()> {
    wire::validate_transform_path(path).map_err(PyValueError::new_err)
}

/// Measure the RFC 8785 (JCS) canonical UTF-8 byte length of a JSON document.
#[pyfunction]
fn canonical_json_len(raw: &str) -> PyResult<usize> {
    wire::canonical_json_len(raw).map_err(PyValueError::new_err)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<RuntimeHandle>()?;
    m.add_function(wrap_pyfunction!(interceptor_new, m)?)?;
    m.add_function(wrap_pyfunction!(intercept, m)?)?;
    m.add_class::<PolicyHandle>()?;
    m.add_function(wrap_pyfunction!(policy_activate, m)?)?;
    m.add_function(wrap_pyfunction!(policy_activate_from_memory, m)?)?;
    m.add_function(wrap_pyfunction!(policy_evaluate, m)?)?;
    m.add_function(wrap_pyfunction!(policy_intervention_points, m)?)?;
    m.add_class::<StreamSessionHandle>()?;
    m.add_function(wrap_pyfunction!(stream_session_new, m)?)?;
    m.add_function(wrap_pyfunction!(stream_observe, m)?)?;
    m.add_function(wrap_pyfunction!(stream_observe_text, m)?)?;
    m.add_function(wrap_pyfunction!(stream_record_outcome, m)?)?;
    m.add_function(wrap_pyfunction!(stream_record_verdict, m)?)?;
    m.add_function(wrap_pyfunction!(stream_advance, m)?)?;
    m.add_function(wrap_pyfunction!(stream_safe_offset, m)?)?;
    m.add_function(wrap_pyfunction!(stream_pending, m)?)?;
    m.add_function(wrap_pyfunction!(stream_watermark, m)?)?;
    m.add_function(wrap_pyfunction!(stream_end_of_payloads, m)?)?;
    m.add_function(wrap_pyfunction!(stream_finish, m)?)?;
    m.add_function(wrap_pyfunction!(stream_is_ended, m)?)?;
    m.add_function(wrap_pyfunction!(stream_transformed, m)?)?;
    m.add_function(wrap_pyfunction!(stream_end_reason, m)?)?;
    m.add_function(wrap_pyfunction!(stream_config, m)?)?;
    m.add_function(wrap_pyfunction!(default_limits, m)?)?;
    m.add("ManifestInvalid", m.py().get_type::<ManifestInvalid>())?;
    m.add_function(wrap_pyfunction!(validate_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(validate_manifest_file, m)?)?;
    m.add_function(wrap_pyfunction!(validate_manifest_diagnostics, m)?)?;
    m.add_function(wrap_pyfunction!(validate_artifacts_diagnostics, m)?)?;
    m.add_function(wrap_pyfunction!(parse_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(merge_manifests, m)?)?;
    m.add_function(wrap_pyfunction!(supported_manifest_versions, m)?)?;
    m.add_function(wrap_pyfunction!(parse_rego_ast, m)?)?;
    m.add_function(wrap_pyfunction!(validate_transform_path, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_json_len, m)?)?;
    m.add("REGORUS_AST_VERSION", "0.12.0")?;
    Ok(())
}
