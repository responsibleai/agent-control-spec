// Copyright (c) Microsoft. All rights reserved.

// C ABI over the Agent Control Specification runtime (language bindings).
//
// Conventions, shared with the .NET binding in `sdk/dotnet`:
// - Every entry point runs under `catch_unwind`; a panic never crosses
//   the C boundary (it becomes an error string).
// - Inbound strings must be valid UTF-8; invalid encoding is an
//   explicit error, never lossily converted.
// - Fallible functions take `err_out: *mut *mut c_char`. On failure the
//   return value is null and `*err_out` carries a message the caller
//   frees with `acs_free_string`. On success `*err_out` is null.
// - Handles from `acs_interceptor_new` are freed exactly once with
//   `acs_interceptor_free`.
//
// Evaluation failures do NOT surface here as errors: the runtime
// normalizes them into fail-closed `deny` verdicts with
// `runtime_error:*` reasons, so `acs_intercept` returns a verdict for
// every schema-valid context. Errors on that path are boundary
// problems only (bad UTF-8, non-object context, poisoned handle).

mod hooks_v08;

use agent_control_spec::annotation::{AnnotatorDispatcher, AnnotatorInvocation};
use agent_control_spec::dispatchers::{
    default_annotator_dispatcher, default_annotator_dispatcher_with_limits, BindingPolicyDispatcher,
};
use agent_control_spec::policy::PreparedPolicyInvocation;
use agent_control_spec::runtime::PolicyDispatcher;
use agent_control_spec::stream_session::{
    SafetyLevel, SegmentOutcome, StreamSession, StreamSessionConfig, StreamSourceType, StreamSpan,
    StreamTrack,
};
use agent_control_spec::telemetry::{NoopTelemetrySink, TelemetryEvent, TelemetrySink};
use agent_control_spec::wire;
use agent_control_spec::{
    ActivatedPolicy, EvaluationResult, InMemoryRegoBundle, InterceptionPoint, JsonPath, Limits,
    Manifest, PathRoot, PathSegment, Runtime, RuntimeError, Verdict, SUPPORTED_VERSIONS,
};
use agent_hooks::v08;
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};

/// Opaque interceptor handle: the runtime plus the payload-free name
/// recorded on `verdicts[].name`.
pub struct AcsInterceptor {
    runtime: Runtime,
    name: String,
}

/// Read an optional NUL-terminated string. NULL means absent, which is
/// distinct from present and invalid.
unsafe fn read_optional<'a>(
    ptr: *const c_char,
    what: &str,
    err_out: *mut *mut c_char,
) -> Result<Option<&'a str>, ()> {
    if ptr.is_null() {
        return Ok(None);
    }
    match read_utf8(ptr, what, err_out) {
        Some(value) => Ok(Some(value)),
        None => Err(()),
    }
}

fn set_err(err_out: *mut *mut c_char, message: String) {
    if err_out.is_null() {
        return;
    }
    let c = CString::new(message.replace('\0', "\u{fffd}"))
        .unwrap_or_else(|_| CString::new("error message contained NUL").expect("static"));
    unsafe { *err_out = c.into_raw() };
}

fn clear_err(err_out: *mut *mut c_char) {
    if !err_out.is_null() {
        unsafe { *err_out = std::ptr::null_mut() };
    }
}

/// Read a path from a pointer and an explicit length.
///
/// Paths never go through a NUL-terminated parameter here: truncation
/// would name a different file, so the caller would be answered about a
/// document they did not ask about. An interior NUL is rejected rather
/// than accepted, because no such path is meaningful.
///
/// # Safety
/// `ptr` must point to `len` readable bytes, or be null when `len` is 0.
unsafe fn read_path<'a>(ptr: *const u8, len: usize, err_out: *mut *mut c_char) -> Option<&'a str> {
    let bytes: &[u8] = if len == 0 {
        &[]
    } else if ptr.is_null() {
        set_err(err_out, "path must not be null".to_string());
        return None;
    } else {
        std::slice::from_raw_parts(ptr, len)
    };
    let path = match std::str::from_utf8(bytes) {
        Ok(p) => p,
        Err(e) => {
            set_err(err_out, format!("path is not valid UTF-8: {e}"));
            return None;
        }
    };
    if path.contains('\0') {
        set_err(
            err_out,
            "path must not contain an interior NUL byte".to_string(),
        );
        return None;
    }
    Some(path)
}

/// Read a required UTF-8 argument; on failure records the error and
/// returns None.
unsafe fn read_utf8<'a>(
    ptr: *const c_char,
    what: &str,
    err_out: *mut *mut c_char,
) -> Option<&'a str> {
    if ptr.is_null() {
        set_err(err_out, format!("{what} must not be null"));
        return None;
    }
    match CStr::from_ptr(ptr).to_str() {
        Ok(s) => Some(s),
        Err(_) => {
            set_err(err_out, format!("{what} is not valid UTF-8"));
            None
        }
    }
}

fn to_c_string(s: String, err_out: *mut *mut c_char) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => {
            clear_err(err_out);
            c.into_raw()
        }
        Err(_) => {
            set_err(err_out, "output contained an interior NUL byte".to_string());
            std::ptr::null_mut()
        }
    }
}

/// Build an interceptor from a manifest path using the zero-config
/// dispatchers (bundled annotators; Rego in process, Cedar through the
/// built-in evaluator, `test` policies through their embedded verdict).
///
/// # Safety
/// `manifest_path` must be a valid NUL-terminated string; `err_out`,
/// when non-null, must point to writable memory.
#[no_mangle]
pub unsafe extern "C" fn acs_interceptor_new(
    manifest_path: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut AcsInterceptor {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let path = read_utf8(manifest_path, "manifest_path", err_out)?;
        build_interceptor(path, err_out)
    }));
    match result {
        Ok(Some(handle)) => handle,
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            set_err(err_out, "internal panic in acs_interceptor_new".to_string());
            std::ptr::null_mut()
        }
    }
}

/// Outcome of `acs_validate_manifest`. Zero is the only accepting
/// value, so the idiom `if (acs_validate_manifest(...)) { /* problem */ }`
/// fails closed. The predecessor returned `bool`, which invited the
/// opposite reading and treated a boundary failure as a pass.
pub const ACS_MANIFEST_VALID: i32 = 0;
/// The manifest was read and the engine rejected it. `*err_out` carries
/// the engine's message.
pub const ACS_MANIFEST_INVALID: i32 = 1;
/// The call itself failed and the manifest was never judged. `*err_out`
/// carries a boundary message.
pub const ACS_MANIFEST_CALL_FAILED: i32 = -1;

/// Validate manifest source against the grammar, without building a
/// runtime.
///
/// Authoring and migration tools need this answer before a policy is
/// runnable, and `acs_interceptor_new` would additionally require the
/// bundled dispatchers and, for Rego, a loadable policy bundle.
///
/// Returns `ACS_MANIFEST_VALID`, `ACS_MANIFEST_INVALID`, or
/// `ACS_MANIFEST_CALL_FAILED`. A verdict on the manifest and a failure
/// of the call are distinct return values on purpose: `*err_out` is
/// non-null for both, so the return code is the only discriminator, and
/// a caller must not report a boundary failure as a bad manifest.
///
/// `source` is a pointer plus an explicit byte length rather than a
/// NUL-terminated string. Manifest text is arbitrary user input that may
/// contain an interior NUL, and stopping there would validate a prefix
/// and accept a document the engine rejects.
///
/// # Safety
/// `source` must point to `source_len` readable bytes, or be null when
/// `source_len` is 0; `err_out`, when non-null, must point to writable
/// memory.
#[no_mangle]
pub unsafe extern "C" fn acs_validate_manifest(
    source: *const u8,
    source_len: usize,
    err_out: *mut *mut c_char,
) -> i32 {
    acs_validate_manifest_with_limits(source, source_len, std::ptr::null(), err_out)
}

/// Validate manifest source with optional JSON resource limit overrides.
///
/// # Safety
/// Same pointer contract as `acs_validate_manifest`; `limits_json` must be
/// null or a valid NUL-terminated UTF-8 JSON object.
#[no_mangle]
pub unsafe extern "C" fn acs_validate_manifest_with_limits(
    source: *const u8,
    source_len: usize,
    limits_json: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(limits) = read_manifest_limits(limits_json, err_out) else {
            return ACS_MANIFEST_CALL_FAILED;
        };
        let bytes: &[u8] = if source_len == 0 {
            &[]
        } else if source.is_null() {
            set_err(err_out, "source must not be null".to_string());
            return ACS_MANIFEST_CALL_FAILED;
        } else {
            std::slice::from_raw_parts(source, source_len)
        };
        let source = match std::str::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => {
                set_err(err_out, format!("source is not valid UTF-8: {e}"));
                return ACS_MANIFEST_CALL_FAILED;
            }
        };
        let manifest = match Manifest::parse_yaml_str_with_limits(source, limits) {
            Ok(m) => m,
            Err(e @ RuntimeError::ManifestInvalid(_)) => {
                set_err(err_out, format!("{e}"));
                return ACS_MANIFEST_INVALID;
            }
            Err(other) => {
                set_err(err_out, format!("{other}"));
                return ACS_MANIFEST_CALL_FAILED;
            }
        };
        if !manifest.extends.is_empty() {
            // Validation checks references across the merged document,
            // so judging this fragment alone would reject it for
            // something its parent defines. Not a verdict, so it must
            // not be reported as one.
            set_err(
                err_out,
                "manifest extends other manifests; validation needs the merged document. \
                 Use acs_validate_manifest_file, which resolves the chain."
                    .to_string(),
            );
            return ACS_MANIFEST_CALL_FAILED;
        }
        match manifest.validate() {
            Ok(()) => ACS_MANIFEST_VALID,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                ACS_MANIFEST_INVALID
            }
        }
    }));
    match result {
        Ok(code) => code,
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_validate_manifest".to_string(),
            );
            ACS_MANIFEST_CALL_FAILED
        }
    }
}

/// Validate a manifest file, resolving `extends` first.
///
/// The entry point for a manifest that inherits. Reads from disk and may
/// fetch URL `extends`, exactly as loading a runtime would. Returns the
/// same codes as `acs_validate_manifest`.
///
/// `path` is a pointer and an explicit byte length for the same reason
/// as `acs_validate_manifest`: a NUL-terminated parameter truncates, and
/// a truncated path names a different file, so the caller would be told
/// about a document they did not ask about.
///
/// # Safety
/// `path` must point to `path_len` readable bytes, or be null when
/// `path_len` is 0; `err_out`, when non-null, must point to writable
/// memory.
#[no_mangle]
pub unsafe extern "C" fn acs_validate_manifest_file(
    path: *const u8,
    path_len: usize,
    err_out: *mut *mut c_char,
) -> i32 {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let path = match read_path(path, path_len, err_out) {
            Some(p) => p,
            None => return ACS_MANIFEST_CALL_FAILED,
        };
        match Manifest::from_path(path) {
            Ok(_) => ACS_MANIFEST_VALID,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                // Only a grammar rejection is a verdict on the document.
                // Everything else, including a breached resource limit
                // and any variant added later, is a failed call. Naming
                // the one accepting variant rather than wildcarding it
                // keeps the default fail-safe.
                match e {
                    RuntimeError::ManifestInvalid(_) => ACS_MANIFEST_INVALID,
                    _ => ACS_MANIFEST_CALL_FAILED,
                }
            }
        }
    }));
    match result {
        Ok(code) => code,
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_validate_manifest_file".to_string(),
            );
            ACS_MANIFEST_CALL_FAILED
        }
    }
}

/// The manifest grammar versions this engine accepts, as a JSON array
/// of strings. The caller frees the result with `acs_free_string`.
///
/// # Safety
/// `err_out`, when non-null, must point to writable memory.
#[no_mangle]
pub unsafe extern "C" fn acs_supported_manifest_versions(err_out: *mut *mut c_char) -> *mut c_char {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        serde_json::to_string(SUPPORTED_VERSIONS)
            .ok()
            .map(|json| to_c_string(json, err_out))
    }));
    match result {
        Ok(Some(ptr)) => ptr,
        Ok(None) => {
            set_err(
                err_out,
                "supported version list is not encodable".to_string(),
            );
            std::ptr::null_mut()
        }
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_supported_manifest_versions".to_string(),
            );
            std::ptr::null_mut()
        }
    }
}

/// Shared construction, so both constructors agree on behaviour.
fn build_interceptor(path: &str, err_out: *mut *mut c_char) -> Option<*mut AcsInterceptor> {
    let manifest = match Manifest::from_path(path) {
        Ok(m) => m,
        Err(e) => {
            set_err(err_out, format!("{e}"));
            return None;
        }
    };
    let runtime = match Runtime::new(
        manifest,
        default_annotator_dispatcher(),
        Arc::new(BindingPolicyDispatcher::new()),
    ) {
        Ok(r) => r,
        Err(e) => {
            set_err(err_out, format!("{e}"));
            return None;
        }
    };
    Some(Box::into_raw(Box::new(AcsInterceptor {
        runtime,
        name: "acs".to_string(),
    })))
}

/// Build an interceptor from a manifest path given as a pointer and an
/// explicit length.
///
/// Prefer this over `acs_interceptor_new`, which takes a NUL-terminated
/// path and therefore truncates at an interior NUL, loading a different
/// manifest than the caller named. That signature is kept for existing
/// consumers; this one is additive.
///
/// # Safety
/// `manifest_path` must point to `manifest_path_len` readable bytes, or
/// be null when the length is 0; `err_out`, when non-null, must point to
/// writable memory.
#[no_mangle]
pub unsafe extern "C" fn acs_interceptor_new_ex(
    manifest_path: *const u8,
    manifest_path_len: usize,
    err_out: *mut *mut c_char,
) -> *mut AcsInterceptor {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let path = read_path(manifest_path, manifest_path_len, err_out)?;
        build_interceptor(path, err_out)
    }));
    match result {
        Ok(Some(handle)) => handle,
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_interceptor_new_ex".to_string(),
            );
            std::ptr::null_mut()
        }
    }
}

/// Override the payload-free identifier recorded on `verdicts[].name`.
///
/// # Safety
/// `handle` must be a live pointer from `acs_interceptor_new`; `name`
/// a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn acs_interceptor_set_name(
    handle: *mut AcsInterceptor,
    name: *const c_char,
    err_out: *mut *mut c_char,
) {
    clear_err(err_out);
    if handle.is_null() {
        set_err(err_out, "handle must not be null".to_string());
        return;
    }
    if let Some(n) = read_utf8(name, "name", err_out) {
        (*handle).name = n.to_string();
    }
}

fn snapshot_target(input: &Value) -> Option<JsonPath> {
    let selector = input.get("policy_target")?.get("path")?.as_str()?;
    let path = JsonPath::parse_with_snapshot_alias(selector).ok()?;
    (path.root() == PathRoot::Snap).then_some(path)
}

fn target_segments(input: &Value) -> Option<Vec<Value>> {
    Some(
        snapshot_target(input)?
            .segments()
            .iter()
            .map(|segment| match segment {
                PathSegment::Field(name) => Value::String(name.clone()),
                PathSegment::Index(index) => Value::from(*index),
            })
            .collect(),
    )
}

fn serialize_evaluation(result: EvaluationResult, with_target: bool) -> serde_json::Result<String> {
    if !with_target || result.verdict.transform.is_none() {
        return serde_json::to_string(&result.verdict);
    }
    // Export only the selector from this evaluation, never the input or snapshot.
    let mut verdict = serde_json::to_value(&result.verdict)?;
    verdict["policy_target_segments"] =
        serde_json::to_value(result.policy_input.as_ref().and_then(target_segments))?;
    serde_json::to_string(&verdict)
}

enum EvaluationFormat {
    Legacy,
    LegacyWithTarget,
    HookV08,
}

fn write_evaluation(
    format: EvaluationFormat,
    point: Option<&str>,
    context: &str,
    evaluate: impl FnOnce() -> EvaluationResult,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    let response = match format {
        EvaluationFormat::HookV08 => {
            let Some(point) = point.and_then(v08::InterceptionPoint::from_wire) else {
                set_err(
                    err_out,
                    "expected an Agent Hooks 0.8 interception point".into(),
                );
                return std::ptr::null_mut();
            };
            if let Err(e) = v08::Json::from_raw_str(context) {
                set_err(err_out, format!("invalid context_json: {e}"));
                return std::ptr::null_mut();
            }
            hooks_v08::serialize_response(point, evaluate(), context).map_err(|e| e.to_string())
        }
        format => serialize_evaluation(
            evaluate(),
            matches!(format, EvaluationFormat::LegacyWithTarget),
        )
        .map_err(|e| e.to_string()),
    };
    match response {
        Ok(json) => to_c_string(json, err_out),
        Err(e) => {
            set_err(err_out, format!("verdict serialization failed: {e}"));
            std::ptr::null_mut()
        }
    }
}

/// Evaluate one agent context (a JSON object per AGENT-HOOKS-0.1 §4)
/// and return the verdict as wire JSON. Evaluation failures return a
/// fail-closed `deny` verdict, not an error.
///
/// # Safety
/// `handle` must be a live pointer from `acs_interceptor_new`;
/// `context_json` a valid NUL-terminated string; the returned string is
/// freed with `acs_free_string`.
#[no_mangle]
pub unsafe extern "C" fn acs_intercept(
    handle: *const AcsInterceptor,
    context_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    intercept_impl(handle, context_json, err_out, EvaluationFormat::Legacy)
}

/// Like `acs_intercept`, adding `policy_target_segments` (snapshot-relative
/// fields and indices, or null if unavailable) for transform verdicts.
///
/// # Safety
/// Same as `acs_intercept`.
#[no_mangle]
pub unsafe extern "C" fn acs_intercept_with_target(
    handle: *const AcsInterceptor,
    context_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    intercept_impl(
        handle,
        context_json,
        err_out,
        EvaluationFormat::LegacyWithTarget,
    )
}

/// Evaluate an ACS context snapshot for an Agent Hooks 0.8 point and return
/// `{ "verdict": ... }` with any whole-target replacement. The snapshot
/// must name the point; callers own validation of the original hook request.
///
/// # Safety
/// Same as `acs_intercept`.
#[no_mangle]
pub unsafe extern "C" fn acs_intercept_v08(
    handle: *const AcsInterceptor,
    context_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    intercept_impl(handle, context_json, err_out, EvaluationFormat::HookV08)
}

unsafe fn intercept_impl(
    handle: *const AcsInterceptor,
    context_json: *const c_char,
    err_out: *mut *mut c_char,
    format: EvaluationFormat,
) -> *mut c_char {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            set_err(err_out, "handle must not be null".to_string());
            return std::ptr::null_mut();
        }
        let Some(raw) = read_utf8(context_json, "context_json", err_out) else {
            return std::ptr::null_mut();
        };
        let snapshot: Value = match serde_json::from_str(raw) {
            Ok(v @ Value::Object(_)) => v,
            Ok(_) => {
                set_err(err_out, "context_json must be a JSON object".to_string());
                return std::ptr::null_mut();
            }
            Err(e) => {
                set_err(err_out, format!("context_json does not parse: {e}"));
                return std::ptr::null_mut();
            }
        };
        write_evaluation(
            format,
            snapshot.get("interception_point").and_then(Value::as_str),
            raw,
            || (*handle).runtime.evaluate(&snapshot),
            err_out,
        )
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(err_out, "internal panic in acs_intercept".to_string());
            std::ptr::null_mut()
        }
    }
}

/// The interceptor's payload-free name.
///
/// # Safety
/// `handle` must be a live pointer from `acs_interceptor_new`; the
/// returned string is freed with `acs_free_string`.
#[no_mangle]
pub unsafe extern "C" fn acs_interceptor_name(
    handle: *const AcsInterceptor,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    clear_err(err_out);
    if handle.is_null() {
        set_err(err_out, "handle must not be null".to_string());
        return std::ptr::null_mut();
    }
    to_c_string((*handle).name.clone(), err_out)
}

/// Free a handle from `acs_interceptor_new`. Passing null is a no-op.
///
/// # Safety
/// `handle` must be a pointer from `acs_interceptor_new`, freed at most
/// once.
#[no_mangle]
pub unsafe extern "C" fn acs_interceptor_free(handle: *mut AcsInterceptor) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Free a string returned by any `acs_*` function. Passing null is a
/// no-op.
///
/// # Safety
/// `s` must be a string returned by this library, freed at most once.
#[no_mangle]
pub unsafe extern "C" fn acs_free_string(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

// ---------------------------------------------------------------------
// Activated policy: one policy version, readied once, evaluated many
// times.
//
// `acs_interceptor_*` answers "evaluate this agent context against a
// manifest", and readies the policy lazily on the first call. A host
// that pins a policy version and serves traffic against it wants the
// opposite split: pay for reading and compiling the bundle once, at a
// moment of its choosing, then evaluate a named intervention point with
// nothing left to set up. These entry points are that split.
// ---------------------------------------------------------------------

/// Opaque handle to one activated policy version.
pub struct AcsActivatedPolicy {
    policy: ActivatedPolicy,
}

/// Activate the manifest at `manifest_path`, readying every policy it
/// binds.
///
/// This is the expensive call: it reads the manifest, loads every Rego
/// module and data document, and compiles the entrypoint each
/// intervention point queries. Do it once per policy version and keep
/// the handle; `acs_policy_evaluate` then costs no I/O and no compile.
///
/// Compiling is bounded by the eval timeout. A policy too slow to
/// compile in that window activates anyway, not necessarily fully readied, and
/// pays compilation on its first decision instead.
///
/// Returns NULL and sets `*err_out` on failure. Free with
/// `acs_policy_free`.
///
/// # Safety
/// `manifest_path` must point to `manifest_path_len` readable bytes.
/// `err_out` must be null or point to a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn acs_policy_activate(
    manifest_path: *const u8,
    manifest_path_len: usize,
    err_out: *mut *mut c_char,
) -> *mut AcsActivatedPolicy {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let path = read_path(manifest_path, manifest_path_len, err_out)?;
        let manifest = match Manifest::from_path(path) {
            Ok(m) => m,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                return None;
            }
        };
        let policy = match ActivatedPolicy::activate_with(
            manifest,
            default_annotator_dispatcher(),
            Arc::new(BindingPolicyDispatcher::new()),
        ) {
            Ok(p) => p,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                return None;
            }
        };
        Some(Box::into_raw(Box::new(AcsActivatedPolicy { policy })))
    }));
    match result {
        Ok(Some(handle)) => handle,
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            set_err(err_out, "internal panic in acs_policy_activate".to_string());
            std::ptr::null_mut()
        }
    }
}

/// Activate a manifest and its Rego, both supplied as text rather than
/// read from disk.
///
/// `manifest_yaml` is the manifest itself. `bundles_json` maps a policy
/// id declared in it to the modules and data documents that policy
/// evaluates:
///
/// ```json
/// {
///   "gate": {
///     "modules": {"gate.rego": "package gate\n\nverdict := ..."},
///     "data": [{"mount": ["limits"], "document": {"daily": 42}}]
///   }
/// }
/// ```
///
/// `mount` is where the document lands under `data`, outermost segment
/// first; empty puts it at the data root. On disk that comes from the
/// file's directory, and nothing implies it here.
///
/// For a host that keeps policy in a database: activating from these
/// skips staging a temporary directory per activation. `bundles_json`
/// may be NULL or empty, which activates the manifest as written.
///
/// A rego policy left naming a relative `bundle` or data path is an error, not a
/// disk read: a manifest parsed from text has no directory of its own,
/// so the path would resolve against the process working directory and
/// load a policy nobody chose. Write it absolute to keep it.
///
/// Otherwise identical to `acs_policy_activate`, including that
/// compiling is bounded by the eval timeout.
///
/// Returns NULL and sets `*err_out` on failure. Free with
/// `acs_policy_free`.
///
/// # Safety
/// `manifest_yaml` must be a valid NUL-terminated string. `bundles_json`
/// must be NULL or a valid NUL-terminated string. `err_out` must be null
/// or point to a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn acs_policy_activate_from_memory(
    manifest_yaml: *const c_char,
    bundles_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut AcsActivatedPolicy {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let manifest_yaml = read_utf8(manifest_yaml, "manifest_yaml", err_out)?;
        let bundles = match read_in_memory_bundles(bundles_json, err_out) {
            Some(bundles) => bundles,
            None => return None,
        };
        let policy = match ActivatedPolicy::activate_from_memory_with(
            manifest_yaml,
            bundles,
            default_annotator_dispatcher(),
            Arc::new(BindingPolicyDispatcher::new()),
        ) {
            Ok(p) => p,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                return None;
            }
        };
        Some(Box::into_raw(Box::new(AcsActivatedPolicy { policy })))
    }));
    match result {
        Ok(Some(handle)) => handle,
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_policy_activate_from_memory".to_string(),
            );
            std::ptr::null_mut()
        }
    }
}

/// Reads the `bundles_json` argument, treating NULL and empty as "no
/// bundles supplied" so a host with nothing to override need not build a
/// JSON document to say so.
///
/// Returns `None` only after setting `*err_out`, so a caller can tell an
/// empty map from a rejected one.
unsafe fn read_in_memory_bundles(
    bundles_json: *const c_char,
    err_out: *mut *mut c_char,
) -> Option<BTreeMap<String, InMemoryRegoBundle>> {
    if bundles_json.is_null() {
        return Some(BTreeMap::new());
    }
    let raw = read_utf8(bundles_json, "bundles_json", err_out)?;
    if raw.trim().is_empty() {
        return Some(BTreeMap::new());
    }
    match serde_json::from_str(raw) {
        Ok(bundles) => Some(bundles),
        Err(e) => {
            set_err(err_out, format!("bundles_json is not valid: {e}"));
            None
        }
    }
}

/// Evaluate one intervention point against an activated policy.
///
/// `point` is an agent-hooks intervention point name, such as
/// `"input"` or `"pre_tool_call"`. `context_json` is the agent context
/// object. Returns the verdict as JSON, freed with `acs_free_string`.
///
/// A policy that does not bind `point` is a fail-closed deny carrying
/// reason `runtime_error:intervention_point_unknown`, not a successful
/// call and not a boundary error. Every failure in this runtime reaches
/// a host as a verdict; none is benign.
///
/// # Safety
/// `handle` must be a live pointer from `acs_policy_activate`; `point`
/// and `context_json` valid NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn acs_policy_evaluate(
    handle: *const AcsActivatedPolicy,
    point: *const c_char,
    context_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    policy_evaluate_impl(
        handle,
        point,
        context_json,
        err_out,
        EvaluationFormat::Legacy,
    )
}

/// Like `acs_policy_evaluate`, including the same transform selector as
/// `acs_intercept_with_target`.
///
/// # Safety
/// Same as `acs_policy_evaluate`.
#[no_mangle]
pub unsafe extern "C" fn acs_policy_evaluate_with_target(
    handle: *const AcsActivatedPolicy,
    point: *const c_char,
    context_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    policy_evaluate_impl(
        handle,
        point,
        context_json,
        err_out,
        EvaluationFormat::LegacyWithTarget,
    )
}

/// Evaluate an activated policy and return the selected point's Agent Hooks
/// 0.8 response. As in `acs_policy_evaluate`, the explicit point selects
/// the policy.
///
/// # Safety
/// Same as `acs_policy_evaluate`.
#[no_mangle]
pub unsafe extern "C" fn acs_policy_evaluate_v08(
    handle: *const AcsActivatedPolicy,
    point: *const c_char,
    context_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    policy_evaluate_impl(
        handle,
        point,
        context_json,
        err_out,
        EvaluationFormat::HookV08,
    )
}

unsafe fn policy_evaluate_impl(
    handle: *const AcsActivatedPolicy,
    point: *const c_char,
    context_json: *const c_char,
    err_out: *mut *mut c_char,
    format: EvaluationFormat,
) -> *mut c_char {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            set_err(err_out, "handle must not be null".to_string());
            return std::ptr::null_mut();
        }
        let Some(point_raw) = read_utf8(point, "point", err_out) else {
            return std::ptr::null_mut();
        };
        let Ok(point) = point_raw.parse::<InterceptionPoint>() else {
            set_err(err_out, format!("unknown intervention point '{point_raw}'"));
            return std::ptr::null_mut();
        };
        let Some(raw) = read_utf8(context_json, "context_json", err_out) else {
            return std::ptr::null_mut();
        };
        let snapshot: Value = match serde_json::from_str(raw) {
            Ok(v @ Value::Object(_)) => v,
            Ok(_) => {
                set_err(err_out, "context_json must be a JSON object".to_string());
                return std::ptr::null_mut();
            }
            Err(e) => {
                set_err(err_out, format!("context_json does not parse: {e}"));
                return std::ptr::null_mut();
            }
        };
        write_evaluation(
            format,
            Some(point_raw),
            raw,
            || (*handle).policy.evaluate(point, snapshot),
            err_out,
        )
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(err_out, "internal panic in acs_policy_evaluate".to_string());
            std::ptr::null_mut()
        }
    }
}

/// The intervention points this policy version binds, as a JSON array of
/// names. Freed with `acs_free_string`.
///
/// # Safety
/// `handle` must be a live pointer from `acs_policy_activate`.
#[no_mangle]
pub unsafe extern "C" fn acs_policy_intervention_points(
    handle: *const AcsActivatedPolicy,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            set_err(err_out, "handle must not be null".to_string());
            return std::ptr::null_mut();
        }
        let names: Vec<String> = (*handle)
            .policy
            .intervention_points()
            .iter()
            .map(|point| point.to_string())
            .collect();
        match serde_json::to_string(&names) {
            Ok(json) => to_c_string(json, err_out),
            Err(e) => {
                set_err(err_out, format!("serialization failed: {e}"));
                std::ptr::null_mut()
            }
        }
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_policy_intervention_points".to_string(),
            );
            std::ptr::null_mut()
        }
    }
}

/// Release an activated policy.
///
/// # Safety
/// `handle` must come from `acs_policy_activate` and must not be used
/// afterwards. Passing null is allowed and does nothing.
#[no_mangle]
pub unsafe extern "C" fn acs_policy_free(handle: *mut AcsActivatedPolicy) {
    if handle.is_null() {
        return;
    }
    drop(Box::from_raw(handle));
}

// ---------------------------------------------------------------------
// Host extension points and manifest tooling.
//
// The engine takes an annotator dispatcher, a policy dispatcher, a
// telemetry sink and a perf level. The zero-config constructors above
// pick defaults for all four, which is right for a host that wants a
// policy decision and nothing else. A host that classifies through its
// own service, evaluates through its own engine, or records its own
// audit trail needs to supply them, and before these entry points
// existed there was no way in from any language but Rust.
//
// Callbacks cross the boundary as JSON and answer with JSON. A callback
// returns NULL and sets its own error string to fail, and the engine
// turns that into a fail-closed deny rather than treating it as an
// absent annotation: a classifier that could not be reached must not
// read as "found nothing".
//
// Ownership: a string the host returns, the result and the `*err_out`
// message alike, is freed by the host, through the `free` callback
// registered alongside. The engine copies what it needs first. It never
// calls `acs_free_string` on host memory.
// ---------------------------------------------------------------------

/// Free a string a host callback returned.
pub type AcsHookFree = unsafe extern "C" fn(ctx: *mut c_void, value: *mut c_char);

/// Classify one annotation. Returns the annotation value as JSON, or
/// NULL with `*err_out` set. Both strings are host allocated; the engine
/// copies each and hands it back through the registered `AcsHookFree`.
///
/// With manifest contract `0.5.0-alpha.1`, `policy_input_json` is staged:
/// `annotations` contains the full outputs of direct `needs` dependencies
/// only, or is empty when there are none. The full snapshot remains
/// available; `from` selects a value without redacting the callback input.
/// The engine omits `needs` from `invocation_json`.
///
/// Legacy `0.4.0-alpha.1` behavior is unchanged: `annotations` is empty,
/// dispatch order is lexical, and `needs` passes through as a host-defined
/// invocation field.
pub type AcsAnnotatorFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    annotator_name: *const c_char,
    invocation_json: *const c_char,
    policy_input_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char;

/// Evaluate one prepared policy invocation. Returns the policy output as
/// JSON, or NULL with `*err_out` set. Both strings are host allocated;
/// the engine copies each and hands it back through the registered
/// `AcsHookFree`.
pub type AcsPolicyFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    invocation_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char;

/// Receive one telemetry event as JSON. A sink cannot fail the
/// evaluation, so it has no error channel.
pub type AcsTelemetryFn = unsafe extern "C" fn(ctx: *mut c_void, event_json: *const c_char);

// A host context is an opaque pointer the engine only hands back. The
// engine calls dispatchers from whatever thread is evaluating, so the
// host is responsible for its context being safe to use from more than
// one. Stated here because the compiler cannot check it.
struct HostCtx {
    ctx: *mut c_void,
    free: Option<AcsHookFree>,
}

unsafe impl Send for HostCtx {}
unsafe impl Sync for HostCtx {}

impl HostCtx {
    /// Copy a string the host returned, then hand the original back to
    /// the host's own allocator. `Ok(None)` is a NULL return, which the
    /// callback uses to report a failure through `*err_out`; a string
    /// that is not UTF-8 is its own error, not a missing result.
    unsafe fn take(&self, what: &str, raw: *mut c_char) -> Result<Option<String>, RuntimeError> {
        if raw.is_null() {
            return Ok(None);
        }
        let copied = CStr::from_ptr(raw).to_str().ok().map(str::to_string);
        self.release(raw);
        copied.map(Some).ok_or_else(|| {
            RuntimeError::PolicyInvocationFailed(format!(
                "host {what} returned a string that is not valid UTF-8"
            ))
        })
    }

    /// Return a string the host allocated to the host's free callback.
    /// Without one the string is left to the host: the engine never
    /// frees host memory with its own allocator.
    unsafe fn release(&self, raw: *mut c_char) {
        if let Some(free) = self.free {
            free(self.ctx, raw);
        }
    }

    /// The error for a callback that returned NULL. `*err_out` is a
    /// string the host allocated; it is copied, then released through
    /// the host's free callback like every other host string.
    unsafe fn error(&self, what: &str, err_out: *mut *mut c_char) -> RuntimeError {
        let detail = if err_out.is_null() || (*err_out).is_null() {
            None
        } else {
            let raw = *err_out;
            let message = CStr::from_ptr(raw).to_string_lossy().into_owned();
            self.release(raw);
            *err_out = std::ptr::null_mut();
            Some(message)
        };
        RuntimeError::PolicyInvocationFailed(match detail {
            Some(message) => format!("host {what} failed: {message}"),
            None => format!("host {what} failed without a message"),
        })
    }
}

struct HostAnnotatorDispatcher {
    host: HostCtx,
    call: AcsAnnotatorFn,
}

impl AnnotatorDispatcher for HostAnnotatorDispatcher {
    fn dispatch(
        &self,
        annotator_name: &str,
        annotator: &AnnotatorInvocation,
        preliminary_policy_input: &Value,
    ) -> Result<Value, RuntimeError> {
        let name = CString::new(annotator_name).map_err(|_| {
            RuntimeError::PolicyInvocationFailed("annotator name held a NUL".into())
        })?;
        let invocation = CString::new(serde_json::to_string(annotator).map_err(|e| {
            RuntimeError::PolicyInvocationFailed(format!("annotator invocation: {e}"))
        })?)
        .map_err(|_| {
            RuntimeError::PolicyInvocationFailed("annotator invocation held a NUL".into())
        })?;
        let input = CString::new(
            serde_json::to_string(preliminary_policy_input)
                .map_err(|e| RuntimeError::PolicyInvocationFailed(format!("policy input: {e}")))?,
        )
        .map_err(|_| RuntimeError::PolicyInvocationFailed("policy input held a NUL".into()))?;

        let mut err: *mut c_char = std::ptr::null_mut();
        let raw = unsafe {
            (self.call)(
                self.host.ctx,
                name.as_ptr(),
                invocation.as_ptr(),
                input.as_ptr(),
                &mut err,
            )
        };
        let Some(json) = unsafe { self.host.take("annotator", raw) }? else {
            return Err(unsafe { self.host.error("annotator", &mut err) });
        };
        serde_json::from_str(&json).map_err(|e| {
            RuntimeError::PolicyInvocationFailed(format!("host annotator returned non JSON: {e}"))
        })
    }
}

struct HostPolicyDispatcher {
    host: HostCtx,
    call: AcsPolicyFn,
}

impl PolicyDispatcher for HostPolicyDispatcher {
    fn evaluate(&self, invocation: &PreparedPolicyInvocation) -> Result<Value, RuntimeError> {
        let payload = CString::new(serde_json::to_string(invocation).map_err(|e| {
            RuntimeError::PolicyInvocationFailed(format!("policy invocation: {e}"))
        })?)
        .map_err(|_| RuntimeError::PolicyInvocationFailed("policy invocation held a NUL".into()))?;

        let mut err: *mut c_char = std::ptr::null_mut();
        let raw = unsafe { (self.call)(self.host.ctx, payload.as_ptr(), &mut err) };
        let Some(json) = unsafe { self.host.take("policy dispatcher", raw) }? else {
            return Err(unsafe { self.host.error("policy dispatcher", &mut err) });
        };
        serde_json::from_str(&json).map_err(|e| {
            RuntimeError::PolicyInvocationFailed(format!("host policy returned non JSON: {e}"))
        })
    }
}

struct HostTelemetrySink {
    host: HostCtx,
    call: AcsTelemetryFn,
}

impl TelemetrySink for HostTelemetrySink {
    fn emit(&self, event: TelemetryEvent) {
        // A sink cannot fail an evaluation, so a problem here drops the
        // event rather than denying the action it describes.
        let Ok(json) = serde_json::to_string(&wire::telemetry_event_json(&event)) else {
            return;
        };
        let Ok(payload) = CString::new(json) else {
            return;
        };
        unsafe { (self.call)(self.host.ctx, payload.as_ptr()) };
    }
}

/// Build an interceptor with host-supplied extension points.
///
/// Any callback may be NULL, which keeps the bundled default for that
/// slot, so a host overrides only what it needs. `perf_telemetry` is
/// `off`, `external` or `full`, and NULL means `off`.
///
/// `limits_json` is a JSON object of resource caps overriding the
/// engine's defaults field by field; NULL or empty keeps every default.
/// The caps bound manifest loading (`max_extends_depth` and the URL
/// caps apply while the `extends` chain is resolved), evaluation and
/// the bundled dispatchers alike.
///
/// `annotator_ctx`, `policy_ctx` and `telemetry_ctx` are opaque to the
/// engine. Dispatch happens on whichever thread evaluates, so a context
/// shared across threads must be safe to use from all of them.
///
/// Returns NULL and sets `*err_out` on failure. Free with
/// `acs_interceptor_free`.
///
/// # Safety
/// `manifest_path` must point to `manifest_path_len` readable bytes.
/// Every non-null callback must remain valid, and every context must
/// stay alive, until the handle is freed.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn acs_interceptor_new_with_hooks(
    manifest_path: *const u8,
    manifest_path_len: usize,
    annotator_fn: Option<AcsAnnotatorFn>,
    annotator_ctx: *mut c_void,
    policy_fn: Option<AcsPolicyFn>,
    policy_ctx: *mut c_void,
    telemetry_fn: Option<AcsTelemetryFn>,
    telemetry_ctx: *mut c_void,
    hook_free: Option<AcsHookFree>,
    perf_telemetry: *const c_char,
    limits_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut AcsInterceptor {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let path = match read_path(manifest_path, manifest_path_len, err_out) {
            Some(p) => p,
            None => return std::ptr::null_mut(),
        };
        let perf = match read_optional(perf_telemetry, "perf_telemetry", err_out) {
            Ok(Some(raw)) => match wire::parse_perf_telemetry(raw) {
                Ok(level) => level,
                Err(e) => {
                    set_err(err_out, format!("{e}"));
                    return std::ptr::null_mut();
                }
            },
            Ok(None) => agent_control_spec::PerfTelemetry::Off,
            Err(()) => return std::ptr::null_mut(),
        };
        let limits = match read_optional(limits_json, "limits_json", err_out) {
            Ok(Some(raw)) if !raw.trim().is_empty() => {
                let parsed: Value = match serde_json::from_str(raw) {
                    Ok(v) => v,
                    Err(e) => {
                        set_err(err_out, format!("limits_json does not parse: {e}"));
                        return std::ptr::null_mut();
                    }
                };
                match wire::limits_from_json(&parsed) {
                    Ok(l) => l,
                    Err(e) => {
                        set_err(err_out, format!("{e}"));
                        return std::ptr::null_mut();
                    }
                }
            }
            Ok(_) => Limits::default(),
            Err(()) => return std::ptr::null_mut(),
        };
        // The host's caps bound manifest loading too: `max_extends_depth`
        // and the URL caps apply while the `extends` chain is resolved.
        let manifest = match Manifest::from_path_with_limits(path, limits) {
            Ok(m) => m,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                return std::ptr::null_mut();
            }
        };

        let annotations: Arc<dyn AnnotatorDispatcher> = match annotator_fn {
            Some(call) => Arc::new(HostAnnotatorDispatcher {
                host: HostCtx {
                    ctx: annotator_ctx,
                    free: hook_free,
                },
                call,
            }),
            None => default_annotator_dispatcher_with_limits(limits),
        };
        let policy: Arc<dyn PolicyDispatcher> = match policy_fn {
            Some(call) => Arc::new(HostPolicyDispatcher {
                host: HostCtx {
                    ctx: policy_ctx,
                    free: hook_free,
                },
                call,
            }),
            None => Arc::new(BindingPolicyDispatcher::with_limits(limits)),
        };
        let telemetry: Arc<dyn TelemetrySink> = match telemetry_fn {
            Some(call) => Arc::new(HostTelemetrySink {
                host: HostCtx {
                    ctx: telemetry_ctx,
                    free: hook_free,
                },
                call,
            }),
            None => Arc::new(NoopTelemetrySink),
        };

        match Runtime::with_telemetry_perf_and_limits(
            manifest,
            annotations,
            policy,
            telemetry,
            perf,
            limits,
        ) {
            Ok(runtime) => Box::into_raw(Box::new(AcsInterceptor {
                runtime,
                name: "acs".to_string(),
            })),
            Err(e) => {
                set_err(err_out, format!("{e}"));
                std::ptr::null_mut()
            }
        }
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_interceptor_new_with_hooks".to_string(),
            );
            std::ptr::null_mut()
        }
    }
}

/// Parse manifest text and return it as JSON.
///
/// This legacy C entry point also validates cross-references.
/// Freed with `acs_free_string`.
///
/// # Safety
/// `yaml` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn acs_manifest_parse(
    yaml: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    acs_manifest_parse_with_limits(yaml, std::ptr::null(), err_out)
}

unsafe fn read_manifest_limits(
    limits_json: *const c_char,
    err_out: *mut *mut c_char,
) -> Option<Limits> {
    if limits_json.is_null() {
        return Some(Limits::default());
    }
    let raw = read_utf8(limits_json, "limits_json", err_out)?;
    let value = match serde_json::from_str(raw) {
        Ok(value) => value,
        Err(error) => {
            set_err(err_out, format!("limits_json does not parse: {error}"));
            return None;
        }
    };
    match agent_control_spec::wire::limits_from_json(&value) {
        Ok(limits) => Some(limits),
        Err(error) => {
            set_err(err_out, error.to_string());
            None
        }
    }
}

/// Parse and validate a manifest with optional JSON resource limit overrides.
///
/// # Safety
/// Same pointer contract as `acs_manifest_parse`; `limits_json` must be
/// null or a valid NUL-terminated UTF-8 JSON object.
#[no_mangle]
pub unsafe extern "C" fn acs_manifest_parse_with_limits(
    yaml: *const c_char,
    limits_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(source) = read_utf8(yaml, "yaml", err_out) else {
            return std::ptr::null_mut();
        };
        let Some(limits) = read_manifest_limits(limits_json, err_out) else {
            return std::ptr::null_mut();
        };
        match Manifest::from_yaml_str_with_limits(source, limits) {
            Ok(manifest) => match serde_json::to_string(&manifest) {
                Ok(json) => to_c_string(json, err_out),
                Err(e) => {
                    set_err(err_out, format!("manifest serialization failed: {e}"));
                    std::ptr::null_mut()
                }
            },
            Err(e) => {
                set_err(err_out, format!("{e}"));
                std::ptr::null_mut()
            }
        }
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(err_out, "internal panic in acs_manifest_parse".to_string());
            std::ptr::null_mut()
        }
    }
}

/// Compose a chain of manifest documents into one and return it as JSON.
///
/// `yamls_json` is a JSON array of manifest sources, outermost base
/// first. This is the overlay case: a base policy plus the deltas an
/// environment layers on it, resolved the same way the engine resolves
/// `extends`. Freed with `acs_free_string`.
///
/// # Safety
/// `yamls_json` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn acs_manifest_merge(
    yamls_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    acs_manifest_merge_with_limits(yamls_json, std::ptr::null(), err_out)
}

/// Compose manifest text with optional JSON resource limit overrides.
///
/// # Safety
/// Same pointer contract as `acs_manifest_merge`; `limits_json` must be
/// null or a valid NUL-terminated UTF-8 JSON object.
#[no_mangle]
pub unsafe extern "C" fn acs_manifest_merge_with_limits(
    yamls_json: *const c_char,
    limits_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = read_utf8(yamls_json, "yamls_json", err_out) else {
            return std::ptr::null_mut();
        };
        let sources: Vec<String> = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => {
                set_err(
                    err_out,
                    format!("yamls_json must be a JSON array of manifest sources: {e}"),
                );
                return std::ptr::null_mut();
            }
        };
        if sources.is_empty() {
            set_err(err_out, "yamls_json must name at least one source".into());
            return std::ptr::null_mut();
        }
        let borrowed: Vec<&str> = sources.iter().map(String::as_str).collect();
        let Some(limits) = read_manifest_limits(limits_json, err_out) else {
            return std::ptr::null_mut();
        };
        match Manifest::from_yaml_chain_with_limits(&borrowed, limits) {
            Ok(manifest) => match serde_json::to_string(&manifest) {
                Ok(json) => to_c_string(json, err_out),
                Err(e) => {
                    set_err(err_out, format!("manifest serialization failed: {e}"));
                    std::ptr::null_mut()
                }
            },
            Err(e) => {
                set_err(err_out, format!("{e}"));
                std::ptr::null_mut()
            }
        }
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(err_out, "internal panic in acs_manifest_merge".to_string());
            std::ptr::null_mut()
        }
    }
}

/// Validate manifest text and return the findings as a JSON array.
///
/// An empty array means valid. Each entry carries `code`, `message` and
/// `severity`. This is the shape an authoring tool or a CI linter needs:
/// `acs_validate_manifest` answers yes or no through an error string,
/// which cannot be rendered against a document. Freed with
/// `acs_free_string`.
///
/// # Safety
/// `yaml` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn acs_manifest_diagnostics(
    yaml: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(source) = read_utf8(yaml, "yaml", err_out) else {
            return std::ptr::null_mut();
        };
        let findings = match Manifest::from_yaml_str(source) {
            Ok(manifest) => match manifest.validate() {
                Ok(()) => Vec::new(),
                Err(e @ RuntimeError::ManifestInvalid(_)) => vec![wire::diagnostic_json(&e)],
                Err(other) => {
                    set_err(err_out, format!("{other}"));
                    return std::ptr::null_mut();
                }
            },
            Err(e @ RuntimeError::ManifestInvalid(_)) => vec![wire::diagnostic_json(&e)],
            Err(other) => {
                set_err(err_out, format!("{other}"));
                return std::ptr::null_mut();
            }
        };
        match serde_json::to_string(&findings) {
            Ok(json) => to_c_string(json, err_out),
            Err(e) => {
                set_err(err_out, format!("diagnostics serialization failed: {e}"));
                std::ptr::null_mut()
            }
        }
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_manifest_diagnostics".to_string(),
            );
            std::ptr::null_mut()
        }
    }
}

/// Validate a manifest together with the Rego it names, and return the
/// findings as a JSON array.
///
/// An empty array means both halves are sound. `acs_manifest_diagnostics`
/// answers only for the document: a manifest can name a bundle, satisfy
/// the grammar, and still fail at activation because the Rego does not
/// compile. Compilation happens at activation, so this activates against
/// the supplied bundles in memory and reports what that surfaced, which
/// moves the failure from a host's first agent action to its CI.
///
/// `bundles_json` maps policy id to an in-memory bundle, the same shape
/// `acs_policy_activate_from_memory` takes. NULL or empty means the
/// manifest names no Rego, in which case this answers exactly as
/// `acs_manifest_diagnostics` does. Freed with `acs_free_string`.
///
/// # Safety
/// `manifest_yaml` must be a valid NUL-terminated string. `bundles_json`
/// must be NULL or a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn acs_artifact_diagnostics(
    manifest_yaml: *const c_char,
    bundles_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(source) = read_utf8(manifest_yaml, "manifest_yaml", err_out) else {
            return std::ptr::null_mut();
        };
        let bundles = match read_in_memory_bundles(bundles_json, err_out) {
            Some(bundles) => bundles,
            None => return std::ptr::null_mut(),
        };

        // The manifest is checked first and on its own. A document that
        // does not parse would otherwise be reported as an activation
        // failure, which names the wrong half.
        let findings = match Manifest::from_yaml_str(source) {
            Err(e @ RuntimeError::ManifestInvalid(_)) => vec![wire::diagnostic_json(&e)],
            Err(other) => {
                set_err(err_out, format!("{other}"));
                return std::ptr::null_mut();
            }
            Ok(manifest) => match manifest.validate() {
                Err(e) => vec![wire::diagnostic_json(&e)],
                Ok(()) => match ActivatedPolicy::activate_from_memory(source, bundles) {
                    Ok(_) => Vec::new(),
                    Err(e) => vec![wire::diagnostic_json(&e)],
                },
            },
        };

        match serde_json::to_string(&findings) {
            Ok(json) => to_c_string(json, err_out),
            Err(e) => {
                set_err(err_out, format!("diagnostics serialization failed: {e}"));
                std::ptr::null_mut()
            }
        }
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_artifact_diagnostics".to_string(),
            );
            std::ptr::null_mut()
        }
    }
}

// ---------------------------------------------------------------------
// Incremental stream mediation (specification section 18.1).
//
// A `StreamSession` is stateful, so it follows the handle shape used by
// `AcsActivatedPolicy`: create once, drive it as payloads arrive, free
// exactly once. The runtime underneath stays stateless; the session only
// records what each ordinary evaluation cleared.
//
// Scalar queries return `i64` so an absent value needs no allocation:
// `>= 0` is the value, `-1` is absent (a released offset the caller must
// treat as "release nothing"), and `-2` means the call failed and
// `*err_out` carries why. Absent and failed are distinct because a
// settled session legitimately has no safe offset, which is not an error.
//
// Structured queries return JSON, freed with `acs_free_string`, so the
// wire contract is owned here rather than derived from Rust layout.
// ---------------------------------------------------------------------

/// Parse a wire value through the core, reporting failure the way this
/// boundary does. The core owns what the names mean.
fn wire_track(value: &str, err_out: *mut *mut c_char) -> Option<StreamTrack> {
    match StreamTrack::parse(value) {
        Ok(track) => Some(track),
        Err(e) => {
            set_err(err_out, format!("{e}"));
            None
        }
    }
}

fn wire_outcome(value: &str, err_out: *mut *mut c_char) -> Option<SegmentOutcome> {
    match SegmentOutcome::parse(value) {
        Ok(outcome) => Some(outcome),
        Err(e) => {
            set_err(err_out, format!("{e}"));
            None
        }
    }
}

/// Opaque handle to one mediated stream.
///
/// The session is behind a lock because its methods take `&mut self`,
/// unlike `AcsActivatedPolicy`, whose evaluation takes `&self` and is
/// `Send + Sync`. Without one, two host threads driving one stream race
/// in the engine, and a lost `observe` silently shortens the received
/// offset, which releases text no task evaluated. The lock costs
/// nothing next to the JSON on either side of this boundary, and it
/// means every C consumer gets the guarantee rather than each binding
/// having to rediscover it.
pub struct AcsStreamSession {
    session: Mutex<StreamSession>,
}

/// Run `body` against the session, reporting a poisoned lock rather
/// than panicking across the C boundary.
///
/// A poisoned lock means a previous call panicked while holding it, so
/// the accounting may be half-applied. Refusing is the only safe answer:
/// the alternative is releasing against state nobody can vouch for.
unsafe fn with_session<T>(
    handle: *const AcsStreamSession,
    err_out: *mut *mut c_char,
    failure: T,
    body: impl FnOnce(&mut StreamSession) -> T,
) -> T {
    if handle.is_null() {
        set_err(err_out, "handle must not be null".to_string());
        return failure;
    }
    match (*handle).session.lock() {
        Ok(mut guard) => body(&mut guard),
        Err(_) => {
            set_err(
                err_out,
                "stream session lock is poisoned by an earlier panic".to_string(),
            );
            failure
        }
    }
}

/// Open a session from `config_json`.
///
/// The object takes `safety_level` (`blocking`, `complete` or
/// `deferred`), the per track start offsets `request_start_rune_offset`
/// and `response_start_rune_offset`, and the task name arrays
/// `request_tasks` and `response_tasks`. An absent field takes its
/// default; an empty task array means that track is unmediated.
///
/// Returns NULL and sets `*err_out` on failure. Free with
/// `acs_stream_session_free`.
///
/// # Safety
/// `config_json` must be a valid NUL-terminated string. `err_out` must
/// be null or point to a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_new(
    config_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut AcsStreamSession {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = read_utf8(config_json, "config_json", err_out) else {
            return std::ptr::null_mut();
        };
        let parsed: Value = match serde_json::from_str(raw) {
            Ok(v @ Value::Object(_)) => v,
            Ok(_) => {
                set_err(err_out, "config_json must be a JSON object".to_string());
                return std::ptr::null_mut();
            }
            Err(e) => {
                set_err(err_out, format!("config_json does not parse: {e}"));
                return std::ptr::null_mut();
            }
        };
        let level_raw = parsed
            .get("safety_level")
            .and_then(Value::as_str)
            .unwrap_or("blocking");
        let safety_level = match SafetyLevel::parse(level_raw) {
            Ok(l) => l,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                return std::ptr::null_mut();
            }
        };
        let offset = |key: &str| -> Result<u32, String> {
            match parsed.get(key) {
                None | Some(Value::Null) => Ok(0),
                Some(v) => v
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| format!("{key} must be a rune offset within u32")),
            }
        };
        let request_start_rune_offset = match offset("request_start_rune_offset") {
            Ok(v) => v,
            Err(e) => {
                set_err(err_out, e);
                return std::ptr::null_mut();
            }
        };
        let response_start_rune_offset = match offset("response_start_rune_offset") {
            Ok(v) => v,
            Err(e) => {
                set_err(err_out, e);
                return std::ptr::null_mut();
            }
        };
        let tasks = |key: &str| -> Result<Vec<String>, String> {
            match parsed.get(key) {
                None | Some(Value::Null) => Ok(Vec::new()),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|i| {
                        i.as_str()
                            .map(str::to_string)
                            .ok_or_else(|| format!("{key} must contain only task name strings"))
                    })
                    .collect(),
                Some(_) => Err(format!("{key} must be an array of task names")),
            }
        };
        let request_tasks = match tasks("request_tasks") {
            Ok(v) => v,
            Err(e) => {
                set_err(err_out, e);
                return std::ptr::null_mut();
            }
        };
        let response_tasks = match tasks("response_tasks") {
            Ok(v) => v,
            Err(e) => {
                set_err(err_out, e);
                return std::ptr::null_mut();
            }
        };
        let config = StreamSessionConfig {
            safety_level,
            request_start_rune_offset,
            response_start_rune_offset,
            request_tasks,
            response_tasks,
        };
        match StreamSession::new(config) {
            Ok(session) => Box::into_raw(Box::new(AcsStreamSession {
                session: Mutex::new(session),
            })),
            Err(e) => {
                set_err(err_out, format!("{e}"));
                std::ptr::null_mut()
            }
        }
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_stream_session_new".to_string(),
            );
            std::ptr::null_mut()
        }
    }
}

/// Free a session handle. Freeing NULL is a no-op.
///
/// # Safety
/// `handle` must come from `acs_stream_session_new` and be freed once.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_free(handle: *mut AcsStreamSession) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| drop(Box::from_raw(handle))));
}

/// Record that `runes` more runes of `source_type` arrived. Returns the
/// track's received offset, or -2 on failure.
///
/// # Safety
/// `handle` must be live; `source_type` a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_observe(
    handle: *mut AcsStreamSession,
    source_type: *const c_char,
    runes: u32,
    err_out: *mut *mut c_char,
) -> i64 {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = read_utf8(source_type, "source_type", err_out) else {
            return -2;
        };
        let source = match StreamSourceType::parse(raw) {
            Ok(s) => s,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                return -2;
            }
        };
        with_session(handle, err_out, -2, |s| match s.observe(source, runes) {
            Ok(received) => i64::from(received),
            Err(e) => {
                set_err(err_out, format!("{e}"));
                -2
            }
        })
    }));
    result.unwrap_or_else(|_| {
        set_err(
            err_out,
            "internal panic in acs_stream_session_observe".to_string(),
        );
        -2
    })
}

/// Record an arriving payload by its text, counting runes the way the
/// engine does so a host never has to count them itself. Returns the
/// track's received offset, or -2 on failure.
///
/// # Safety
/// `handle` must be live; `source_type` and `text` valid NUL-terminated
/// strings.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_observe_text(
    handle: *mut AcsStreamSession,
    source_type: *const c_char,
    text: *const c_char,
    err_out: *mut *mut c_char,
) -> i64 {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = read_utf8(source_type, "source_type", err_out) else {
            return -2;
        };
        let source = match StreamSourceType::parse(raw) {
            Ok(s) => s,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                return -2;
            }
        };
        let Some(body) = read_utf8(text, "text", err_out) else {
            return -2;
        };
        with_session(handle, err_out, -2, |s| {
            match s.observe_text(source, body) {
                Ok(received) => i64::from(received),
                Err(e) => {
                    set_err(err_out, format!("{e}"));
                    -2
                }
            }
        })
    }));
    result.unwrap_or_else(|_| {
        set_err(
            err_out,
            "internal panic in acs_stream_session_observe_text".to_string(),
        );
        -2
    })
}

/// Record what `task` decided about the span `[start, end)` of
/// `source_type`. `outcome` is `cleared`, `transformed` or `denied`.
/// Returns 0, or -1 on failure.
///
/// # Safety
/// `handle` must be live; `task`, `source_type` and `outcome` valid
/// NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_record_outcome(
    handle: *mut AcsStreamSession,
    task: *const c_char,
    source_type: *const c_char,
    start: u32,
    end: u32,
    outcome: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(task_name) = read_utf8(task, "task", err_out) else {
            return -1;
        };
        let Some(source_raw) = read_utf8(source_type, "source_type", err_out) else {
            return -1;
        };
        let source = match StreamSourceType::parse(source_raw) {
            Ok(s) => s,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                return -1;
            }
        };
        let Some(outcome_raw) = read_utf8(outcome, "outcome", err_out) else {
            return -1;
        };
        let Some(outcome) = wire_outcome(outcome_raw, err_out) else {
            return -1;
        };
        let span = match StreamSpan::new(source, start, end) {
            Ok(s) => s,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                return -1;
            }
        };
        with_session(handle, err_out, -1, |s| {
            match s.record_outcome(task_name, &span, outcome) {
                Ok(()) => 0,
                Err(e) => {
                    set_err(err_out, format!("{e}"));
                    -1
                }
            }
        })
    }));
    result.unwrap_or_else(|_| {
        set_err(
            err_out,
            "internal panic in acs_stream_session_record_outcome".to_string(),
        );
        -1
    })
}

/// Record an Agent Control Specification verdict against the span
/// `[start, end)` of `source_type`, mapping its decision onto an
/// outcome. `verdict_json` is a verdict as `acs_policy_evaluate`
/// returns one, so a host feeds a decision straight back without
/// translating it. Returns 0, or -1 on failure.
///
/// # Safety
/// `handle` must be live; `task`, `source_type` and `verdict_json`
/// valid NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_record_verdict(
    handle: *mut AcsStreamSession,
    task: *const c_char,
    source_type: *const c_char,
    start: u32,
    end: u32,
    verdict_json: *const c_char,
    err_out: *mut *mut c_char,
) -> i32 {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(task_name) = read_utf8(task, "task", err_out) else {
            return -1;
        };
        let Some(source_raw) = read_utf8(source_type, "source_type", err_out) else {
            return -1;
        };
        let source = match StreamSourceType::parse(source_raw) {
            Ok(s) => s,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                return -1;
            }
        };
        let Some(raw) = read_utf8(verdict_json, "verdict_json", err_out) else {
            return -1;
        };
        let verdict: Verdict = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => {
                set_err(err_out, format!("verdict_json does not parse: {e}"));
                return -1;
            }
        };
        let span = match StreamSpan::new(source, start, end) {
            Ok(s) => s,
            Err(e) => {
                set_err(err_out, format!("{e}"));
                return -1;
            }
        };
        with_session(handle, err_out, -1, |s| {
            match s.record_verdict(task_name, &span, &verdict) {
                Ok(()) => 0,
                Err(e) => {
                    set_err(err_out, format!("{e}"));
                    -1
                }
            }
        })
    }));
    result.unwrap_or_else(|_| {
        set_err(
            err_out,
            "internal panic in acs_stream_session_record_verdict".to_string(),
        );
        -1
    })
}

/// Recompute `track`'s watermark and return the offset it advanced to,
/// -1 when it did not advance or the session has ended, -2 on failure.
///
/// # Safety
/// `handle` must be live; `track` a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_advance(
    handle: *mut AcsStreamSession,
    track: *const c_char,
    err_out: *mut *mut c_char,
) -> i64 {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = read_utf8(track, "track", err_out) else {
            return -2;
        };
        let Some(track) = wire_track(raw, err_out) else {
            return -2;
        };
        with_session(handle, err_out, -2, |s| match s.advance(track) {
            Some(offset) => i64::from(offset),
            None => -1,
        })
    }));
    result.unwrap_or_else(|_| {
        set_err(
            err_out,
            "internal panic in acs_stream_session_advance".to_string(),
        );
        -2
    })
}

/// The offset of `track` safe to release, -1 once the session has ended,
/// -2 on failure. A settled session has no safe offset, which is not an
/// error: it means release nothing further.
///
/// # Safety
/// `handle` must be live; `track` a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_safe_offset(
    handle: *const AcsStreamSession,
    track: *const c_char,
    err_out: *mut *mut c_char,
) -> i64 {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = read_utf8(track, "track", err_out) else {
            return -2;
        };
        let Some(track) = wire_track(raw, err_out) else {
            return -2;
        };
        with_session(handle, err_out, -2, |s| match s.safe_offset(track) {
            Some(offset) => i64::from(offset),
            None => -1,
        })
    }));
    result.unwrap_or_else(|_| {
        set_err(
            err_out,
            "internal panic in acs_stream_session_safe_offset".to_string(),
        );
        -2
    })
}

/// The rune count of `track` observed but not yet released, or -2 on
/// failure.
///
/// # Safety
/// `handle` must be live; `track` a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_pending(
    handle: *const AcsStreamSession,
    track: *const c_char,
    err_out: *mut *mut c_char,
) -> i64 {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = read_utf8(track, "track", err_out) else {
            return -2;
        };
        let Some(track) = wire_track(raw, err_out) else {
            return -2;
        };
        with_session(handle, err_out, -2, |s| i64::from(s.pending(track)))
    }));
    result.unwrap_or_else(|_| {
        set_err(
            err_out,
            "internal panic in acs_stream_session_pending".to_string(),
        );
        -2
    })
}

/// `track`'s watermark as JSON, carrying `track`, `confirmed`,
/// `received`, `pending` and the `tasks` that must clear it. The
/// confirmed offset stays readable after settlement, so an audit record
/// can still say how far the stream got. Freed with `acs_free_string`.
///
/// # Safety
/// `handle` must be live; `track` a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_watermark(
    handle: *const AcsStreamSession,
    track: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = read_utf8(track, "track", err_out) else {
            return std::ptr::null_mut();
        };
        let Some(track) = wire_track(raw, err_out) else {
            return std::ptr::null_mut();
        };
        with_session(handle, err_out, std::ptr::null_mut(), |s| {
            let watermark = s.watermark(track);
            let payload = wire::watermark_json(track, watermark);
            match serde_json::to_string(&payload) {
                Ok(json) => to_c_string(json, err_out),
                Err(e) => {
                    set_err(err_out, format!("watermark serialization failed: {e}"));
                    std::ptr::null_mut()
                }
            }
        })
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_stream_session_watermark".to_string(),
            );
            std::ptr::null_mut()
        }
    }
}

/// Session state as JSON: `is_ended`, `transformed`, `end_reason` and
/// the effective `config`. `end_reason` is null while the session is
/// live. Freed with `acs_free_string`.
///
/// # Safety
/// `handle` must be a live pointer from `acs_stream_session_new`.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_state(
    handle: *const AcsStreamSession,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        with_session(handle, err_out, std::ptr::null_mut(), |s| {
            let payload = wire::stream_session_state_json(s);
            match serde_json::to_string(&payload) {
                Ok(json) => to_c_string(json, err_out),
                Err(e) => {
                    set_err(err_out, format!("state serialization failed: {e}"));
                    std::ptr::null_mut()
                }
            }
        })
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_stream_session_state".to_string(),
            );
            std::ptr::null_mut()
        }
    }
}

/// Declare that no further payload will arrive. Returns 0, or -1 on
/// failure.
///
/// # Safety
/// `handle` must be a live pointer from `acs_stream_session_new`.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_end_of_payloads(
    handle: *mut AcsStreamSession,
    err_out: *mut *mut c_char,
) -> i32 {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        with_session(handle, err_out, -1, |s| {
            s.end_of_payloads();
            0
        })
    }));
    result.unwrap_or_else(|_| {
        set_err(
            err_out,
            "internal panic in acs_stream_session_end_of_payloads".to_string(),
        );
        -1
    })
}

/// Settle the session and return the completion as JSON, carrying
/// `reason`, `transformed` and `is_clean`. Freed with
/// `acs_free_string`. Settling twice returns the same completion.
///
/// # Safety
/// `handle` must be a live pointer from `acs_stream_session_new`.
#[no_mangle]
pub unsafe extern "C" fn acs_stream_session_finish(
    handle: *mut AcsStreamSession,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    clear_err(err_out);
    let result = catch_unwind(AssertUnwindSafe(|| {
        with_session(handle, err_out, std::ptr::null_mut(), |s| {
            let completion = s.finish();
            let payload = wire::completion_json(&completion);
            match serde_json::to_string(&payload) {
                Ok(json) => to_c_string(json, err_out),
                Err(e) => {
                    set_err(err_out, format!("completion serialization failed: {e}"));
                    std::ptr::null_mut()
                }
            }
        })
    }));
    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            set_err(
                err_out,
                "internal panic in acs_stream_session_finish".to_string(),
            );
            std::ptr::null_mut()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::io::Write;

    fn manifest_file(dir: &std::path::Path) -> CString {
        let path = dir.join("manifest.yaml");
        let mut f = std::fs::File::create(&path).expect("create manifest");
        f.write_all(
            br#"
agent_control_specification_version: "0.4.0-alpha.1"
metadata:
  name: ffi-test
policies:
  allow_all:
    type: test
    verdict:
      decision: allow
  block:
    type: test
    verdict:
      decision: deny
      reason: blocked_by_test
intervention_points:
  pre_tool_call:
    policy_target: "$.tool_call.args"
    policy:
      id: block
  input:
    policy_target: "$.input"
    policy:
      id: allow_all
"#,
        )
        .expect("write manifest");
        CString::new(path.to_str().expect("utf8 path")).expect("no NUL")
    }

    fn intercept(handle: *const AcsInterceptor, ctx: &str) -> Value {
        let ctx = CString::new(ctx).unwrap();
        let mut err: *mut c_char = std::ptr::null_mut();
        let out = unsafe { acs_intercept(handle, ctx.as_ptr(), &mut err) };
        assert!(err.is_null(), "unexpected boundary error");
        let verdict: Value =
            serde_json::from_str(unsafe { CStr::from_ptr(out) }.to_str().unwrap()).unwrap();
        unsafe { acs_free_string(out) };
        verdict
    }

    fn valid_manifest_source() -> String {
        concat!(
            "agent_control_specification_version: \"0.4.0-alpha.1\"\n",
            "policies:\n  p:\n    type: test\n    verdict:\n      decision: allow\n",
            "intervention_points:\n  input:\n    policy_target: \"$.input\"\n",
            "    policy:\n      id: p\n"
        )
        .to_string()
    }

    #[test]
    fn hook_constructor_passes_url_limits_to_default_annotators_only() {
        unsafe extern "C" fn annotate(
            ctx: *mut c_void,
            _name: *const c_char,
            _invocation: *const c_char,
            _input: *const c_char,
            _error: *mut *mut c_char,
        ) -> *mut c_char {
            *(ctx as *mut usize) += 1;
            CString::new(r#"{"label":"safe"}"#).unwrap().into_raw()
        }
        unsafe extern "C" fn policy(
            ctx: *mut c_void,
            _invocation: *const c_char,
            _error: *mut *mut c_char,
        ) -> *mut c_char {
            *(ctx as *mut usize) += 1;
            CString::new(r#"{"decision":"allow"}"#).unwrap().into_raw()
        }
        unsafe extern "C" fn free(_ctx: *mut c_void, value: *mut c_char) {
            drop(CString::from_raw(value));
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("pinned-prompt.yaml");
        let path = path.to_str().unwrap().as_bytes();
        let limits = CString::new(r#"{"manifest_url_timeout_ms":0}"#).unwrap();
        for (custom_annotator, custom_policy) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let mut annotator_calls = 0_usize;
            let mut policy_calls = 0_usize;
            let mut err = std::ptr::null_mut();
            let handle = unsafe {
                acs_interceptor_new_with_hooks(
                    path.as_ptr(),
                    path.len(),
                    if custom_annotator {
                        Some(annotate)
                    } else {
                        None
                    },
                    (&mut annotator_calls as *mut usize).cast(),
                    if custom_policy { Some(policy) } else { None },
                    (&mut policy_calls as *mut usize).cast(),
                    None,
                    std::ptr::null_mut(),
                    Some(free),
                    std::ptr::null(),
                    limits.as_ptr(),
                    &mut err,
                )
            };
            assert!(err.is_null(), "constructor failed");
            assert!(!handle.is_null());
            let verdict = intercept(
                handle,
                r#"{"interception_point":"input","input":{"content":"hello","role":"user"}}"#,
            );
            unsafe { acs_interceptor_free(handle) };
            assert_eq!(annotator_calls, usize::from(custom_annotator));
            assert_eq!(policy_calls, usize::from(custom_annotator && custom_policy));
            if custom_annotator {
                assert_eq!(verdict["decision"], "allow");
            } else {
                assert_eq!(verdict["decision"], "deny");
                assert_eq!(verdict["reason"], "runtime_error:annotation_failed");
                assert!(verdict["message"]
                    .as_str()
                    .unwrap()
                    .contains("timeout of 0 ms"));
            }
        }
    }

    #[test]
    fn hook_constructor_resolves_extends_under_the_host_loader_caps() {
        // Same chain, loaded once with default caps and once with
        // `max_extends_depth: 0`. A host that lowered the cap on the
        // interceptor and still got the chain loaded would believe it
        // was protected when it was not.
        let dir = std::env::temp_dir().join(format!("acs-hook-depth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("parent.yaml"), valid_manifest_source()).unwrap();
        std::fs::write(
            dir.join("child.yaml"),
            "agent_control_specification_version: \"0.4.0-alpha.1\"\nextends:\n  - ./parent.yaml\n",
        )
        .unwrap();
        let child = dir.join("child.yaml");
        let path = child.to_str().unwrap().as_bytes();
        let construct = |limits: Option<&CString>| {
            let mut err: *mut c_char = std::ptr::null_mut();
            let handle = unsafe {
                acs_interceptor_new_with_hooks(
                    path.as_ptr(),
                    path.len(),
                    None,
                    std::ptr::null_mut(),
                    None,
                    std::ptr::null_mut(),
                    None,
                    std::ptr::null_mut(),
                    None,
                    std::ptr::null(),
                    limits.map_or(std::ptr::null(), |l| l.as_ptr()),
                    &mut err,
                )
            };
            let message = if err.is_null() {
                None
            } else {
                let m = unsafe { CStr::from_ptr(err) }.to_str().unwrap().to_owned();
                unsafe { acs_free_string(err) };
                Some(m)
            };
            (handle, message)
        };

        let (handle, message) = construct(None);
        assert!(message.is_none(), "default caps failed: {message:?}");
        assert!(!handle.is_null());
        let verdict = intercept(
            handle,
            r#"{"interception_point":"input","input":{"content":"hello","role":"user"}}"#,
        );
        unsafe { acs_interceptor_free(handle) };
        assert_eq!(verdict["decision"], "allow");

        let limits = CString::new(r#"{"max_extends_depth":0}"#).unwrap();
        let (handle, message) = construct(Some(&limits));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            handle.is_null(),
            "a breached loader cap must not yield a handle"
        );
        let message = message.expect("a breached loader cap sets err_out");
        assert!(message.contains("depth"), "message was: {message}");
    }

    fn validate(bytes: &[u8]) -> (i32, Option<String>) {
        let mut err: *mut c_char = std::ptr::null_mut();
        let code = unsafe { acs_validate_manifest(bytes.as_ptr(), bytes.len(), &mut err) };
        let message = if err.is_null() {
            None
        } else {
            let m = unsafe { CStr::from_ptr(err) }.to_str().unwrap().to_owned();
            unsafe { acs_free_string(err) };
            Some(m)
        };
        (code, message)
    }

    #[test]
    fn validate_reports_a_valid_manifest_with_no_error() {
        let (code, message) = validate(valid_manifest_source().as_bytes());
        assert_eq!(code, ACS_MANIFEST_VALID);
        assert!(message.is_none(), "success must leave err_out null");
    }

    #[test]
    fn validate_separates_a_bad_manifest_from_a_failed_call() {
        // Both set err_out, so the return code is the only thing telling
        // a caller whether the manifest was actually judged.
        let rejected = valid_manifest_source().replace("0.4.0-alpha.1", "0.3.1-beta");
        let (code, message) = validate(rejected.as_bytes());
        assert_eq!(code, ACS_MANIFEST_INVALID);
        assert!(message.unwrap().contains("0.3.1-beta"));

        let (code, message) = validate(&[0xff, 0xfe]);
        assert_eq!(
            code, ACS_MANIFEST_CALL_FAILED,
            "a non-UTF-8 buffer is a boundary failure, not a bad manifest"
        );
        assert!(message.unwrap().contains("UTF-8"));
    }

    #[test]
    fn text_resource_limits_are_boundary_failures_and_overridable() {
        let source = format!("{}\n# {}", valid_manifest_source(), "x".repeat(1_048_576));
        let (code, message) = validate(source.as_bytes());
        assert_eq!(code, ACS_MANIFEST_CALL_FAILED);
        assert!(message
            .unwrap()
            .contains("runtime_error:resource_limit_exceeded"));
        let limits = CString::new(r#"{"max_merged_manifest_bytes":2097152}"#).unwrap();
        let mut error = std::ptr::null_mut();
        let code = unsafe {
            acs_validate_manifest_with_limits(
                source.as_ptr(),
                source.len(),
                limits.as_ptr(),
                &mut error,
            )
        };
        assert_eq!(code, ACS_MANIFEST_VALID);
        assert!(error.is_null());
        let limits = CString::new(r#"{"max_manifest_nodes":1}"#).unwrap();
        let code = unsafe {
            acs_validate_manifest_with_limits(
                source.as_ptr(),
                source.len(),
                limits.as_ptr(),
                &mut error,
            )
        };
        assert_eq!(code, ACS_MANIFEST_CALL_FAILED);
        unsafe { acs_free_string(error) };
    }

    #[test]
    fn diagnostic_entry_points_do_not_report_resource_failures_as_findings() {
        let oversized = format!("{}\n# {}", valid_manifest_source(), "x".repeat(1_048_576));
        let excessive_depth = format!(
            "agent_control_specification_version: 0.4.0-alpha.1\nmetadata:\n  v: {}0{}",
            "[".repeat(65),
            "]".repeat(65)
        );
        for source in [&oversized, &excessive_depth, "x: ["] {
            let source = CString::new(source.as_bytes()).unwrap();
            for artifacts in [false, true] {
                let mut error = std::ptr::null_mut();
                let result = unsafe {
                    if artifacts {
                        acs_artifact_diagnostics(source.as_ptr(), std::ptr::null(), &mut error)
                    } else {
                        acs_manifest_diagnostics(source.as_ptr(), &mut error)
                    }
                };
                if source.to_bytes() == b"x: [" {
                    assert!(error.is_null());
                    assert!(!result.is_null());
                    let findings: serde_json::Value =
                        serde_json::from_str(unsafe { CStr::from_ptr(result) }.to_str().unwrap())
                            .unwrap();
                    assert_eq!(findings[0]["code"], "runtime_error:manifest_invalid");
                    unsafe { acs_free_string(result) };
                } else {
                    assert!(result.is_null());
                    assert!(!error.is_null());
                    assert!(unsafe { CStr::from_ptr(error) }
                        .to_str()
                        .unwrap()
                        .contains("runtime_error:resource_limit_exceeded"));
                    unsafe { acs_free_string(error) };
                }
            }
        }
    }

    #[test]
    fn validate_rejects_a_null_source_as_a_failed_call() {
        let mut err: *mut c_char = std::ptr::null_mut();
        let code = unsafe { acs_validate_manifest(std::ptr::null(), 7, &mut err) };
        assert_eq!(code, ACS_MANIFEST_CALL_FAILED);
        assert!(!err.is_null());
        unsafe { acs_free_string(err) };
    }

    #[test]
    fn validate_does_not_truncate_at_an_interior_nul() {
        // A NUL-terminated parameter would validate only the prefix and
        // accept this document, a fail-open in a fail-closed surface.
        let mut source = valid_manifest_source().into_bytes();
        source.push(0);
        source.extend_from_slice(b"garbage: [");
        let (code, _) = validate(&source);
        assert_eq!(
            code, ACS_MANIFEST_INVALID,
            "everything after an interior NUL must still be read"
        );
    }

    #[test]
    fn any_non_zero_code_means_the_action_must_not_proceed() {
        // The C idiom `if (acs_validate_manifest(...))` must fail closed,
        // so zero has to be the only accepting value.
        assert_eq!(ACS_MANIFEST_VALID, 0);
        assert_ne!(ACS_MANIFEST_INVALID, 0);
        assert_ne!(ACS_MANIFEST_CALL_FAILED, 0);
    }

    #[test]
    fn interceptor_new_ex_rejects_a_path_with_an_interior_nul() {
        // The NUL-terminated constructor would load the prefix, which is
        // a different manifest than the caller named.
        let mut err: *mut c_char = std::ptr::null_mut();
        let probe = b"examples/coding_agent/manifest.yaml\0/not/this/path.yaml";
        let handle = unsafe { acs_interceptor_new_ex(probe.as_ptr(), probe.len(), &mut err) };
        assert!(handle.is_null());
        assert!(!err.is_null());
        unsafe { acs_free_string(err) };
    }

    #[test]
    fn validate_file_treats_a_breached_limit_as_a_failed_call() {
        // A depth breach is not a grammar rejection, and the default
        // arm must not label it as one. Guards the whole class,
        // including variants added later.
        let dir = std::env::temp_dir().join(format!("acs-depth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let depth = 20;
        for i in 0..depth {
            let body = if i == depth - 1 {
                concat!(
                    "agent_control_specification_version: \"0.4.0-alpha.1\"\n",
                    "policies:\n  p:\n    type: test\n    verdict:\n      decision: allow\n",
                    "intervention_points:\n  input:\n    policy_target: \"$.input\"\n",
                    "    policy:\n      id: p\n"
                )
                .to_string()
            } else {
                format!("agent_control_specification_version: \"0.4.0-alpha.1\"\nextends:\n  - ./m{}.yaml\n", i + 1)
            };
            std::fs::write(dir.join(format!("m{i}.yaml")), body).unwrap();
        }
        let path = dir.join("m0.yaml");
        let path = path.to_str().unwrap().as_bytes();
        let mut err: *mut c_char = std::ptr::null_mut();
        let code = unsafe { acs_validate_manifest_file(path.as_ptr(), path.len(), &mut err) };
        let message = if err.is_null() {
            String::new()
        } else {
            let m = unsafe { CStr::from_ptr(err) }.to_str().unwrap().to_owned();
            unsafe { acs_free_string(err) };
            m
        };
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, ACS_MANIFEST_CALL_FAILED, "message was: {message}");
        assert!(message.contains("depth"), "message was: {message}");
    }

    #[test]
    fn validate_file_rejects_a_path_with_an_interior_nul() {
        // A truncated path names a different file, so answering about it
        // would answer a question the caller did not ask.
        let mut err: *mut c_char = std::ptr::null_mut();
        let probe = b"examples/coding_agent/manifest.yaml\0/not/this/path.yaml";
        let code = unsafe { acs_validate_manifest_file(probe.as_ptr(), probe.len(), &mut err) };
        assert_eq!(code, ACS_MANIFEST_CALL_FAILED);
        assert!(!err.is_null());
        unsafe { acs_free_string(err) };
    }

    #[test]
    fn validate_file_separates_an_unreadable_path_from_a_bad_manifest() {
        // `acs_interceptor_new` already treats a missing file as a
        // boundary failure; the file validator must agree with it.
        let mut err: *mut c_char = std::ptr::null_mut();
        let path = b"/nonexistent/typo.yaml";
        let code = unsafe { acs_validate_manifest_file(path.as_ptr(), path.len(), &mut err) };
        assert_eq!(code, ACS_MANIFEST_CALL_FAILED);
        assert!(!err.is_null());
        unsafe { acs_free_string(err) };
    }

    #[test]
    fn validate_treats_empty_source_as_a_rejected_manifest() {
        let (code, message) = validate(&[]);
        assert_eq!(code, ACS_MANIFEST_INVALID);
        assert!(message.is_some());
    }

    #[test]
    fn supported_versions_round_trips_as_json_and_frees_cleanly() {
        let mut err: *mut c_char = std::ptr::null_mut();
        let out = unsafe { acs_supported_manifest_versions(&mut err) };
        assert!(err.is_null());
        assert!(!out.is_null());
        let json = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_owned();
        unsafe { acs_free_string(out) };
        let versions: Vec<String> = serde_json::from_str(&json).unwrap();
        assert_eq!(versions, agent_control_spec::SUPPORTED_VERSIONS.to_vec());
    }

    #[test]
    fn end_to_end_allow_deny_and_fail_closed() {
        let dir = std::env::temp_dir().join(format!("acs-ffi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = manifest_file(&dir);
        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = unsafe { acs_interceptor_new(manifest.as_ptr(), &mut err) };
        if !err.is_null() {
            let msg = unsafe { CStr::from_ptr(err) }.to_str().unwrap().to_owned();
            unsafe { acs_free_string(err) };
            panic!("constructor failed: {msg}");
        }
        assert!(!handle.is_null(), "constructor returned no handle");

        let allow = intercept(
            handle,
            r#"{"interception_point":"input","input":{"content":"hi","role":"user"}}"#,
        );
        assert_eq!(allow["decision"], "allow");

        let deny = intercept(
            handle,
            r#"{"interception_point":"pre_tool_call","tool_call":{"id":"t1","name":"x","args":{"a":1}}}"#,
        );
        assert_eq!(deny["decision"], "deny");
        assert_eq!(deny["reason"], "blocked_by_test");

        // Unknown interception point fails closed as a verdict, not an
        // FFI error.
        let closed = intercept(handle, r#"{"interception_point":"nope"}"#);
        assert_eq!(closed["decision"], "deny");
        assert!(closed["reason"]
            .as_str()
            .unwrap()
            .starts_with("runtime_error:"));

        unsafe { acs_interceptor_free(handle) };
    }

    const PALETTE: &str = r#"
agent_control_specification_version: "0.4.0-alpha.1"
policies:
  palette:
    type: test
    verdict:
      decision: transform
      transform: {path: "$target.label", value: navy}
intervention_points:
  output:
    policy_target: '$snap.output.content["blue.sky"][0]'
    policy: {id: palette}
  agent_startup:
    policy_target: $snap.agent_init
    policy: {id: palette}
"#;
    const OUTPUT: &str =
        r#"{"interception_point":"output","output":{"content":{"blue.sky":[{"label":"blue"}]}}}"#;

    fn take_response(raw: *mut c_char, err: *mut c_char) -> String {
        assert!(err.is_null() && !raw.is_null());
        let response = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
        unsafe { acs_free_string(raw) };
        response
    }

    fn assert_palette_transport(raw: *mut c_char, err: *mut c_char, with_target: bool) {
        let verdict: Value = serde_json::from_str(&take_response(raw, err)).unwrap();
        let mut expected = serde_json::json!({
            "decision": "transform", "transform": {"path": "$target.label", "value": "navy"}
        });
        if with_target {
            expected["policy_target_segments"] =
                serde_json::json!(["output", "content", "blue.sky", 0]);
        }
        assert_eq!(verdict, expected);
    }

    #[test]
    fn interceptor_selector_is_opt_in_and_preserves_relative_edit() {
        let path = std::env::temp_dir().join(format!("acs-palette-{}.yaml", std::process::id()));
        std::fs::write(&path, PALETTE).unwrap();
        let name = CString::new(path.to_str().unwrap()).unwrap();
        let mut err = std::ptr::null_mut();
        let handle = unsafe { acs_interceptor_new(name.as_ptr(), &mut err) };
        std::fs::remove_file(path).unwrap();
        assert!(err.is_null() && !handle.is_null());
        let ctx = CString::new(OUTPUT).unwrap();
        unsafe {
            let raw = acs_intercept(handle, ctx.as_ptr(), &mut err);
            assert_palette_transport(raw, err, false);
            let selected = acs_intercept_with_target(handle, ctx.as_ptr(), &mut err);
            assert_palette_transport(selected, err, true);
            let v08 = acs_intercept_v08(handle, ctx.as_ptr(), &mut err);
            let response = take_response(v08, err);
            assert_eq!(
                serde_json::from_str::<Value>(&response).unwrap(),
                serde_json::json!({
                    "verdict": {
                        "decision": "transform",
                        "transform": {"output": {"content": {"blue.sky": [{"label": "navy"}]}}}
                    }
                })
            );
            acs_interceptor_free(handle);
        }
    }

    #[test]
    fn in_memory_selector_is_opt_in_and_preserves_relative_edit() {
        let manifest = CString::new(PALETTE).unwrap();
        let mut err = std::ptr::null_mut();
        let handle = unsafe {
            acs_policy_activate_from_memory(manifest.as_ptr(), std::ptr::null(), &mut err)
        };
        assert!(err.is_null() && !handle.is_null());
        let ctx = CString::new(OUTPUT).unwrap();
        let point = c"output".as_ptr();
        unsafe {
            let raw = acs_policy_evaluate(handle, point, ctx.as_ptr(), &mut err);
            assert_palette_transport(raw, err, false);
            let selected = acs_policy_evaluate_with_target(handle, point, ctx.as_ptr(), &mut err);
            assert_palette_transport(selected, err, true);

            let precise = c"{\"out\\u0070ut\":{\"content\":{\"blue.sky\":[{\"label\":\"blue\",\"keep\":1.0000000000000000001}]}}}";
            let v08 = acs_policy_evaluate_v08(handle, point, precise.as_ptr(), &mut err);
            let response = take_response(v08, err);
            assert!(response.contains("1.0000000000000000001"));
            let response: Value = serde_json::from_str(&response).unwrap();
            assert_eq!(
                response["verdict"]["transform"]["output"]["content"]["blue.sky"][0]["label"],
                "navy"
            );

            let startup = acs_policy_evaluate_v08(
                handle,
                c"agent_startup".as_ptr(),
                c"{\"agent_init\":{\"tools_registered\":[]}}".as_ptr(),
                &mut err,
            );
            let response: Value = serde_json::from_str(&take_response(startup, err)).unwrap();
            let verdict = response["verdict"].as_object().unwrap();
            assert_eq!(verdict["decision"], "deny");
            assert_eq!(verdict["reason"], "runtime_error:policy_output_invalid");
            assert!(!verdict.contains_key("transform") && !verdict.contains_key("approval"));

            let unbound =
                acs_policy_evaluate_v08(handle, c"input".as_ptr(), ctx.as_ptr(), &mut err);
            let response = take_response(unbound, err);
            let response: Value = serde_json::from_str(&response).unwrap();
            assert_eq!(response["verdict"]["decision"], "deny");
            assert_eq!(
                response["verdict"]["reason"],
                "runtime_error:intervention_point_unknown"
            );

            let duplicate = c"{\"output\":{},\"output\":{}}";
            let invalid = acs_policy_evaluate_v08(handle, point, duplicate.as_ptr(), &mut err);
            assert!(invalid.is_null() && !err.is_null());
            assert!(CStr::from_ptr(err)
                .to_str()
                .unwrap()
                .starts_with("invalid context_json:"));
            acs_free_string(err);
            acs_policy_free(handle);
        }
    }

    #[test]
    fn boundary_errors_are_explicit() {
        let mut err: *mut c_char = std::ptr::null_mut();
        let bad = CString::new("/nonexistent/manifest.yaml").unwrap();
        let handle = unsafe { acs_interceptor_new(bad.as_ptr(), &mut err) };
        assert!(handle.is_null() && !err.is_null());
        unsafe { acs_free_string(err) };

        let out = unsafe { acs_intercept(std::ptr::null(), std::ptr::null(), &mut err) };
        assert!(out.is_null() && !err.is_null());
        unsafe { acs_free_string(err) };
    }

    /// The manifest and its Rego cross this boundary as text, so a host
    /// keeping both in a database needs no temporary directory.
    #[test]
    fn policy_activates_from_memory() {
        let manifest = CString::new(
            r#"
agent_control_specification_version: "0.4.0-alpha.1"
metadata:
  name: ffi-in-memory
policies:
  gate:
    type: rego
    query: data.gate.verdict
intervention_points:
  input:
    policy_target: "$.input"
    policy_target_kind: user_input
    policy:
      id: gate
"#,
        )
        .unwrap();
        let bundles = CString::new(
            r#"{"gate": {"modules": {"gate.rego": "package gate\n\nverdict := {\"decision\": \"allow\", \"reason\": \"from-memory\"}\n"}}}"#,
        )
        .unwrap();

        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = unsafe {
            acs_policy_activate_from_memory(manifest.as_ptr(), bundles.as_ptr(), &mut err)
        };
        assert!(
            err.is_null(),
            "{}",
            unsafe { CStr::from_ptr(err) }.to_string_lossy()
        );
        assert!(!handle.is_null());

        let point = CString::new("input").unwrap();
        let context = CString::new(r#"{"input": {"text": "hello"}}"#).unwrap();
        let out =
            unsafe { acs_policy_evaluate(handle, point.as_ptr(), context.as_ptr(), &mut err) };
        assert!(err.is_null());
        let verdict: Value =
            serde_json::from_str(unsafe { CStr::from_ptr(out) }.to_str().unwrap()).unwrap();
        unsafe { acs_free_string(out) };
        unsafe { acs_policy_free(handle) };

        assert_eq!(verdict["decision"], "allow");
        assert_eq!(verdict["reason"], "from-memory");
    }

    /// A relative bundle or data path has no manifest directory to resolve
    /// against here, so it must be refused rather than read from
    /// wherever the process happens to be running.
    #[test]
    fn activating_from_memory_refuses_a_relative_bundle_path() {
        let manifest = CString::new(
            r#"
agent_control_specification_version: "0.4.0-alpha.1"
metadata:
  name: ffi-in-memory-relative
policies:
  gate:
    type: rego
    bundle: ./policy
    query: data.gate.verdict
intervention_points:
  input:
    policy_target: "$.input"
    policy_target_kind: user_input
    policy:
      id: gate
"#,
        )
        .unwrap();

        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = unsafe {
            acs_policy_activate_from_memory(manifest.as_ptr(), std::ptr::null(), &mut err)
        };

        assert!(handle.is_null());
        assert!(!err.is_null());
        let message = unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        unsafe { acs_free_string(err) };
        assert!(
            message.contains("relative bundle or data path"),
            "{message}"
        );
    }

    /// Malformed JSON is a boundary error, not a policy that quietly
    /// activates without the modules the host meant to supply.
    static LAST_INVOCATION: Mutex<Option<String>> = Mutex::new(None);

    unsafe extern "C" fn recording_annotator(
        _ctx: *mut c_void,
        _annotator_name: *const c_char,
        invocation_json: *const c_char,
        _policy_input_json: *const c_char,
        _err_out: *mut *mut c_char,
    ) -> *mut c_char {
        let invocation = CStr::from_ptr(invocation_json).to_str().unwrap().to_owned();
        *LAST_INVOCATION.lock().unwrap() = Some(invocation);
        CString::new(r#"{"label":"safe"}"#).unwrap().into_raw()
    }

    unsafe extern "C" fn free_hook_string(_ctx: *mut c_void, value: *mut c_char) {
        if !value.is_null() {
            drop(CString::from_raw(value));
        }
    }

    unsafe extern "C" fn failing_policy(
        _ctx: *mut c_void,
        _invocation: *const c_char,
        err_out: *mut *mut c_char,
    ) -> *mut c_char {
        *err_out = CString::new("host policy exploded").unwrap().into_raw();
        std::ptr::null_mut()
    }

    /// Counts, in the `usize` the dispatcher context points at, the
    /// strings the host's free callback is handed.
    unsafe extern "C" fn counting_free(ctx: *mut c_void, value: *mut c_char) {
        *(ctx as *mut usize) += 1;
        drop(CString::from_raw(value));
    }

    /// `take` tells a NULL result (the callback failed and set
    /// `*err_out`) from a result that is not UTF-8, and releases the
    /// latter through the host's free callback.
    #[test]
    fn take_reports_a_non_utf8_result_as_its_own_error() {
        let mut freed = 0_usize;
        let host = HostCtx {
            ctx: (&mut freed as *mut usize).cast(),
            free: Some(counting_free),
        };
        let raw = CString::new(vec![b'{', 0xFF, b'}']).unwrap().into_raw();
        let error = unsafe { host.take("policy dispatcher", raw) }.unwrap_err();
        assert_eq!(error.reason(), "runtime_error:policy_invocation_failed");
        assert_eq!(
            error.detail(),
            "host policy dispatcher returned a string that is not valid UTF-8"
        );
        assert_eq!(freed, 1);

        assert!(matches!(
            unsafe { host.take("policy dispatcher", std::ptr::null_mut()) },
            Ok(None)
        ));
        let raw = CString::new("{}").unwrap().into_raw();
        assert_eq!(
            unsafe { host.take("policy dispatcher", raw) }
                .unwrap()
                .as_deref(),
            Some("{}")
        );
        assert_eq!(freed, 2);
    }

    unsafe extern "C" fn non_utf8_policy(
        _ctx: *mut c_void,
        _invocation: *const c_char,
        _err_out: *mut *mut c_char,
    ) -> *mut c_char {
        CString::new(vec![b'{', 0xFF, b'}']).unwrap().into_raw()
    }

    /// A result string that is not UTF-8 is reported as such, not as a
    /// callback that failed without a message, and still goes back to
    /// the host's free callback.
    #[test]
    fn non_utf8_host_result_is_named_in_the_verdict() {
        let dir = std::env::temp_dir().join(format!("acs-ffi-utf8-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = manifest_file(&dir);
        let path = manifest.to_bytes();
        let mut freed = 0_usize;

        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = unsafe {
            acs_interceptor_new_with_hooks(
                path.as_ptr(),
                path.len(),
                None,
                std::ptr::null_mut(),
                Some(non_utf8_policy),
                (&mut freed as *mut usize).cast(),
                None,
                std::ptr::null_mut(),
                Some(counting_free),
                std::ptr::null(),
                std::ptr::null(),
                &mut err,
            )
        };
        assert!(err.is_null(), "constructor failed");
        let verdict = intercept(
            handle,
            r#"{"interception_point":"input","input":{"content":"hi","role":"user"}}"#,
        );
        unsafe { acs_interceptor_free(handle) };

        assert_eq!(verdict["decision"], "deny");
        assert_eq!(verdict["reason"], "runtime_error:policy_invocation_failed");
        assert_eq!(freed, 1, "the result string went back to the host once");
    }

    /// A host callback that fails sets `*err_out` to a string it
    /// allocated. The engine copies the text into the verdict and gives
    /// the string back through the host's free callback, never to its
    /// own allocator.
    #[test]
    fn host_error_strings_are_released_through_the_host_free_callback() {
        let dir = std::env::temp_dir().join(format!("acs-ffi-err-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = manifest_file(&dir);
        let path = manifest.to_bytes();
        let mut freed = 0_usize;

        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = unsafe {
            acs_interceptor_new_with_hooks(
                path.as_ptr(),
                path.len(),
                None,
                std::ptr::null_mut(),
                Some(failing_policy),
                (&mut freed as *mut usize).cast(),
                None,
                std::ptr::null_mut(),
                Some(counting_free),
                std::ptr::null(),
                std::ptr::null(),
                &mut err,
            )
        };
        assert!(err.is_null(), "constructor failed");
        assert!(!handle.is_null());

        let verdict = intercept(
            handle,
            r#"{"interception_point":"input","input":{"content":"hi","role":"user"}}"#,
        );
        unsafe { acs_interceptor_free(handle) };

        assert_eq!(verdict["decision"], "deny");
        assert_eq!(verdict["reason"], "runtime_error:policy_invocation_failed");
        assert_eq!(
            freed, 1,
            "the error string went back to the host exactly once"
        );
    }

    /// Manifest provenance stays inside the engine. A local manifest may
    /// name a host environment variable, and a host dispatcher receives
    /// the invocation the manifest wrote, with no provenance key added.
    #[test]
    fn local_manifest_naming_api_key_env_constructs_without_a_provenance_key() {
        let dir = std::env::temp_dir().join(format!("acs-ffi-env-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("llm-env-manifest.yaml");
        std::fs::write(
            &path,
            concat!(
                "agent_control_specification_version: \"0.4.0-alpha.1\"\n",
                "policies:\n  allow:\n    type: test\n    verdict:\n      decision: allow\n",
                "annotators:\n  judge:\n    type: llm\n    api_key_env: ACS_FFI_LOCAL_TEST_KEY\n",
                "intervention_points:\n  input:\n    policy_target: \"$.input\"\n",
                "    policy:\n      id: allow\n",
                "    annotations:\n      judge:\n        from: \"$target\"\n"
            ),
        )
        .unwrap();
        let path = path.to_str().unwrap().as_bytes();

        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = unsafe {
            acs_interceptor_new_with_hooks(
                path.as_ptr(),
                path.len(),
                Some(recording_annotator),
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut(),
                Some(free_hook_string),
                std::ptr::null(),
                std::ptr::null(),
                &mut err,
            )
        };
        if !err.is_null() {
            let msg = unsafe { CStr::from_ptr(err) }.to_str().unwrap().to_owned();
            unsafe { acs_free_string(err) };
            panic!("constructor failed: {msg}");
        }
        assert!(!handle.is_null());

        let verdict = intercept(
            handle,
            r#"{"interception_point":"input","input":{"content":"hi","role":"user"}}"#,
        );
        unsafe { acs_interceptor_free(handle) };

        assert_eq!(verdict["decision"], "allow");
        let invocation: Value =
            serde_json::from_str(LAST_INVOCATION.lock().unwrap().as_deref().unwrap()).unwrap();
        assert_eq!(invocation["api_key_env"], "ACS_FFI_LOCAL_TEST_KEY");
        assert!(invocation.get("url_sourced").is_none(), "{invocation}");
    }

    #[test]
    fn host_hooks_chain_annotations_through_the_c_abi() {
        #[derive(Default)]
        struct Calls {
            annotations: Vec<(String, Value, Value)>,
            policies: Vec<Value>,
        }

        unsafe extern "C" fn annotate(
            ctx: *mut c_void,
            name: *const c_char,
            invocation: *const c_char,
            input: *const c_char,
            _error: *mut *mut c_char,
        ) -> *mut c_char {
            let calls = &mut *ctx.cast::<Calls>();
            let name = CStr::from_ptr(name).to_str().unwrap();
            let invocation: Value =
                serde_json::from_str(CStr::from_ptr(invocation).to_str().unwrap()).unwrap();
            let input: Value =
                serde_json::from_str(CStr::from_ptr(input).to_str().unwrap()).unwrap();
            let output = match name {
                "seed" => serde_json::json!({"spans": [1], "source": "host"}),
                "scan" => serde_json::json!({
                    "spans": input["annotations"]["seed"]["spans"],
                    "label": "unsafe",
                }),
                "judge" => serde_json::json!({
                    "blocked": input["annotations"]["scan"]["spans"] == serde_json::json!([1]),
                }),
                _ => Value::Null,
            };
            calls.annotations.push((name.to_owned(), invocation, input));
            CString::new(output.to_string()).unwrap().into_raw()
        }

        unsafe extern "C" fn policy(
            ctx: *mut c_void,
            invocation: *const c_char,
            _error: *mut *mut c_char,
        ) -> *mut c_char {
            let calls = &mut *ctx.cast::<Calls>();
            let invocation: Value =
                serde_json::from_str(CStr::from_ptr(invocation).to_str().unwrap()).unwrap();
            let output = if invocation["input"]["annotations"]["judge"]["blocked"] == true {
                r#"{"decision":"deny","reason":"judge_blocked"}"#
            } else {
                r#"{"decision":"allow"}"#
            };
            calls.policies.push(invocation);
            CString::new(output).unwrap().into_raw()
        }

        let dir = std::env::temp_dir().join(format!("acs-ffi-chain-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("manifest.yaml");
        std::fs::write(
            &path,
            r#"
agent_control_specification_version: "0.5.0-alpha.1"
policies:
  gate:
    type: custom
    adapter: host_gate
annotators:
  judge:
    type: classifier
  scan:
    type: classifier
  seed:
    type: classifier
intervention_points:
  input:
    policy_target: "$.input"
    annotations:
      judge:
        needs: [scan]
        from: "$pi.annotations.scan.spans"
      scan:
        needs: [seed]
        from: "$pi.annotations.seed.spans"
      seed:
        from: "$target.content"
    policy:
      id: gate
"#,
        )
        .unwrap();
        let path = path.to_str().unwrap().as_bytes();
        let mut calls = Calls::default();
        let ctx = (&mut calls as *mut Calls).cast::<c_void>();
        let mut err = std::ptr::null_mut();
        let handle = unsafe {
            acs_interceptor_new_with_hooks(
                path.as_ptr(),
                path.len(),
                Some(annotate),
                ctx,
                Some(policy),
                ctx,
                None,
                std::ptr::null_mut(),
                Some(free_hook_string),
                std::ptr::null(),
                std::ptr::null(),
                &mut err,
            )
        };
        std::fs::remove_file(dir.join("manifest.yaml")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        if !err.is_null() {
            let message = unsafe { CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned();
            unsafe { acs_free_string(err) };
            panic!("constructor failed: {message}");
        }
        assert!(!handle.is_null());

        let snapshot = serde_json::json!({
            "interception_point": "input",
            "input": {"content": "leak", "role": "user"},
            "metadata": {"trace": "kept"},
        });
        let verdict = intercept(handle, &snapshot.to_string());
        unsafe { acs_interceptor_free(handle) };

        assert_eq!(verdict["decision"], "deny");
        assert_eq!(verdict["reason"], "judge_blocked");
        assert_eq!(
            calls
                .annotations
                .iter()
                .map(|(name, _, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["seed", "scan", "judge"]
        );
        assert_eq!(calls.annotations[0].2["annotations"], serde_json::json!({}));
        assert_eq!(
            calls.annotations[1].2["annotations"],
            serde_json::json!({"seed": {"spans": [1], "source": "host"}})
        );
        assert_eq!(
            calls.annotations[2].2["annotations"],
            serde_json::json!({"scan": {"spans": [1], "label": "unsafe"}})
        );
        for ((_, invocation, input), from) in calls.annotations.iter().zip([
            "$target.content",
            "$pi.annotations.seed.spans",
            "$pi.annotations.scan.spans",
        ]) {
            assert_eq!(invocation["type"], "classifier");
            assert_eq!(invocation["from"], from);
            assert!(invocation.get("needs").is_none(), "{invocation}");
            assert_eq!(input["snapshot"], snapshot);
            assert_eq!(input["policy_target"]["value"], snapshot["input"]);
        }
        assert_eq!(calls.policies.len(), 1);
        assert_eq!(
            calls.policies[0]["input"]["annotations"],
            serde_json::json!({
                "seed": {"spans": [1], "source": "host"},
                "scan": {"spans": [1], "label": "unsafe"},
                "judge": {"blocked": true},
            })
        );
    }

    #[test]
    fn activating_from_memory_rejects_malformed_bundles_json() {
        let manifest =
            CString::new("agent_control_specification_version: \"0.4.0-alpha.1\"\n").unwrap();
        let bundles = CString::new("{not json").unwrap();

        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = unsafe {
            acs_policy_activate_from_memory(manifest.as_ptr(), bundles.as_ptr(), &mut err)
        };

        assert!(handle.is_null());
        assert!(!err.is_null());
        let message = unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        unsafe { acs_free_string(err) };
        assert!(message.contains("bundles_json is not valid"), "{message}");
    }
}
