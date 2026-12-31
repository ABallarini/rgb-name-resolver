//! C ABI for `rgb-name-resolver`.
//!
//! The API is deliberately small: pass an input string and a JSON options
//! object, receive a JSON result, and free the returned string. Resolution is
//! blocking from the caller's point of view; the runtime is created inside the
//! call. No Rust panic is allowed to cross the FFI boundary.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rgb_name_resolver::{Network, Options, ResolverConfig, VerificationLevel, resolve_with_config};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct FfiOptions {
    network: Option<String>,
    require_rgb: bool,
    require_dnssec: bool,
    min_life_seconds: u64,
    resolver: Option<String>,
    timeout_ms: Option<u64>,
    max_txt_bytes: Option<usize>,
    ttl_cap_seconds: Option<u32>,
    margin_seconds: Option<u64>,
    doh_endpoint: Option<String>,
}

fn error(message: impl Into<String>) -> Value {
    error_code("invalid_input", message)
}

fn error_code(code: &str, message: impl Into<String>) -> Value {
    json!({
        "ok": false,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn parse_network(value: Option<&str>) -> Result<Network, Value> {
    match value.unwrap_or("mainnet").to_ascii_lowercase().as_str() {
        "mainnet" | "bitcoin" => Ok(Network::Mainnet),
        "testnet" | "testnet3" => Ok(Network::Testnet),
        "testnet4" => Ok(Network::Testnet4),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        other => Err(error_code(
            "invalid_options",
            format!("unknown network: {other}"),
        )),
    }
}

fn resolve_json(input: &str, options_json: &str) -> Value {
    let parsed: FfiOptions = match serde_json::from_str(options_json) {
        Ok(parsed) => parsed,
        Err(err) => return error_code("invalid_options", err.to_string()),
    };
    let network = match parse_network(parsed.network.as_deref()) {
        Ok(network) => network,
        Err(err) => return err,
    };

    let mut options = Options::new(now_unix());
    options.require_rgb = parsed.require_rgb;
    if parsed.require_dnssec {
        options.min_verification = VerificationLevel::DnssecZone;
    }
    options.rgb = options
        .rgb
        .with_network(network)
        .with_min_remaining_life(Duration::from_secs(parsed.min_life_seconds));

    let resolver = match parsed.resolver.as_deref().unwrap_or("9.9.9.9:53").parse() {
        Ok(resolver) => resolver,
        Err(err) => return error_code("invalid_options", format!("resolver: {err}")),
    };
    let config = ResolverConfig {
        resolver,
        doh_endpoint: parsed.doh_endpoint,
        timeout: Duration::from_millis(parsed.timeout_ms.unwrap_or(5_000)),
        max_txt_bytes: parsed.max_txt_bytes.unwrap_or(1_024),
        ttl_cap: parsed.ttl_cap_seconds.unwrap_or(300),
        margin: Duration::from_secs(parsed.margin_seconds.unwrap_or(60)),
    };

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => return error_code("runtime_error", err.to_string()),
    };
    match runtime.block_on(resolve_with_config(input, &options, &config)) {
        Ok(resolution) => {
            let ttl_seconds = resolution.ttl.map(|ttl| ttl.as_secs());
            let mut value = match serde_json::to_value(&resolution) {
                Ok(value) => value,
                Err(err) => return error_code("serialization_error", err.to_string()),
            };
            if let Some(object) = value.as_object_mut() {
                object.remove("evidence");
                object.remove("ttl");
                object.insert("ttl_seconds".into(), json!(ttl_seconds));
            }
            json!({ "ok": true, "resolution": value })
        }
        Err(err) => error_code(err.code(), err.to_string()),
    }
}

fn c_string(value: &Value) -> *mut c_char {
    match CString::new(value.to_string()) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn read_c_string(ptr: *const c_char) -> Result<String, Value> {
    if ptr.is_null() {
        return Err(error("null string"));
    }
    // SAFETY: the caller promises a valid NUL-terminated C string for the call.
    let value = unsafe { CStr::from_ptr(ptr) };
    value
        .to_str()
        .map(str::to_owned)
        .map_err(|_| error("string is not UTF-8"))
}

/// Resolve a BIP 353 name, BIP 321 URI or raw RGB invoice.
///
/// `input` must be a valid NUL-terminated UTF-8 C string. `options_json` may be
/// null or an empty string for defaults. The returned string is JSON and must
/// be released with [`rgb_name_resolver_string_free`]. On allocation failure
/// this returns null.
#[unsafe(no_mangle)]
pub extern "C" fn rgb_name_resolver_resolve(
    input: *const c_char,
    options_json: *const c_char,
) -> *mut c_char {
    let value = catch_unwind(AssertUnwindSafe(|| {
        let input = match read_c_string(input) {
            Ok(input) => input,
            Err(err) => return err,
        };
        let options = if options_json.is_null() {
            "{}".to_owned()
        } else {
            match read_c_string(options_json) {
                Ok(options) if !options.trim().is_empty() => options.to_owned(),
                Ok(_) => "{}".to_owned(),
                Err(err) => return err,
            }
        };
        resolve_json(&input, &options)
    }));
    match value {
        Ok(value) => c_string(&value),
        Err(_) => c_string(&error_code("panic", "resolver panicked")),
    }
}

/// Free a string returned by this library. Passing null is a no-op.
///
/// # Safety
///
/// `ptr` must be null or a pointer returned by
/// [`rgb_name_resolver_resolve`] that has not already been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rgb_name_resolver_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: the caller guarantees the pointer came from `CString::into_raw`
    // in this library and has not been freed.
    unsafe {
        drop(CString::from_raw(ptr));
    }
}

/// Return the crate version as a static NUL-terminated string.
#[unsafe(no_mangle)]
pub extern "C" fn rgb_name_resolver_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_a_raw_uri_without_network() {
        let value = resolve_json("bitcoin:?lno=lno1x", "{}");
        assert_eq!(value["ok"], true);
        assert_eq!(value["resolution"]["source"]["kind"], "bip321_uri");
    }

    #[test]
    fn rejects_bad_options() {
        let value = resolve_json("bitcoin:?lno=lno1x", "{");
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"]["code"], "invalid_options");
    }

    #[test]
    fn rejects_bad_input() {
        let value = resolve_json("", "{}");
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"]["code"], "invalid_input");
    }
}
