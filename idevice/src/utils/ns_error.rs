//! Structured decoding of Apple `NSError` dictionaries and `NSKeyedArchive`
//! payloads returned by CoreDevice and DVT/XCTest services.
//!
//! Unlike `ns_keyed_archive::decode::from_bytes`, which stops resolving `Uid`
//! references inside custom Objective-C classes such as `NSError`, this module
//! follows `$objects` references through `NSError` instances and nested
//! `NSUserInfo` / `NSUnderlyingError` chains so callers receive readable error
//! descriptions instead of raw byte dumps.

use std::io::Cursor;

use plist::{Dictionary, Value};

/// Maximum recursion depth when resolving `NSKeyedArchive` `$objects` graphs or
/// walking `NSUnderlyingError` chains.
const MAX_ARCHIVE_DEPTH: usize = 32;
const MAX_ERROR_CHAIN_DEPTH: usize = 16;

/// Parsed fields of an Apple `NSError` (or CoreDevice error envelope).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsErrorInfo {
    pub domain: Option<String>,
    pub code: Option<i64>,
    pub localized_description: Option<String>,
    pub localized_failure_reason: Option<String>,
    pub underlying: Option<Box<NsErrorInfo>>,
}

impl NsErrorInfo {
    /// Decode an `NSError` or CoreDevice error dictionary from a `plist::Value`.
    ///
    /// Automatically unwraps `userInfoWithNSSecureCoding` (raw `NSKeyedArchive`
    /// `Data`), `userInfo`, `NSUserInfo` (both `Dictionary` and key/value
    /// `Array` representations), and nested `NSUnderlyingError` chains.
    pub fn from_plist(value: &Value) -> Option<Self> {
        Self::from_plist_inner(value, 0)
    }

    /// Decode an `NSError` (or `userInfo` dictionary) directly from raw
    /// `NSKeyedArchive` bytes.
    pub fn from_archive_bytes(bytes: &[u8]) -> Option<Self> {
        let resolved = resolve_ns_keyed_archive(bytes)?;
        Self::from_plist_inner(&resolved, 0)
    }

    /// Format the most informative human-readable error message available,
    /// combining localized description, failure reason, and any non-redundant
    /// underlying error, or falling back to `domain`/`code`.
    pub fn format_message(&self) -> Option<String> {
        let mut primary = match (
            self.localized_description.as_deref(),
            self.localized_failure_reason.as_deref(),
        ) {
            (Some(desc), Some(reason)) if !desc.contains(reason) => format!("{desc}: {reason}"),
            (Some(desc), _) => desc.to_string(),
            (None, Some(reason)) => reason.to_string(),
            (None, None) => String::new(),
        };

        if let Some(underlying) = self.underlying.as_deref().and_then(Self::format_message) {
            if primary.is_empty() {
                primary = underlying;
            } else if !primary.contains(&underlying) {
                primary.push_str(": ");
                primary.push_str(&underlying);
            }
        }

        if !primary.is_empty() {
            return Some(primary);
        }

        match (self.domain.as_deref(), self.code) {
            (Some(domain), Some(code)) => Some(format!("{domain} (code {code})")),
            (Some(domain), None) => Some(domain.to_string()),
            (None, Some(code)) => Some(format!("NSError code {code}")),
            (None, None) => None,
        }
    }

    fn from_plist_inner(value: &Value, depth: usize) -> Option<Self> {
        if depth > MAX_ERROR_CHAIN_DEPTH {
            return None;
        }
        let dict = match value {
            Value::Dictionary(d) => d,
            Value::Data(bytes) => {
                let resolved = resolve_ns_keyed_archive(bytes)?;
                return Self::from_plist_inner(&resolved, depth + 1);
            }
            _ => return None,
        };

        // CoreDevice Swift Codable errors wrap nested errors as
        // `{"error": {"domain": ..., "code": ..., "userInfo": ...}}`.
        if let Some(inner) = dict.get("error")
            && !dict.contains_key("domain")
            && !dict.contains_key("NSDomain")
            && !dict.contains_key("code")
            && !dict.contains_key("NSCode")
            && !dict.contains_key("userInfo")
            && !dict.contains_key("NSUserInfo")
            && !dict.contains_key("userInfoWithNSSecureCoding")
        {
            return Self::from_plist_inner(inner, depth + 1);
        }

        let mut domain = get_nonempty_str(dict, &["domain", "NSDomain"]);
        let mut code = dict
            .get("code")
            .or_else(|| dict.get("NSCode"))
            .and_then(Value::as_signed_integer);
        let mut localized_description = get_nonempty_str(
            dict,
            &[
                "NSLocalizedDescription",
                "NSDebugDescription",
                "description",
            ],
        );
        let mut localized_failure_reason = get_nonempty_str(
            dict,
            &["NSLocalizedFailureReason", "NSLocalizedRecoverySuggestion"],
        );
        let mut underlying = dict
            .get("NSUnderlyingError")
            .and_then(|v| Self::from_plist_inner(v, depth + 1))
            .map(Box::new);

        // Unwrap `userInfoWithNSSecureCoding` (CoreDevice error envelope).
        if let Some(archive_bytes) = dict
            .get("userInfoWithNSSecureCoding")
            .and_then(Value::as_data)
            && let Some(resolved) = resolve_ns_keyed_archive(archive_bytes)
        {
            Self::merge_user_info(
                &resolved,
                depth + 1,
                &mut domain,
                &mut code,
                &mut localized_description,
                &mut localized_failure_reason,
                &mut underlying,
            );
        }

        // Unwrap `userInfo` / `NSUserInfo` (plain dict, archive bytes, or key/value array).
        for key in ["userInfo", "NSUserInfo"] {
            if let Some(ui) = dict.get(key) {
                Self::merge_user_info(
                    ui,
                    depth + 1,
                    &mut domain,
                    &mut code,
                    &mut localized_description,
                    &mut localized_failure_reason,
                    &mut underlying,
                );
            }
        }

        if domain.is_none()
            && code.is_none()
            && localized_description.is_none()
            && localized_failure_reason.is_none()
            && underlying.is_none()
        {
            return None;
        }

        Some(Self {
            domain,
            code,
            localized_description,
            localized_failure_reason,
            underlying,
        })
    }

    fn merge_user_info(
        value: &Value,
        depth: usize,
        domain: &mut Option<String>,
        code: &mut Option<i64>,
        desc: &mut Option<String>,
        reason: &mut Option<String>,
        underlying: &mut Option<Box<NsErrorInfo>>,
    ) {
        if depth > MAX_ERROR_CHAIN_DEPTH {
            return;
        }
        match value {
            Value::Data(bytes) => {
                if let Some(resolved) = resolve_ns_keyed_archive(bytes) {
                    Self::merge_user_info(
                        &resolved,
                        depth + 1,
                        domain,
                        code,
                        desc,
                        reason,
                        underlying,
                    );
                }
            }
            Value::Dictionary(ui) => {
                if domain.is_none() {
                    *domain = get_nonempty_str(ui, &["domain", "NSDomain"]);
                }
                if code.is_none() {
                    *code = ui
                        .get("code")
                        .or_else(|| ui.get("NSCode"))
                        .and_then(Value::as_signed_integer);
                }
                if desc.is_none() {
                    *desc = get_nonempty_str(ui, &["NSLocalizedDescription", "NSDebugDescription"]);
                }
                if reason.is_none() {
                    *reason = get_nonempty_str(
                        ui,
                        &["NSLocalizedFailureReason", "NSLocalizedRecoverySuggestion"],
                    );
                }
                if underlying.is_none()
                    && let Some(u) = ui
                        .get("NSUnderlyingError")
                        .and_then(|v| Self::from_plist_inner(v, depth + 1))
                {
                    *underlying = Some(Box::new(u));
                }
                for key in ["userInfo", "NSUserInfo"] {
                    if let Some(nested) = ui.get(key) {
                        Self::merge_user_info(
                            nested,
                            depth + 1,
                            domain,
                            code,
                            desc,
                            reason,
                            underlying,
                        );
                    }
                }
            }
            Value::Array(items) => {
                for entry in items {
                    let Some(item) = entry.as_dictionary() else {
                        continue;
                    };
                    let Some(key) = item.get("key").and_then(Value::as_string) else {
                        continue;
                    };
                    let Some(val) = item.get("value") else {
                        continue;
                    };
                    match key {
                        "NSLocalizedDescription" | "NSDebugDescription" if desc.is_none() => {
                            if let Some(s) = extract_nonempty_str(val) {
                                *desc = Some(s);
                            }
                        }
                        "NSLocalizedFailureReason" | "NSLocalizedRecoverySuggestion"
                            if reason.is_none() =>
                        {
                            if let Some(s) = extract_nonempty_str(val) {
                                *reason = Some(s);
                            }
                        }
                        "NSUnderlyingError" if underlying.is_none() => {
                            if let Some(u) = Self::from_plist_inner(val, depth + 1) {
                                *underlying = Some(Box::new(u));
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

impl std::fmt::Display for NsErrorInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.format_message() {
            Some(msg) => f.write_str(&msg),
            None => f.write_str("NSError"),
        }
    }
}

/// Best-effort human-readable message extracted from a `plist::Value` holding
/// an `NSError` or CoreDevice error envelope.
pub fn format_ns_error(value: &Value) -> Option<String> {
    NsErrorInfo::from_plist(value).and_then(|info| info.format_message())
}

/// Best-effort human-readable message extracted from raw `NSKeyedArchive`
/// bytes holding an `NSError` or `userInfo` dictionary.
pub fn format_ns_error_archive(bytes: &[u8]) -> Option<String> {
    NsErrorInfo::from_archive_bytes(bytes).and_then(|info| info.format_message())
}

/// Extracts a non-empty string either directly (`Value::String`) or from a
/// CoreDevice Swift Codable string wrapper (`{"string": "..."}`).
fn extract_nonempty_str(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Dictionary(d) => d
            .get("string")
            .and_then(Value::as_string)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        _ => None,
    }
}

fn get_nonempty_str(dict: &Dictionary, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(s) = dict.get(key).and_then(extract_nonempty_str) {
            return Some(s);
        }
    }
    None
}

/// Maximum total `$objects` visits allowed while resolving an `NSKeyedArchive`.
/// Bounds DAG amplification bombs (`obj[k] = [Uid(k+1), Uid(k+1)]`) even within
/// [`MAX_ARCHIVE_DEPTH`].
const MAX_ARCHIVE_NODES: usize = 4096;

/// Decode an `NSKeyedArchive` binary/XML plist, recursively resolving `$objects`
/// `Uid` references through collections AND custom Objective-C classes such as
/// `NSError`.
pub(crate) fn resolve_ns_keyed_archive(bytes: &[u8]) -> Option<Value> {
    let archive = Value::from_reader(Cursor::new(bytes)).ok()?;
    let dict = archive.into_dictionary()?;
    let objects = dict.get("$objects")?.as_array()?;
    let top = dict.get("$top")?.as_dictionary()?;
    let root_uid = top
        .get("root")
        .or_else(|| top.values().next())
        .and_then(uid_index)?;
    let mut budget = MAX_ARCHIVE_NODES;
    resolve_object(objects, root_uid, 0, &mut budget)
}

fn uid_index(v: &Value) -> Option<usize> {
    match v {
        Value::Uid(u) => usize::try_from(u.get()).ok(),
        _ => None,
    }
}

fn resolve_object(
    objects: &[Value],
    idx: usize,
    depth: usize,
    budget: &mut usize,
) -> Option<Value> {
    if depth > MAX_ARCHIVE_DEPTH || *budget == 0 {
        return None;
    }
    *budget -= 1;
    let obj = objects.get(idx)?;
    match obj {
        Value::String(s) if s == "$null" => None,
        Value::String(_)
        | Value::Integer(_)
        | Value::Real(_)
        | Value::Boolean(_)
        | Value::Date(_)
        | Value::Data(_) => Some(obj.clone()),
        Value::Uid(u) => resolve_object(objects, usize::try_from(u.get()).ok()?, depth + 1, budget),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len().min(MAX_ARCHIVE_NODES));
            for item in arr {
                if *budget == 0 {
                    return None;
                }
                if let Some(i) = uid_index(item) {
                    if let Some(v) = resolve_object(objects, i, depth + 1, budget) {
                        out.push(v);
                    } else if *budget == 0 {
                        return None;
                    }
                } else {
                    out.push(item.clone());
                }
            }
            Some(Value::Array(out))
        }
        Value::Dictionary(d) => {
            let class_name = d
                .get("$class")
                .and_then(uid_index)
                .and_then(|ci| objects.get(ci))
                .and_then(Value::as_dictionary)
                .and_then(|cd| cd.get("$classname"))
                .and_then(Value::as_string)
                .unwrap_or("");

            if class_name.contains("String")
                && let Some(s) = d.get("NS.string").and_then(Value::as_string)
            {
                return Some(Value::String(s.to_owned()));
            }
            if class_name.contains("Data")
                && let Some(b) = d.get("NS.data").and_then(Value::as_data)
            {
                return Some(Value::Data(b.to_vec()));
            }
            if class_name.contains("Dictionary") {
                let mut out = Dictionary::new();
                if let (Some(keys), Some(vals)) = (
                    d.get("NS.keys").and_then(Value::as_array),
                    d.get("NS.objects").and_then(Value::as_array),
                ) {
                    for (k, v) in keys.iter().zip(vals.iter()) {
                        if *budget == 0 {
                            return None;
                        }
                        let Some(ki) = uid_index(k) else { continue };
                        let Some(vi) = uid_index(v) else { continue };
                        let Some(key_val) = resolve_object(objects, ki, depth + 1, budget) else {
                            if *budget == 0 {
                                return None;
                            }
                            continue;
                        };
                        let Some(val_val) = resolve_object(objects, vi, depth + 1, budget) else {
                            if *budget == 0 {
                                return None;
                            }
                            continue;
                        };
                        let key_str = match key_val {
                            Value::String(s) => s,
                            Value::Integer(i) => i.to_string(),
                            other => format!("{other:?}"),
                        };
                        out.insert(key_str, val_val);
                    }
                }
                return Some(Value::Dictionary(out));
            }
            if class_name.contains("Array") || class_name.contains("Set") {
                let mut out = Vec::new();
                if let Some(items) = d.get("NS.objects").and_then(Value::as_array) {
                    for item in items {
                        if *budget == 0 {
                            return None;
                        }
                        if let Some(i) = uid_index(item) {
                            if let Some(v) = resolve_object(objects, i, depth + 1, budget) {
                                out.push(v);
                            } else if *budget == 0 {
                                return None;
                            }
                        }
                    }
                }
                return Some(Value::Array(out));
            }

            // Custom Objective-C objects (e.g. NSError): resolve every field's
            // Uid reference except `$class`.
            let mut out = Dictionary::new();
            for (k, v) in d {
                if k == "$class" {
                    continue;
                }
                if *budget == 0 {
                    return None;
                }
                if let Some(i) = uid_index(v) {
                    if let Some(resolved) = resolve_object(objects, i, depth + 1, budget) {
                        out.insert(k.clone(), resolved);
                    } else if *budget == 0 {
                        return None;
                    }
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
            Some(Value::Dictionary(out))
        }
        _ => Some(obj.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::Uid;

    fn encode_bplist(val: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        plist::to_writer_binary(&mut out, val).unwrap();
        out
    }

    /// Build a realistic NSKeyedArchive encoding an `NSError` with `NSDomain`,
    /// `NSCode`, and an `NSUserInfo` `NSDictionary` holding
    /// `NSLocalizedDescription` + nested `NSUnderlyingError`.
    fn sample_ns_error_archive() -> Vec<u8> {
        let mut dict_class = Dictionary::new();
        dict_class.insert("$classname".into(), "NSDictionary".into());
        let mut err_class = Dictionary::new();
        err_class.insert("$classname".into(), "NSError".into());

        // Inner underlying NSError userInfo dict (idx 9)
        let mut inner_ui = Dictionary::new();
        inner_ui.insert("$class".into(), Value::Uid(Uid::new(2)));
        inner_ui.insert(
            "NS.keys".into(),
            Value::Array(vec![Value::Uid(Uid::new(7))]),
        );
        inner_ui.insert(
            "NS.objects".into(),
            Value::Array(vec![Value::Uid(Uid::new(8))]),
        );

        // Inner underlying NSError (idx 10)
        let mut inner_err = Dictionary::new();
        inner_err.insert("$class".into(), Value::Uid(Uid::new(3)));
        inner_err.insert("NSDomain".into(), Value::Uid(Uid::new(6)));
        inner_err.insert("NSCode".into(), Value::Integer(7i64.into()));
        inner_err.insert("NSUserInfo".into(), Value::Uid(Uid::new(9)));

        // Outer userInfo dict (idx 11)
        let mut outer_ui = Dictionary::new();
        outer_ui.insert("$class".into(), Value::Uid(Uid::new(2)));
        outer_ui.insert(
            "NS.keys".into(),
            Value::Array(vec![Value::Uid(Uid::new(4)), Value::Uid(Uid::new(12))]),
        );
        outer_ui.insert(
            "NS.objects".into(),
            Value::Array(vec![Value::Uid(Uid::new(5)), Value::Uid(Uid::new(10))]),
        );

        // Outer NSError (idx 1)
        let mut outer_err = Dictionary::new();
        outer_err.insert("$class".into(), Value::Uid(Uid::new(3)));
        outer_err.insert("NSDomain".into(), Value::Uid(Uid::new(13)));
        outer_err.insert("NSCode".into(), Value::Integer(10002i64.into()));
        outer_err.insert("NSUserInfo".into(), Value::Uid(Uid::new(11)));

        let objects = vec![
            Value::String("$null".into()),                         // 0
            Value::Dictionary(outer_err),                          // 1 (root)
            Value::Dictionary(dict_class),                         // 2
            Value::Dictionary(err_class),                          // 3
            Value::String("NSLocalizedDescription".into()),        // 4
            Value::String("Failed to launch application.".into()), // 5
            Value::String("FBSOpenApplicationErrorDomain".into()), // 6
            Value::String("NSLocalizedFailureReason".into()),      // 7
            Value::String("The device is locked.".into()),         // 8
            Value::Dictionary(inner_ui),                           // 9
            Value::Dictionary(inner_err),                          // 10
            Value::Dictionary(outer_ui),                           // 11
            Value::String("NSUnderlyingError".into()),             // 12
            Value::String("com.apple.dt.CoreDeviceError".into()),  // 13
        ];

        let mut top = Dictionary::new();
        top.insert("root".into(), Value::Uid(Uid::new(1)));
        let mut archive = Dictionary::new();
        archive.insert("$archiver".into(), "NSKeyedArchiver".into());
        archive.insert("$version".into(), Value::Integer(100000i64.into()));
        archive.insert("$top".into(), Value::Dictionary(top));
        archive.insert("$objects".into(), Value::Array(objects));
        encode_bplist(&Value::Dictionary(archive))
    }

    #[test]
    fn decodes_nested_ns_error_archive_and_core_device_envelope() {
        let archive = sample_ns_error_archive();
        let info = NsErrorInfo::from_archive_bytes(&archive).unwrap();
        assert_eq!(info.domain.as_deref(), Some("com.apple.dt.CoreDeviceError"));
        assert_eq!(info.code, Some(10002));
        assert_eq!(
            info.localized_description.as_deref(),
            Some("Failed to launch application.")
        );
        assert_eq!(
            info.underlying
                .as_deref()
                .and_then(|u| u.localized_failure_reason.as_deref()),
            Some("The device is locked.")
        );
        assert_eq!(
            info.format_message().as_deref(),
            Some("Failed to launch application.: The device is locked.")
        );

        // Also test CoreDevice envelope wrapping the archive in `userInfoWithNSSecureCoding`.
        let mut envelope = Dictionary::new();
        envelope.insert("domain".into(), "com.apple.dt.CoreDeviceError".into());
        envelope.insert("code".into(), Value::Integer(10002i64.into()));
        envelope.insert("userInfoWithNSSecureCoding".into(), Value::Data(archive));
        assert_eq!(
            format_ns_error(&Value::Dictionary(envelope)).as_deref(),
            Some("Failed to launch application.: The device is locked.")
        );
    }

    #[test]
    fn falls_back_to_domain_and_code_when_no_description() {
        let mut envelope = Dictionary::new();
        envelope.insert("domain".into(), "com.apple.dt.CoreDeviceError".into());
        envelope.insert("code".into(), Value::Integer(404i64.into()));
        assert_eq!(
            format_ns_error(&Value::Dictionary(envelope)).as_deref(),
            Some("com.apple.dt.CoreDeviceError (code 404)")
        );
    }

    #[test]
    fn dag_archive_amplification_terminates_under_budget() {
        // 30-level binary DAG where obj[k] = [Uid(k+1), Uid(k+1)]: fits within
        // MAX_ARCHIVE_DEPTH (32) but expands to ~2^30 nodes without a visit budget.
        let levels = 30usize;
        let mut objects = Vec::with_capacity(levels + 2);
        objects.push(Value::String("$null".into()));
        for k in 1..levels {
            let next = Value::Uid(Uid::new((k + 1) as u64));
            objects.push(Value::Array(vec![next.clone(), next]));
        }
        objects.push(Value::String("leaf".into()));

        let mut top = Dictionary::new();
        top.insert("root".into(), Value::Uid(Uid::new(1)));
        let mut archive = Dictionary::new();
        archive.insert("$archiver".into(), "NSKeyedArchiver".into());
        archive.insert("$version".into(), Value::Integer(100000i64.into()));
        archive.insert("$top".into(), Value::Dictionary(top));
        archive.insert("$objects".into(), Value::Array(objects));

        let bytes = encode_bplist(&Value::Dictionary(archive));
        assert!(resolve_ns_keyed_archive(&bytes).is_none());
    }

    #[test]
    fn decodes_core_device_swift_codable_userinfo_wrappers() {
        let mut desc_wrap = Dictionary::new();
        desc_wrap.insert("string".into(), "Unable to launch app.".into());

        let mut inner_reason = Dictionary::new();
        inner_reason.insert("string".into(), "Device is locked.".into());
        let mut inner_ui = Dictionary::new();
        inner_ui.insert(
            "NSLocalizedFailureReason".into(),
            Value::Dictionary(inner_reason),
        );
        let mut inner_err = Dictionary::new();
        inner_err.insert("domain".into(), "FBSOpenApplicationErrorDomain".into());
        inner_err.insert("code".into(), Value::Integer(7i64.into()));
        inner_err.insert("userInfo".into(), Value::Dictionary(inner_ui));

        let mut underlying_wrap = Dictionary::new();
        underlying_wrap.insert("error".into(), Value::Dictionary(inner_err));

        let mut outer_ui = Dictionary::new();
        outer_ui.insert(
            "NSLocalizedDescription".into(),
            Value::Dictionary(desc_wrap),
        );
        outer_ui.insert(
            "NSUnderlyingError".into(),
            Value::Dictionary(underlying_wrap),
        );

        let mut envelope = Dictionary::new();
        envelope.insert("domain".into(), "com.apple.dt.CoreDeviceError".into());
        envelope.insert("code".into(), Value::Integer(10002i64.into()));
        envelope.insert("userInfo".into(), Value::Dictionary(outer_ui));

        assert_eq!(
            format_ns_error(&Value::Dictionary(envelope)).as_deref(),
            Some("Unable to launch app.: Device is locked.")
        );
    }
}
