//
//  NodeAddon.swift
//  Copyright (c) 2026 Vault12, Inc.
//
//  The addon as Node sees it: the functions of the module, a promise for each request,
//  and the conversion of options and results.
//
//  The addon is Swift throughout. Node-API is a C interface, and Swift calls it as it is:
//  the headers come in through the module map in src/CNodeAPI. The one function that Node
//  looks for when it loads the addon is exported under its C name with `@c`.

import CNodeAPI
import Foundation

// MARK: - Values

/// A JavaScript string of a Swift one
private func jsString(_ env: napi_env?, _ value: String) -> napi_value? {
    var result: napi_value?
    napi_create_string_utf8(env, value, value.utf8.count, &result)
    return result
}

/// The Swift string of a JavaScript one, or nil when the value is not a string
private func swiftString(_ env: napi_env?, _ value: napi_value?) -> String? {
    var length = 0
    guard napi_get_value_string_utf8(env, value, nil, 0, &length) == napi_ok else { return nil }
    var bytes = [CChar](repeating: 0, count: length + 1)
    guard napi_get_value_string_utf8(env, value, &bytes, bytes.count, &length) == napi_ok else { return nil }
    return String(decoding: bytes.prefix(length).map { UInt8(bitPattern: $0) }, as: UTF8.self)
}

/// Calls `JSON.stringify` or `JSON.parse` on a value
private func callJSON(_ env: napi_env?, _ method: String, _ argument: napi_value?) -> napi_value? {
    var global: napi_value?
    var json: napi_value?
    var function: napi_value?
    var result: napi_value?
    var argument = argument
    guard napi_get_global(env, &global) == napi_ok,
          napi_get_named_property(env, global, "JSON", &json) == napi_ok,
          napi_get_named_property(env, json, method, &function) == napi_ok,
          napi_call_function(env, json, function, 1, &argument, &result) == napi_ok else { return nil }
    return result
}

/// The options object a function was called with. They hold no secret, so they come over as JSON.
/// Returns nil with an exception thrown when the first argument is not an object.
private func options(_ env: napi_env?, _ info: napi_callback_info?, _ name: String) -> NSDictionary? {
    var count = 1
    var argument: napi_value?
    napi_get_cb_info(env, info, &count, &argument, nil, nil)
    var type = napi_undefined
    if count > 0, napi_typeof(env, argument, &type) == napi_ok, type == napi_object,
       let text = swiftString(env, callJSON(env, "stringify", argument)),
       let object = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? NSDictionary {
        return object
    }
    var thrown = false
    napi_is_exception_pending(env, &thrown)
    if !thrown {
        napi_throw_type_error(env, nil, "[electron-webauthn-mac] \(name)(): Expected options object")
    }
    return nil
}

/// A JavaScript object of a result. What is not secret goes over as JSON. Bytes (PRF outputs)
/// go as Uint8Arrays over buffers of their own, which their holder can overwrite, and never
/// through a string.
private func jsObject(_ env: napi_env, _ result: NSDictionary) -> napi_value? {
    var plain: [String: Any] = [:]
    var bytes: [(key: String, data: NSData)] = []
    for (key, value) in result {
        guard let key = key as? String else { continue }
        if let data = value as? NSData {
            bytes.append((key, data))
        } else {
            plain[key] = value
        }
    }
    guard let json = try? JSONSerialization.data(withJSONObject: plain),
          let object = callJSON(env, "parse", jsString(env, String(decoding: json, as: UTF8.self))) else { return nil }
    for (key, data) in bytes {
        var memory: UnsafeMutableRawPointer?
        var buffer: napi_value?
        var array: napi_value?
        guard napi_create_arraybuffer(env, data.length, &memory, &buffer) == napi_ok else { return nil }
        memory?.copyMemory(from: data.bytes, byteCount: data.length)
        napi_create_typedarray(env, napi_uint8_array, data.length, buffer, 0, &array)
        napi_set_named_property(env, object, key, array)
    }
    return object
}

/// A JavaScript error of a system one: its message, and what tells failures apart.
/// `code` is the error's name, `domain` and `nativeCode` are the system's own.
private func jsError(_ env: napi_env, _ error: NSError) -> napi_value? {
    var value: napi_value?
    napi_create_error(env, nil, jsString(env, error.localizedDescription), &value)
    let name = error.userInfo[WebAuthnMac.errorNameKey] as? String ?? "unknown"
    napi_set_named_property(env, value, "code", jsString(env, name))
    napi_set_named_property(env, value, "domain", jsString(env, error.domain))
    var code: napi_value?
    napi_create_double(env, Double(error.code), &code)
    napi_set_named_property(env, value, "nativeCode", code)
    return value
}

/// Overwrites the secret bytes of a result (PRF outputs)
private func wipe(_ result: NSDictionary?) {
    for value in result?.allValues ?? [] {
        if let data = value as? NSMutableData {
            memset_s(data.mutableBytes, data.length, 0, data.length)
        }
    }
}

// MARK: - Requests

/// One request: its promise, and what the system answered
private final class Request {
    let deferred: napi_deferred
    var result: NSDictionary?
    var error: NSError?

    init(_ deferred: napi_deferred) {
        self.deferred = deferred
    }
}

/// Settles the promise of a request. Node calls this on the JavaScript thread, whatever thread
/// the system answered on. The secret bytes of the result are overwritten here: JavaScript has
/// its own copy by then, or never gets one.
private let settle: napi_threadsafe_function_call_js = { env, _, _, data in
    guard let data else { return }
    let request = Unmanaged<Request>.fromOpaque(data).takeRetainedValue()
    defer {
        wipe(request.result)
    }
    // No environment: Node is shutting down, and the promise has nobody to answer.
    guard let env else { return }
    if let error = request.error {
        napi_reject_deferred(env, request.deferred, jsError(env, error))
    } else if let object = jsObject(env, request.result ?? [:]) {
        napi_resolve_deferred(env, request.deferred, object)
    } else {
        var thrown = false
        if napi_is_exception_pending(env, &thrown) == napi_ok, thrown {
            var ignored: napi_value?
            napi_get_and_clear_last_exception(env, &ignored)
        }
        let failure = NSError(domain: "WebAuthnMac", code: 3, userInfo: [
            NSLocalizedDescriptionKey: "[electron-webauthn-mac] The result could not be handed to JavaScript",
            WebAuthnMac.errorNameKey: "unknown"
        ])
        napi_reject_deferred(env, request.deferred, jsError(env, failure))
    }
}

/// Starts a request with the options a function was called with, and returns its promise
private func request(
    _ env: napi_env?,
    _ info: napi_callback_info?,
    _ name: String,
    _ start: (NSDictionary, @escaping (NSDictionary?, NSError?) -> Void) -> Void
) -> napi_value? {
    guard let options = options(env, info, name) else { return nil }
    var settleFunction: napi_threadsafe_function?
    guard napi_create_threadsafe_function(env, nil, nil, jsString(env, name), 0, 1, nil, nil, nil, settle, &settleFunction) == napi_ok else {
        napi_throw_error(env, nil, "[electron-webauthn-mac] \(name)(): The request could not be started")
        return nil
    }
    var promise: napi_value?
    var deferred: napi_deferred?
    guard napi_create_promise(env, &deferred, &promise) == napi_ok, let deferred else {
        napi_release_threadsafe_function(settleFunction, napi_tsfn_release)
        return nil
    }
    let request = Request(deferred)
    start(options) { result, error in
        request.result = result
        request.error = error
        // Node refuses the call when its environment is closing: `settle` then never runs,
        // so the secret bytes are overwritten and the request is let go of here.
        let payload = Unmanaged.passRetained(request)
        if napi_call_threadsafe_function(settleFunction, payload.toOpaque(), napi_tsfn_blocking) == napi_ok {
            napi_release_threadsafe_function(settleFunction, napi_tsfn_release)
        } else {
            wipe(request.result)
            payload.release()
        }
    }
    return promise
}

// MARK: - Module

private func expose(_ env: napi_env?, _ exports: napi_value?, _ name: String, _ function: napi_callback) {
    var value: napi_value?
    napi_create_function(env, name, name.utf8.count, function, nil, &value)
    napi_set_named_property(env, exports, name, value)
}

/// What Node calls when it loads the addon: puts the addon's functions on the module
@c(napi_register_module_v1)
public func registerModule(_ env: napi_env?, _ exports: napi_value?) -> napi_value? {
    expose(env, exports, "createCredential") { env, info in
        request(env, info, "createCredential", WebAuthnMac.createCredential)
    }
    expose(env, exports, "getCredential") { env, info in
        request(env, info, "getCredential", WebAuthnMac.getCredential)
    }
    expose(env, exports, "signalUnknownCredential") { env, info in
        request(env, info, "signalUnknownCredential", WebAuthnMac.signalUnknownCredential)
    }
    expose(env, exports, "cancel") { _, _ in
        WebAuthnMac.cancel()
        return nil
    }
    expose(env, exports, "managePasswords") { _, _ in
        WebAuthnMac.managePasswords()
        return nil
    }
    return exports
}
