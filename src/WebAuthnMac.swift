import Foundation
import Cocoa
import AuthenticationServices

/// The addon's requests, with options and results as dictionaries
enum WebAuthnMac {

    // MARK: - Error Helper

    /// The key of an error's name in its `userInfo`. JavaScript gets it as `error.code`.
    static let errorNameKey = "WebAuthnMacErrorName"

    /// An error of the options given: a required one is missing, or one cannot be read
    private static func makeError(_ method: String, _ message: String) -> NSError {
        return NSError(domain: "WebAuthnMac", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "[WebAuthnMac.swift] \(method): \(message)",
            errorNameKey: "invalidOptions"
        ])
    }

    /// The bytes of an option given in Base64, or nil when the value is no Base64 string
    private static func base64Bytes(_ value: Any?) -> Data? {
        return (value as? String).flatMap { Data(base64Encoded: $0) }
    }

    /// Whether an option was given a value. JSON carries `null` as a value of its own.
    private static func isGiven(_ value: Any?) -> Bool {
        return value != nil && !(value is NSNull)
    }

    /// A JSON boolean value, or nil when the value is not a boolean (distinguishing `true`/`false` from `1`/`0`).
    private static func boolValue(_ value: Any?) -> Bool? {
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
        return number.boolValue
    }

    private static let userVerificationOptions: [(String, UserVerificationRequirement)] = [
        ("required", .required),
        ("preferred", .preferred),
        ("discouraged", .discouraged)
    ]

    private static let attestationOptions: [(String, AttestationPreference)] = [
        ("none", AttestationPreference.none),
        ("indirect", .indirect),
        ("direct", .direct),
        ("enterprise", .enterprise)
    ]

    private static let residentKeyOptions: [(String, ResidentKeyRequirement)] = [
        ("discouraged", .discouraged),
        ("preferred", .preferred),
        ("required", .required)
    ]

    /// One of a fixed set of string values, or nil when the option is not given.
    /// Throws when the value is not a string or is not one of the allowed names.
    private static func namedOption<T>(
        _ method: String,
        _ name: String,
        _ value: Any?,
        _ allowed: [(String, T)]
    ) throws -> T? {
        guard isGiven(value) else { return nil }
        if let string = value as? String,
           let match = allowed.first(where: { $0.0 == string }) {
            return match.1
        }
        let names = allowed.map { "\"\($0.0)\"" }.joined(separator: ", ")
        throw makeError(method, "\(name) must be one of \(names)")
    }

    /// The authenticators that `authenticators` names, or nil when the option is not given.
    /// Throws when it names none, or is no array of strings: the request would otherwise offer
    /// both, and one meant for a security key alone would take a platform passkey.
    private static func authenticatorTypes(_ method: String, _ value: Any?) throws -> [AuthenticatorType]? {
        guard isGiven(value) else { return nil }
        let types: [AuthenticatorType] = (value as? [String] ?? []).compactMap {
            switch $0 {
            case "platform": return .platform
            case "securityKey": return .securityKey
            default: return nil
            }
        }
        guard !types.isEmpty else {
            throw makeError(method, "authenticators must be an array that names \"platform\" or \"securityKey\"")
        }
        return types
    }

    /// The credentials that an option lists, or nil when the option is not given. Throws when
    /// the list cannot be read (JSON makes `null` of an `undefined` in an array), or when an id
    /// is missing or is not Base64. The request would otherwise go on without the list, or with
    /// an id that matches no credential: an excluded credential would be registered again.
    private static func descriptors(_ method: String, _ name: String, _ value: Any?) throws -> [CredentialDescriptor]? {
        guard isGiven(value) else { return nil }
        guard let list = value as? [[String: Any]] else {
            throw makeError(method, "\(name) must be an array of { id, transports? } objects")
        }
        return try list.map { item in
            guard let id = base64Bytes(item["id"]), !id.isEmpty else {
                throw makeError(method, "\(name): every id must be a Base64 string")
            }
            return CredentialDescriptor(id: id, transports: item["transports"] as? [String])
        }
    }

    /// The salts of `prf.eval`. Throws when one is not Base64. The request would otherwise go
    /// on without PRF, and a registration would make a credential that gives no output.
    private static func prfSalts(_ method: String, _ eval: [String: Any]) throws -> (first: Data, second: Data?) {
        guard let first = base64Bytes(eval["first"]) else {
            throw makeError(method, "prf.eval.first must be a Base64 string")
        }
        guard isGiven(eval["second"]) else { return (first, nil) }
        guard let second = base64Bytes(eval["second"]) else {
            throw makeError(method, "prf.eval.second must be a Base64 string")
        }
        return (first, second)
    }

    /// Parses `prf` for registration (`createCredential`), or returns nil when omitted/`null` or `{ checkForSupport: false }`.
    /// Throws when given a malformed shape instead of silently registering without PRF.
    private static func prfRegistration(_ method: String, _ value: Any?) throws -> PRFRegistrationRequest? {
        guard isGiven(value) else { return nil }
        guard let dict = value as? [String: Any] else {
            throw makeError(method, "prf must be { checkForSupport: true } or { eval: { first, second? } }")
        }
        let hasCheck = isGiven(dict["checkForSupport"])
        let hasEval = isGiven(dict["eval"])
        if hasCheck {
            guard let check = boolValue(dict["checkForSupport"]) else {
                throw makeError(method, "prf.checkForSupport must be a boolean")
            }
            if check {
                guard !hasEval else {
                    throw makeError(method, "prf cannot set both checkForSupport and eval")
                }
                return .checkForSupport
            }
            if !hasEval {
                return nil
            }
        }
        guard hasEval, let evalDict = dict["eval"] as? [String: Any] else {
            throw makeError(method, "prf must be { checkForSupport: true } or { eval: { first, second? } }")
        }
        let salts = try prfSalts(method, evalDict)
        return .eval(first: salts.first, second: salts.second)
    }

    /// Parses `prf` for assertion (`getCredential`), or returns nil when omitted/`null`.
    /// Only `{ eval: { first, second? } }` is allowed for assertions.
    private static func prfAssertion(_ method: String, _ value: Any?) throws -> PRFAssertionRequest? {
        guard isGiven(value) else { return nil }
        guard let dict = value as? [String: Any],
              !isGiven(dict["checkForSupport"]),
              let evalDict = dict["eval"] as? [String: Any] else {
            throw makeError(method, "prf must be { eval: { first, second? } }")
        }
        let salts = try prfSalts(method, evalDict)
        return .eval(first: salts.first, second: salts.second)
    }

    /// Parses `largeBlobOperation` for assertion (`getCredential`), or returns nil when omitted/`null` or `{ read: false }`.
    /// Throws when given a malformed shape instead of silently skipping the blob operation.
    private static func largeBlobOperation(_ method: String, _ value: Any?) throws -> LargeBlobOperationRequest? {
        guard isGiven(value) else { return nil }
        guard let dict = value as? [String: Any] else {
            throw makeError(method, "largeBlobOperation must be { read: true } or { write: \"base64\" }")
        }
        let hasRead = isGiven(dict["read"])
        let hasWrite = isGiven(dict["write"])
        if hasRead {
            guard let read = boolValue(dict["read"]) else {
                throw makeError(method, "largeBlobOperation.read must be a boolean")
            }
            if read {
                guard !hasWrite else {
                    throw makeError(method, "largeBlobOperation cannot set both read and write")
                }
                return .read
            }
            if !hasWrite {
                return nil
            }
        }
        guard hasWrite else {
            throw makeError(method, "largeBlobOperation must be { read: true } or { write: \"base64\" }")
        }
        guard let writeData = base64Bytes(dict["write"]) else {
            throw makeError(method, "largeBlobOperation.write must be a Base64 string")
        }
        return .write(writeData)
    }

    /// An error of the system the addon runs on: it is too old for the call
    private static func unsupportedError(_ method: String, _ message: String) -> NSError {
        return NSError(domain: "WebAuthnMac", code: 2, userInfo: [
            NSLocalizedDescriptionKey: "[WebAuthnMac.swift] \(method): \(message)",
            errorNameKey: "notSupported"
        ])
    }

    /// An error of the system's, with its domain and code kept and a name to tell it by
    private static func wrapError(_ method: String, _ error: Error) -> NSError {
        let original = error as NSError
        return NSError(domain: original.domain, code: original.code, userInfo: [
            NSLocalizedDescriptionKey: "[WebAuthnMac.swift] \(method): \(original.localizedDescription)",
            errorNameKey: errorName(original)
        ])
    }

    /// The name of an authorization error. Codes are compared as numbers,
    /// because the newer ones are not declared on every system the addon runs on.
    private static func errorName(_ error: NSError) -> String {
        guard error.domain == ASAuthorizationErrorDomain else { return "unknown" }
        switch error.code {
        case 1001: return "canceled"
        case 1002: return "invalidResponse"
        case 1003: return "notHandled"
        case 1004: return "failed"
        case 1005: return "notInteractive"
        case 1006: return "matchedExcludedCredential"
        case 1010: return "deviceNotConfiguredForPasskeyCreation"
        default: return "unknown"
        }
    }

    // MARK: - Create Credential

    static func createCredential(_ optionsDict: NSDictionary, completion: @escaping (NSDictionary?, NSError?) -> Void) {
        DispatchQueue.main.async {
            // Parse required fields
            guard let rpId = optionsDict["rpId"] as? String else {
                completion(nil, makeError("createCredential()", "rpId is required"))
                return
            }
            guard let userId = optionsDict["userId"] as? String else {
                completion(nil, makeError("createCredential()", "userId is required"))
                return
            }
            guard let name = optionsDict["name"] as? String else {
                completion(nil, makeError("createCredential()", "name is required"))
                return
            }
            guard let displayName = optionsDict["displayName"] as? String else {
                completion(nil, makeError("createCredential()", "displayName is required"))
                return
            }

            // Build options struct
            var options = PasskeyRegistrationOptions(
                rpId: rpId,
                userId: userId,
                name: name,
                displayName: displayName
            )

            // Parse optional fields
            do {
                if let authenticators = try authenticatorTypes("createCredential()", optionsDict["authenticators"]) {
                    options.authenticators = authenticators
                }
                options.excludeCredentials = try descriptors("createCredential()", "excludeCredentials", optionsDict["excludeCredentials"])
                if let userVerification = try namedOption("createCredential()", "userVerification", optionsDict["userVerification"], userVerificationOptions) {
                    options.userVerification = userVerification
                }
                if let attestation = try namedOption("createCredential()", "attestation", optionsDict["attestation"], attestationOptions) {
                    options.attestation = attestation
                }
                if let residentKey = try namedOption("createCredential()", "residentKey", optionsDict["residentKey"], residentKeyOptions) {
                    options.residentKey = residentKey
                }
                options.prf = try prfRegistration("createCredential()", optionsDict["prf"])
            } catch {
                completion(nil, error as NSError)
                return
            }

            if let largeBlobRequired = optionsDict["largeBlobRequired"] as? Bool {
                options.largeBlobRequired = largeBlobRequired
            }

            if let preferImmediate = optionsDict["preferImmediatelyAvailableCredentials"] as? Bool {
                options.preferImmediatelyAvailableCredentials = preferImmediate
            }

            // Create a fresh manager per request; PasskeyManager retains itself in `inFlight` until it finishes
            let manager = PasskeyManager()

            manager.createCredential(
                options: options,
                onSuccess: { credential in
                    let result = credentialToDict(credential)
                    completion(result, nil)
                },
                onError: { error in
                    completion(nil, wrapError("createCredential()", error))
                }
            )
        }
    }

    // MARK: - Get Credential

    static func getCredential(_ optionsDict: NSDictionary, completion: @escaping (NSDictionary?, NSError?) -> Void) {
        DispatchQueue.main.async {
            // Parse required fields
            guard let rpId = optionsDict["rpId"] as? String else {
                completion(nil, makeError("getCredential()", "rpId is required"))
                return
            }

            // Build options struct
            var options = PasskeyAssertionOptions(rpId: rpId)

            // Parse optional fields
            do {
                if let authenticators = try authenticatorTypes("getCredential()", optionsDict["authenticators"]) {
                    options.authenticators = authenticators
                }
                options.allowCredentials = try descriptors("getCredential()", "allowCredentials", optionsDict["allowCredentials"])
                if let userVerification = try namedOption("getCredential()", "userVerification", optionsDict["userVerification"], userVerificationOptions) {
                    options.userVerification = userVerification
                }
                options.largeBlobOperation = try largeBlobOperation("getCredential()", optionsDict["largeBlobOperation"])
                options.prf = try prfAssertion("getCredential()", optionsDict["prf"])
            } catch {
                completion(nil, error as NSError)
                return
            }

            if let preferImmediate = optionsDict["preferImmediatelyAvailableCredentials"] as? Bool {
                options.preferImmediatelyAvailableCredentials = preferImmediate
            }

            // Create a fresh manager per request; PasskeyManager retains itself in `inFlight` until it finishes
            let manager = PasskeyManager()

            manager.getCredential(
                options: options,
                onSuccess: { credential in
                    let result = assertionToDict(credential)
                    completion(result, nil)
                },
                onError: { error in
                    completion(nil, wrapError("getCredential()", error))
                }
            )
        }
    }

    // MARK: - Cancel

    /// Cancels every request in flight. The completion of each gets the error `canceled`.
    static func cancel() {
        DispatchQueue.main.async {
            PasskeyManager.cancelRequestsInFlight()
        }
    }

    // MARK: - Signal Unknown Credential

    /// Tells the system's passkey providers that the relying party no longer knows a credential,
    /// so that the provider that keeps it may hide or remove it. Nothing is shown to the user.
    /// The system has this from macOS 26.0, under one class there and another from macOS 26.2.
    static func signalUnknownCredential(_ optionsDict: NSDictionary, completion: @escaping (NSDictionary?, NSError?) -> Void) {
        let method = "signalUnknownCredential()"
        guard let rpId = optionsDict["rpId"] as? String, !rpId.isEmpty else {
            completion(nil, makeError(method, "rpId is required"))
            return
        }
        guard let encoded = optionsDict["credentialId"] as? String,
              let credentialID = Data(base64Encoded: encoded), !credentialID.isEmpty else {
            completion(nil, makeError(method, "credentialId is required, in Base64"))
            return
        }
        if #available(macOS 26.2, iOS 26.2, *) {
            Task {
                do {
                    try await ASCredentialDataManager().reportUnknownPublicKeyCredential(relyingPartyIdentifier: rpId, credentialID: credentialID)
                    completion([:], nil)
                } catch {
                    completion(nil, wrapError(method, error))
                }
            }
        } else if #available(macOS 26.0, iOS 26.0, *) {
            Task {
                do {
                    try await ASCredentialUpdater().reportUnknownPublicKeyCredential(relyingPartyIdentifier: rpId, credentialID: credentialID)
                    completion([:], nil)
                } catch {
                    completion(nil, wrapError(method, error))
                }
            }
        } else {
            completion(nil, unsupportedError(method, "The system has no such call before macOS 26.0"))
        }
    }

    // MARK: - Manage Passwords

    static func managePasswords() {
        DispatchQueue.main.async {
            let manager = PasskeyManager()
            manager.managePasswords()
        }
    }

    // MARK: - Response Conversion Helpers

    private static func credentialToDict(_ credential: RegistrationCredential) -> NSDictionary {
        var dict: [String: Any] = [:]

        switch credential {
        case .platform(let credentialID, let attestationObject, let clientDataJSON, let attachment, let largeBlobSupported, let prfEnabled, let prfFirst, let prfSecond):
            dict["type"] = "platform"
            dict["credentialID"] = credentialID
            dict["attestationObject"] = attestationObject
            dict["clientDataJSON"] = clientDataJSON
            if let attachment = attachment {
                dict["attachment"] = attachment
            }
            if let largeBlobSupported = largeBlobSupported {
                dict["largeBlobSupported"] = largeBlobSupported
            }
            if let prfEnabled = prfEnabled {
                dict["prfEnabled"] = prfEnabled
            }
            if let prfFirst = prfFirst {
                dict["prfFirst"] = prfFirst
            }
            if let prfSecond = prfSecond {
                dict["prfSecond"] = prfSecond
            }

        case .securityKey(let credentialID, let attestationObject, let clientDataJSON, let transports, let prfEnabled, let prfFirst, let prfSecond):
            dict["type"] = "securityKey"
            dict["credentialID"] = credentialID
            dict["attestationObject"] = attestationObject
            dict["clientDataJSON"] = clientDataJSON
            if let transports = transports {
                dict["transports"] = transports
            }
            if let prfEnabled = prfEnabled {
                dict["prfEnabled"] = prfEnabled
            }
            if let prfFirst = prfFirst {
                dict["prfFirst"] = prfFirst
            }
            if let prfSecond = prfSecond {
                dict["prfSecond"] = prfSecond
            }
        }

        return dict as NSDictionary
    }

    private static func assertionToDict(_ credential: AssertionCredential) -> NSDictionary {
        var dict: [String: Any] = [:]

        switch credential {
        case .platform(let userID, let credentialID, let authenticatorData, let clientDataJSON, let signature, let attachment, let largeBlobResult, let prfEnabled, let prfFirst, let prfSecond):
            dict["type"] = "platform"
            if let userID = userID {
                dict["userID"] = userID
            }
            dict["credentialID"] = credentialID
            dict["authenticatorData"] = authenticatorData
            dict["clientDataJSON"] = clientDataJSON
            dict["signature"] = signature
            if let attachment = attachment {
                dict["attachment"] = attachment
            }
            if let largeBlobResult = largeBlobResult {
                switch largeBlobResult {
                case .read(let data):
                    dict["largeBlobResult"] = [
                        "type": "read",
                        "data": data.base64EncodedString()
                    ]
                case .write(let success):
                    dict["largeBlobResult"] = [
                        "type": "write",
                        "success": success
                    ]
                }
            }
            if let prfEnabled = prfEnabled {
                dict["prfEnabled"] = prfEnabled
            }
            if let prfFirst = prfFirst {
                dict["prfFirst"] = prfFirst
            }
            if let prfSecond = prfSecond {
                dict["prfSecond"] = prfSecond
            }

        case .securityKey(let userID, let credentialID, let authenticatorData, let clientDataJSON, let signature, let appID, let prfEnabled, let prfFirst, let prfSecond):
            dict["type"] = "securityKey"
            if let userID = userID {
                dict["userID"] = userID
            }
            dict["credentialID"] = credentialID
            dict["authenticatorData"] = authenticatorData
            dict["clientDataJSON"] = clientDataJSON
            dict["signature"] = signature
            if let appID = appID {
                dict["appID"] = appID
            }
            if let prfEnabled = prfEnabled {
                dict["prfEnabled"] = prfEnabled
            }
            if let prfFirst = prfFirst {
                dict["prfFirst"] = prfFirst
            }
            if let prfSecond = prfSecond {
                dict["prfSecond"] = prfSecond
            }
        }

        return dict as NSDictionary
    }
}
