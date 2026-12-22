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

    /// The credentials that an option lists. Throws when an id is missing or is not Base64.
    /// Such an id would otherwise be an empty one, which matches no credential: an excluded
    /// credential would be registered again.
    private static func descriptors(_ method: String, _ name: String, _ value: Any?) throws -> [CredentialDescriptor]? {
        guard let list = value as? [[String: Any]] else { return nil }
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
            if let authenticatorsArray = optionsDict["authenticators"] as? [String] {
                options.authenticators = authenticatorsArray.compactMap { str in
                    switch str {
                    case "platform": return .platform
                    case "securityKey": return .securityKey
                    default: return nil
                    }
                }
            }

            guard !options.authenticators.isEmpty else {
                completion(nil, makeError("createCredential()", "authenticators must name \"platform\" or \"securityKey\""))
                return
            }

            do {
                options.excludeCredentials = try descriptors("createCredential()", "excludeCredentials", optionsDict["excludeCredentials"])
            } catch {
                completion(nil, error as NSError)
                return
            }

            if let userVerification = optionsDict["userVerification"] as? String {
                switch userVerification {
                case "required": options.userVerification = .required
                case "preferred": options.userVerification = .preferred
                case "discouraged": options.userVerification = .discouraged
                default: break
                }
            }

            if let attestation = optionsDict["attestation"] as? String {
                switch attestation {
                case "none": options.attestation = .none
                case "indirect": options.attestation = .indirect
                case "direct": options.attestation = .direct
                case "enterprise": options.attestation = .enterprise
                default: break
                }
            }

            if let largeBlobRequired = optionsDict["largeBlobRequired"] as? Bool {
                options.largeBlobRequired = largeBlobRequired
            }

            if let residentKey = optionsDict["residentKey"] as? String {
                switch residentKey {
                case "discouraged": options.residentKey = .discouraged
                case "preferred": options.residentKey = .preferred
                case "required": options.residentKey = .required
                default: break
                }
            }

            if let preferImmediate = optionsDict["preferImmediatelyAvailableCredentials"] as? Bool {
                options.preferImmediatelyAvailableCredentials = preferImmediate
            }

            if let prfDict = optionsDict["prf"] as? [String: Any] {
                if prfDict["checkForSupport"] as? Bool == true {
                    options.prf = .checkForSupport
                } else if let evalDict = prfDict["eval"] as? [String: Any] {
                    do {
                        let salts = try prfSalts("createCredential()", evalDict)
                        options.prf = .eval(first: salts.first, second: salts.second)
                    } catch {
                        completion(nil, error as NSError)
                        return
                    }
                }
            }

            // Create manager and perform request
            // Note: The manager is retained by the ASAuthorizationController and completion closures,
            // so we don't need to store it in a static variable (which would cause race conditions)
            let manager = PasskeyManager()

            if let window = NSApplication.shared.windows.first {
                manager.setPresentationAnchor(window)
            }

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
            if let authenticatorsArray = optionsDict["authenticators"] as? [String] {
                options.authenticators = authenticatorsArray.compactMap { str in
                    switch str {
                    case "platform": return .platform
                    case "securityKey": return .securityKey
                    default: return nil
                    }
                }
            }

            guard !options.authenticators.isEmpty else {
                completion(nil, makeError("getCredential()", "authenticators must name \"platform\" or \"securityKey\""))
                return
            }

            do {
                options.allowCredentials = try descriptors("getCredential()", "allowCredentials", optionsDict["allowCredentials"])
            } catch {
                completion(nil, error as NSError)
                return
            }

            if let userVerification = optionsDict["userVerification"] as? String {
                switch userVerification {
                case "required": options.userVerification = .required
                case "preferred": options.userVerification = .preferred
                case "discouraged": options.userVerification = .discouraged
                default: break
                }
            }

            if let largeBlobDict = optionsDict["largeBlobOperation"] as? [String: Any] {
                if largeBlobDict["read"] as? Bool == true {
                    options.largeBlobOperation = .read
                } else if isGiven(largeBlobDict["write"]) {
                    // Data that cannot be read would otherwise leave the blob as it was, with no error.
                    guard let writeData = base64Bytes(largeBlobDict["write"]) else {
                        completion(nil, makeError("getCredential()", "largeBlobOperation.write must be a Base64 string"))
                        return
                    }
                    options.largeBlobOperation = .write(writeData)
                }
            }

            if let prfDict = optionsDict["prf"] as? [String: Any],
               let evalDict = prfDict["eval"] as? [String: Any] {
                do {
                    let salts = try prfSalts("getCredential()", evalDict)
                    options.prf = .eval(first: salts.first, second: salts.second)
                } catch {
                    completion(nil, error as NSError)
                    return
                }
            }

            if let preferImmediate = optionsDict["preferImmediatelyAvailableCredentials"] as? Bool {
                options.preferImmediatelyAvailableCredentials = preferImmediate
            }

            // Create manager and perform request
            // Note: The manager is retained by the ASAuthorizationController and completion closures,
            // so we don't need to store it in a static variable (which would cause race conditions)
            let manager = PasskeyManager()

            if let window = NSApplication.shared.windows.first {
                manager.setPresentationAnchor(window)
            }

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
