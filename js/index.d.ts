// ============================================================================
// Authenticator Types
// ============================================================================

/**
 * Authenticator type selection for WebAuthn operations
 * - 'platform': Touch ID / iCloud Keychain (built-in) / QR Code
 * - 'securityKey': External FIDO2 security key (USB/NFC/BLE)
 */
export type AuthenticatorType = 'platform' | 'securityKey';

/**
 * User verification requirement
 * - 'required': User verification is required (fail if not possible)
 * - 'preferred': User verification is preferred but not required (default)
 * - 'discouraged': User verification should not be performed
 */
export type UserVerificationRequirement = 'required' | 'preferred' | 'discouraged';

/**
 * Attestation conveyance preference for registration
 * - 'none': No attestation required (default, most privacy-preserving)
 * - 'indirect': Attestation may be anonymized
 * - 'direct': Direct attestation from authenticator (reveals device info)
 * - 'enterprise': Enterprise attestation (requires Apple entitlement)
 */
export type AttestationPreference = 'none' | 'indirect' | 'direct' | 'enterprise';

/**
 * Resident key requirement: whether a security key stores the credential on itself
 * - 'discouraged': The key should not store the credential, if possible
 * - 'preferred': The key should store the credential, if possible
 * - 'required': The key must store the credential
 */
export type ResidentKeyRequirement = 'discouraged' | 'preferred' | 'required';

/**
 * Credential descriptor for excludeCredentials / allowCredentials
 */
export interface CredentialDescriptor {
  /** Base64-encoded credential ID. Not base64url, which is what `credential.id` is in a browser. */
  id: string;
  /** Optional transports: 'usb', 'nfc', 'ble', 'internal', 'hybrid' */
  transports?: string[];
}

// ============================================================================
// PRF Extension
// ============================================================================

/**
 * PRF (pseudo-random function) extension request for registration.
 *
 * Use `{ checkForSupport: true }` to query whether the authenticator supports PRF during registration.
 * Use `{ eval: { first, second? } }` to request PRF outputs at registration time.
 *
 * These correspond to `extensions.prf === true` and `extensions.prf.eval = { first, second? }` on the web side.
 *
 * @remarks Platform keys: macOS 15.0+ / iOS 18.0+. Security keys: macOS 26.4+ / iOS 26.4+
 */
export type PRFRegistrationRequest =
  | { checkForSupport: true }
  | { eval: { first: string; second?: string } };

/**
 * PRF extension request for assertion (get).
 *
 * Only `eval` is allowed because checking support is not available for assertions.
 * Corresponds to `extensions.prf.eval = { first, second? }` on the web side.
 *
 * @remarks Platform keys: macOS 15.0+ / iOS 18.0+. Security keys: macOS 26.4+ / iOS 26.4+
 */
export interface PRFAssertionRequest {
  eval: {
    /** Base64-encoded first salt input */
    first: string;
    /** Base64-encoded second salt input (optional) */
    second?: string;
  };
}

// ============================================================================
// LargeBlob Extension
// ============================================================================

/**
 * LargeBlob operation request for credential assertion
 * - `{ read: true }`: Read blob data from authenticator
 * - `{ write: string }`: Write Base64-encoded blob data to authenticator
 *
 * ⚠️ **Platform keys only** - not supported on security keys
 *
 * @remarks macOS 14.0+ / iOS 17.0+
 */
export type LargeBlobOperationRequest =
  | { read: true }
  | { write: string };

/**
 * LargeBlob operation result returned after assertion
 * - `{ type: 'read', data: string }`: Base64-encoded blob data successfully read
 * - `{ type: 'write', success: boolean }`: Write operation result
 *
 * ⚠️ **Platform keys only** - not supported on security keys
 *
 * @remarks macOS 14.0+ / iOS 17.0+
 */
export type LargeBlobOperationResult =
  | { type: 'read'; data: string }
  | { type: 'write'; success: boolean };

// ============================================================================
// Options
// ============================================================================

/**
 * Options for createCredential (WebAuthn PublicKeyCredentialCreationOptions)
 */
export interface CreateCredentialOptions {
  /** Relying party identifier (domain) */
  rpId: string;
  /** Stable user identifier (max 64 bytes recommended) */
  userId: string;
  /** User's name (used for both platform and security key authentication) */
  name: string;
  /** User's display name (used for security key only) */
  displayName: string;
  /** Which authenticator types to offer (default: both ['platform', 'securityKey']) */
  authenticators?: AuthenticatorType[];
  /**
   * Optional list of existing credentials to prevent re-registration.
   * On macOS 13.0 to 13.4 the system takes no such list for a platform key, and the list is left out.
   * @remarks Platform keys: macOS 13.5+
   */
  excludeCredentials?: CredentialDescriptor[];
  /** User verification requirement (default: 'preferred') */
  userVerification?: UserVerificationRequirement;
  /** Attestation preference (default: 'none') */
  attestation?: AttestationPreference;
  /**
   * If true, requires largeBlob support; if false, uses system default.
   * ⚠️ Platform keys only - not supported on security keys
   * @remarks macOS 14.0+
   */
  largeBlobRequired?: boolean;
  /**
   * PRF extension request. Use `{ checkForSupport: true }` to check for PRF availability,
   * or `{ eval: { first, second? } }` to compute PRF values.
   * @remarks Platform keys: macOS 15.0+. Security keys: macOS 26.4+
   */
  prf?: PRFRegistrationRequest;
  /**
   * Whether a security key should store the credential on itself (default: the system's choice).
   * ⚠️ Security keys only
   */
  residentKey?: ResidentKeyRequirement;
  /**
   * Whether the system shows its window only if this Mac is set up to make
   * one of the credentials asked for (default: true)
   */
  preferImmediatelyAvailableCredentials?: boolean;
}

/**
 * Options for getCredential (WebAuthn PublicKeyCredentialRequestOptions)
 */
export interface GetCredentialOptions {
  /** Relying party identifier (domain) */
  rpId: string;
  /** Which authenticator types to offer (default: both ['platform', 'securityKey']) */
  authenticators?: AuthenticatorType[];
  /** Optional list of credentials to allow (if not set, discovers available credentials) */
  allowCredentials?: CredentialDescriptor[];
  /** User verification requirement (default: 'preferred') */
  userVerification?: UserVerificationRequirement;
  /**
   * LargeBlob read/write operation.
   * ⚠️ Platform keys only - not supported on security keys
   * @remarks macOS 14.0+ / iOS 17.0+
   */
  largeBlobOperation?: LargeBlobOperationRequest;
  /**
   * PRF extension request. Use `{ eval: { first, second? } }` to compute PRF values.
   * @remarks Platform keys: macOS 15.0+ / iOS 18.0+. Security keys: macOS 26.4+ / iOS 26.4+
   */
  prf?: PRFAssertionRequest;
  /**
   * Whether the window for a platform passkey is shown only when this Mac has one for `rpId`
   * (default: true). With none, no window is shown and the request rejects at once with the
   * code 'canceled'. Pass false to show the window then too: it offers a passkey on another
   * device, such as a phone. A request for a security key shows its window with either value.
   */
  preferImmediatelyAvailableCredentials?: boolean;
}

/**
 * Options for signalUnknownCredential
 */
export interface SignalUnknownCredentialOptions {
  /** Relying party identifier (domain) */
  rpId: string;
  /** Base64-encoded ID of the credential the relying party no longer knows */
  credentialId: string;
}

// ============================================================================
// Credentials (Response Types)
// ============================================================================

/**
 * Platform registration credential (Touch ID / iCloud Keychain)
 */
export interface PlatformRegistrationCredential {
  type: 'platform';
  /** Base64-encoded credential ID - unique identifier for this credential */
  credentialID: string;
  /**
   * Base64-encoded CBOR (Concise Binary Object Representation) with:
   * - authData: rpIdHash(32), flags(1), signCount(4), attestedCredentialData
   *   - attestedCredentialData: AAGUID(16), credIdLength(2), credId, publicKey(COSE)
   * - fmt: attestation format (e.g., "none", "packed", "fido-u2f")
   * - attStmt: attestation statement (signature, certificates)
   */
  attestationObject: string;
  /** Base64-encoded JSON with challenge, origin, and type (webauthn.create) */
  clientDataJSON: string;
  /**
   * Authenticator attachment type: 'platform' or 'crossPlatform'
   * @remarks macOS 13.5+
   */
  attachment?: string;
  /**
   * Whether authenticator supports largeBlob extension (platform keys only)
   * @remarks macOS 14.0+
   */
  largeBlobSupported?: boolean;
  /**
   * Whether pseudo-random function extension is supported
   * @remarks macOS 15.0+ / iOS 18.0+
   */
  prfEnabled?: boolean;
  /** First PRF output, 32 bytes (if available). A secret: overwrite it once it is used. */
  prfFirst?: Uint8Array<ArrayBuffer>;
  /** Second PRF output, 32 bytes (if available). A secret: overwrite it once it is used. */
  prfSecond?: Uint8Array<ArrayBuffer>;
}

/**
 * Security key registration credential (external FIDO2 key)
 */
export interface SecurityKeyRegistrationCredential {
  type: 'securityKey';
  /** Base64-encoded credential ID - unique identifier for this credential */
  credentialID: string;
  /**
   * Base64-encoded CBOR (Concise Binary Object Representation) with:
   * - authData: rpIdHash(32), flags(1), signCount(4), attestedCredentialData
   *   - attestedCredentialData: AAGUID(16), credIdLength(2), credId, publicKey(COSE)
   * - fmt: attestation format (e.g., "none", "packed", "fido-u2f")
   * - attStmt: attestation statement (signature, certificates)
   */
  attestationObject: string;
  /** Base64-encoded JSON with challenge, origin, and type (webauthn.create) */
  clientDataJSON: string;
  /**
   * Supported transports: 'usb', 'nfc', 'ble', 'internal', 'hybrid'
   * @remarks macOS 14.5+
   */
  transports?: string[];
  /**
   * Whether the security key supports the pseudo-random function extension
   * @remarks macOS 26.4+ / iOS 26.4+
   */
  prfEnabled?: boolean;
  /** First PRF output, 32 bytes (if available). A secret: overwrite it once it is used. */
  prfFirst?: Uint8Array<ArrayBuffer>;
  /** Second PRF output, 32 bytes (if available). A secret: overwrite it once it is used. */
  prfSecond?: Uint8Array<ArrayBuffer>;
}

/** Registration credential (union type) */
export type RegistrationCredential =
  | PlatformRegistrationCredential
  | SecurityKeyRegistrationCredential;

/**
 * Platform assertion credential (Touch ID / iCloud Keychain)
 */
export interface PlatformAssertionCredential {
  type: 'platform';
  /**
   * Base64-encoded user handle (user identifier from registration).
   * Absent when the authenticator returned none: a security key returns none
   * for a credential it does not store on itself.
   */
  userID?: string;
  /** Base64-encoded credential ID that was used for authentication */
  credentialID: string;
  /** Base64-encoded authenticator data (rpIdHash, flags, signCount, extensions) */
  authenticatorData: string;
  /** Base64-encoded JSON with challenge, origin, and type (webauthn.get) */
  clientDataJSON: string;
  /** Base64-encoded signature over authenticatorData and clientDataJSON hash */
  signature: string;
  /**
   * Authenticator attachment type: 'platform' or 'crossPlatform'
   * @remarks macOS 13.5+
   */
  attachment?: string;
  /**
   * LargeBlob operation result (read data or write status).
   * Only available for platform authenticators.
   * @remarks macOS 14.0+
   */
  largeBlobResult?: LargeBlobOperationResult;
  /**
   * Whether pseudo-random function extension was used.
   * @remarks macOS 15.0+ / iOS 18.0+
   */
  prfEnabled?: boolean;
  /** First PRF output, 32 bytes (if available). A secret: overwrite it once it is used. */
  prfFirst?: Uint8Array<ArrayBuffer>;
  /** Second PRF output, 32 bytes (if available). A secret: overwrite it once it is used. */
  prfSecond?: Uint8Array<ArrayBuffer>;
}

/**
 * Security key assertion credential (external FIDO2 key)
 */
export interface SecurityKeyAssertionCredential {
  type: 'securityKey';
  /**
   * Base64-encoded user handle (user identifier from registration).
   * Absent when the authenticator returned none: a security key returns none
   * for a credential it does not store on itself.
   */
  userID?: string;
  /** Base64-encoded credential ID that was used for authentication */
  credentialID: string;
  /** Base64-encoded authenticator data (rpIdHash, flags, signCount, extensions) */
  authenticatorData: string;
  /** Base64-encoded JSON with challenge, origin, and type (webauthn.get) */
  clientDataJSON: string;
  /** Base64-encoded signature over authenticatorData and clientDataJSON hash */
  signature: string;
  /**
   * Whether legacy FIDO U2F appID extension was used
   * @remarks macOS 14.5+
   */
  appID?: boolean;
  /**
   * Whether pseudo-random function extension was used
   * @remarks macOS 26.4+ / iOS 26.4+
   */
  prfEnabled?: boolean;
  /** First PRF output, 32 bytes (if available). A secret: overwrite it once it is used. */
  prfFirst?: Uint8Array<ArrayBuffer>;
  /** Second PRF output, 32 bytes (if available). A secret: overwrite it once it is used. */
  prfSecond?: Uint8Array<ArrayBuffer>;
}

/** Assertion credential (union type) */
export type AssertionCredential =
  | PlatformAssertionCredential
  | SecurityKeyAssertionCredential;

// ============================================================================
// Errors
// ============================================================================

/**
 * What a failed request is told by (`error.code`)
 * - 'canceled': the user closed the system's window, or `cancel()` was called, or no passkey was
 *   on this Mac for a request with `preferImmediatelyAvailableCredentials: true`
 * - 'matchedExcludedCredential': the authenticator holds one of `excludeCredentials` (macOS 15.0+)
 * - 'notInteractive': the request needed a window and could show none
 * - 'failed', 'invalidResponse', 'notHandled': the system's other failures
 * - 'deviceNotConfiguredForPasskeyCreation': the Mac cannot make a passkey as it is set up (macOS 26.0+)
 * - 'invalidOptions': a required option is missing, or an option cannot be read (bad Base64,
 *   an unknown value for `userVerification`, `attestation` or `residentKey`, or a malformed
 *   list, `prf` or `largeBlobOperation`)
 * - 'notSupported': the system is too old for the call
 * - 'unknown': anything else; see `domain` and `nativeCode`
 */
export type WebAuthnMacErrorCode =
  | 'canceled'
  | 'matchedExcludedCredential'
  | 'notInteractive'
  | 'failed'
  | 'invalidResponse'
  | 'notHandled'
  | 'deviceNotConfiguredForPasskeyCreation'
  | 'invalidOptions'
  | 'notSupported'
  | 'unknown';

/**
 * The error that `createCredential`, `getCredential` and `signalUnknownCredential` reject with
 */
export interface WebAuthnMacError extends Error {
  code: WebAuthnMacErrorCode;
  /** The system's error domain, e.g. 'com.apple.AuthenticationServices.AuthorizationError' */
  domain: string;
  /** The system's error code in that domain, e.g. 1001 */
  nativeCode: number;
}

// ============================================================================
// Main Export
// ============================================================================

export interface WebAuthnMacAddon {
  /**
   * Creates a new passkey credential (platform or security key).
   *
   * Note: The pubKeyCredParams (credential algorithm) is hardcoded to ES256 (ECDSA P-256 with SHA-256)
   * as it's the only algorithm supported by Apple's AuthenticationServices SDK for security keys.
   * This corresponds to algorithm -7 (COSE_ALGORITHM_ES256) in the WebAuthn specification.
   *
   * @param options - Registration options
   * @returns Registration credential data
   */
  createCredential(options: CreateCredentialOptions): Promise<RegistrationCredential>;

  /**
   * Authenticates using an existing passkey (platform or security key).
   * @param options - Assertion options
   * @returns Assertion credential data
   */
  getCredential(options: GetCredentialOptions): Promise<AssertionCredential>;

  /**
   * Tells the system's passkey providers that the relying party no longer knows a credential,
   * so that the provider that keeps it may hide or remove it. Nothing is shown to the user.
   * Like `PublicKeyCredential.signalUnknownCredential()` on the web.
   * Rejects with the code 'notSupported' before macOS 26.0.
   * @remarks macOS 26.0+ / iOS 26.0+
   */
  signalUnknownCredential(options: SignalUnknownCredentialOptions): Promise<void>;

  /**
   * Cancels every request in flight: the system's window closes,
   * and the promise of each request rejects with the code 'canceled'.
   */
  cancel(): void;

  /**
   * Opens the Passwords app or System Settings → Passwords so the user can manage passkeys.
   */
  managePasswords(): void;
}

declare const addon: WebAuthnMacAddon;
export default addon;
