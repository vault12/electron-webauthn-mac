// The error of an option that is missing, in the shape of the addon's other errors
const invalidOptions = (method, message) =>
  Object.assign(new Error(`[electron-webauthn-mac] ${method}(): ${message}`), {
    code: 'invalidOptions',
    domain: 'WebAuthnMac',
    nativeCode: 1
  })

class WebAuthnMacAddon {
  constructor() {
    if (process.platform !== 'darwin') {
      throw new Error('[electron-webauthn-mac] This module is only available on macOS')
    }
    this.addon = require('../native/webauthn_mac_addon.node')
  }

  /**
   * Creates a new passkey credential (platform or security key)
   * @param {CreateCredentialOptions} options - Registration options
   * @returns {Promise<RegistrationCredential>}
   */
  async createCredential(options) {
    if (!options?.rpId) throw invalidOptions('createCredential', 'rpId is required')
    if (!options?.userId) throw invalidOptions('createCredential', 'userId is required')
    if (!options?.name) throw invalidOptions('createCredential', 'name is required')
    if (!options?.displayName) throw invalidOptions('createCredential', 'displayName is required')

    return this.addon.createCredential(options)
  }

  /**
   * Authenticates using an existing passkey (platform or security key)
   * @param {GetCredentialOptions} options - Assertion options
   * @returns {Promise<AssertionCredential>}
   */
  async getCredential(options) {
    if (!options?.rpId) throw invalidOptions('getCredential', 'rpId is required')

    return this.addon.getCredential(options)
  }

  /**
   * Tells the system's passkey providers that the relying party no longer knows a credential
   * @param {SignalUnknownCredentialOptions} options - The relying party and the credential
   * @returns {Promise<void>}
   */
  async signalUnknownCredential(options) {
    if (!options?.rpId) throw invalidOptions('signalUnknownCredential', 'rpId is required')
    if (!options?.credentialId) throw invalidOptions('signalUnknownCredential', 'credentialId is required')

    await this.addon.signalUnknownCredential(options)
  }

  /**
   * Cancels every request in flight. The promise of each rejects with the code 'canceled'.
   */
  cancel() {
    return this.addon.cancel()
  }

  /**
   * Opens the macOS system password manager (Settings > Passwords)
   */
  managePasswords() {
    return this.addon.managePasswords()
  }
}

if (process.platform === 'darwin') {
  module.exports = new WebAuthnMacAddon()
} else {
  module.exports = {}
}
