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
    if (!options?.rpId) throw new Error('[electron-webauthn-mac] createCredential(): rpId is required')
    if (!options?.userId) throw new Error('[electron-webauthn-mac] createCredential(): userId is required')
    if (!options?.name) throw new Error('[electron-webauthn-mac] createCredential(): name is required')
    if (!options?.displayName) throw new Error('[electron-webauthn-mac] createCredential(): displayName is required')

    return this.addon.createCredential(options)
  }

  /**
   * Authenticates using an existing passkey (platform or security key)
   * @param {GetCredentialOptions} options - Assertion options
   * @returns {Promise<AssertionCredential>}
   */
  async getCredential(options) {
    if (!options?.rpId) throw new Error('[electron-webauthn-mac] getCredential(): rpId is required')

    return this.addon.getCredential(options)
  }

  /**
   * Tells the system's passkey providers that the relying party no longer knows a credential
   * @param {SignalUnknownCredentialOptions} options - The relying party and the credential
   * @returns {Promise<void>}
   */
  async signalUnknownCredential(options) {
    if (!options?.rpId) throw new Error('[electron-webauthn-mac] signalUnknownCredential(): rpId is required')
    if (!options?.credentialId) throw new Error('[electron-webauthn-mac] signalUnknownCredential(): credentialId is required')

    await this.addon.signalUnknownCredential(options)
  }

  /**
   * Cancels the request in flight, if there is one. Its promise rejects with the code 'canceled'.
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
