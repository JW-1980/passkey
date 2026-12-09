import { PasskeyError } from './errors.js';
import type { Authenticator } from './types.js';
/**
 * A native passkey API reached through a bridge: React Native, or a webview that calls into
 * Kotlin or Swift. `create` and `get` receive the WebAuthn options as an object and may answer
 * with an object or with its JSON text (what Android's Credential Manager returns).
 */
export interface NativePasskeyBridge {
    isSupported(): boolean | Promise<boolean>;
    create(options: object): Promise<unknown>;
    get(options: object): Promise<unknown>;
}
/**
 * Translates what a bridge threw. Understood shapes: `{ code }` holding one of this library's own
 * codes (what the Android helper and the Tauri plugin of this repository report; the plugin adds
 * `status`, `serverCode`, `credentialId` and `unknownCredential`, which are kept), and `{ error }` holding an error name of
 * `react-native-passkey`.
 */
export declare function fromBridgeError(error: unknown): PasskeyError;
export declare function bridgeAuthenticator(bridge: NativePasskeyBridge): Authenticator;
