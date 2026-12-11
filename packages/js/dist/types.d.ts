/**
 * The JSON forms of WebAuthn options and responses (W3C WebAuthn Level 3, §5.1.9–§5.1.10): binary
 * fields are base64url strings. Only the fields this library reads are spelled out; everything
 * else passes through untouched.
 */
export interface CredentialDescriptorJSON {
    type: 'public-key';
    id: string;
    transports?: string[];
}
export interface CreationOptionsJSON {
    rp: {
        id?: string;
        name: string;
    };
    user: {
        id: string;
        name: string;
        displayName: string;
    };
    challenge: string;
    pubKeyCredParams: {
        type: 'public-key';
        alg: number;
    }[];
    timeout?: number;
    excludeCredentials?: CredentialDescriptorJSON[];
    authenticatorSelection?: Record<string, unknown>;
    attestation?: string;
    extensions?: Record<string, unknown>;
    [key: string]: unknown;
}
export interface RequestOptionsJSON {
    challenge: string;
    rpId?: string;
    timeout?: number;
    allowCredentials?: CredentialDescriptorJSON[];
    userVerification?: string;
    extensions?: Record<string, unknown>;
    [key: string]: unknown;
}
export interface RegistrationResponseJSON {
    id: string;
    rawId: string;
    type: 'public-key';
    response: {
        clientDataJSON: string;
        attestationObject: string;
        transports?: string[];
        [key: string]: unknown;
    };
    [key: string]: unknown;
}
export interface AuthenticationResponseJSON {
    id: string;
    rawId: string;
    type: 'public-key';
    response: {
        clientDataJSON: string;
        authenticatorData: string;
        signature: string;
        userHandle?: string | null;
        [key: string]: unknown;
    };
    [key: string]: unknown;
}
export interface GetOptions {
    /**
     * Offer passkeys in the autofill of an input with `autocomplete="username webauthn"` instead of
     * a modal prompt (conditional mediation). Browser only.
     */
    autofill?: boolean;
    /**
     * Ends the prompt: a conditional (autofill) request stays open until the page is done with it,
     * so the page needs a way to close it. Browser only; a native sheet ignores it.
     */
    signal?: AbortSignal;
}
/**
 * The part that talks to the platform's passkey API. One implementation per platform:
 * `browserAuthenticator()` for the web, `bridgeAuthenticator()` for React Native and for webviews
 * that reach a native credential API through a bridge.
 */
export interface Authenticator {
    isSupported(): Promise<boolean>;
    /** Whether `get` with `autofill: true` can work here. */
    supportsAutofill(): Promise<boolean>;
    /**
     * Creates a passkey. With `automatic: true` the platform may create it without a prompt (WebAuthn
     * conditional create, `mediation: "conditional"`), only right after the person signed in with a
     * password the password manager saved.
     */
    create(options: CreationOptionsJSON, createOptions?: {
        automatic?: boolean;
    }): Promise<RegistrationResponseJSON>;
    /** Whether `create` with `automatic: true` can work here (`getClientCapabilities().conditionalCreate`). Optional. */
    supportsAutomatic?(): Promise<boolean>;
    get(options: RequestOptionsJSON, getOptions?: GetOptions): Promise<AuthenticationResponseJSON>;
    /**
     * WebAuthn's Signal API (Level 3 §5.1.10), optional. Each resolves with whether the platform took
     * the signal; it never rejects, so a ceremony never fails because a signal is unsupported.
     */
    signalUnknownCredential?(signal: UnknownCredentialSignal): Promise<boolean>;
    signalAllAcceptedCredentials?(signal: AllAcceptedCredentialsSignal): Promise<boolean>;
    signalCurrentUserDetails?(signal: CurrentUserDetailsSignal): Promise<boolean>;
}
/** The credential the client sent is not stored at the server (deleted or never registered). */
export interface UnknownCredentialSignal {
    rpId: string;
    credentialId: string;
}
/** Every passkey the server still accepts for the account; the provider may hide the others. */
export interface AllAcceptedCredentialsSignal {
    rpId: string;
    /** The account's user handle (base64url). */
    userId: string;
    allAcceptedCredentialIds: string[];
}
/** The account's current name, so the provider can update what it shows. */
export interface CurrentUserDetailsSignal {
    rpId: string;
    userId: string;
    name: string;
    displayName: string;
}
/**
 * What the server sends along for the Signal API (added in 0.2.0): after a sign-in (without
 * `name`) and with the passkey list (with `name` and `displayName`).
 */
export interface ServerSignal extends AllAcceptedCredentialsSignal {
    name?: string;
    displayName?: string;
}
/** A stored passkey as the server describes it. Never contains key material. */
export interface PasskeySummary {
    /** The credential ID (base64url). */
    id: string;
    name: string;
    createdAt: string;
    lastUsedAt: string | null;
    /** Whether the passkey can be synced to other devices (backup eligible). */
    synced: boolean;
    transports: string[];
    /**
     * The AAGUID of the authenticator model or passkey provider (lower-case UUID), for showing a
     * provider name and icon; null when the authenticator sent the all-zero AAGUID. Absent from
     * servers older than 0.2.0.
     */
    aaguid?: string | null;
}
