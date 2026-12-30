
const CRYPTO_BRIDGE_URL = "http://127.0.0.1:8765";

async function callCryptoBridge(endpoint, payload = null) {
    const options = {
        method: payload === null ? "GET" : "POST",
        headers: {}
    };

    if (payload !== null) {
        options.headers["Content-Type"] = "application/json";
        options.body = JSON.stringify(payload);
    }

    let response;

    try {
        response = await fetch(
            `${CRYPTO_BRIDGE_URL}${endpoint}`,
            options
        );
    } catch (error) {
        throw new Error(
            "Cannot connect to SecureNote Crypto Bridge. " +
            "Please start SecureNoteCryptoBridge first."
        );
    }

    let result;

    try {
        result = await response.json();
    } catch {
        throw new Error("Crypto Bridge returned an invalid response.");
    }

    if (!response.ok || result.success === false) {
        throw new Error(
            result.error || `Crypto Bridge error: HTTP ${response.status}`
        );
    }

    return result;
}

async function checkCryptoBridge() {
    return callCryptoBridge("/health");
}

async function wrapNoteKeyForRecipient(
    recipientPublicKeyBase64,
    noteKeyBase64
) {
    if (!recipientPublicKeyBase64 || !noteKeyBase64) {
        throw new Error("Missing recipient public key or note key.");
    }

    const result = await callCryptoBridge("/dh/wrap", {
        recipient_public_key: recipientPublicKeyBase64,
        note_key: noteKeyBase64
    });

    if (!result.key_envelope) {
        throw new Error("Crypto Bridge did not return a key envelope.");
    }

    return result.key_envelope;
}

async function unwrapNoteKeyForRecipient(
    accountId,
    passphrase,
    keyEnvelope
) {
    if (!accountId || !passphrase || !keyEnvelope) {
        throw new Error(
            "Missing account ID, identity passphrase, or key envelope."
        );
    }

    const result = await callCryptoBridge("/dh/unwrap", {
        account_id: accountId,
        passphrase: passphrase,
        key_envelope: keyEnvelope
    });

    if (!result.note_key) {
        throw new Error(
            "Crypto Bridge did not return the decrypted note key."
        );
    }

    return result.note_key;
}

// Initialize or load the local Diffie-Hellman identity.
async function initializeDhIdentity(accountId, passphrase) {
    if (!accountId || !passphrase) {
        throw new Error("Missing account ID or DH identity passphrase.");
    }

    const result = await callCryptoBridge("/identity/initialize", {
        account_id: accountId,
        passphrase: passphrase
    });

    if (!result.public_key) {
        throw new Error("Crypto Bridge did not return a DH public key.");
    }

    return result;
}