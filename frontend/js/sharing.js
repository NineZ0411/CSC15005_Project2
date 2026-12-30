
// ==============================
// CLIENT CRYPTO & SHARING HELPERS
// ==============================

function bytesToBase64(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let binary = "";
    const chunkSize = 0x8000;

    for (let i = 0; i < arr.length; i += chunkSize) {
        const slice = arr.subarray(i, i + chunkSize);
        binary += String.fromCharCode.apply(null, slice);
    }

    return btoa(binary);
}

function base64ToBytes(base64) {
    const binary = atob(base64);
    const out = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
        out[i] = binary.charCodeAt(i);
    }

    return out;
}

function cacheNoteKey(noteId, keyBase64) {
    if (!noteId || !keyBase64) return;
    localStorage.setItem(`note_key_${noteId}`, keyBase64);
}

function getCachedNoteKey(noteId) {
    if (!noteId) return "";
    return localStorage.getItem(`note_key_${noteId}`) || "";
}

// ==============================
// NOTE ENCRYPTION / DECRYPTION
// ==============================

async function encryptNoteForUpload(plainBytes) {
    const key = await crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
    );

    const nonce = crypto.getRandomValues(new Uint8Array(12));

    const cipherBuffer = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, tagLength: 128 },
        key,
        plainBytes
    );

    const rawKey = new Uint8Array(
        await crypto.subtle.exportKey("raw", key)
    );

    // Web Crypto trả về ciphertext || tag.
    const cipherAndTag = new Uint8Array(cipherBuffer);

    if (cipherAndTag.length < 16) {
        throw new Error("Invalid AES-GCM ciphertext.");
    }

    const ciphertext = cipherAndTag.slice(0, -16);
    const tag = cipherAndTag.slice(-16);

    // Định dạng C++: nonce || tag || ciphertext.
    const combined = new Uint8Array(
        nonce.length + tag.length + ciphertext.length
    );

    combined.set(nonce, 0);
    combined.set(tag, nonce.length);
    combined.set(ciphertext, nonce.length + tag.length);

    return {
        encryptedBase64: bytesToBase64(combined),
        keyBase64: bytesToBase64(rawKey)
    };
}

async function decryptNoteFromCombinedBase64(encryptedBase64, keyBase64) {
    const combined = base64ToBytes(encryptedBase64);

    if (combined.length < 28) {
        throw new Error("Invalid encrypted note payload.");
    }

    const nonce = combined.slice(0, 12);
    const tag = combined.slice(12, 28);
    const ciphertext = combined.slice(28);
    const rawKey = base64ToBytes(keyBase64);

    if (rawKey.length !== 32) {
        throw new Error("AES-256 key must be 32 bytes.");
    }

    const key = await crypto.subtle.importKey(
        "raw",
        rawKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"]
    );

    // Web Crypto yêu cầu ciphertext || tag.
    const cipherAndTag = new Uint8Array(
        ciphertext.length + tag.length
    );

    cipherAndTag.set(ciphertext, 0);
    cipherAndTag.set(tag, ciphertext.length);

    const plainBuffer = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, tagLength: 128 },
        key,
        cipherAndTag
    );

    return new Uint8Array(plainBuffer);
}

// ==============================
// LINK SECRET - C++ COMPATIBLE
// ==============================

const LINK_SECRET_INFO =
    new TextEncoder().encode(
        "Project02 LinkSecret note-key wrapping v1"
    );

// Sinh fragment theo định dạng:
// #v1.<secret>.<salt>.<wrapped_key>.<nonce>.<tag>
async function createLinkSecretFragment(noteKeyBase64) {
    if (!noteKeyBase64) {
        throw new Error("Missing note encryption key.");
    }

    const noteKey = base64ToBytes(noteKeyBase64);

    if (noteKey.length !== 32) {
        throw new Error("Note key must be 32 bytes.");
    }

    const linkSecret = crypto.getRandomValues(new Uint8Array(32));
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const nonce = crypto.getRandomValues(new Uint8Array(12));

    const secretKey = await crypto.subtle.importKey(
        "raw",
        linkSecret,
        "HKDF",
        false,
        ["deriveKey"]
    );

    // Tương đương OpenSSL HKDF-SHA256:
    // mode = EXTRACT_AND_EXPAND, salt và info như C++.
    const wrappingKey = await crypto.subtle.deriveKey(
        {
            name: "HKDF",
            hash: "SHA-256",
            salt,
            info: LINK_SECRET_INFO
        },
        secretKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt"]
    );

    const encryptedBuffer = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, tagLength: 128 },
        wrappingKey,
        noteKey
    );

    // Web Crypto trả về wrapped_key || tag.
    const encrypted = new Uint8Array(encryptedBuffer);
    const wrappedKey = encrypted.slice(0, -16);
    const tag = encrypted.slice(-16);

    const fields = [
        "v1",
        bytesToBase64(linkSecret),
        bytesToBase64(salt),
        bytesToBase64(wrappedKey),
        bytesToBase64(nonce),
        bytesToBase64(tag)
    ];

    // Encode từng trường để tránh ký tự đặc biệt trong Base64.
    return fields.join(".");
}

// Đọc và kiểm tra fragment #v1...
function extractLinkSecretEnvelope(hash = window.location.hash) {
    if (!hash || hash.length <= 1) {
        throw new Error("Sharing link is missing its Link Secret fragment.");
    }

    const fields = hash.slice(1).split(".");

    if (fields.length !== 6 || fields[0] !== "v1") {
        throw new Error("Invalid or unsupported Link Secret format.");
    }

    let decoded;

    try {
        decoded = fields.slice(1).map(value => decodeURIComponent(value));
    } catch {
        throw new Error("Invalid URL encoding in Link Secret.");
    }

    const [secret, salt, wrappedKey, nonce, tag] =
        decoded.map(base64ToBytes);

    if (
        secret.length !== 32 ||
        salt.length !== 32 ||
        wrappedKey.length !== 32 ||
        nonce.length !== 12 ||
        tag.length !== 16
    ) {
        throw new Error("Invalid Link Secret envelope.");
    }

    return { secret, salt, wrappedKey, nonce, tag };
}

// Mở khóa note key bằng HKDF-SHA256 + AES-256-GCM.
async function unwrapLinkSecretNoteKey(hash = window.location.hash) {
    const envelope = extractLinkSecretEnvelope(hash);

    const secretKey = await crypto.subtle.importKey(
        "raw",
        envelope.secret,
        "HKDF",
        false,
        ["deriveKey"]
    );

    const wrappingKey = await crypto.subtle.deriveKey(
        {
            name: "HKDF",
            hash: "SHA-256",
            salt: envelope.salt,
            info: LINK_SECRET_INFO
        },
        secretKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"]
    );

    // Web Crypto cần wrapped_key || tag.
    const wrappedAndTag = new Uint8Array(
        envelope.wrappedKey.length + envelope.tag.length
    );

    wrappedAndTag.set(envelope.wrappedKey, 0);
    wrappedAndTag.set(envelope.tag, envelope.wrappedKey.length);

    const rawNoteKey = await crypto.subtle.decrypt(
        {
            name: "AES-GCM",
            iv: envelope.nonce,
            tagLength: 128
        },
        wrappingKey,
        wrappedAndTag
    );

    const noteKey = new Uint8Array(rawNoteKey);

    if (noteKey.length !== 32) {
        throw new Error("Recovered note key has an invalid length.");
    }

    return bytesToBase64(noteKey);
}

// Giữ hàm cũ để không làm hỏng những đoạn code khác đang tham chiếu.
function extractKeyFromUrlHash(hash = window.location.hash) {
    if (!hash || hash.length <= 1) return "";

    const raw = hash.slice(1);

    if (raw.startsWith("key=")) {
        return new URLSearchParams(raw).get("key") || "";
    }

    return "";
}

// ==============================
// DIFFIE-HELLMAN VALIDATION
// ==============================

function validateKeyEnvelope(envelope) {
    if (!envelope || typeof envelope !== "object") return false;

    const required = [
        "ephemeral_public_key",
        "salt",
        "wrapped_note_key",
        "nonce",
        "tag"
    ];

    try {
        for (const field of required) {
            if (
                typeof envelope[field] !== "string" ||
                !envelope[field].trim()
            ) {
                return false;
            }
        }

        const nonce = base64ToBytes(envelope.nonce);
        const tag = base64ToBytes(envelope.tag);

        return nonce.length === 12 && tag.length === 16;
    } catch {
        return false;
    }
}

// ==============================
// CREATE / REVOKE SHARE
// ==============================

async function createNoteShare({
    noteId,
    keyMode = "link_secret",
    expiresAtUnix,
    maxAccessCount = 0,
    requiresAuthentication = false,
    recipientId = "",
    recipientPublicKeyBase64 = "",
    keyEnvelope = null,
    noteKeyBase64 = ""
}) {
    const nowUnix = Math.floor(Date.now() / 1000);
    const maxExpiryUnix = nowUnix + 30 * 24 * 3600;
    const exp = Number(expiresAtUnix);

    if (!noteId) {
        throw new Error("Missing note ID.");
    }

    if (!Number.isFinite(exp) ||
        exp - nowUnix < 60 ||
        exp > maxExpiryUnix) {
        throw new Error(
            "Expiration must be at least 1 minute and within 30 days."
        );
    }

    const payload = {
        expires_at: Math.floor(exp),
        max_access_count: Math.max(0, Number(maxAccessCount || 0)),
        requires_authentication: Boolean(requiresAuthentication),
        key_mode: keyMode
    };

    if (keyMode === "diffie_hellman") {
        if (!recipientId || !recipientPublicKeyBase64) {
            throw new Error(
                "Diffie-Hellman requires recipient_id and recipient_public_key."
            );
        }

        if (!validateKeyEnvelope(keyEnvelope)) {
            throw new Error(
                "Invalid key_envelope (nonce must be 12 bytes, tag 16 bytes)."
            );
        }

        payload.recipient_id = recipientId;
        payload.recipient_public_key = recipientPublicKeyBase64;
        payload.key_envelope = keyEnvelope;
        payload.requires_authentication = true;
    } else if (keyMode !== "link_secret") {
        throw new Error("Unsupported sharing key mode.");
    }

    // Tạo fragment trước khi gọi API để tránh tạo share không có secret.
    let linkSecretFragment = "";

    if (keyMode === "link_secret") {
        linkSecretFragment =
            await createLinkSecretFragment(noteKeyBase64);
    }

    const share = await SecureNoteAPI.createShare(noteId, payload);

    if (!share || !share.id) {
        throw new Error("Server did not return a valid share ID.");
    }

    const receiveUrl = new URL("receive.html", window.location.href);
    receiveUrl.searchParams.set("id", share.id);

    let shareUrl = receiveUrl.toString();

    if (keyMode === "link_secret") {
        shareUrl += `#${linkSecretFragment}`;
    }

    return { share, shareUrl };
}

// Thu hồi link chia sẻ.
async function revokeNoteShare(shareId) {
    if (!shareId) {
        throw new Error("Missing share ID.");
    }

    await SecureNoteAPI.revokeShare(shareId);
}
