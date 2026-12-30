// ==============================
// DASHBOARD INTERACTIONS
// ==============================

let selectedShareNoteId = null;
let cachedShares = [];
let activeShareNoteIds = new Set();
let currentNotesFilter = "all";
let currentNotesKeyword = "";

document.addEventListener("DOMContentLoaded", function () {
    updateCurrentDate();
    updateNoteCount();
    setupSharingMethods();
    updateAccountDisplay();

    // Theo dõi khi danh sách ghi chú được tải hoặc thay đổi.
    const notesList = document.getElementById("notesList");

    if (notesList) {
        const observer = new MutationObserver(() => {
            applyShareStateToNotes();
        });

        observer.observe(notesList, {
            childList: true,
            subtree: true
        });
    }

    loadSharedLinks();
    loadReceivedNotesCount();
    loadReceivedNotes();
});

// Hiển thị thông tin tài khoản đang đăng nhập
function updateAccountDisplay() {
    const userId = sessionStorage.getItem("securenote_user_id");

    if (!userId) {
        window.location.replace("login.html");
        return;
    }

    const displayName =
    sessionStorage.getItem("securenote_display_name") || userId;
    const initials = displayName
        .split(/[._@-]/)
        .filter(Boolean)
        .slice(0, 2)
        .map(part => part.charAt(0).toUpperCase())
        .join("") || "SN";

    const accountName = document.getElementById("accountName");
    const welcomeName = document.getElementById("welcomeName");
    const accountAvatar = document.getElementById("accountAvatar");
    const headerAvatar = document.getElementById("headerAvatar");

    if (accountName) accountName.textContent = displayName;
    if (welcomeName) welcomeName.textContent = displayName;
    if (accountAvatar) accountAvatar.textContent = initials;
    if (headerAvatar) headerAvatar.textContent = initials;
}

// Display current date
function updateCurrentDate() {
    const dateElement = document.getElementById("currentDate");

    if (!dateElement) return;

    const today = new Date();

    dateElement.textContent = today.toLocaleDateString("en-US", {
        weekday: "long",
        year: "numeric",
        month: "long",
        day: "numeric"
    }).toUpperCase();
}

// Update visible note count

// Update visible note count
function updateNoteCount() {
    const rows = document.querySelectorAll("#notesList .note-row");
    const visibleRows = [...rows].filter(
        row => !row.classList.contains("d-none")
    );

    const countElement = document.getElementById("visibleCount");

    if (countElement) {
        countElement.textContent = visibleRows.length;
    }

    const emptyElement = document.getElementById("emptyNotes");

    if (emptyElement) {
        emptyElement.classList.toggle("d-none", visibleRows.length !== 0);
    }
}

// Áp dụng đồng thời bộ lọc và từ khóa tìm kiếm.
function applyNoteFilters() {
    document.querySelectorAll("#notesList .note-row").forEach(row => {
        const matchesType =
            currentNotesFilter === "all" ||
            row.dataset.type === currentNotesFilter;

        const matchesKeyword = row.textContent
            .toLowerCase()
            .includes(currentNotesKeyword);

        row.classList.toggle(
            "d-none",
            !matchesType || !matchesKeyword
        );
    });

    updateNoteCount();
}

// Search notes
function searchNotes() {
    currentNotesKeyword = document.getElementById("searchInput")
        .value.toLowerCase().trim();

    applyNoteFilters();
}

// Filter notes
function filterNotes(type, clickedButton) {
    currentNotesFilter = type;
    applyNoteFilters();

    document.querySelectorAll(".filter-button").forEach(button => {
        button.classList.remove("active");
    });

    document.querySelectorAll(".sidebar .sidebar-link").forEach(link => {
        link.classList.remove("active");
    });

    if (clickedButton) {
        clickedButton.classList.add("active");
    }

    const filterButtons = document.querySelectorAll(".filter-button");

    if (type === "all") {
        filterButtons[0]?.classList.add("active");
    } else if (type === "shared") {
        filterButtons[1]?.classList.add("active");
    } else if (type === "private") {
        filterButtons[2]?.classList.add("active");
    }
}


// Kiểm tra một share có còn hiệu lực hay không.
function isShareActive(share, nowUnix = Math.floor(Date.now() / 1000)) {
    if (!share || share.revoked === true) {
        return false;
    }

    const expiresAt = Number(share.expires_at);
    const maxAccess = Number(share.max_access_count || 0);
    const accessCount = Number(share.access_count || 0);

    if (!Number.isFinite(expiresAt) || expiresAt <= nowUnix) {
        return false;
    }

    if (
        maxAccess > 0 &&
        accessCount >= maxAccess
    ) {
        return false;
    }

    return true;
}

// Xác định trạng thái để hiển thị cho từng link.
function getShareStatus(share, nowUnix = Math.floor(Date.now() / 1000)) {
    if (share.revoked === true) {
        return "Revoked";
    }

    if (Number(share.expires_at) <= nowUnix) {
        return "Expired";
    }

    const maxAccess = Number(share.max_access_count || 0);
    const accessCount = Number(share.access_count || 0);

    if (maxAccess > 0 && accessCount >= maxAccess) {
        return "Limit reached";
    }

    return "Active";
}

// Đồng bộ trạng thái chia sẻ lên danh sách ghi chú cá nhân.
function applyShareStateToNotes() {
    document.querySelectorAll("#notesList .note-row").forEach(row => {
        const isShared = activeShareNoteIds.has(row.dataset.noteId);
        row.dataset.type = isShared ? "shared" : "private";

        const badge = row.querySelector(".note-status");

        if (!badge) return;

                if (isShared) {
            badge.className = "note-status shared-status";

            if (badge.textContent !== "↗ Shared") {
                badge.textContent = "↗ Shared";
            }
        } else {
            const hasLocalKey =
                typeof getCachedNoteKey === "function" &&
                Boolean(getCachedNoteKey(row.dataset.noteId));

            const privateText = hasLocalKey
                ? "🔒 Private (key ready)"
                : "🔒 Private";

            badge.className = "note-status private-status";

            if (badge.textContent !== privateText) {
                badge.textContent = privateText;
            }
        }
    });

    applyNoteFilters();
}

// Tìm tên ghi chú tương ứng với note_id.
function getSharedNoteName(noteId) {
    const row = [...document.querySelectorAll("#notesList .note-row")]
        .find(item => item.dataset.noteId === noteId);

    return row?.querySelector(".note-details strong")?.textContent ||
        noteId ||
        "Unknown note";
}

// Tạo một dòng hiển thị share link.
function createShareLinkRow(share, nowUnix) {
    const row = document.createElement("article");
    row.className = "note-row share-link-row";

    const main = document.createElement("div");
    main.className = "note-main";

    const details = document.createElement("div");
    details.className = "note-details";

    const noteName = document.createElement("strong");
    noteName.textContent = getSharedNoteName(share.note_id);

    const shareId = document.createElement("small");
    shareId.textContent = `Share ID: ${share.id}`;

    details.append(noteName, shareId);
    main.append(details);

    const expiry = document.createElement("div");
    expiry.className = "note-date";

    const expiresAt = Number(share.expires_at);
    expiry.textContent = Number.isFinite(expiresAt)
        ? new Date(expiresAt * 1000).toLocaleString("vi-VN")
        : "Unknown";

    const access = document.createElement("div");
    const status = getShareStatus(share, nowUnix);
    const statusBadge = document.createElement("span");

    statusBadge.className = status === "Active"
        ? "note-status shared-status"
        : "note-status private-status";

    statusBadge.textContent = status;
    access.append(statusBadge);

    const accessCount = document.createElement("small");
    const maxAccess = Number(share.max_access_count || 0);
    const currentAccess = Number(share.access_count || 0);

    accessCount.textContent = maxAccess > 0
        ? `${currentAccess} / ${maxAccess} accesses`
        : `${currentAccess} accesses · Unlimited`;

    access.append(accessCount);

    const actions = document.createElement("div");
    actions.className = "note-actions";

    const revokeButton = document.createElement("button");
    revokeButton.type = "button";
    revokeButton.className = "action-button";
    revokeButton.textContent = "✕";
    revokeButton.title = "Revoke share link";
    revokeButton.disabled = share.revoked === true;
    revokeButton.onclick = () => revokeShareLink(share.id);

    actions.append(revokeButton);
    row.append(main, expiry, access, actions);

    return row;
}

// Tải danh sách share của tài khoản hiện tại.
async function loadSharedLinks() {
    const listElement = document.getElementById("sharedLinksList");
    const emptyElement = document.getElementById("emptySharedLinks");
    const countElement = document.getElementById("sharedNotes");

    if (!listElement || typeof SecureNoteAPI?.listShares !== "function") {
        return;
    }

    try {
        const result = await SecureNoteAPI.listShares();

        cachedShares = Array.isArray(result) ? result : [];

        const nowUnix = Math.floor(Date.now() / 1000);

        const activeShares = cachedShares.filter(
            share => isShareActive(share, nowUnix)
        );

        // Đếm note_id duy nhất, không đếm số lượng link.
        activeShareNoteIds = new Set(
            activeShares
                .map(share => share.note_id)
                .filter(Boolean)
        );

        if (countElement) {
            countElement.textContent = activeShareNoteIds.size;
        }

        listElement.replaceChildren(
            ...cachedShares.map(share =>
                createShareLinkRow(share, nowUnix)
            )
        );

        if (emptyElement) {
            emptyElement.classList.toggle(
                "d-none",
                cachedShares.length !== 0
            );
        }

        applyShareStateToNotes();
    } catch (error) {
        showToast(error.message || "Failed to load share links.");
    }
}

// Tải số lượng ghi chú đã nhận.
async function loadReceivedNotesCount() {
    const receivedNotesElement = document.getElementById("receivedNotes");

    if (!receivedNotesElement) {
        console.warn("Received Notes element not found.");
        return;
    }

    try {
        const result = await SecureNoteAPI.getReceivedNotesCount();

        receivedNotesElement.textContent = String(
            result.count ?? 0
        );

    } catch (error) {
        console.error(
            "Failed to load Received Notes count:",
            error
        );

        receivedNotesElement.textContent = "—";
    }
}

// Thu hồi một link. Chỉ cập nhật giao diện sau khi backend xác nhận.
async function revokeShareLink(shareId) {
    if (!confirm("Are you sure you want to revoke this share link?")) {
        return;
    }

    try {
        await SecureNoteAPI.revokeShare(shareId);

        await loadSharedLinks();

        showToast("Share link revoked successfully.");
    } catch (error) {
        showToast(error.message || "Failed to revoke share link.");
    }
}


// Open share modal
function openShareModal(noteName, noteId = null) {
    selectedShareNoteId = noteId;
    document.getElementById("selectedNoteName").textContent = noteName;

    document.getElementById("shareModal").classList.remove("d-none");

    document.body.style.overflow = "hidden";
}

// Close share modal
function closeShareModal() {
    selectedShareNoteId = null;
    document.getElementById("shareModal").classList.add("d-none");

    document.body.style.overflow = "";
}

// Choose sharing method

function setupSharingMethods() {
    const options = document.querySelectorAll(".sharing-option");
    const recipientGroup = document.getElementById("dhRecipientGroup");
    const recipientInput = document.getElementById("dhRecipientId");
    const requireAuth = document.getElementById("requireAuth");

    function updateMethodUI() {
        const method = document.querySelector(
            'input[name="sharingMethod"]:checked'
        )?.value;

        options.forEach(option => {
            const radio = option.querySelector(
                'input[name="sharingMethod"]'
            );
            option.classList.toggle("selected", Boolean(radio?.checked));
        });

        const isDH = method === "diffie_hellman";

        recipientGroup?.classList.toggle("d-none", !isDH);

        if (recipientInput) {
            recipientInput.required = isDH;

            if (!isDH) {
                recipientInput.value = "";
            }
        }

        if (requireAuth) {
            if (isDH) {
                requireAuth.checked = true;
                requireAuth.disabled = true;
            } else {
                requireAuth.disabled = false;
            }
        }
    }

    options.forEach(option => {
        const radio = option.querySelector(
            'input[name="sharingMethod"]'
        );

        radio?.addEventListener("change", updateMethodUI);
    });

    updateMethodUI();
}

// Handle custom expiration visibility
document.getElementById("shareExpiry").addEventListener("change", function () {
    const customGroup = document.getElementById("customExpiryGroup");
    const customValue = document.getElementById("customExpiryValue");

    const isCustom = this.value === "custom";

    customGroup.classList.toggle("d-none", !isCustom);
    customValue.required = isCustom;

    if (!isCustom) {
        customValue.value = "";
    }
});

// Handle share form
document.getElementById("shareForm").addEventListener("submit", async function (event) {
    event.preventDefault();

    const method = document.querySelector(
        'input[name="sharingMethod"]:checked'
    )?.value;

    const expiry = document.getElementById("shareExpiry").value;
    const maxAccess = document.getElementById("maxAccess").value;
    const requireAuth = document.getElementById("requireAuth").checked;
    const recipientInput = document.getElementById("dhRecipientId");
    const submitButton = this.querySelector('button[type="submit"]');

    if (!selectedShareNoteId) {
        showToast("Please select a note from the list before sharing.");
        return;
    }

    const nowUnix = Math.floor(Date.now() / 1000);
    const maxExpiryUnix = nowUnix + 30 * 24 * 3600;

    let ttlSeconds;

    if (expiry === "custom") {
        const customValue = Number(
            document.getElementById("customExpiryValue").value
        );

        const customUnit = Number(
            document.getElementById("customExpiryUnit").value
        );

        if (!Number.isInteger(customValue) || customValue < 1) {
            showToast("Custom duration must be at least 1.");
            return;
        }

        ttlSeconds = customValue * customUnit;

        if (ttlSeconds < 60) {
            showToast("Expiration must be at least 1 minute.");
            return;
        }
    } else {
        ttlSeconds = Number(expiry || 604800);
    }

    const expiresAtUnix = nowUnix + ttlSeconds;

    if (!Number.isFinite(ttlSeconds) ||
        expiresAtUnix > maxExpiryUnix) {
        showToast("Expiration cannot exceed 30 days.");
        return;
    }

    if (!Number.isFinite(expiresAtUnix) || expiresAtUnix <= nowUnix) {
        showToast("Expiry time must be in the future.");
        return;
    }

    if (!Number.isFinite(Number(maxAccess)) || Number(maxAccess) < 0) {
        showToast("Invalid maximum access count.");
        return;
    }

    if (typeof createNoteShare !== "function") {
        showToast("Missing sharing.js helper.");
        return;
    }

    const localKey =
        (typeof getCachedNoteKey === "function"
            ? getCachedNoteKey(selectedShareNoteId)
            : "") ||
        localStorage.getItem(`note_key_${selectedShareNoteId}`) ||
        "";

    if (!localKey) {
        showToast("Note key is not available locally. Open the note first.");
        return;
    }

    try {
        if (submitButton) {
            submitButton.disabled = true;
        }

        let shareUrl;

        if (method === "diffie_hellman") {
            const recipientId = recipientInput?.value.trim();

            if (!recipientId) {
                throw new Error("Please enter the recipient account ID.");
            }

            const senderId = sessionStorage.getItem("securenote_user_id");

            if (recipientId.toLowerCase() === senderId?.toLowerCase()) {
                throw new Error("You cannot share a DH note with yourself.");
            }

            if (typeof SecureNoteAPI?.getUserDhKey !== "function") {
                throw new Error("DH public key API is unavailable.");
            }

            if (
                typeof checkCryptoBridge !== "function" ||
                typeof wrapNoteKeyForRecipient !== "function"
            ) {
                throw new Error("Crypto Bridge helpers are unavailable.");
            }

            showToast("Checking recipient's DH public key...");

            const recipient = await SecureNoteAPI.getUserDhKey(recipientId);

            if (!recipient?.public_key || !recipient?.user_id) {
                throw new Error("Recipient has not registered a DH public key.");
            }

            showToast("Connecting to Crypto Bridge...");

            await checkCryptoBridge();

            showToast("Creating Diffie-Hellman key envelope...");

            const keyEnvelope = await wrapNoteKeyForRecipient(
                recipient.public_key,
                localKey
            );

            if (typeof validateKeyEnvelope === "function") {
                if (!validateKeyEnvelope(keyEnvelope)) {
                    throw new Error("Crypto Bridge returned an invalid key envelope.");
                }
            }

            const result = await createNoteShare({
                noteId: selectedShareNoteId,
                keyMode: "diffie_hellman",
                expiresAtUnix,
                maxAccessCount: maxAccess ? Number(maxAccess) : 0,
                requiresAuthentication: true,
                recipientId: recipient.user_id,
                recipientPublicKeyBase64: recipient.public_key,
                keyEnvelope
            });

            shareUrl = result.shareUrl;

        } else if (method === "link_secret") {
            const result = await createNoteShare({
                noteId: selectedShareNoteId,
                keyMode: "link_secret",
                expiresAtUnix,
                maxAccessCount: maxAccess ? Number(maxAccess) : 0,
                requiresAuthentication: requireAuth,
                noteKeyBase64: localKey
            });

            shareUrl = result.shareUrl;

        } else {
            throw new Error("Please select a valid sharing method.");
        }

        if (!shareUrl) {
            throw new Error("Share was created but no share URL was returned.");
        }

        await navigator.clipboard?.writeText(shareUrl).catch(() => {});

        closeShareModal();

        await loadSharedLinks();

        if (method === "diffie_hellman") {
            showToast(
                "Diffie-Hellman share created. Link copied; only the specified recipient can decrypt it."
            );
        } else {
            showToast("Share link copied (key kept in #fragment).");
        }

    } catch (error) {
        console.error("Share creation failed:", error);
        showToast(error.message || "Failed to create share.");
    } finally {
        if (submitButton) {
            submitButton.disabled = false;
        }
    }
});

// Delete note from interface (fallback to API if noteId exists)
async function deleteNote(button) {
    const row = button.closest(".note-row");
    const noteId = row?.dataset?.noteId;

    const confirmed = confirm("Are you sure you want to delete this note?");

    if (!confirmed) return;

    if (noteId && typeof SecureNoteAPI?.deleteNote === "function") {
        try {
            await SecureNoteAPI.deleteNote(noteId);
            localStorage.removeItem(`note_key_${noteId}`);
            if (typeof loadNotes === "function") {
                await loadNotes();
            } else {
                row?.remove();
                updateNoteCount();
            }
            showToast("Note deleted.");
            return;
        } catch (error) {
            showToast(error.message);
            return;
        }
    }

    row?.remove();
    updateNoteCount();
    showToast("Sample note removed from the interface.");
}

// Show notification
function showToast(message) {
    const toast = document.getElementById("toastMessage");

    toast.textContent = message;
    toast.classList.remove("d-none");

    setTimeout(() => {
        toast.classList.add("d-none");
    }, 2800);
}

// Toggle mobile sidebar
function toggleSidebar() {
    document.getElementById("sidebar").classList.toggle("open");
}

// Logout
function logout() {
    if (!confirm("Are you sure you want to sign out?")) return;
    SecureNoteAPI.logout();
    window.location.href = "login.html";
}

// Close modal when clicking outside
document.getElementById("shareModal").addEventListener("click", function (event) {
    if (event.target === this) {
        closeShareModal();
    }
});

// Close modal using Escape
document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
        closeShareModal();
    }
});

function createReceivedNoteRow(note) {
    const row = document.createElement("article");
    row.className = "note-row";
    row.dataset.noteId = note.id;

    // Tên ghi chú
    const main = document.createElement("div");
    main.className = "note-main";

    const icon = document.createElement("div");
    icon.className = "note-file-icon blue-file";
    icon.textContent = "▤";

    const details = document.createElement("div");
    details.className = "note-details";

    const filename = document.createElement("strong");
    filename.textContent = note.filename || "Untitled note";

    details.appendChild(filename);
    main.append(icon, details);

    // Ngày nhận lần đầu
    const date = document.createElement("div");
    date.className = "note-date";
    date.textContent = note.first_received_at
        ? new Date(note.first_received_at * 1000).toLocaleDateString("vi-VN")
        : "Unknown";

    // Trạng thái
    const access = document.createElement("div");
    const status = document.createElement("span");
    status.className = "note-status private-status";
    status.textContent = "🔐 Received";
    access.appendChild(status);

    // Nút View
    const viewButton = document.createElement("button");
    viewButton.type = "button";
    viewButton.className = "action-button";
    viewButton.textContent = "View";
    viewButton.title = "View / Decrypt received note";

    viewButton.addEventListener("click", () => {
        viewReceivedNote(note);
    });

    const actions = document.createElement("div");
    actions.className = "note-actions";
    actions.appendChild(viewButton);

    row.append(main, date, access, actions);

    return row;
}


async function loadReceivedNotes() {
    const list = document.getElementById("receivedNotesList");
    const empty = document.getElementById("emptyReceivedNotes");
    const count = document.getElementById("receivedNotesVisibleCount");

    if (!list || !empty || !count) {
        console.warn("Received Notes elements not found.");
        return;
    }

    try {
        const result = await SecureNoteAPI.getReceivedNotes();
        const receivedNotes = Array.isArray(result.notes)
            ? result.notes
            : [];

        const rows = receivedNotes.map(createReceivedNoteRow);

        list.replaceChildren(...rows);
        count.textContent = String(receivedNotes.length);

        empty.classList.toggle(
            "d-none",
            receivedNotes.length !== 0
        );
    } catch (error) {
        console.error("Failed to load Received Notes:", error);
        list.replaceChildren();
        count.textContent = "0";
        empty.classList.remove("d-none");

        if (typeof showToast === "function") {
            showToast(error.message || "Could not load received notes.");
        }
    }
}


async function viewReceivedNote(note) {
    try {
        if (
            typeof decryptNoteFromCombinedBase64 !== "function"
        ) {
            throw new Error("Missing sharing.js decryption function.");
        }

        // Lấy khóa đã lưu sau lần nhận và giải mã thành công.
        let keyBase64 =
            typeof getCachedNoteKey === "function"
                ? getCachedNoteKey(note.id)
                : "";

        // Nếu khóa chưa có trên trình duyệt, cho phép nhập lại.
        if (!keyBase64) {
            keyBase64 = prompt(
                "Enter the AES-256 key (Base64) for this received note:"
            )?.trim() || "";
        }

        if (!keyBase64) {
            showToast("Decryption cancelled.");
            return;
        }

        // Lấy ciphertext từ API đã xác thực.
        const detail = await SecureNoteAPI.getReceivedNote(note.id);

        if (!detail || !detail.encrypted_data) {
            throw new Error("Received note data is unavailable.");
        }

        // Giải mã hoàn toàn ở phía trình duyệt.
        const plainBytes = await decryptNoteFromCombinedBase64(
            detail.encrypted_data,
            keyBase64
        );

        // Lưu lại khóa nếu người dùng vừa nhập thủ công.
        if (typeof cacheNoteKey === "function") {
            cacheNoteKey(note.id, keyBase64);
        }

        const contentType = detail.content_type || "text/plain";

        if (
            contentType.startsWith("text/") ||
            contentType === "application/json"
        ) {
            const plaintext = new TextDecoder("utf-8").decode(plainBytes);

            alert(
                `[${detail.filename || note.filename}]\n\n${plaintext}`
            );
        } else {
            // Với tệp nhị phân, tải bản đã giải mã xuống máy.
            const blob = new Blob(
                [plainBytes],
                { type: contentType }
            );

            const url = URL.createObjectURL(blob);
            const link = document.createElement("a");

            link.href = url;
            link.download = detail.filename || note.filename || "received-note.bin";
            document.body.appendChild(link);
            link.click();
            link.remove();

            setTimeout(() => URL.revokeObjectURL(url), 1000);
        }

    } catch (error) {
        console.error("Failed to view received note:", error);

        if (typeof showToast === "function") {
            showToast(error.message || "Could not decrypt received note.");
        } else {
            alert(error.message || "Could not decrypt received note.");
        }
    }
}