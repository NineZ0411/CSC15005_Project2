// Chưa đăng nhập thì về trang đăng nhập
if (!isAuthenticated()) location.replace("login.html");

// Tạo thẻ, dùng textContent để tên file không thể chèn mã HTML
function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
}

function noteRow(note) {
    const row = el("article", "note-row");
    row.dataset.type = "private";
    row.dataset.noteId = note.id;

    const main = el("div", "note-main");
    const details = el("div", "note-details");
    details.append(el("strong", "", note.filename));
    main.append(el("div", "note-file-icon blue-file", "▤"), details);

    // updated_at tính bằng giây, Date cần mili giây
    const dateText = note.updated_at
        ? new Date(note.updated_at * 1000).toLocaleDateString("vi-VN")
        : "";
    const date = el("div", "note-date", dateText);

    const hasLocalKey = typeof getCachedNoteKey === "function" && Boolean(getCachedNoteKey(note.id));
    const access = el("div", "");
    access.append(
        el(
            "span",
            "note-status private-status",
            hasLocalKey ? "🔒 Private (key ready)" : "🔒 Private"
        )
    );

    const viewButton = el("button", "action-button", "👁");
    viewButton.title = "View / Decrypt";
    viewButton.onclick = () => viewAndDecryptNote(note);

    const shareButton = el("button", "action-button", "↗");
    shareButton.title = "Share";
    shareButton.onclick = () => {
        if (typeof openShareModal === "function") {
            openShareModal(note.filename, note.id);
        }
    };

    const removeButton = el("button", "action-button", "⌫");
    removeButton.title = "Delete";
    removeButton.onclick = () => removeNote(note);

    const actions = el("div", "note-actions");
    actions.append(viewButton, shareButton, removeButton);

    row.append(main, date, access, actions);
    return row;
}

async function loadNotes() {
    try {
        const { notes } = await SecureNoteAPI.getNotes();
        const safeNotes = Array.isArray(notes) ? notes : [];
        document.getElementById("notesList").replaceChildren(...safeNotes.map(noteRow));
        document.getElementById("totalNotes").textContent = safeNotes.length;
        updateNoteCount();
    } catch (error) {
        showToast(error.message);
    }
}

async function viewAndDecryptNote(note) {
    try {
        const detail = await SecureNoteAPI.getNote(note.id);
        if (typeof decryptNoteFromCombinedBase64 !== "function") {
            showToast("Thiếu sharing.js để giải mã ghi chú.");
            return;
        }

        const keyBase64 =
            (typeof getCachedNoteKey === "function" ? getCachedNoteKey(note.id) : "") ||
            prompt("Nhập khóa AES-256 (Base64) để giải mã ghi chú:")?.trim() ||
            "";

        if (!keyBase64) {
            showToast("Đã hủy giải mã.");
            return;
        }

        const plainBytes = await decryptNoteFromCombinedBase64(detail.encrypted_data, keyBase64);
        if (typeof cacheNoteKey === "function") {
            cacheNoteKey(note.id, keyBase64);
        }

        const contentType = detail.content_type || "text/plain";
        if (contentType.startsWith("text/") || contentType === "application/json") {
            const text = new TextDecoder().decode(plainBytes);
            alert(`[${detail.filename}]\n\n${text}`);
        } else {
            const blob = new Blob([plainBytes], { type: contentType });
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = detail.filename || "note.bin";
            a.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        }

        await loadNotes();
    } catch (error) {
        showToast(error.message || "Không thể giải mã ghi chú.");
    }
}

async function uploadEncryptedNote(fileOrText, filename = "note.txt", contentType = "text/plain; charset=utf-8") {
    if (typeof encryptNoteForUpload !== "function") {
        throw new Error("Thiếu sharing.js để mã hóa ghi chú.");
    }

    let plainBytes;
    if (fileOrText instanceof File) {
        filename = fileOrText.name;
        contentType = fileOrText.type || "application/octet-stream";
        plainBytes = new Uint8Array(await fileOrText.arrayBuffer());
    } else {
        plainBytes = new TextEncoder().encode(String(fileOrText));
    }

    const { encryptedBase64, keyBase64 } = await encryptNoteForUpload(plainBytes);
    const created = await SecureNoteAPI.createNote({
        filename,
        content_type: contentType,
        encrypted_data: encryptedBase64
    });

    if (created?.id && typeof cacheNoteKey === "function") {
        cacheNoteKey(created.id, keyBase64);
    }

    await loadNotes();
    return { note: created, keyBase64 };
}

async function removeNote(note) {
    if (!confirm(`Xóa "${note.filename}"?`)) return;
    try {
        await SecureNoteAPI.deleteNote(note.id);
        localStorage.removeItem(`note_key_${note.id}`);
        await loadNotes();
        showToast("Đã xóa ghi chú.");
    } catch (error) {
        showToast(error.message);
    }
}

loadNotes();