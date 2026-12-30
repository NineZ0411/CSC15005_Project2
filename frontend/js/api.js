// Nếu chạy frontend khác cổng với backend (ví dụ Live Server 5500), đổi thành "http://127.0.0.1:8080"
const API_BASE_URL = "";

const SecureNoteAPI = {
    // Gửi request đến backend
    async request(endpoint, options = {}) {
        const {
            auth = true,
            redirectOn401 = true,
            headers: customHeaders = {},
            ...fetchOptions
        } = options;

        const token = sessionStorage.getItem("securenote_token");
        const headers = {
            "Content-Type": "application/json",
            ...customHeaders
        };

        // Tự động thêm JWT nếu người dùng đã đăng nhập và route cần auth
        if (auth && token && !("Authorization" in headers)) {
            headers.Authorization = `Bearer ${token}`;
        }

        let response;
        try {
            response = await fetch(`${API_BASE_URL}${endpoint}`, {
                ...fetchOptions,
                headers
            });
        } catch (error) {
            if (error instanceof TypeError) {
                throw new Error(
                    "Cannot connect to SecureNote server. Please check whether the backend is running."
                );
            }
            throw error;
        }

        // Một số API trả về 204 No Content
        if (response.status === 204) {
            return null;
        }

        const data = await response.json().catch(() => ({}));

        if (!response.ok) {
            if (response.status === 401 && redirectOn401) {
                this.logout();
                if (!window.location.pathname.endsWith("login.html")) {
                    window.location.replace("login.html");
                }
            }

            const err = new Error(
                data.error || `Request failed (${response.status})`
            );
            err.status = response.status;
            throw err;
        }

        return data;
    },

    // ------------------ Auth ------------------
    register(username, password) {
        return this.request("/api/register", {
            method: "POST",
            auth: false,
            redirectOn401: false,
            body: JSON.stringify({ username, password })
        });
    },

    login(username, password) {
        return this.request("/api/login", {
            method: "POST",
            auth: false,
            redirectOn401: false,
            body: JSON.stringify({ username, password })
        });
    },

    logout() {
        sessionStorage.removeItem("securenote_token");
        sessionStorage.removeItem("securenote_user_id");
        sessionStorage.removeItem("securenote_display_name");
    },

    // ------------------ Diffie-Hellman Keys ------------------
    putMyDhKey(publicKeyBase64) {
        return this.request("/api/users/me/dh-key", {
            method: "PUT",
            body: JSON.stringify({ public_key: publicKeyBase64 })
        });
    },

    getUserDhKey(userId = "me") {
        return this.request(`/api/users/${encodeURIComponent(userId)}/dh-key`);
    },

    // ------------------ Notes ------------------
    getNotes() {
        return this.request("/api/notes");
    },

    getNote(noteId) {
        return this.request(`/api/notes/${encodeURIComponent(noteId)}`);
    },

    createNote({ filename, content_type = "application/octet-stream", encrypted_data }) {
        return this.request("/api/notes", {
            method: "POST",
            body: JSON.stringify({ filename, content_type, encrypted_data })
        });
    },

    deleteNote(noteId) {
        return this.request(`/api/notes/${encodeURIComponent(noteId)}`, {
            method: "DELETE"
        });
    },

    // ------------------ Shares ------------------
    listShares() {
        return this.request("/api/shares", {
            method: "GET"
        });
    },

    recordReceived(shareId) {
        return this.request(
            `/api/shares/${encodeURIComponent(shareId)}/received`,
            {
                method: "POST",
                auth: true,
                redirectOn401: false
            }
        );
    },

    getReceivedNotesCount() {
        return this.request("/api/received-notes", {
            method: "GET",
            auth: true,
            redirectOn401: false
        });
    },

    getReceivedNotes() {
        return this.request("/api/received-notes/list", {
            method: "GET",
            auth: true,
            redirectOn401: false
        });
    },

    getReceivedNote(noteId) {
        return this.request(
            `/api/received-notes/${encodeURIComponent(noteId)}`,
            {
                method: "GET",
                auth: true,
                redirectOn401: false
            }
        );
    },

    createShare(noteId, payload) {
        return this.request(`/api/notes/${encodeURIComponent(noteId)}/shares`, {
            method: "POST",
            body: JSON.stringify(payload)
        });
    },

    // includeAuth = false cho phép truy cập ẩn danh (không gửi header Authorization)
    getShare(shareId, { includeAuth = true } = {}) {
        return this.request(`/api/shares/${encodeURIComponent(shareId)}`, {
            method: "GET",
            auth: includeAuth,
            redirectOn401: false
        });
    },

    revokeShare(shareId) {
        return this.request(`/api/shares/${encodeURIComponent(shareId)}`, {
            method: "DELETE"
        });
    },

    // ------------------ Health ------------------
    health() {
        return this.request("/health", {
            auth: false,
            redirectOn401: false
        });
    }
};

// Lưu token và user ID sau khi xác thực thành công
function saveAuthSession(data) {
    if (!data || !data.token || !data.user_id) {
        throw new Error("Invalid authentication response from server.");
    }

    sessionStorage.setItem("securenote_token", data.token);
    sessionStorage.setItem("securenote_user_id", data.user_id);
    sessionStorage.setItem(
        "securenote_display_name",
        data.display_name || data.user_id
    );
}

// Kiểm tra trạng thái đăng nhập
function isAuthenticated() {
    return Boolean(sessionStorage.getItem("securenote_token"));
}