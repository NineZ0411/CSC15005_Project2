
// ==============================
// AUTHENTICATION
// ==============================

// Đăng nhập
document.getElementById("loginForm").addEventListener("submit", async function (event) {
    event.preventDefault();

    const username = document.getElementById("loginEmail").value.trim();
    const password = document.getElementById("loginPassword").value;
    const submitButton = this.querySelector('button[type="submit"]');

    try {
        submitButton.disabled = true;
        submitButton.textContent = "Signing in...";

        const data = await SecureNoteAPI.login(username, password);

        saveAuthSession(data);

        showMessage("Login successful. Redirecting...", "success");

        window.location.href = "dashboard.html";
    } catch (error) {
        showMessage(error.message, "error");
    } finally {
        submitButton.disabled = false;
        submitButton.textContent = "Sign In";
    }
});

// Tài khoản đã tạo nhưng DH chưa hoàn tất (dùng để retry trong phiên hiện tại).
let pendingDhAccount = null;

// Đăng ký tài khoản và thiết lập Diffie-Hellman identity
document.getElementById("registerForm").addEventListener("submit", async function (event) {
    event.preventDefault();

    const username = document.getElementById("registerEmail").value.trim();
    const password = document.getElementById("registerPassword").value;
    const confirmPassword = document.getElementById("confirmPassword").value;
    const dhPassphrase = document.getElementById("dhPassphrase").value;
    const confirmDhPassphrase = document.getElementById("confirmDhPassphrase").value;
    const submitButton = this.querySelector('button[type="submit"]');

    if (password !== confirmPassword) {
        showMessage("Passwords do not match. Please try again.", "error");
        return;
    }

    if (dhPassphrase.length < 8 || dhPassphrase.length > 1024) {
        showMessage("DH passphrase must contain 8 to 1024 characters.", "error");
        return;
    }

    if (dhPassphrase !== confirmDhPassphrase) {
        showMessage("DH passphrases do not match. Please try again.", "error");
        return;
    }

    try {
        submitButton.disabled = true;
        submitButton.textContent = pendingDhAccount
            ? "Retrying DH setup..."
            : "Creating account...";

        // 1. Chỉ tạo tài khoản nếu chưa tạo thành công trước đó.
        if (!pendingDhAccount) {
            const account = await SecureNoteAPI.register(username, password);

            if (!account || !account.user_id || !account.token) {
                throw new Error("Invalid registration response from server.");
            }

            pendingDhAccount = account;
            saveAuthSession(account);
        }

        // 2. Kiểm tra Crypto Bridge.
        await checkCryptoBridge();

        // 3. Khởi tạo hoặc tải DH identity trên máy người dùng.
        const identity = await initializeDhIdentity(
            pendingDhAccount.user_id,
            dhPassphrase
        );

        // 4. Đăng ký public key lên backend bằng JWT.
        await SecureNoteAPI.putMyDhKey(identity.public_key);

        // 5. Hoàn tất.
        pendingDhAccount = null;
        SecureNoteAPI.logout();

        this.reset();
        showLogin();
        document.getElementById("loginEmail").value = username;

        showMessage(
            "Account created and DH identity registered successfully. You can now sign in.",
            "success"
        );

    } catch (error) {
        if (pendingDhAccount) {
            showMessage(
                "Your account has been created, but DH setup is incomplete. " +
                error.message +
                " Keep this page open and submit again to retry DH setup.",
                "error"
            );
        } else {
            showMessage(error.message, "error");
        }
    } finally {
        submitButton.disabled = false;
        submitButton.textContent = "Create Account";
    }
});
