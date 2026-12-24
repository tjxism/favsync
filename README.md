# favsync — iPhone Favorites → Google Photos

Sync **only** your iPhone's **Favorites** photos and videos (via iCloud Photos) into Google Photos, ignoring every other photo in your library.

## Quick Start

### Option 1: Local NAS PWA Dashboard
1. Launch the local dashboard (with an optional built-in login password or `--access-token`):
   ```bash
   ./sync web --host 0.0.0.0 --port 8765
   ```
2. Open the dashboard in Safari/Chrome and tap **Share → Add to Home Screen** on iPad or iPhone for a permanent Home Screen app.
3. Under **Security**, set a dashboard login password so you get a clean login screen with 30-day `HttpOnly` sessions instead of `?token=` URLs.

### Option 2: Permanent Firebase Cloud Dashboard (No NAS Port Forwarding)
The `firebase/` folder contains a ready-to-deploy **Firebase Hosting PWA + Firestore Rules** bundle that connects to your NAS over an outbound **Firestore Cloud Relay** (no Tailscale or public tunnels required once linked):

1. In Firebase Console (using project `favsync-e738c`, or your existing `Personal Tracker` Firebase project):
   - Enable **Firestore Database** (Native mode).
   - Enable **Authentication** (**Google** and/or **Email/Password** sign-in).
   - Register a **Web app** to get its `firebaseConfig` (`apiKey`, `authDomain`, `projectId`), and save it as `firebase/public/firebase-config.json` (or paste it in the UI on first visit).
   - Under **Project Settings → Service accounts → Generate new private key**, download the Service Account JSON and upload/paste it into Card **4. Firebase Cloud Relay** on your local `favsync` dashboard.
2. Deploy `firebase/` from your computer (or anywhere with `firebase login`):
   ```bash
   cd firebase
   npx firebase-tools login
   npx firebase-tools deploy --only hosting,firestore:rules
   ```
   *(To host alongside `Personal Tracker` on the same Firebase project without overwriting it, create a second Hosting site in Firebase Console such as `favsync-nas`, add `"site": "favsync-nas"` inside `firebase/firebase.json` under `"hosting"`, and deploy!)*

### Option 3: Command-Line Interface (`./sync`)
```bash
./sync icloud-login --apple-id you@icloud.com
./sync google-login --client-secret /path/to/client_secret.json
./sync run --dry-run
./sync run
./sync watch --interval 720
./sync status
```

---

## Google Cloud Setup Summary

1. Enable **Photos Library API** in Google Cloud Console.
2. Under **Google Auth Platform → Branding**, fill in **App name**, **User support email**, **Authorized domains** (e.g. `example.com`), **Application home page** (`https://example.com`), **Privacy policy** (`https://example.com/privacy`), and click **Save**.
3. Under **Audience**, click **Publish app** (removes the 7-day Testing token expiration).
4. Under **Clients → Create Client → Desktop app**, download `client_secret.json` and authorize in Card 2.

---

## Apple Advanced Data Protection (ADP) Note

If **Advanced Data Protection** is enabled on your Apple Account, turn on:
**iPhone Settings → [Your Name] → iCloud → Access iCloud Data on the Web**.

---

## Important Google Photos API Behavior

- **Album instead of Star icon:** Google's Photos Library API does not allow setting the heart/star flag on uploaded photos. Synced Favorites are organized into an **`iPhone Favorites`** album.
- **Unfavoriting on iPhone:** If you unfavorite a photo on iPhone, `favsync` removes it from the `iPhone Favorites` album (when Apple's indexing check finishes), while the photo itself remains in your main Google Photos library because Google's API provides no delete endpoint.
- **Local storage:** Credentials and OAuth tokens are encrypted at rest with Fernet (`data/secrets.enc`, `0600`), and synced asset state + errors are tracked in SQLite (`data/state.db`).
