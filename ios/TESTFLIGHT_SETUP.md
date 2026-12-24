# FavSync iOS TestFlight Setup (No Mac Required)

This project builds and uploads **FavSync** directly to **Apple TestFlight** using GitHub Actions (`macos-15`) — no Mac or local Xcode needed.

Because the iOS app wraps your hosted **FavSync Cloud** dashboard (`https://favsync-e738c.firebaseapp.com`), future dashboard updates deployed to Firebase Hosting automatically appear inside the TestFlight app without needing to rebuild.

---

## Step 1 — Enable Email/Password Sign-In in Firebase (1 minute)

Google blocks `accounts.google.com` OAuth popups inside native iOS `WKWebView`s (`403 disallowed_useragent`), so inside the TestFlight app you sign in with your Firebase **Email & Password** (still restricted by your Firestore rules to `jingxi.tang@gmail.com`).

1. Open [Firebase Console](https://console.firebase.google.com/project/favsync-e738c/authentication/providers) → **Authentication → Sign-in method**.
2. Enable **Email/Password** and click **Save**.
3. Under **Authentication → Users**, click **Add user** (or reset password for `jingxi.tang@gmail.com`) to set a password for `jingxi.tang@gmail.com`.

---

## Step 2 — Create Apple Signing Files (No Mac Needed — Linux OpenSSL)

### A. Create an Apple Distribution Certificate (`.p12`)
Run these commands in any Linux terminal (or right on your NAS):

```bash
# 1. Generate a private key and Certificate Signing Request (CSR)
openssl genrsa -out ios_dist.key 2048
openssl req -new -key ios_dist.key -out ios_dist.csr \
  -subj "/CN=FavSync Distribution/emailAddress=jingxi.tang@gmail.com"
```

1. Go to [Apple Developer → Certificates](https://developer.apple.com/account/resources/certificates/list) → click **`+`**.
2. Select **Apple Distribution** → upload `ios_dist.csr` → download `distribution.cer`.
3. Convert `distribution.cer` + `ios_dist.key` into a `.p12` file:

```bash
openssl x509 -inform DER -in distribution.cer -out distribution.pem
openssl pkcs12 -export -inkey ios_dist.key -in distribution.pem \
  -out ios_dist.p12 -passout pass:CHOOSE_A_STRONG_P12_PASSWORD
```

*(Note: Keep `ios_dist.key` and `ios_dist.p12` private — never commit them to Git. They are already in `.gitignore`.)*

### B. Register App ID & Create App Store Provisioning Profile
1. Go to [Apple Developer → Identifiers](https://developer.apple.com/account/resources/identifiers/list) → **`+`** → **App IDs** → **App**:
   - Description: `FavSync`
   - Bundle ID (Explicit): `com.jingxitang.favsync` *(if taken, pick any unique reverse-DNS ID and set it as GitHub variable `IOS_BUNDLE_ID`)*
2. Go to [Apple Developer → Profiles](https://developer.apple.com/account/resources/profiles/list) → **`+`** → **App Store Connect**:
   - Select App ID `com.jingxitang.favsync`
   - Select your **Apple Distribution** certificate
   - Name: `FavSync AppStore` → **Generate** → download `FavSync_AppStore.mobileprovision`.

### C. Create App Record & API Key in App Store Connect
1. Go to [App Store Connect → Apps](https://appstoreconnect.apple.com/apps) → **`+` → New App**:
   - Platform: **iOS**
   - Name: `FavSync Personal` *(or any unique name)*
   - Primary Language: English
   - Bundle ID: `com.jingxitang.favsync`
   - SKU: `favsync-personal-01`
2. Go to **Users and Access → Integrations → App Store Connect API** → **`+`**:
   - Name: `GitHub TestFlight CI`
   - Access: **App Manager**
   - Download `AuthKey_XXXXXXXXXX.p8` and note:
     - **Key ID** (`ASC_KEY_ID`)
     - **Issuer ID** (`ASC_ISSUER_ID`, shown at the top of the page)
3. Note your 10-character **Team ID** (`APPLE_TEAM_ID`) from [Apple Developer → Membership](https://developer.apple.com/account#MembershipDetailsCard).

---

## Step 3 — Push to a Private GitHub Repo & Add Secrets

1. Create a **private** GitHub repository (e.g. `favsync`) and push this folder:
   ```bash
   git init -b main
   git add .
   git commit -m "Add FavSync iOS TestFlight app and CI workflow"
   git remote add origin https://github.com/<YOUR_USER>/favsync.git
   git push -u origin main
   ```
   *(Verify `git status` does NOT include `data/`, `*.p12`, `*.p8`, `*.mobileprovision`, or `*client_secret*.json`.)*

2. Base64-encode your 3 binary files on Linux:
   ```bash
   base64 -w 0 ios_dist.p12
   base64 -w 0 FavSync_AppStore.mobileprovision
   base64 -w 0 AuthKey_XXXXXXXXXX.p8
   ```

3. In GitHub → **Settings → Secrets and variables → Actions → Secrets**, add these 7 **Repository secrets**:

| Secret Name | Value |
|---|---|
| `APPLE_CERTIFICATE_BASE64` | Base64 output of `ios_dist.p12` |
| `APPLE_CERTIFICATE_PASSWORD` | Password you set for `ios_dist.p12` |
| `APPLE_PROVISIONING_PROFILE_BASE64` | Base64 output of `FavSync_AppStore.mobileprovision` |
| `APPLE_TEAM_ID` | Your 10-character Apple Developer Team ID |
| `ASC_KEY_ID` | App Store Connect API Key ID |
| `ASC_ISSUER_ID` | App Store Connect API Issuer ID (UUID) |
| `ASC_KEY_P8_BASE64` | Base64 output of `AuthKey_XXXXXXXXXX.p8` |

*(Optional: If you chose a different Bundle ID than `com.jingxitang.favsync`, add a Repository **Variable** named `IOS_BUNDLE_ID`.)*

---

## Step 4 — Build & Install via TestFlight

1. Open your GitHub repo → **Actions** tab → **Build & Upload iOS App to TestFlight** → click **Run workflow**.
2. Wait ~4–6 minutes for the `macos-15` runner to archive, sign, and upload the `.ipa`.
3. In **App Store Connect → FavSync → TestFlight**, wait ~5–10 minutes for Apple to finish processing the build, add yourself to an **Internal Testing** group (no App Review required for internal testers!), and install **FavSync** via the **TestFlight** app on your iPhone.
