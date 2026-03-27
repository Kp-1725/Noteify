# CipherDrop MVP (24hr Hackathon)

A Firebase-backed pastebin MVP where note content is encrypted in the browser using Web Crypto before upload.

## What this MVP includes

- Google login with Firebase Auth
- Client-side AES-GCM encryption with Web Crypto API
- Shareable links with key in URL fragment (`#note=...&key=...`)
- Firestore storage of ciphertext only
- User-defined expiration time per note
- Scheduled Cloud Function to purge expired notes
- Firestore and Storage rules starter files

## Security model (important)

- Server stores only ciphertext, IV, and metadata.
- Decryption key is generated in browser and never stored on server.
- Shared key is sent in URL fragment, which is not included in HTTP requests.
- Expired notes are blocked on read and removed by scheduled backend cleanup.

## Quick start

1. Install dependencies.

```bash
cd app
npm install
```

2. Create env file.

- Copy `.env.example` to `.env.local`
- Fill all `VITE_FIREBASE_*` values from Firebase project settings.

3. Run frontend.

```bash
npm run dev
```

## Firebase setup

1. Create a Firebase project.
2. Enable Authentication -> Google provider.
3. Create Firestore database.
4. Apply rules from `firestore.rules`.
5. (Optional stretch) Enable Storage and apply `storage.rules`.

## Deploy cleanup function (self-destruct)

1. Install Firebase CLI and log in.
2. From `app/functions`, install dependencies.

```bash
cd functions
npm install
```

3. Initialize Firebase functions in this folder if not already initialized (`firebase init functions`).
4. Deploy scheduler function:

```bash
firebase deploy --only functions
```

Function in `functions/index.js` removes expired notes every 10 minutes.

## Firestore TTL recommendation

Also enable Firestore TTL on `notes.expiresAt` for defense in depth. The scheduler gives predictable cleanup during hackathon demos.

## Stretch goal: encrypted attachments

`src/lib/crypto.js` includes `encryptFile()` helper. For file upload MVP:

1. Encrypt file in browser.
2. Upload encrypted bytes to `notes/{noteId}/{file}` in Storage.
3. Save only encrypted file metadata in Firestore.
4. Delete attachment objects in expiration cleanup function.

## Secrets management

- Use Google Secret Manager for any server-side keys (APIs, webhook secrets, email provider secrets).
- Do not hardcode secrets in source files.
- Do not store passkeys or private auth material in this app; delegate to Firebase/Auth provider.
