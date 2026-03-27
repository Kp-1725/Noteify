const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64Url(bytes) {
  let binary = "";
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function fromBase64Url(value) {
  const padded = value
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);

  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }

  return bytes;
}

export function encodeBytes(value) {
  return toBase64Url(value);
}

export function decodeBytes(value) {
  return fromBase64Url(value);
}

export async function generateNoteKey() {
  const cryptoKey = await crypto.subtle.generateKey(
    {
      name: "AES-GCM",
      length: 256,
    },
    true,
    ["encrypt", "decrypt"],
  );

  const rawKey = new Uint8Array(
    await crypto.subtle.exportKey("raw", cryptoKey),
  );

  return {
    cryptoKey,
    encodedKey: toBase64Url(rawKey),
  };
}

export async function importNoteKey(encodedKey) {
  return crypto.subtle.importKey(
    "raw",
    fromBase64Url(encodedKey),
    {
      name: "AES-GCM",
    },
    true,
    ["encrypt", "decrypt"],
  );
}

export async function encryptText(plaintext, cryptoKey) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
    },
    cryptoKey,
    encoder.encode(plaintext),
  );

  return {
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ciphertext)),
  };
}

export async function decryptText(ciphertext, iv, cryptoKey) {
  const plaintextBytes = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64Url(iv),
    },
    cryptoKey,
    fromBase64Url(ciphertext),
  );

  return decoder.decode(plaintextBytes);
}

export function parseShareHash(hashValue) {
  if (!hashValue || !hashValue.startsWith("#")) {
    return { noteId: "", key: "" };
  }

  const params = new URLSearchParams(hashValue.slice(1));
  return {
    noteId: params.get("note") ?? "",
    key: params.get("key") ?? "",
  };
}

export async function encryptFile(file, cryptoKey) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const fileBytes = new Uint8Array(await file.arrayBuffer());
  const encryptedBytes = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
    },
    cryptoKey,
    fileBytes,
  );

  return {
    iv: toBase64Url(iv),
    ciphertext: new Uint8Array(encryptedBytes),
    mimeType: file.type || "application/octet-stream",
    originalName: file.name,
  };
}

export async function decryptFileAttachment(ciphertext, iv, cryptoKey) {
  const decryptedBytes = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64Url(iv),
    },
    cryptoKey,
    fromBase64Url(ciphertext),
  );

  return new Uint8Array(decryptedBytes);
}

export async function deriveKeyFromPassKey(passKey) {
  if (!passKey) return null;

  const passKeyBuffer = encoder.encode(passKey);
  const derivedBuffer = await crypto.subtle.digest("SHA-256", passKeyBuffer);

  return crypto.subtle.importKey(
    "raw",
    derivedBuffer,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
}

export async function mixKeys(mainKey, passKeyDerived) {
  if (!passKeyDerived) return mainKey;

  const mainKeyRaw = new Uint8Array(
    await crypto.subtle.exportKey("raw", mainKey),
  );
  const passKeyRaw = new Uint8Array(
    await crypto.subtle.exportKey("raw", passKeyDerived),
  );

  const mixed = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    mixed[i] = mainKeyRaw[i] ^ passKeyRaw[i];
  }

  return crypto.subtle.importKey("raw", mixed, { name: "AES-GCM" }, true, [
    "encrypt",
    "decrypt",
  ]);
}

export async function getUserIP() {
  try {
    const response = await fetch("https://api.ipify.org?format=json");
    const data = await response.json();
    return data.ip;
  } catch {
    return "unknown";
  }
}
