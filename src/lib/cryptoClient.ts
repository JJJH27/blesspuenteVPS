import { p256 } from '@noble/curves/nist.js';
import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import type { EncryptedEnvelope } from '../types/blockchain';

interface ActiveCryptoSession {
  sessionId: string;
  aesKey?: CryptoKey;
  rawAesKey?: Uint8Array;
  algorithm: string;
  expiresAtMs: number;
}

let cachedSession: ActiveCryptoSession | null = null;
let handshakePromise: Promise<ActiveCryptoSession> | null = null;

function hasWebCryptoSubtle(): boolean {
  return (
    typeof globalThis !== 'undefined' &&
    typeof globalThis.crypto !== 'undefined' &&
    typeof globalThis.crypto.subtle !== 'undefined' &&
    typeof globalThis.crypto.subtle.generateKey === 'function' &&
    typeof globalThis.crypto.subtle.encrypt === 'function' &&
    typeof globalThis.crypto.subtle.digest === 'function'
  );
}

function getRandomBytes(length: number): Uint8Array<ArrayBuffer> {
  const buf = new ArrayBuffer(length);
  const bytes = new Uint8Array(buf);
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(bytes);
    return bytes;
  }
  for (let i = 0; i < length; i++) {
    bytes[i] = Math.floor(Math.random() * 256);
  }
  return bytes;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  return bytesToBase64(new Uint8Array(buffer));
}

function base64ToUint8Array(base64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(base64);
  const buf = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function computeSha256Hex(text: string): Promise<string> {
  const data = new TextEncoder().encode(text);
  if (hasWebCryptoSubtle()) {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', data);
    return bytesToHex(new Uint8Array(digest));
  }
  return bytesToHex(sha256(data));
}

async function establishSessionWithWebCrypto(): Promise<ActiveCryptoSession> {
  const clientKeyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );

  const clientPublicRaw = await globalThis.crypto.subtle.exportKey('raw', clientKeyPair.publicKey);
  const clientPublicKey = arrayBufferToBase64(clientPublicRaw);

  const response = await fetch('/api/crypto/handshake', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ clientPublicKey }),
  });

  if (!response.ok) {
    const errBody = (await response.json().catch(() => ({}))) as { error?: string };
    throw new Error(errBody.error || 'No se pudo establecer el canal cifrado ECDH.');
  }

  const { sessionId, serverPublicKey, algorithm, expiresAt } = (await response.json()) as {
    sessionId: string;
    serverPublicKey: string;
    algorithm: string;
    expiresAt: string;
  };

  const serverPubBytes = base64ToUint8Array(serverPublicKey);
  const importedServerPub = await globalThis.crypto.subtle.importKey(
    'raw',
    serverPubBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const sharedBits = await globalThis.crypto.subtle.deriveBits(
    { name: 'ECDH', public: importedServerPub },
    clientKeyPair.privateKey,
    256
  );

  const hkdfKey = await globalThis.crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  const aesKey = await globalThis.crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode('terrabridge-ecdh-salt-v1'),
      info: new TextEncoder().encode(`terrabridge-session-${sessionId}`),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const session: ActiveCryptoSession = {
    sessionId,
    aesKey,
    algorithm,
    expiresAtMs: new Date(expiresAt).getTime(),
  };
  cachedSession = session;
  return session;
}

/**
 * Pure-JS fallback for non-secure HTTP origins (e.g. accessing via LAN IP http://192.168.x.x:3000)
 * where browsers disable window.crypto.subtle. Produces wire-identical ECDH P-256 + HKDF-SHA256 + AES-256-GCM.
 */
async function establishSessionWithNobleFallback(): Promise<ActiveCryptoSession> {
  const clientSecretKey = p256.utils.randomSecretKey();
  const clientPublicRaw = p256.getPublicKey(clientSecretKey, false);
  const clientPublicKey = bytesToBase64(clientPublicRaw);

  const response = await fetch('/api/crypto/handshake', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ clientPublicKey }),
  });

  if (!response.ok) {
    const errBody = (await response.json().catch(() => ({}))) as { error?: string };
    throw new Error(errBody.error || 'No se pudo establecer el canal cifrado ECDH.');
  }

  const { sessionId, serverPublicKey, algorithm, expiresAt } = (await response.json()) as {
    sessionId: string;
    serverPublicKey: string;
    algorithm: string;
    expiresAt: string;
  };

  const serverPubBytes = base64ToUint8Array(serverPublicKey);
  const sharedPoint = p256.getSharedSecret(clientSecretKey, serverPubBytes);
  const sharedSecretX = sharedPoint.slice(1, 33);

  const rawAesKey = hkdf(
    sha256,
    sharedSecretX,
    new TextEncoder().encode('terrabridge-ecdh-salt-v1'),
    new TextEncoder().encode(`terrabridge-session-${sessionId}`),
    32
  );

  const session: ActiveCryptoSession = {
    sessionId,
    rawAesKey,
    algorithm,
    expiresAtMs: new Date(expiresAt).getTime(),
  };
  cachedSession = session;
  return session;
}

async function establishSession(): Promise<ActiveCryptoSession> {
  if (hasWebCryptoSubtle()) {
    return establishSessionWithWebCrypto();
  }
  return establishSessionWithNobleFallback();
}

export async function getEncryptedSession(forceRefresh = false): Promise<ActiveCryptoSession> {
  if (!forceRefresh && cachedSession && cachedSession.expiresAtMs - Date.now() > 60_000) {
    return cachedSession;
  }
  if (!handshakePromise || forceRefresh) {
    handshakePromise = establishSession().finally(() => {
      handshakePromise = null;
    });
  }
  return handshakePromise;
}

export async function encryptPayload(payload: unknown, forceRefresh = false): Promise<EncryptedEnvelope> {
  const session = await getEncryptedSession(forceRefresh);
  const plaintext = JSON.stringify(payload);
  const digestHex = await computeSha256Hex(plaintext);
  const iv = getRandomBytes(12);
  const encoded = new TextEncoder().encode(plaintext);

  let fullBytes: Uint8Array;
  if (session.aesKey && hasWebCryptoSubtle()) {
    const encryptedWithTag = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      session.aesKey,
      encoded
    );
    fullBytes = new Uint8Array(encryptedWithTag);
  } else if (session.rawAesKey) {
    fullBytes = gcm(session.rawAesKey, iv).encrypt(encoded);
  } else {
    throw new Error('La sesión cifrada no contiene clave AES activa.');
  }

  const ctBytes = fullBytes.slice(0, fullBytes.length - 16);
  const tagBytes = fullBytes.slice(fullBytes.length - 16);

  return {
    sessionId: session.sessionId,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ctBytes),
    tag: bytesToBase64(tagBytes),
    sha256: digestHex,
  };
}

export async function encryptedPost<TResponse>(
  url: string,
  payload: unknown,
  headers: Record<string, string> = {},
  method: 'POST' | 'PATCH' = 'POST'
): Promise<TResponse> {
  const attempt = async (forceRefresh: boolean) => {
    const envelope = await encryptPayload(payload, forceRefresh);
    return fetch(url, {
      method,
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'BlessBridgeClient',
        ...headers,
      },
      body: JSON.stringify(envelope),
    });
  };

  let res = await attempt(false);
  if (res.status === 400) {
    const preview = (await res.clone().json().catch(() => ({}))) as { error?: string };
    if (preview.error?.includes('SESSION_EXPIRED')) {
      res = await attempt(true);
    }
  }

  const body = (await res.json().catch(() => ({}))) as TResponse & { error?: string };
  if (!res.ok) {
    throw new Error(body.error || `Error HTTP ${res.status}`);
  }
  return body;
}
