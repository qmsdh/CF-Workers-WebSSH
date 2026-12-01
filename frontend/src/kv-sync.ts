// Cross-device connection-list sync backed by Cloudflare KV.
//
// The AES-GCM key is derived from the shared ACCESS_PASSWORD via PBKDF2, so
// every device that knows the access password derives the identical key —
// unlike the per-device, non-extractable key in history-key.ts. The entire
// serialized sync payload (profiles + deletion tombstones) is encrypted
// client-side before it ever reaches the Worker; the server only ever stores
// and returns opaque ciphertext.

const SALT_STRING = 'cf-workers-webssh/kv-sync/salt/v1';
const PBKDF2_ITERATIONS = 210_000;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const MAX_PLAINTEXT_BYTES = 512 * 1024;
const MAX_REQUEST_BYTES = 768_000;
const SYNC_TIMEOUT_MS = 8_000;

export interface RemoteSyncPayload {
  v: 2;
  profiles: unknown[];
  deleted: Record<string, number>;
}

export type RemoteSyncFetchResult =
  | { status: 'ok'; profiles: unknown[]; deleted: Record<string, number>; formatVersion: 1 | 2 }
  | { status: 'empty' }
  | { status: 'decrypt_failed' }
  | { status: 'unauthorized' }
  | { status: 'error' };

export type RemoteSyncPushResult = 'ok' | 'unauthorized' | 'error';

let cachedKeyPassword: string | null = null;
let cachedKeyPromise: Promise<CryptoKey> | null = null;

interface QueuedSyncPush {
  password: string;
  profiles: unknown[];
  deleted: Record<string, number>;
}

let pendingSyncPush: QueuedSyncPush | null = null;
let syncPushRunning: Promise<void> | null = null;

function encodeBase64(bytes: Uint8Array): string {
  const chunks: string[] = [];
  const step = 8192;
  for (let offset = 0; offset < bytes.length; offset += step) {
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + step)));
  }
  return btoa(chunks.join(''));
}

function encodeBase64Url(bytes: Uint8Array): string {
  return encodeBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeBase64Url(value: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) return null;
  try {
    const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4);
    const binary = atob(padded);
    const buffer = new ArrayBuffer(binary.length);
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return encodeBase64Url(bytes) === value ? bytes : null;
  } catch {
    return null;
  }
}

async function fetchWithTimeout(input: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  if (typeof AbortController === 'undefined') {
    return fetch(input, init);
  }
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(input, { ...init, signal: controller.signal });
  } finally {
    globalThis.clearTimeout(timer);
  }
}

/**
 * Builds the authentication header for `/api/connections`. Printable ASCII
 * passwords use `X-Access-Password` directly; passwords containing non-ASCII
 * Unicode characters use UTF-8 Base64 in `X-Access-Password-B64` so Fetch's
 * ByteString header validation never throws.
 */
export function buildAccessPasswordHeaders(password: string): Record<string, string> {
  if (/^[\x20-\x7e]*$/.test(password)) {
    return { 'X-Access-Password': password };
  }
  return { 'X-Access-Password-B64': encodeBase64(new TextEncoder().encode(password)) };
}

function deriveSyncKey(password: string): Promise<CryptoKey> {
  if (cachedKeyPassword === password && cachedKeyPromise) return cachedKeyPromise;
  cachedKeyPassword = password;
  const promise = (async () => {
    const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: new TextEncoder().encode(SALT_STRING), iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  })();
  cachedKeyPromise = promise;
  void promise.catch(() => {
    if (cachedKeyPromise === promise) {
      cachedKeyPassword = null;
      cachedKeyPromise = null;
    }
  });
  return promise;
}

export function clearSyncKeyCache(): void {
  cachedKeyPassword = null;
  cachedKeyPromise = null;
}

export async function encryptSyncBlob(plaintext: string, password: string): Promise<string> {
  const key = await deriveSyncKey(password);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: TAG_BYTES * 8 },
    key,
    new TextEncoder().encode(plaintext),
  ));
  return `v1.${encodeBase64Url(iv)}.${encodeBase64Url(ciphertext)}`;
}

export async function decryptSyncBlob(blob: string, password: string): Promise<string | null> {
  const parts = blob.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return null;
  const iv = decodeBase64Url(parts[1]);
  const ciphertext = decodeBase64Url(parts[2]);
  if (!iv || iv.length !== IV_BYTES || !ciphertext || ciphertext.length < TAG_BYTES) return null;
  try {
    const key = await deriveSyncKey(password);
    const plaintext = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, tagLength: TAG_BYTES * 8 },
      key,
      ciphertext,
    ));
    return new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
  } catch {
    return null;
  }
}

export function parseDecryptedSyncPayload(plaintext: string): {
  profiles: unknown[];
  deleted: Record<string, number>;
  formatVersion: 1 | 2;
} | null {
  try {
    const parsed: unknown = JSON.parse(plaintext);
    if (Array.isArray(parsed)) {
      return { profiles: parsed, deleted: {}, formatVersion: 1 };
    }
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const record = parsed as Partial<RemoteSyncPayload>;
      if (record.v === 2 && Array.isArray(record.profiles)) {
        const deleted = record.deleted && typeof record.deleted === 'object' && !Array.isArray(record.deleted)
          ? record.deleted
          : {};
        return { profiles: record.profiles, deleted, formatVersion: 2 };
      }
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Fetches and decrypts the remote connection list and deletion tombstones.
 * Returns a discriminated status so callers never overwrite KV with an empty
 * local list after a transient network error.
 */
export async function fetchRemoteSync(password: string): Promise<RemoteSyncFetchResult> {
  try {
    const response = await fetchWithTimeout('/api/connections', {
      method: 'GET',
      headers: { ...buildAccessPasswordHeaders(password), Accept: 'application/json' },
    }, SYNC_TIMEOUT_MS);
    if (response.status === 401) return { status: 'unauthorized' };
    if (!response.ok) return { status: 'error' };
    const payload = await response.json() as { blob?: string | null };
    if (!payload.blob) return { status: 'empty' };
    const decrypted = await decryptSyncBlob(payload.blob, password);
    if (!decrypted) return { status: 'decrypt_failed' };
    const parsed = parseDecryptedSyncPayload(decrypted);
    if (!parsed) return { status: 'decrypt_failed' };
    return { status: 'ok', ...parsed };
  } catch {
    return { status: 'error' };
  }
}

/**
 * Pushes the encrypted connection list + deletion tombstones to KV.
 * Never throws — returns a status code so callers can react cleanly.
 */
export async function pushRemoteSync(
  password: string,
  profiles: unknown[],
  deleted: Record<string, number> = {},
): Promise<RemoteSyncPushResult> {
  try {
    const payload: RemoteSyncPayload = { v: 2, profiles, deleted };
    const serialized = JSON.stringify(payload);
    if (new TextEncoder().encode(serialized).length > MAX_PLAINTEXT_BYTES) return 'error';
    const blob = await encryptSyncBlob(serialized, password);
    const body = JSON.stringify({ blob });
    if (new TextEncoder().encode(body).length > MAX_REQUEST_BYTES) return 'error';
    const response = await fetchWithTimeout('/api/connections', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...buildAccessPasswordHeaders(password) },
      body,
    }, SYNC_TIMEOUT_MS);
    if (response.status === 401) return 'unauthorized';
    return response.ok ? 'ok' : 'error';
  } catch {
    return 'error';
  }
}

/**
 * Serialized latest-wins sync queue: rapid mutations (e.g. host-key update
 * followed immediately by profile save) coalesce and push in order so an older
 * request can never overwrite a newer one in KV.
 */
export function enqueueRemoteSync(
  password: string,
  profiles: unknown[],
  deleted: Record<string, number>,
  onUnauthorized?: () => void,
): Promise<void> {
  pendingSyncPush = {
    password,
    profiles: [...profiles],
    deleted: { ...deleted },
  };
  if (!syncPushRunning) {
    syncPushRunning = (async () => {
      while (pendingSyncPush) {
        const next = pendingSyncPush;
        pendingSyncPush = null;
        const result = await pushRemoteSync(next.password, next.profiles, next.deleted);
        if (result === 'unauthorized') {
          pendingSyncPush = null;
          onUnauthorized?.();
          break;
        }
      }
    })().finally(() => {
      syncPushRunning = null;
    });
  }
  return syncPushRunning;
}

/** Waits up to `timeoutMs` for any in-flight KV push to settle (e.g. before logout). */
export async function flushPendingRemoteSync(timeoutMs = 2_000): Promise<void> {
  if (!syncPushRunning) return;
  await Promise.race([
    syncPushRunning,
    new Promise<void>((resolve) => { globalThis.setTimeout(resolve, timeoutMs); }),
  ]);
}
