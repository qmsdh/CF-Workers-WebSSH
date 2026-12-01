export type EncryptedPasswordVersion = 1 | 2;

export interface EncryptedPassword {
  v: EncryptedPasswordVersion;
  iv: string;
  ciphertext: string;
}

export interface DecryptedPassword {
  ok: boolean;
  password: string;
}

const IV_BYTES = 12;
const TAG_BYTES = 16;
const MAX_PASSWORD_CHARS = 4096;
const MAX_PASSWORD_BYTES = 16_384;
const MAX_CONTEXT_CHARS = 512;
const AAD_PREFIX_V1 = 'workers-webssh/history-password/v1\0';
const AAD_PREFIX_V2 = 'workers-webssh/history-password/v2\0';
const PORTABLE_KEY_SALT = 'cf-workers-webssh/history-password/salt/v2';
const PORTABLE_KEY_ITERATIONS = 210_000;

let cachedPortableKeyPassword: string | null = null;
let cachedPortableKeyPromise: Promise<CryptoKey> | null = null;

function encodeBase64Url(bytes: Uint8Array): string {
  const chunks: string[] = [];
  const step = 8192;
  for (let offset = 0; offset < bytes.length; offset += step) {
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + step)));
  }
  return btoa(chunks.join('')).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeBase64Url(value: string, maxBytes: number): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9_-]*$/.test(value) || value.length > Math.ceil(maxBytes * 4 / 3)) return null;
  try {
    const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4);
    const binary = atob(padded);
    if (binary.length > maxBytes) return null;
    const buffer = new ArrayBuffer(binary.length);
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return encodeBase64Url(bytes) === value ? bytes : null;
  } catch {
    return null;
  }
}

function additionalData(context: string, version: EncryptedPasswordVersion): Uint8Array<ArrayBuffer> {
  if (!context || context.length > MAX_CONTEXT_CHARS) throw new Error('Invalid password encryption context');
  const prefix = version === 2 ? AAD_PREFIX_V2 : AAD_PREFIX_V1;
  return new TextEncoder().encode(`${prefix}${context}`);
}

/**
 * Derives a deterministic AES-256-GCM key from the shared ACCESS_PASSWORD using
 * a domain-separated PBKDF2 salt so encrypted terminal passwords can be synced
 * and decrypted across devices that share the same access password.
 */
export function derivePortablePasswordKey(accessPassword: string): Promise<CryptoKey> {
  if (!accessPassword) return Promise.reject(new Error('Access password is required for portable encryption'));
  if (cachedPortableKeyPassword === accessPassword && cachedPortableKeyPromise) {
    return cachedPortableKeyPromise;
  }
  cachedPortableKeyPassword = accessPassword;
  const promise = (async () => {
    const material = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(accessPassword),
      'PBKDF2',
      false,
      ['deriveKey'],
    );
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: new TextEncoder().encode(PORTABLE_KEY_SALT),
        iterations: PORTABLE_KEY_ITERATIONS,
        hash: 'SHA-256',
      },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  })();
  cachedPortableKeyPromise = promise;
  void promise.catch(() => {
    if (cachedPortableKeyPromise === promise) {
      cachedPortableKeyPassword = null;
      cachedPortableKeyPromise = null;
    }
  });
  return promise;
}

export function clearPortablePasswordKeyCache(): void {
  cachedPortableKeyPassword = null;
  cachedPortableKeyPromise = null;
}

export function isEncryptedPassword(value: unknown): value is EncryptedPassword {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const envelope = value as Partial<EncryptedPassword>;
  if (Object.keys(value).some((field) => !['v', 'iv', 'ciphertext'].includes(field))) return false;
  if ((envelope.v !== 1 && envelope.v !== 2) || typeof envelope.iv !== 'string' || typeof envelope.ciphertext !== 'string') return false;
  const iv = decodeBase64Url(envelope.iv, IV_BYTES);
  const ciphertext = decodeBase64Url(envelope.ciphertext, MAX_PASSWORD_BYTES + TAG_BYTES);
  return iv?.length === IV_BYTES && ciphertext !== null && ciphertext.length >= TAG_BYTES;
}

export async function encryptPassword(
  password: string,
  key: CryptoKey,
  context: string,
  version: EncryptedPasswordVersion = 1,
): Promise<EncryptedPassword> {
  if (password.length > MAX_PASSWORD_CHARS) throw new Error('Password is too long');
  const plaintext = new TextEncoder().encode(password);
  if (plaintext.length > MAX_PASSWORD_BYTES) throw new Error('Password is too large');
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({
    name: 'AES-GCM',
    iv,
    additionalData: additionalData(context, version),
    tagLength: TAG_BYTES * 8,
  }, key, plaintext));
  return { v: version, iv: encodeBase64Url(iv), ciphertext: encodeBase64Url(ciphertext) };
}

export async function decryptPasswordResult(
  envelope: unknown,
  key: CryptoKey,
  context: string,
  expectedVersion?: EncryptedPasswordVersion,
): Promise<DecryptedPassword> {
  if (!isEncryptedPassword(envelope)) return { ok: false, password: '' };
  if (expectedVersion !== undefined && envelope.v !== expectedVersion) return { ok: false, password: '' };
  try {
    const iv = decodeBase64Url(envelope.iv, IV_BYTES);
    const ciphertext = decodeBase64Url(envelope.ciphertext, MAX_PASSWORD_BYTES + TAG_BYTES);
    if (!iv || !ciphertext) return { ok: false, password: '' };
    const plaintext = new Uint8Array(await crypto.subtle.decrypt({
      name: 'AES-GCM',
      iv,
      additionalData: additionalData(context, envelope.v),
      tagLength: TAG_BYTES * 8,
    }, key, ciphertext));
    if (plaintext.length > MAX_PASSWORD_BYTES) return { ok: false, password: '' };
    const password = new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
    return password.length <= MAX_PASSWORD_CHARS
      ? { ok: true, password }
      : { ok: false, password: '' };
  } catch {
    return { ok: false, password: '' };
  }
}

export async function decryptPassword(
  envelope: unknown,
  key: CryptoKey,
  context: string,
  expectedVersion?: EncryptedPasswordVersion,
): Promise<string> {
  return (await decryptPasswordResult(envelope, key, context, expectedVersion)).password;
}
