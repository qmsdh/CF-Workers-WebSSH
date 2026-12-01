import test from 'node:test';
import assert from 'node:assert/strict';
import {
  clearPortablePasswordKeyCache,
  decryptPasswordResult,
  derivePortablePasswordKey,
  encryptPassword,
  isEncryptedPassword,
} from '../frontend/src/password-crypto.ts';
import {
  historyKey,
  mergeSyncedHistory,
  normalizeHistory,
  type HistoryEntry,
} from '../frontend/src/history.ts';
import {
  buildAccessPasswordHeaders,
  clearSyncKeyCache,
  decryptSyncBlob,
  encryptSyncBlob,
  enqueueRemoteSync,
  fetchRemoteSync,
  parseDecryptedSyncPayload,
  pushRemoteSync,
} from '../frontend/src/kv-sync.ts';

function makeProfile(overrides: Partial<HistoryEntry> = {}): HistoryEntry {
  return {
    id: 'id-1',
    host: 'example.com',
    port: 22,
    username: 'root',
    authMethod: 'password',
    initialCommand: '',
    termType: 'xterm-256color',
    encoding: 'utf-8',
    fingerprint: '',
    updatedAt: 1_700_000_000_000,
    ...overrides,
  };
}

test('v2 portable terminal passwords encrypt on Device A and decrypt on Device B with ACCESS_PASSWORD', async () => {
  const accessPassword = '强密码-CrossDevice-2026!';
  const context = historyKey('ssh.example.com', 2222, 'ubuntu');

  // Device A encrypts SSH terminal password
  clearPortablePasswordKeyCache();
  const keyA = await derivePortablePasswordKey(accessPassword);
  const envelope = await encryptPassword('my-ssh-terminal-secret-密码!', keyA, context, 2);
  assert.equal(envelope.v, 2);
  assert.equal(isEncryptedPassword(envelope), true);

  // Device B derives key from scratch using the same ACCESS_PASSWORD
  clearPortablePasswordKeyCache();
  const keyB = await derivePortablePasswordKey(accessPassword);
  const decrypted = await decryptPasswordResult(envelope, keyB, context, 2);
  assert.deepEqual(decrypted, { ok: true, password: 'my-ssh-terminal-secret-密码!' });

  // Wrong ACCESS_PASSWORD fails cleanly
  const wrongKey = await derivePortablePasswordKey('different-access-password');
  const wrongDecrypted = await decryptPasswordResult(envelope, wrongKey, context, 2);
  assert.deepEqual(wrongDecrypted, { ok: false, password: '' });

  // Wrong host/user context (AAD mismatch) fails cleanly
  const wrongContext = await decryptPasswordResult(envelope, keyB, historyKey('other.example.com', 2222, 'ubuntu'), 2);
  assert.deepEqual(wrongContext, { ok: false, password: '' });

  // Version mismatch rejected cleanly
  const wrongVersion = await decryptPasswordResult(envelope, keyB, context, 1);
  assert.deepEqual(wrongVersion, { ok: false, password: '' });
});

test('v1 local password can be migrated to v2 portable password and tie-breaking prefers v2', async () => {
  const localKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const portableKey = await derivePortablePasswordKey('shared-access-pass');
  const context = historyKey('server.example.com', 22, 'admin');

  const v1Envelope = await encryptPassword('ssh-pass-123', localKey, context, 1);
  const decV1 = await decryptPasswordResult(v1Envelope, localKey, context, 1);
  assert.deepEqual(decV1, { ok: true, password: 'ssh-pass-123' });

  const v2Envelope = await encryptPassword(decV1.password, portableKey, context, 2);
  const localOld = makeProfile({
    host: 'server.example.com',
    username: 'admin',
    passwordEncrypted: v1Envelope,
    updatedAt: 1_700_000_000_000,
  });
  const remoteUpgraded = makeProfile({
    host: 'server.example.com',
    username: 'admin',
    passwordEncrypted: v2Envelope,
    updatedAt: 1_700_000_000_000,
  });

  // Even when Device B puts its unreadable v1 entry first with identical timestamp,
  // normalizeHistory selects the portable v2 revision.
  const merged = normalizeHistory([localOld, remoteUpgraded]);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].passwordEncrypted?.v, 2);

  // A strictly newer revision that deliberately cleared the password still wins.
  const newerCleared = makeProfile({
    host: 'server.example.com',
    username: 'admin',
    passwordEncrypted: undefined,
    updatedAt: 1_700_000_005_000,
  });
  const afterClear = normalizeHistory([remoteUpgraded, newerCleared]);
  assert.equal(afterClear.length, 1);
  assert.equal(afterClear[0].passwordEncrypted, undefined);
});

test('mergeSyncedHistory respects deletion tombstones across devices and allows re-adding later', () => {
  const now = 1_700_000_100_000;
  const keyA = historyKey('a.example.com', 22, 'root');
  const keyB = historyKey('b.example.com', 22, 'root');

  const deviceBLocal = [
    makeProfile({ id: 'a', host: 'a.example.com', updatedAt: now - 10_000 }),
    makeProfile({ id: 'b', host: 'b.example.com', updatedAt: now - 5_000 }),
  ];
  // Device A deleted host A at `now - 2000`
  const remoteProfiles = [
    makeProfile({ id: 'b', host: 'b.example.com', updatedAt: now - 5_000 }),
  ];
  const remoteDeleted = { [keyA]: now - 2_000 };

  const merged = mergeSyncedHistory(deviceBLocal, {}, remoteProfiles, remoteDeleted, now);
  assert.deepEqual(merged.profiles.map((p) => p.host), ['b.example.com']);
  assert.equal(merged.deleted[keyA], now - 2_000);

  // Later, user reconnects to host A at `now + 1000` — profile reappears and tombstone clears.
  const readded = mergeSyncedHistory(
    [...merged.profiles, makeProfile({ id: 'a2', host: 'a.example.com', updatedAt: now + 1_000 })],
    merged.deleted,
    remoteProfiles,
    remoteDeleted,
    now + 2_000,
  );
  assert.deepEqual(readded.profiles.map((p) => p.host), ['a.example.com', 'b.example.com']);
  assert.equal(readded.deleted[keyA], undefined);
  assert.equal(readded.deleted[keyB], undefined);
});

test('kv-sync supports non-ASCII ACCESS_PASSWORD headers, v1/v2 payloads, error discrimination, and serialized pushes', async () => {
  assert.deepEqual(buildAccessPasswordHeaders('ascii-Pass_123!'), { 'X-Access-Password': 'ascii-Pass_123!' });
  const unicodeHeaders = buildAccessPasswordHeaders('中文访问密码🔐');
  assert.equal('X-Access-Password' in unicodeHeaders, false);
  assert.ok(typeof unicodeHeaders['X-Access-Password-B64'] === 'string');
  const decoded = new TextDecoder().decode(Uint8Array.from(atob(unicodeHeaders['X-Access-Password-B64']), (c) => c.charCodeAt(0)));
  assert.equal(decoded, '中文访问密码🔐');

  // Round-trip sync blob encryption/decryption
  clearSyncKeyCache();
  const v2Json = JSON.stringify({ v: 2, profiles: [makeProfile()], deleted: { 'root@old.example.com:22': 1_700_000_000_000 } });
  const blob = await encryptSyncBlob(v2Json, '中文访问密码🔐');
  assert.match(blob, /^v1\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+$/);
  clearSyncKeyCache();
  const decrypted = await decryptSyncBlob(blob, '中文访问密码🔐');
  assert.equal(decrypted, v2Json);
  const parsedV2 = parseDecryptedSyncPayload(decrypted!);
  assert.equal(parsedV2?.formatVersion, 2);
  assert.equal(parsedV2?.profiles.length, 1);

  // Legacy array format remains readable
  const parsedV1 = parseDecryptedSyncPayload(JSON.stringify([makeProfile()]));
  assert.equal(parsedV1?.formatVersion, 1);
  assert.equal(parsedV1?.profiles.length, 1);
  assert.deepEqual(parsedV1?.deleted, {});

  // Mock fetch to verify fetchRemoteSync status discrimination & push serialization
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = (async () => new Response(JSON.stringify({ blob: null }), { status: 200 })) as typeof fetch;
    assert.deepEqual(await fetchRemoteSync('secret'), { status: 'empty' });

    globalThis.fetch = (async () => new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 })) as typeof fetch;
    assert.deepEqual(await fetchRemoteSync('secret'), { status: 'unauthorized' });

    globalThis.fetch = (async () => new Response(JSON.stringify({ error: 'Unavailable' }), { status: 503 })) as typeof fetch;
    assert.deepEqual(await fetchRemoteSync('secret'), { status: 'error' });

    globalThis.fetch = (async () => new Response(JSON.stringify({ blob }), { status: 200 })) as typeof fetch;
    assert.deepEqual(await fetchRemoteSync('wrong-password'), { status: 'decrypt_failed' });
    const okResult = await fetchRemoteSync('中文访问密码🔐');
    assert.equal(okResult.status, 'ok');

    // Serialized push queue coalesces bursts and finishes with latest snapshot
    const pushedBlobs: string[] = [];
    globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      await new Promise((r) => setTimeout(r, 15));
      const parsed = JSON.parse(String(init?.body)) as { blob: string };
      pushedBlobs.push(parsed.blob);
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as typeof fetch;

    const p1 = enqueueRemoteSync('secret', [makeProfile({ id: 'first' })], {});
    const p2 = enqueueRemoteSync('secret', [makeProfile({ id: 'second' })], {});
    const p3 = enqueueRemoteSync('secret', [makeProfile({ id: 'third' })], {});
    await Promise.all([p1, p2, p3]);
    assert.ok(pushedBlobs.length >= 1 && pushedBlobs.length <= 2);
    const finalDecrypted = await decryptSyncBlob(pushedBlobs[pushedBlobs.length - 1], 'secret');
    assert.ok(finalDecrypted?.includes('"third"'));

    assert.equal(await pushRemoteSync('secret', [makeProfile()], {}), 'ok');
  } finally {
    globalThis.fetch = originalFetch;
  }
});
