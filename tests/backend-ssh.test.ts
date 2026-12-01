import test from 'node:test';
import assert from 'node:assert/strict';
import { createTicket, isPrivateAddress, verifyTicket } from '../src/backend/security.ts';
import { parseTopSnapshot } from '../src/backend/top-parser.ts';
import { KEXInitBuilder, parseKEXInit, parseServerSigAlgs } from '../src/ssh/kex.ts';
import { SSHPacketBuilder, SSHPacketParser } from '../src/ssh/packet.ts';
import { corsResponse, isProductionHttp } from '../src/http-security.ts';

test('isPrivateAddress blocks private IPv4/IPv6 without false positives on shortened public IPv6 hextets', () => {
  // Private / reserved addresses must be blocked
  assert.equal(isPrivateAddress('127.0.0.1'), true);
  assert.equal(isPrivateAddress('10.0.0.1'), true);
  assert.equal(isPrivateAddress('192.168.1.1'), true);
  assert.equal(isPrivateAddress('169.254.169.254'), true);
  assert.equal(isPrivateAddress('::1'), true);
  assert.equal(isPrivateAddress('fc00::1'), true);
  assert.equal(isPrivateAddress('fd12:3456::1'), true);
  assert.equal(isPrivateAddress('fe80::1'), true);
  assert.equal(isPrivateAddress('ff02::1'), true);
  assert.equal(isPrivateAddress('::ffff:127.0.0.1'), true);

  // Public IPv4/IPv6 addresses must be allowed (including shortened leading-zero hextets like 0fc0:: -> fc0::)
  assert.equal(isPrivateAddress('1.1.1.1'), false);
  assert.equal(isPrivateAddress('2606:4700:4700::1111'), false);
  assert.equal(isPrivateAddress('0fc0:1::1'), false);
  assert.equal(isPrivateAddress('0fe8:1::1'), false);
  assert.equal(isPrivateAddress('00ff:1::1'), false);
});

test('session ticket signs and verifies cleanly', async () => {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const { ticket } = await createTicket(secret, '203.0.113.10');
  assert.equal(await verifyTicket(secret, ticket, '203.0.113.10'), true);
  assert.equal(await verifyTicket(secret, ticket + 'tampered', '203.0.113.10'), false);
});

test('kex parsers reject high-bit unsigned lengths without signed-overflow bypasses', () => {
  // Valid KEXINIT round-trips cleanly
  const valid = KEXInitBuilder.build();
  const parsed = parseKEXInit(valid);
  assert.ok(parsed.kexAlgorithms.includes('curve25519-sha256'));

  // EXT_INFO with nrExtensions = 0xffffffff must throw (previously signed -1 bypassed > 1024)
  const badExtCount = new Uint8Array([7, 0xff, 0xff, 0xff, 0xff]);
  assert.throws(() => parseServerSigAlgs(badExtCount), /too large/i);

  // EXT_INFO with nrExtensions = 1 and nameLen = 0xffffffff must throw (previously rewound offset!)
  const badNameLen = new Uint8Array([7, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]);
  assert.throws(() => parseServerSigAlgs(badNameLen), /Malformed EXT_INFO extension name/i);

  // KEXINIT with list length = 0xffffffff must throw
  const badKex = new Uint8Array(26);
  badKex[0] = 20;
  badKex[17] = 0xff;
  badKex[18] = 0xff;
  badKex[19] = 0xff;
  badKex[20] = 0xff;
  assert.throws(() => parseKEXInit(badKex), /exceeds packet boundary/i);
});

test('SSHPacketParser rejects empty SSH payloads and accepts valid packets', async () => {
  // Valid round-trip
  const built = await SSHPacketBuilder.build(new Uint8Array([21]), 8, null, 0);
  const parser = new SSHPacketParser();
  parser.feed(built);
  const decoded = await parser.nextPacket(8, (d) => d, false, 0);
  assert.ok(decoded);
  assert.deepEqual(decoded.payload, new Uint8Array([21]));

  // Crafted packet with packetLength = 12, paddingLength = 11 -> 0 payload bytes
  const emptyPayloadPacket = new Uint8Array(16);
  new DataView(emptyPayloadPacket.buffer).setUint32(0, 12, false);
  emptyPayloadPacket[4] = 11;
  const parser2 = new SSHPacketParser();
  parser2.feed(emptyPayloadPacket);
  await assert.rejects(() => parser2.nextPacket(8, (d) => d, false, 0), /Invalid padding length/i);
});

test('parseTopSnapshot isolates __CF_WEBSSH_NETWORK__ from top metrics and supports TiB memory', () => {
  const sample = [
    'top - 12:00:00 up 10 days,  1:00,  1 user,  load average: 0.42, 0.35, 0.28',
    '%Cpu(s):  5.0 us,  2.5 sy,  0.0 ni, 92.5 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st',
    'TiB Mem :   2.0 total,   0.5 free,   1.5 used,   0.0 buff/cache',
    'MiB Swap:  1024.0 total,  1024.0 free,     0.0 used.',
    '',
    '  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND',
    '  101 root      20   0   10000   2048   1024 S   1.2   0.1   0:01.23 sshd -D',
    '__CF_WEBSSH_NETWORK__',
    'eth0\t123456\t654321',
    '999\t1000\t2000',
  ].join('\n');

  const snapshot = parseTopSnapshot(sample, 1_700_000_000_000);
  assert.ok(snapshot);
  assert.equal(snapshot.processes.length, 1);
  assert.equal(snapshot.processes[0].pid, 101);
  assert.equal(snapshot.metrics.cpuPercent, 7.5);
  assert.deepEqual(snapshot.metrics.loadAverage, [0.42, 0.35, 0.28]);
  assert.ok(snapshot.metrics.memory);
  assert.equal(snapshot.metrics.memory.totalBytes, 2 * (1024 ** 4));
  assert.equal(snapshot.metrics.memory.usedBytes, Math.round(1.5 * (1024 ** 4)));
  assert.deepEqual(snapshot.metrics.network, [
    { iface: 'eth0', rxBytes: 123456, txBytes: 654321 },
    { iface: '999', rxBytes: 1000, txBytes: 2000 },
  ]);
});

test('corsResponse allows X-Access-Password-B64 and preserves 101 WebSocket responses', () => {
  const res = corsResponse(new Response('ok', { status: 200 }));
  assert.match(res.headers.get('Access-Control-Allow-Headers') ?? '', /X-Access-Password-B64/);

  const fakeUpgrade = { status: 101, webSocket: {}, headers: new Headers() } as unknown as Response;
  assert.equal(corsResponse(fakeUpgrade), fakeUpgrade);
});

test('isProductionHttp exempts local loopback dev servers while rejecting production HTTP', () => {
  assert.equal(isProductionHttp(new Request('http://127.0.0.1:8787/api/health', { headers: { 'CF-Connecting-IP': '127.0.0.1' } })), false);
  assert.equal(isProductionHttp(new Request('http://localhost:8787/api/health', { headers: { 'CF-Connecting-IP': '127.0.0.1' } })), false);
  assert.equal(isProductionHttp(new Request('http://[::1]:8787/api/health', { headers: { 'CF-Connecting-IP': '::1' } })), false);
  assert.equal(isProductionHttp(new Request('http://webssh.example.com/api/health', { headers: { 'CF-Connecting-IP': '203.0.113.5' } })), true);
  assert.equal(isProductionHttp(new Request('https://webssh.example.com/api/health', { headers: { 'CF-Connecting-IP': '203.0.113.5' } })), false);
});

