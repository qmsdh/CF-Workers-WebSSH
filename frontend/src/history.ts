import type { EncryptedPassword } from './password-crypto';

export type HistoryAuthMethod = 'password' | 'publickey';

export interface HistoryEntry {
  id: string;
  host: string;
  port: number;
  username: string;
  authMethod: HistoryAuthMethod;
  passwordEncrypted?: EncryptedPassword;
  initialCommand: string;
  termType: string;
  encoding: string;
  fingerprint: string;
  updatedAt: number;
}

export type DeletedHistoryMap = Record<string, number>;

const MAX_TOMBSTONE_COUNT = 500;
const MAX_TOMBSTONE_AGE_MS = 180 * 24 * 60 * 60 * 1000;
const MAX_TIMESTAMP_MS = 8_640_000_000_000_000;

function passwordPortabilityRank(entry: HistoryEntry): number {
  if (entry.passwordEncrypted?.v === 2) return 2;
  if (entry.passwordEncrypted?.v === 1) return 1;
  return 0;
}

export function historyKey(host: string, port: number, username: string): string {
  return `${username}@${host.toLowerCase()}:${port}`;
}

export function historyLabel(host: string, port: number, username: string): string {
  const displayHost = host.includes(':') ? `[${host}]` : host;
  return `${username}@${displayHost}:${port}`;
}

export function normalizeHistory<T extends HistoryEntry>(entries: T[]): T[] {
  const unique = new Map<string, T>();
  const sorted = [...entries].sort((left, right) => {
    if (right.updatedAt !== left.updatedAt) return right.updatedAt - left.updatedAt;
    const rankDiff = passwordPortabilityRank(right) - passwordPortabilityRank(left);
    if (rankDiff !== 0) return rankDiff;
    return (right.fingerprint ? 1 : 0) - (left.fingerprint ? 1 : 0);
  });
  for (const entry of sorted) {
    const key = historyKey(entry.host, entry.port, entry.username);
    if (!unique.has(key)) unique.set(key, entry);
  }
  return [...unique.values()];
}

export function upsertHistory<T extends HistoryEntry>(entries: T[], entry: T): T[] {
  const key = historyKey(entry.host, entry.port, entry.username);
  return [entry, ...entries.filter((item) => historyKey(item.host, item.port, item.username) !== key)];
}

export function upsertHistoryIfNewer<T extends HistoryEntry>(entries: T[], entry: T, now = Date.now()): { entries: T[]; applied: boolean } {
  const key = historyKey(entry.host, entry.port, entry.username);
  const existing = entries.find((item) => historyKey(item.host, item.port, item.username) === key);
  // Future timestamps can result from clock changes or edited browser storage;
  // they must not permanently block a newly completed connection.
  if (existing && existing.updatedAt >= entry.updatedAt && existing.updatedAt <= now) {
    return { entries: normalizeHistory(entries), applied: false };
  }
  return { entries: normalizeHistory(upsertHistory(entries, entry)), applied: true };
}

export function sanitizeDeletedHistory(value: unknown, now = Date.now()): DeletedHistoryMap {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  const minTimestamp = Math.max(0, now - MAX_TOMBSTONE_AGE_MS);
  const entries = Object.entries(value as Record<string, unknown>)
    .filter((pair): pair is [string, number] => (
      typeof pair[0] === 'string'
      && pair[0].length >= 1
      && pair[0].length <= 512
      && typeof pair[1] === 'number'
      && Number.isFinite(pair[1])
      && pair[1] >= minTimestamp
      && pair[1] <= MAX_TIMESTAMP_MS
    ))
    .sort((left, right) => right[1] - left[1])
    .slice(0, MAX_TOMBSTONE_COUNT);
  return Object.fromEntries(entries);
}

export function mergeDeletedHistory(local: DeletedHistoryMap, remote: DeletedHistoryMap, now = Date.now()): DeletedHistoryMap {
  const combined: DeletedHistoryMap = {};
  for (const [key, timestamp] of [...Object.entries(local), ...Object.entries(remote)]) {
    if (combined[key] === undefined || timestamp > combined[key]) {
      combined[key] = timestamp;
    }
  }
  return sanitizeDeletedHistory(combined, now);
}

export function mergeSyncedHistory<T extends HistoryEntry>(
  localProfiles: T[],
  localDeleted: DeletedHistoryMap,
  remoteProfiles: T[],
  remoteDeleted: DeletedHistoryMap,
  now = Date.now(),
): { profiles: T[]; deleted: DeletedHistoryMap } {
  const mergedDeleted = mergeDeletedHistory(localDeleted, remoteDeleted, now);
  const mergedProfiles = normalizeHistory([...localProfiles, ...remoteProfiles]);
  const survivingProfiles: T[] = [];
  for (const profile of mergedProfiles) {
    const key = historyKey(profile.host, profile.port, profile.username);
    const deletedAt = mergedDeleted[key];
    if (deletedAt !== undefined && deletedAt >= profile.updatedAt) {
      continue;
    }
    if (deletedAt !== undefined && profile.updatedAt > deletedAt) {
      delete mergedDeleted[key];
    }
    survivingProfiles.push(profile);
  }
  return { profiles: survivingProfiles, deleted: mergedDeleted };
}
