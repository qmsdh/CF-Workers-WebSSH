import test from 'node:test';
import assert from 'node:assert/strict';
import { WebSocketReconnectManager, type ReconnectLogEntry } from '../frontend/src/ws-reconnect.ts';

class FakeWebSocket extends EventTarget {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;

  readyState: number;
  closedWith: { code?: number; reason?: string } | null = null;

  constructor(initialState = FakeWebSocket.OPEN) {
    super();
    this.readyState = initialState;
  }

  close(code?: number, reason?: string): void {
    this.closedWith = { code, reason };
    this.readyState = FakeWebSocket.CLOSED;
    this.dispatchClose(code ?? 1000, reason ?? '');
  }

  dispatchOpen(): void {
    this.readyState = FakeWebSocket.OPEN;
    this.dispatchEvent(new Event('open'));
  }

  dispatchClose(code: number, reason = ''): void {
    this.readyState = FakeWebSocket.CLOSED;
    const event = Object.assign(new Event('close'), { code, reason });
    this.dispatchEvent(event);
  }
}

test('WebSocketReconnectManager handles unexpected drops, normal closes, already-closed reconnect sockets, and reset', async () => {
  const originalWebSocket = globalThis.WebSocket;
  // Provide readyState constants expected by WebSocketReconnectManager.
  (globalThis as Record<string, unknown>).WebSocket = FakeWebSocket;
  try {
    const events: ReconnectLogEntry['event'][] = [];
    let attemptIndex = 0;
    const manager = new WebSocketReconnectManager({
      id: 'SSH-Test',
      maxAttempts: 2,
      delays: [10, 10],
      onConnect: async () => {
        attemptIndex++;
        if (attemptIndex === 1) {
          // Simulate a socket that already closed before onConnect resolved
          return new FakeWebSocket(FakeWebSocket.CLOSED) as unknown as WebSocket;
        }
        const ok = new FakeWebSocket(FakeWebSocket.CONNECTING);
        setTimeout(() => ok.dispatchOpen(), 5);
        return ok as unknown as WebSocket;
      },
      onLog: (entry) => events.push(entry.event),
    });

    const initial = new FakeWebSocket(FakeWebSocket.OPEN);
    manager.attach(initial as unknown as WebSocket);
    initial.dispatchClose(1006, 'network dropped');

    await new Promise((r) => setTimeout(r, 80));
    assert.deepEqual(events, [
      'disconnect',
      'reconnect_attempt',
      'reconnect_failed',
      'reconnect_attempt',
      'reconnect_success',
    ]);

    // Normal close after reset must not trigger reconnect
    manager.reset();
    const eventsBefore = events.length;
    const ws2 = new FakeWebSocket(FakeWebSocket.OPEN);
    manager.attach(ws2 as unknown as WebSocket);
    ws2.dispatchClose(1006);
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(events.length, eventsBefore);
  } finally {
    globalThis.WebSocket = originalWebSocket;
  }
});
