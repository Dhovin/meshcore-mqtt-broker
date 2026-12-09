import { describe, it } from 'node:test';
import assert from 'node:assert';
import { createServer } from 'node:net';
import { spawn, ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import crypto from 'node:crypto';
import WebSocket from 'ws';
import mqttPacket from 'mqtt-packet';
import { Utils } from '@michaelhart/meshcore-decoder';
import { derivePeerKeyPair, createPeerJwt } from '../src/peer-crypto.js';
import {
  ALLOWED_CLIENT_SUBTOPICS,
  ClientRateLimiter,
  MAX_CLIENT_PAYLOAD_BYTES,
  isClientTopic,
  isValidClientPubkey,
  parseAllowedClientPubkeys,
  validateClientPayload,
  validateClientTopic,
} from '../src/client-topic.js';
import { getClientIP, normalizeIP, parseTrustedProxies } from '../src/ip-utils.js';
import { isForwardableTopic, validatePeerPacket } from '../src/peer-bridge.js';

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on('error', reject);
  });
}

interface MqttWsClient {
  ws: WebSocket;
  received: Array<{ topic: string; payload: string; retain: boolean }>;
  publish: (topic: string, payload: string, opts?: { qos?: 0 | 1; retain?: boolean }) => Promise<void>;
  subscribe: (topic: string) => Promise<void>;
  waitForClose: (timeoutMs?: number) => Promise<void>;
  close: () => void;
}

async function connectMqttWsClient(
  url: string,
  clientId: string,
  username: string,
  password: string,
  will?: { topic: string; payload: Buffer; qos: 0 | 1; retain: boolean },
  wsHeaders?: Record<string, string>
): Promise<MqttWsClient> {
  return new Promise((resolve, reject) => {
    const ws = wsHeaders ? new WebSocket(url, ['mqtt'], { headers: wsHeaders }) : new WebSocket(url, ['mqtt']);
    const parser = mqttPacket.parser({ protocolVersion: 4 });
    const received: Array<{ topic: string; payload: string; retain: boolean }> = [];
    let subWaiter: (() => void) | null = null;
    const pubackWaiters = new Map<number, () => void>();
    let nextMessageId = 1;
    let connected = false;
    let isClosed = false;
    const closeListeners: Array<() => void> = [];

    const timeout = setTimeout(() => {
      ws.terminate();
      reject(new Error(`Timed out connecting MQTT WS client ${clientId} to ${url}`));
    }, 8000);

    ws.on('close', () => {
      isClosed = true;
      for (const fn of closeListeners) fn();
    });

    parser.on('packet', (packet: any) => {
      if (packet.cmd === 'connack') {
        clearTimeout(timeout);
        if (packet.returnCode !== 0) {
          ws.close();
          const err: any = new Error(`CONNACK refused with code ${packet.returnCode} for ${clientId}`);
          err.returnCode = packet.returnCode;
          reject(err);
          return;
        }
        connected = true;
        resolve({
          ws,
          received,
          publish: (topic: string, payload: string, opts?: { qos?: 0 | 1; retain?: boolean }) =>
            new Promise<void>((res, rej) => {
              const qos = opts?.qos ?? 1;
              const retain = opts?.retain ?? false;
              const messageId = qos === 1 ? nextMessageId++ : undefined;
              let ackTimer: NodeJS.Timeout | undefined;

              if (qos === 1 && messageId !== undefined) {
                ackTimer = setTimeout(() => {
                  pubackWaiters.delete(messageId);
                  rej(new Error(`Timed out waiting for PUBACK on ${topic}`));
                }, 4000);
                pubackWaiters.set(messageId, () => {
                  if (ackTimer) clearTimeout(ackTimer);
                  res();
                });
              }

              const buf = mqttPacket.generate({
                cmd: 'publish',
                topic,
                payload: Buffer.from(payload, 'utf-8'),
                qos,
                retain,
                dup: false,
                ...(messageId !== undefined ? { messageId } : {}),
              });

              ws.send(buf, (err) => {
                if (err) {
                  if (ackTimer) clearTimeout(ackTimer);
                  if (messageId !== undefined) pubackWaiters.delete(messageId);
                  rej(err);
                } else if (qos === 0) {
                  res();
                }
              });
            }),
          subscribe: (topic: string) =>
            new Promise<void>((res, rej) => {
              subWaiter = res;
              const buf = mqttPacket.generate({
                cmd: 'subscribe',
                messageId: nextMessageId++,
                subscriptions: [{ topic, qos: 0 }],
              });
              ws.send(buf, (err) => {
                if (err) {
                  subWaiter = null;
                  rej(err);
                }
              });
            }),
          waitForClose: (timeoutMs = 3000) =>
            new Promise<void>((res, rej) => {
              if (isClosed || ws.readyState === WebSocket.CLOSED) {
                res();
                return;
              }
              const timer = setTimeout(() => rej(new Error(`Timed out waiting for ${clientId} to close`)), timeoutMs);
              closeListeners.push(() => {
                clearTimeout(timer);
                res();
              });
            }),
          close: () => {
            try {
              ws.close();
            } catch {}
          },
        });
      } else if (packet.cmd === 'puback') {
        const cb = pubackWaiters.get(packet.messageId);
        if (cb) {
          pubackWaiters.delete(packet.messageId);
          cb();
        }
      } else if (packet.cmd === 'suback') {
        if (subWaiter) {
          const cb = subWaiter;
          subWaiter = null;
          cb();
        }
      } else if (packet.cmd === 'publish') {
        received.push({
          topic: packet.topic,
          payload: packet.payload.toString('utf-8'),
          retain: Boolean(packet.retain),
        });
      }
    });

    ws.on('open', () => {
      const connectPacket: any = {
        cmd: 'connect',
        protocolId: 'MQTT',
        protocolVersion: 4,
        clean: true,
        keepalive: 30,
        clientId,
        username,
        password: Buffer.from(password, 'utf-8'),
      };
      if (will) {
        connectPacket.will = will;
      }
      ws.send(mqttPacket.generate(connectPacket));
    });

    ws.on('message', (data) => {
      const buf = Buffer.isBuffer(data)
        ? data
        : Array.isArray(data)
          ? Buffer.concat(data)
          : Buffer.from(data);
      parser.parse(buf);
    });

    ws.on('error', (err) => {
      if (!connected) {
        clearTimeout(timeout);
        reject(err);
      }
    });
  });
}

async function spawnBroker(
  name: string,
  wsPort: number,
  audience: string,
  tempDir: string,
  extraEnv: Record<string, string>
): Promise<{ proc: ChildProcess; logs: () => string }> {
  const dbPath = join(tempDir, `${name}-abuse.db`);
  let output = '';

  const env: Record<string, string | undefined> = {
    ...process.env,
    LOG_LEVEL: 'debug',
    MQTT_WS_PORT: String(wsPort),
    MQTT_TCP_PORT: String(wsPort + 1000),
    ENABLE_TCP_MQTT: 'false',
    MQTT_HOST: '127.0.0.1',
    AUTH_EXPECTED_AUDIENCE: audience,
    HTTP_REDIRECT_URL: '',
    MQTT_MAX_PACKET_BYTES: '65536',
    MQTT_SYS_INTERVAL_MS: '300',
    SUBSCRIBER_MAX_CONNECTIONS_DEFAULT: '5',
    SUBSCRIBER_1: 'admin:adminpass123:1:5',
    SUBSCRIBER_2: 'viewer:viewerpass123:2:5',
    SUBSCRIBER_3: 'limited:limitedpass123:3:5',
    ABUSE_ENFORCEMENT_ENABLED: 'false',
    ABUSE_DUPLICATE_WINDOW_SIZE: '100',
    ABUSE_DUPLICATE_WINDOW_MS: '300000',
    ABUSE_DUPLICATE_THRESHOLD: '10',
    ABUSE_MAX_DUPLICATES_PER_PACKET: '5',
    ABUSE_DUPLICATE_RATE_THRESHOLD: '0.3',
    ABUSE_DUPLICATE_RATE_WINDOW_MS: '300000',
    ABUSE_BUCKET_CAPACITY: '50',
    ABUSE_BUCKET_REFILL_RATE: '10',
    ABUSE_MAX_PACKET_SIZE: '255',
    ABUSE_MAX_TOPICS_PER_DAY: '3',
    ABUSE_ANOMALY_THRESHOLD: '10',
    ABUSE_MAX_IATA_CHANGES_24H: '3',
    ABUSE_TOPIC_HISTORY_SIZE: '50',
    ABUSE_TOPIC_HISTORY_WINDOW_MS: '86400000',
    ABUSE_PERSISTENCE_PATH: dbPath,
    ABUSE_PERSISTENCE_INTERVAL_MS: '300000',
    ABUSE_STATE_RETENTION_MS: '604800000',
    ...extraEnv,
  };

  const proc = spawn(process.execPath, ['dist/server.js'], {
    env: env as NodeJS.ProcessEnv,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  await new Promise<void>((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error(`Broker ${name} startup timed out: ${output}`)), 8000);
    proc.stdout?.on('data', (chunk) => {
      output += chunk.toString();
      if (output.includes('Ready to accept connections')) {
        clearTimeout(timeout);
        resolve();
      }
    });
    proc.stderr?.on('data', (chunk) => {
      output += chunk.toString();
    });
    proc.on('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`Broker ${name} exited prematurely with code ${code}: ${output}`));
    });
  });

  return { proc, logs: () => output };
}

async function waitForCondition(fn: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!fn() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 40));
  }
}

describe('Client Topics (CoreDrive): Unit Validation & Rate Limiter', () => {
  const pubkey = 'a1b2c3d4'.repeat(8);
  const otherPubkey = 'f0e1d2c3'.repeat(8);

  it('detects client topics case-insensitively and validates 64-hex pubkeys', () => {
    assert.strictEqual(isClientTopic(`meshcore/client/${pubkey}/packets`), true);
    assert.strictEqual(isClientTopic(`meshcore/CLIENT/${pubkey.toUpperCase()}/rf`), true);
    assert.strictEqual(isClientTopic(`meshcore/SEA/${pubkey.toUpperCase()}/packets`), false);
    assert.strictEqual(isClientTopic('other/client/abc/packets'), false);

    assert.strictEqual(isValidClientPubkey(pubkey), true);
    assert.strictEqual(isValidClientPubkey(pubkey.toUpperCase()), true);
    assert.strictEqual(isValidClientPubkey('a1b2'), false);
    assert.strictEqual(isValidClientPubkey('g'.repeat(64)), false);
  });

  it('parses CLIENT_ALLOWED_PUBKEYS into lowercased Set and skips invalid entries', () => {
    assert.strictEqual(parseAllowedClientPubkeys(undefined), null);
    assert.strictEqual(parseAllowedClientPubkeys('   '), null);
    const parsed = parseAllowedClientPubkeys(`${pubkey.toUpperCase()}, invalid, ${otherPubkey}`);
    assert.ok(parsed);
    assert.strictEqual(parsed.size, 2);
    assert.strictEqual(parsed.has(pubkey), true);
    assert.strictEqual(parsed.has(otherPubkey), true);
  });

  it('validates and normalizes all 5 allowed subtopics and enforces ACL/structure rules', () => {
    for (const sub of ALLOWED_CLIENT_SUBTOPICS) {
      const res = validateClientTopic(`meshcore/CLIENT/${pubkey.toUpperCase()}/${sub}`, pubkey);
      assert.strictEqual(res.valid, true, `Expected ${sub} to be valid`);
      assert.strictEqual(res.action, 'allow');
      assert.strictEqual(res.normalizedTopic, `meshcore/client/${pubkey}/${sub}`);
      assert.strictEqual(res.normalizedPubkey, pubkey);
      assert.strictEqual(res.subtopic, sub);
    }

    // Disconnect on cross-pubkey spoof, bad pubkey, extra segments, wildcards, NUL, whitespace
    assert.strictEqual(validateClientTopic(`meshcore/client/${otherPubkey}/packets`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/short/packets`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/${pubkey}/packets/extra`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/${pubkey}/+`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/${pubkey}/#`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/${pubkey}/packets\0`, pubkey).action, 'disconnect');
    assert.strictEqual(validateClientTopic(`meshcore/client/ ${pubkey}/packets`, pubkey).action, 'disconnect');

    // Silent drop on /internal and unknown subtopics under own pubkey
    const internalRes = validateClientTopic(`meshcore/client/${pubkey}/internal`, pubkey);
    assert.strictEqual(internalRes.valid, false);
    assert.strictEqual(internalRes.action, 'drop_silently');

    const unknownRes = validateClientTopic(`meshcore/client/${pubkey}/future_metric`, pubkey);
    assert.strictEqual(unknownRes.valid, false);
    assert.strictEqual(unknownRes.action, 'drop_silently');
  });

  it('validates per-subtopic JSON payloads and rejects malformed/spoofed payloads', () => {
    // 1. packets (with origin_id and without origin_id)
    assert.strictEqual(
      validateClientPayload(
        'packets',
        JSON.stringify({
          origin_id: pubkey,
          type: 'PACKET',
          direction: 'rx',
          raw: 'AABBCCDD',
          SNR: -7,
          RSSI: -92,
          gps: { lat: 51.05, lon: 3.72, acc_m: 8 },
        }),
        pubkey
      ).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload(
        'packets',
        JSON.stringify({ raw: 'AABBCC', gps: { lat: 0, lon: 0 } }),
        pubkey
      ).valid,
      true
    );
    // Reject mismatched origin_id, bad raw hex, oversized raw, bad gps
    assert.strictEqual(
      validateClientPayload(
        'packets',
        JSON.stringify({ origin_id: otherPubkey, raw: 'AABB', gps: { lat: 1, lon: 1 } }),
        pubkey
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('packets', JSON.stringify({ raw: 'ZZZZ', gps: { lat: 1, lon: 1 } }), pubkey).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload(
        'packets',
        JSON.stringify({ raw: 'AA'.repeat(256), gps: { lat: 1, lon: 1 } }),
        pubkey,
        255
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('packets', JSON.stringify({ raw: 'AABB', gps: { lat: 95, lon: 1 } }), pubkey).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('packets', JSON.stringify({ raw: 'AABB' }), pubkey).valid,
      false
    );

    // 2. rf
    assert.strictEqual(
      validateClientPayload(
        'rf',
        JSON.stringify({ uptime_secs: 84213, gps: { lat: 51.2, lon: 4.4, acc_m: 8 } }),
        pubkey
      ).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload('rf', JSON.stringify({ gps: { lat: 51.2, lon: 4.4 } }), pubkey).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('rf', JSON.stringify({ uptime_secs: -1, gps: { lat: 51.2, lon: 4.4 } }), pubkey).valid,
      false
    );

    // 3. regions (empty array allowed, optional gps)
    assert.strictEqual(
      validateClientPayload('regions', JSON.stringify({ target: otherPubkey, regions: [] }), pubkey).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload('regions', JSON.stringify({ target: 'short', regions: ['us'] }), pubkey).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('regions', JSON.stringify({ target: otherPubkey, regions: 'not-array' }), pubkey).valid,
      false
    );

    // 4. names (NUL padding trimmed before 31-rune check, control chars rejected)
    assert.strictEqual(
      validateClientPayload('names', JSON.stringify({ target: otherPubkey, name: 'Repeater-1\0\0' }), pubkey).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload('names', JSON.stringify({ target: otherPubkey, name: 'x'.repeat(32) }), pubkey).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload('names', JSON.stringify({ target: otherPubkey, name: 'bad\nname' }), pubkey).valid,
      false
    );

    // 5. uplink (including real CoreDrive RX echo objects)
    assert.strictEqual(
      validateClientPayload(
        'uplink',
        JSON.stringify({
          origin_id: pubkey,
          origin: 'DriverOne',
          timestamp: '2026-10-16T09:12:04.512Z',
          type: 'UPLINK_PING',
          tag: 'cd-123',
          channel: '#coredrive',
          scope: '#be',
          pkt_hash: '0123456789abcdef',
          echoes: [{ first_hop: 'a1b2', last_hop: 'c3d4', hops: 2, snr: -4.5, rssi: -98 }],
          gps: { lat: 51.05, lon: 3.72, acc_m: 8 },
        }),
        pubkey
      ).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload('uplink', JSON.stringify({ tag: '', channel: '#coredrive' }), pubkey).valid,
      false
    );

    // Real CoreDrive RX payloads: full /rf counters, /regions with empty gps {}, /names with repeater_clock
    assert.strictEqual(
      validateClientPayload(
        'rf',
        JSON.stringify({
          origin_id: pubkey,
          origin: 'CarRig',
          timestamp: '2026-10-16T09:12:04.512Z',
          type: 'RF_SAMPLE',
          gps: { lat: 51.2, lon: 4.4, acc_m: 8 },
          stationary: false,
          uptime_secs: 84213,
          battery_mv: 4120,
          queue_len: 0,
          errors: 0,
          noise_floor: -119,
          last_rssi: -92,
          last_snr: 6.25,
          tx_air_secs: 12,
          rx_air_secs: 340,
          recv: 500,
          sent: 40,
          flood_rx: 450,
          direct_rx: 50,
          flood_tx: 30,
          direct_tx: 10,
          recv_errors: 2,
        }),
        pubkey
      ).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload(
        'regions',
        JSON.stringify({
          origin_id: pubkey,
          type: 'REGIONS',
          target: otherPubkey,
          regions: ['us-tx', '*'],
          truncated: false,
          repeater_clock: 1789000000,
          gps: {},
        }),
        pubkey
      ).valid,
      true
    );
    assert.strictEqual(
      validateClientPayload(
        'names',
        JSON.stringify({
          origin_id: pubkey,
          type: 'NODE_NAME',
          target: otherPubkey,
          name: 'Repeater-1',
          repeater_clock: 1789000000,
        }),
        pubkey
      ).valid,
      true
    );

    // Strict schema rejections: extra top-level keys, extra gps keys, partial gps, bad echoes, oversized payload, proto keys
    assert.strictEqual(
      validateClientPayload(
        'packets',
        JSON.stringify({ raw: 'AABB', gps: { lat: 1, lon: 1 }, extra_field: 'nope' }),
        pubkey
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload(
        'rf',
        JSON.stringify({ uptime_secs: 10, gps: { lat: 1, lon: 1 }, injected: 1 }),
        pubkey
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload(
        'regions',
        JSON.stringify({ target: otherPubkey, regions: [], gps: { lat: 1 } }),
        pubkey
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload(
        'packets',
        JSON.stringify({ raw: 'AABB', gps: { lat: 1, lon: 1, spoof: true } }),
        pubkey
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload(
        'packets',
        '{"raw":"AABB","gps":{"lat":1,"lon":1},"__proto__":{"polluted":true}}',
        pubkey
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload(
        'uplink',
        JSON.stringify({ tag: 'cd-1', channel: '#coredrive', echoes: ['not-an-object'] }),
        pubkey
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload(
        'uplink',
        JSON.stringify({
          tag: 'cd-1',
          channel: '#coredrive',
          echoes: [{ first_hop: 'ZZZZ', last_hop: 'a1b2', hops: 1 }],
        }),
        pubkey
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload(
        'uplink',
        JSON.stringify({
          tag: 'cd-1',
          channel: '#coredrive',
          echoes: [{ first_hop: 'a1b2', last_hop: 'c3d4', hops: 0 }],
        }),
        pubkey
      ).valid,
      false
    );
    assert.strictEqual(
      validateClientPayload(
        'uplink',
        JSON.stringify({
          tag: 'cd-1',
          channel: '#coredrive',
          echoes: [{ first_hop: 'a1b2', last_hop: 'c3d4', hops: 1, extra: 'bad' }],
        }),
        pubkey
      ).valid,
      false
    );
    const oversizedPayload = JSON.stringify({
      raw: 'AA',
      origin: 'a'.repeat(MAX_CLIENT_PAYLOAD_BYTES),
      gps: { lat: 1, lon: 1 },
    });
    assert.strictEqual(validateClientPayload('packets', oversizedPayload, pubkey).valid, false);

    // Non-object JSON rejected
    assert.strictEqual(validateClientPayload('packets', '[]', pubkey).valid, false);
    assert.strictEqual(validateClientPayload('packets', '{bad json', pubkey).valid, false);
  });

  it('enforces burst-tolerant per-pubkey and per-IP rate limits with bounded memory', () => {
    const limiter = new ClientRateLimiter(5, 2, 20, 0, 60_000);
    try {
      const t0 = 1_000_000;
      for (let i = 0; i < 5; i++) {
        assert.strictEqual(limiter.consume(pubkey, '192.0.2.10', t0), true);
      }
      assert.strictEqual(limiter.consume(pubkey, '192.0.2.10', t0), false);

      // Refill 1 second -> +2 tokens
      assert.strictEqual(limiter.consume(pubkey, '192.0.2.10', t0 + 1000), true);
      assert.strictEqual(limiter.consume(pubkey, '192.0.2.10', t0 + 1000), true);
      assert.strictEqual(limiter.consume(pubkey, '192.0.2.10', t0 + 1000), false);

      // Per-IP cap (3x burst = 15): rotating pubkeys from same IP still hits IP cap
      const t1 = 2_000_000;
      for (let i = 0; i < 15; i++) {
        const k = i.toString(16).padStart(64, '0');
        assert.strictEqual(limiter.consume(k, '198.51.100.77', t1), true);
      }
      assert.strictEqual(limiter.consume('f'.repeat(64), '198.51.100.77', t1), false);
      assert.ok(limiter.getStats().trackedPubkeys <= 20);
    } finally {
      limiter.destroy();
    }
  });

  it('fails closed on ClientRateLimiter table saturation and checks IP bucket before pubkey insertion', () => {
    const limiter = new ClientRateLimiter(2, 1, 5, 0, 60_000);
    try {
      const t0 = 1_000_000;
      // Exhaust 5 distinct pubkeys across 5 distinct IPs (table full of actively depleted buckets)
      const keys = Array.from({ length: 5 }, (_, i) => i.toString(16).padStart(64, '0'));
      for (let i = 0; i < 5; i++) {
        assert.strictEqual(limiter.consume(keys[i], `203.0.113.${i + 1}`, t0), true);
        assert.strictEqual(limiter.consume(keys[i], `203.0.113.${i + 1}`, t0), true);
        assert.strictEqual(limiter.consume(keys[i], `203.0.113.${i + 1}`, t0), false);
      }
      assert.strictEqual(limiter.getStats().trackedPubkeys, 5);

      // 6th key must fail closed rather than evicting key[0] and resetting its limit
      const extraKey = 'e'.repeat(64);
      assert.strictEqual(limiter.consume(extraKey, '203.0.113.99', t0), false);
      assert.strictEqual(limiter.getStats().saturatedDrops, 1);
      assert.strictEqual(limiter.getStats().trackedPubkeys, 5);
      // key[0] is still depleted!
      assert.strictEqual(limiter.consume(keys[0], '203.0.113.1', t0), false);

      // Once buckets refill back to full capacity (2s for burst=2 at 1/s), pruning frees slots
      assert.strictEqual(limiter.consume(extraKey, '203.0.113.99', t0 + 2500), true);

      // Exhausted IP cannot pollute pubkeyBuckets with brand-new pubkeys
      const spamIp = '198.51.100.50';
      const limiter2 = new ClientRateLimiter(2, 1, 100, 0, 60_000);
      try {
        // IP burst is 3*2 = 6
        for (let i = 0; i < 6; i++) {
          assert.strictEqual(limiter2.consume((100 + i).toString(16).padStart(64, '0'), spamIp, t0), true);
        }
        const beforeCount = limiter2.getStats().trackedPubkeys;
        assert.strictEqual(limiter2.consume('a'.repeat(64), spamIp, t0), false);
        assert.strictEqual(limiter2.getStats().trackedPubkeys, beforeCount);
      } finally {
        limiter2.destroy();
      }
    } finally {
      limiter.destroy();
    }
  });

  it('validates TRUSTED_PROXIES and ignores spoofed proxy headers from untrusted peers', () => {
    const mkReq = (remoteAddress: string, headers: Record<string, string>) =>
      ({
        socket: { remoteAddress },
        headers,
      }) as any;

    assert.strictEqual(normalizeIP('::ffff:127.0.0.1'), '127.0.0.1');
    assert.strictEqual(parseTrustedProxies(''), null);
    assert.strictEqual(parseTrustedProxies('not-an-ip, 10.0.0.0/99'), null);

    // Default (null trustedProxies): ignores all proxy headers
    const spoofReq = mkReq('::ffff:198.51.100.4', {
      'cf-connecting-ip': '203.0.113.9',
      'x-forwarded-for': '203.0.113.10',
      'x-real-ip': '203.0.113.11',
    });
    assert.strictEqual(getClientIP(spoofReq, null), '198.51.100.4');

    const trusted = parseTrustedProxies('127.0.0.1, 172.16.0.0/12, fd00::/8');
    assert.ok(trusted);
    assert.strictEqual(trusted.count, 3);

    // Untrusted socket peer still ignored even when TRUSTED_PROXIES is set
    assert.strictEqual(getClientIP(spoofReq, trusted), '198.51.100.4');

    // Trusted proxy + CF-Connecting-IP
    assert.strictEqual(
      getClientIP(
        mkReq('::ffff:172.18.0.2', { 'cf-connecting-ip': '203.0.113.42' }),
        trusted
      ),
      '203.0.113.42'
    );

    // Trusted proxy + X-Forwarded-For walked right-to-left (defeats attacker-prepended IP)
    assert.strictEqual(
      getClientIP(
        mkReq('127.0.0.1', { 'x-forwarded-for': '1.2.3.4, 203.0.113.88, 172.18.0.5' }),
        trusted
      ),
      '203.0.113.88'
    );

    // Trusted proxy + invalid header value falls back to socket address
    assert.strictEqual(
      getClientIP(
        mkReq('127.0.0.1', { 'cf-connecting-ip': 'not-an-ip' }),
        trusted
      ),
      '127.0.0.1'
    );
  });

  it('keeps peer-bridge client topic forwarding opt-in', () => {
    const topic = `meshcore/client/${pubkey}/packets`;
    const payload = JSON.stringify({ origin_id: pubkey, raw: 'AABB', gps: { lat: 1, lon: 2 } });

    assert.strictEqual(isForwardableTopic(topic), false);
    assert.strictEqual(isForwardableTopic(topic, true), true);
    assert.strictEqual(validatePeerPacket(topic, payload).valid, false);
    const allowed = validatePeerPacket(topic, payload, () => true, { allowClientTopics: true });
    assert.strictEqual(allowed.valid, true);
    assert.strictEqual(allowed.isClientTopic, true);
    assert.strictEqual(allowed.normalizedTopic, topic);
  });
});

describe('Client Topics (CoreDrive): End-to-End Compiled Broker Tests', () => {
  it('fails closed when ENABLE_CLIENT_TOPICS=false (JWT client publish rejected)', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-disabled-'));
    const port = await getFreePort();
    const clientKey = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const lowerKey = clientKey.publicKeyHex.toLowerCase();
    const { proc } = await spawnBroker('disabled', port, 'broker.local', tempDir, {
      ENABLE_CLIENT_TOPICS: 'false',
    });

    try {
      // Role 5 is no longer supported even if configured
      const jwt = await createPeerJwt(clientKey, 'broker.local', 3600);
      const jwtClient = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        `jwt_${lowerKey.slice(0, 8)}`,
        `v1_${clientKey.publicKeyHex}`,
        jwt
      );
      await jwtClient.publish(
        `meshcore/client/${lowerKey}/packets`,
        JSON.stringify({ origin_id: lowerKey, raw: 'AABB', gps: { lat: 1, lon: 2 } }),
        { qos: 0 }
      );
      await jwtClient.waitForClose(3000);
    } finally {
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('supports Ed25519 JWT CoreDrive publishing, enforces ACLs, privacy filtering, schema drops, and $SYS metrics', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-e2e-'));
    const port = await getFreePort();
    const jwtDriver = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const lowerJwtKey = jwtDriver.publicKeyHex.toLowerCase();
    const otherPubkey = 'c5'.repeat(32);

    const { proc } = await spawnBroker('client-e2e', port, 'broker.local', tempDir, {
      ENABLE_CLIENT_TOPICS: 'true',
      CLIENT_RATE_LIMIT_BURST: '20',
      CLIENT_RATE_LIMIT_PER_SEC: '5',
    });

    const clients: MqttWsClient[] = [];
    try {
      const adminSub = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'sub_admin', 'admin', 'adminpass123');
      const fullSub = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'sub_full', 'viewer', 'viewerpass123');
      const limitedSub = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'sub_lim', 'limited', 'limitedpass123');
      clients.push(adminSub, fullSub, limitedSub);

      await adminSub.subscribe('#');
      await fullSub.subscribe('meshcore/#');
      await limitedSub.subscribe('meshcore/#');

      // 1. Ed25519 JWT client publishes all 5 subtopics with QoS 1 + retain=true (must be stripped)
      const jwt = await createPeerJwt(jwtDriver, 'broker.local', 3600);
      const jwtClient = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        `drv_${lowerJwtKey.slice(0, 8)}`,
        `v1_${jwtDriver.publicKeyHex}`,
        jwt
      );
      clients.push(jwtClient);

      const payloads: Array<[string, Record<string, any>]> = [
        ['packets', { origin_id: lowerJwtKey, raw: 'AABBCCDD', SNR: -5, RSSI: -90, gps: { lat: 32.77, lon: -96.79, acc_m: 5 } }],
        ['rf', { origin_id: lowerJwtKey, uptime_secs: 100, noise_floor: -115, gps: { lat: 32.77, lon: -96.79 } }],
        ['regions', { origin_id: lowerJwtKey, target: otherPubkey, regions: ['us-tx', '*'], gps: {} }],
        ['names', { origin_id: lowerJwtKey, target: otherPubkey, name: 'DFW-Repeater-1' }],
        ['uplink', { origin_id: lowerJwtKey, tag: 'cd-test-1', channel: '#coredrive', echoes: [] }],
      ];

      for (const [sub, body] of payloads) {
        await jwtClient.publish(`meshcore/CLIENT/${jwtDriver.publicKeyHex}/${sub}`, JSON.stringify(body), {
          qos: 1,
          retain: true,
        });
      }

      // 2. Unknown subtopic and invalid JSON payload are silently dropped (QoS 1 PUBACK received, socket stays open)
      await jwtClient.publish(
        `meshcore/client/${lowerJwtKey}/unknown_subtopic`,
        JSON.stringify({ origin_id: lowerJwtKey }),
        { qos: 1 }
      );
      await jwtClient.publish(
        `meshcore/client/${lowerJwtKey}/packets`,
        JSON.stringify({ origin_id: lowerJwtKey, raw: 'AABB' }), // missing gps
        { qos: 1 }
      );
      // Verify connection is still alive after silent drops and can publish normal observer SEA/packets too
      await jwtClient.publish(
        `meshcore/client/${lowerJwtKey}/uplink`,
        JSON.stringify({ origin_id: lowerJwtKey, tag: 'still-alive', channel: '#coredrive' }),
        { qos: 1 }
      );
      await jwtClient.publish(
        `meshcore/SEA/${jwtDriver.publicKeyHex}/packets`,
        JSON.stringify({ origin_id: jwtDriver.publicKeyHex, raw: '55667788', SNR: 6, RSSI: -80 }),
        { qos: 1 }
      );

      await waitForCondition(() =>
        fullSub.received.filter((m) => m.topic.startsWith('meshcore/client/')).length >= 6 &&
        limitedSub.received.some((m) => m.topic === `meshcore/SEA/${jwtDriver.publicKeyHex}/packets`)
      );

      // Verify Role 2 received all 6 valid client messages, normalized lowercase, with retain stripped
      const fullClientMsgs = fullSub.received.filter((m) => m.topic.startsWith('meshcore/client/'));
      assert.strictEqual(fullClientMsgs.length, 6);
      assert.ok(fullClientMsgs.every((m) => m.retain === false));
      assert.ok(fullClientMsgs.some((m) => m.topic === `meshcore/client/${lowerJwtKey}/packets`));
      assert.ok(!fullClientMsgs.some((m) => m.topic.includes('unknown_subtopic')));

      // Verify Role 3 (LIMITED) did NOT receive any meshcore/client/* messages (GPS privacy),
      // while still receiving observer SEA/packets with SNR/RSSI stripped
      const limClientMsgs = limitedSub.received.filter((m) => m.topic.startsWith('meshcore/client/'));
      assert.strictEqual(limClientMsgs.length, 0);
      const limObs = limitedSub.received.find((m) => m.topic === `meshcore/SEA/${jwtDriver.publicKeyHex}/packets`);
      assert.ok(limObs);
      const parsedLimObs = JSON.parse(limObs.payload);
      assert.strictEqual(parsedLimObs.SNR, undefined);

      // Late Role 1 subscriber must NOT receive any retained meshcore/client/* message
      const lateAdmin = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'late_admin', 'admin', 'adminpass123');
      clients.push(lateAdmin);
      await lateAdmin.subscribe('meshcore/client/#');
      await new Promise((r) => setTimeout(r, 150));
      assert.strictEqual(lateAdmin.received.length, 0, 'Client messages must never be retained');

      // Check $SYS telemetry: publishers >= 1, client_* subtopic counts, and NO "client" region
      await waitForCondition(() =>
        adminSub.received.some((m) => m.topic === '$SYS/broker/traffic/by_subtopic/client_uplink' && Number(m.payload) >= 2) &&
        adminSub.received.some((m) => m.topic === '$SYS/broker/clients/publishers' && Number(m.payload) >= 1) &&
        adminSub.received.some((m) => m.topic === '$SYS/broker/regions')
      );
      const latestRegions = [...adminSub.received].reverse().find((m) => m.topic === '$SYS/broker/regions');
      assert.ok(latestRegions);
      const parsedRegions = JSON.parse(latestRegions.payload);
      assert.strictEqual(parsedRegions.regions.client, undefined);
      assert.strictEqual(parsedRegions.regions.CLIENT, undefined);

      // 3. Cross-pubkey ACL violation disconnects the JWT client
      await jwtClient.publish(
        `meshcore/client/${otherPubkey}/packets`,
        JSON.stringify({ origin_id: otherPubkey, raw: 'AABB', gps: { lat: 1, lon: 1 } }),
        { qos: 0 }
      );
      await jwtClient.waitForClose(3000);
    } finally {
      for (const c of clients) c.close();
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('enforces CLIENT_ALLOWED_PUBKEYS and per-IP rate limits (ignoring spoofed proxy headers without TRUSTED_PROXIES)', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-limits-'));
    const port = await getFreePort();
    const key1 = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const key2 = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const key3 = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const key4 = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const deniedJwtKey = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));

    const allowedKeys = [key1, key2, key3, key4];
    const { proc } = await spawnBroker('limits', port, 'broker.local', tempDir, {
      ENABLE_CLIENT_TOPICS: 'true',
      CLIENT_ALLOWED_PUBKEYS: allowedKeys.map((k) => k.publicKeyHex).join(','),
      // Per-IP burst = 3 * 1 = 3
      CLIENT_RATE_LIMIT_BURST: '1',
      CLIENT_RATE_LIMIT_PER_SEC: '0.1',
    });

    const clients: MqttWsClient[] = [];
    try {
      const sub = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'sub_limits', 'viewer', 'viewerpass123');
      clients.push(sub);
      await sub.subscribe('meshcore/client/#');

      // Unapproved pubkey rejected for JWT client publish
      const deniedJwt = await createPeerJwt(deniedJwtKey, 'broker.local', 3600);
      const jwtClient = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        'jwt_unapproved',
        `v1_${deniedJwtKey.publicKeyHex}`,
        deniedJwt
      );
      clients.push(jwtClient);
      await jwtClient.publish(
        `meshcore/client/${deniedJwtKey.publicKeyHex.toLowerCase()}/packets`,
        JSON.stringify({ origin_id: deniedJwtKey.publicKeyHex, raw: 'AABB', gps: { lat: 1, lon: 1 } }),
        { qos: 0 }
      );
      await jwtClient.waitForClose(3000);

      // 3 distinct allowed JWT clients from same IP consume the 3-token IP burst
      for (const k of [key1, key2, key3]) {
        const token = await createPeerJwt(k, 'broker.local', 3600);
        const c = await connectMqttWsClient(
          `ws://127.0.0.1:${port}`,
          `drv_${k.publicKeyHex.slice(0, 8)}`,
          `v1_${k.publicKeyHex}`,
          token
        );
        clients.push(c);
        await c.publish(
          `meshcore/client/${k.publicKeyHex.toLowerCase()}/packets`,
          JSON.stringify({ origin_id: k.publicKeyHex, raw: 'AABB', gps: { lat: 1, lon: 1 } }),
          { qos: 1 }
        );
      }

      // 4th allowed JWT client sending spoofed proxy headers is still rate-limited under 127.0.0.1
      const token4 = await createPeerJwt(key4, 'broker.local', 3600);
      const c4 = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        `drv_${key4.publicKeyHex.slice(0, 8)}`,
        `v1_${key4.publicKeyHex}`,
        token4,
        undefined,
        { 'cf-connecting-ip': '203.0.113.10', 'x-forwarded-for': '203.0.113.11' }
      );
      clients.push(c4);
      await c4.publish(
        `meshcore/client/${key4.publicKeyHex.toLowerCase()}/packets`,
        JSON.stringify({ origin_id: key4.publicKeyHex, raw: 'CCDD', gps: { lat: 1, lon: 1 } }),
        { qos: 1 }
      );

      await waitForCondition(() => sub.received.length >= 3);
      await new Promise((r) => setTimeout(r, 200));
      assert.strictEqual(sub.received.length, 3);
      assert.strictEqual(
        sub.received.some((m) => m.topic.includes(key4.publicKeyHex.toLowerCase())),
        false,
        'Spoofed proxy headers must not bypass per-IP rate limit when TRUSTED_PROXIES is unset'
      );
    } finally {
      for (const c of clients) c.close();
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('keeps peer forwarding opt-in (blocked when PEER_FORWARD_CLIENT_TOPICS=false, forwarded when true)', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-peer-'));
    const portA1 = await getFreePort();
    const portB1 = await getFreePort();
    const portA2 = await getFreePort();
    const portB2 = await getFreePort();

    const peerKeyA = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const peerKeyB = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const driverKey = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const lowerDriverKey = driverKey.publicKeyHex.toLowerCase();

    const procs: ChildProcess[] = [];
    const clients: MqttWsClient[] = [];

    try {
      // Scenario 1: PEER_FORWARD_CLIENT_TOPICS=false (default) -> client topics stay local
      const b1 = await spawnBroker('B1', portB1, 'b1.local', tempDir, {
        ENABLE_CLIENT_TOPICS: 'true',
        PEER_PRIVATE_KEY: peerKeyB.privateKeyHex,
        AUTHORIZED_PEERS: peerKeyA.publicKeyHex,
      });
      const a1 = await spawnBroker('A1', portA1, 'a1.local', tempDir, {
        ENABLE_CLIENT_TOPICS: 'true',
        PEER_PRIVATE_KEY: peerKeyA.privateKeyHex,
        PEER_1: `ws://127.0.0.1:${portB1}|b1.local`,
      });
      procs.push(b1.proc, a1.proc);

      const subB1 = await connectMqttWsClient(`ws://127.0.0.1:${portB1}`, 'sub_b1', 'viewer', 'viewerpass123');
      const jwtA1 = await createPeerJwt(driverKey, 'a1.local', 3600);
      const cdA1 = await connectMqttWsClient(
        `ws://127.0.0.1:${portA1}`,
        `drv_${lowerDriverKey.slice(0, 8)}`,
        `v1_${driverKey.publicKeyHex}`,
        jwtA1
      );
      clients.push(subB1, cdA1);
      await subB1.subscribe('meshcore/#');
      await waitForCondition(() => a1.logs().includes('Connected to peer'));

      await cdA1.publish(
        `meshcore/client/${lowerDriverKey}/packets`,
        JSON.stringify({ origin_id: lowerDriverKey, raw: 'AABBCC', gps: { lat: 10, lon: 20 } }),
        { qos: 1 }
      );
      await new Promise((r) => setTimeout(r, 250));
      assert.strictEqual(
        subB1.received.filter((m) => m.topic.startsWith('meshcore/client/')).length,
        0,
        'Client topics must not forward to peers when PEER_FORWARD_CLIENT_TOPICS=false'
      );

      // Scenario 2: PEER_FORWARD_CLIENT_TOPICS=true on both brokers -> client topics forward & validate
      const b2 = await spawnBroker('B2', portB2, 'b2.local', tempDir, {
        ENABLE_CLIENT_TOPICS: 'true',
        PEER_FORWARD_CLIENT_TOPICS: 'true',
        PEER_PRIVATE_KEY: peerKeyB.privateKeyHex,
        AUTHORIZED_PEERS: peerKeyA.publicKeyHex,
      });
      const a2 = await spawnBroker('A2', portA2, 'a2.local', tempDir, {
        ENABLE_CLIENT_TOPICS: 'true',
        PEER_FORWARD_CLIENT_TOPICS: 'true',
        PEER_PRIVATE_KEY: peerKeyA.privateKeyHex,
        PEER_1: `ws://127.0.0.1:${portB2}|b2.local`,
      });
      procs.push(b2.proc, a2.proc);

      const subB2 = await connectMqttWsClient(`ws://127.0.0.1:${portB2}`, 'sub_b2', 'viewer', 'viewerpass123');
      const jwtA2 = await createPeerJwt(driverKey, 'a2.local', 3600);
      const cdA2 = await connectMqttWsClient(
        `ws://127.0.0.1:${portA2}`,
        `drv_${lowerDriverKey.slice(0, 8)}`,
        `v1_${driverKey.publicKeyHex}`,
        jwtA2
      );
      clients.push(subB2, cdA2);
      await subB2.subscribe('meshcore/#');
      await waitForCondition(() => a2.logs().includes('Connected to peer'));

      await cdA2.publish(
        `meshcore/client/${lowerDriverKey}/packets`,
        JSON.stringify({ origin_id: lowerDriverKey, raw: 'AABBCCDD', gps: { lat: 10, lon: 20 } }),
        { qos: 1 }
      );
      await waitForCondition(() =>
        subB2.received.some((m) => m.topic === `meshcore/client/${lowerDriverKey}/packets`)
      );
      assert.strictEqual(
        subB2.received.filter((m) => m.topic === `meshcore/client/${lowerDriverKey}/packets`).length,
        1
      );
    } finally {
      for (const c of clients) c.close();
      for (const p of procs) {
        p.kill();
        await new Promise((r) => p.once('exit', r));
      }
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('allows direct and peer-forwarded meshcore/client/* publishes when ALLOWED_REGIONS restricts observer IATAs', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-region-'));
    const portA = await getFreePort();
    const portB = await getFreePort();

    const peerKeyA = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const peerKeyB = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const jwtDriver = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const unapprovedObserver = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));

    const procs: ChildProcess[] = [];
    const clients: MqttWsClient[] = [];

    try {
      const b = await spawnBroker('RegB', portB, 'regb.local', tempDir, {
        ALLOWED_REGIONS: 'DFW',
        ENABLE_CLIENT_TOPICS: 'true',
        PEER_FORWARD_CLIENT_TOPICS: 'true',
        PEER_PRIVATE_KEY: peerKeyB.privateKeyHex,
        AUTHORIZED_PEERS: peerKeyA.publicKeyHex,
      });
      const a = await spawnBroker('RegA', portA, 'rega.local', tempDir, {
        ALLOWED_REGIONS: 'DFW',
        ENABLE_CLIENT_TOPICS: 'true',
        PEER_FORWARD_CLIENT_TOPICS: 'true',
        PEER_PRIVATE_KEY: peerKeyA.privateKeyHex,
        PEER_1: `ws://127.0.0.1:${portB}|regb.local`,
      });
      procs.push(b.proc, a.proc);

      const subA = await connectMqttWsClient(`ws://127.0.0.1:${portA}`, 'sub_rega', 'viewer', 'viewerpass123');
      const subB = await connectMqttWsClient(`ws://127.0.0.1:${portB}`, 'sub_regb', 'viewer', 'viewerpass123');
      clients.push(subA, subB);
      await subA.subscribe('meshcore/#');
      await subB.subscribe('meshcore/#');
      await waitForCondition(() => a.logs().includes('Connected to peer'));

      // 1. JWT client/* publish succeeds locally on RegA and forwards to RegB despite ALLOWED_REGIONS=DFW
      const driverJwt = await createPeerJwt(jwtDriver, 'rega.local', 3600);
      const jwtClient = await connectMqttWsClient(
        `ws://127.0.0.1:${portA}`,
        `drv_${jwtDriver.publicKeyHex.slice(0, 8)}`,
        `v1_${jwtDriver.publicKeyHex}`,
        driverJwt
      );
      clients.push(jwtClient);

      await jwtClient.publish(
        `meshcore/client/${jwtDriver.publicKeyHex}/packets`,
        JSON.stringify({ origin_id: jwtDriver.publicKeyHex, raw: 'CCDD3344', gps: { lat: 32.78, lon: -96.8 } }),
        { qos: 1 }
      );

      const lowerJwtKey = jwtDriver.publicKeyHex.toLowerCase();
      await waitForCondition(() =>
        subA.received.some((m) => m.topic === `meshcore/client/${lowerJwtKey}/packets`) &&
        subB.received.some((m) => m.topic === `meshcore/client/${lowerJwtKey}/packets`)
      );

      // 2. Observer publish to unapproved IATA (SEA) is still blocked when ALLOWED_REGIONS=DFW
      const badObsJwt = await createPeerJwt(unapprovedObserver, 'rega.local', 3600);
      const badObsClient = await connectMqttWsClient(
        `ws://127.0.0.1:${portA}`,
        `obs_${unapprovedObserver.publicKeyHex.slice(0, 8)}`,
        `v1_${unapprovedObserver.publicKeyHex}`,
        badObsJwt
      );
      clients.push(badObsClient);

      await badObsClient.publish(
        `meshcore/SEA/${unapprovedObserver.publicKeyHex}/packets`,
        JSON.stringify({ origin_id: unapprovedObserver.publicKeyHex, raw: 'EEFF5566' }),
        { qos: 0 }
      );
      await badObsClient.waitForClose(3000);
      assert.strictEqual(
        subA.received.filter((m) => m.topic.startsWith('meshcore/SEA/')).length,
        0
      );
    } finally {
      for (const c of clients) c.close();
      for (const p of procs) {
        p.kill();
        await new Promise((r) => p.once('exit', r));
      }
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('blocks cross-identity clientId takeovers across subscribers and JWT publishers', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-takeover-'));
    const port = await getFreePort();
    const keyA = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const keyB = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const lowerKeyA = keyA.publicKeyHex.toLowerCase();
    const sharedClientId = 'shared_live_client_id';

    const { proc } = await spawnBroker('takeover', port, 'broker.local', tempDir, {
      ENABLE_CLIENT_TOPICS: 'true',
    });

    const clients: MqttWsClient[] = [];
    try {
      const sub = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'sub_takeover', 'viewer', 'viewerpass123');
      const jwtA = await createPeerJwt(keyA, 'broker.local', 3600);
      const victim = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        sharedClientId,
        `v1_${keyA.publicKeyHex}`,
        jwtA
      );
      clients.push(sub, victim);
      await sub.subscribe('meshcore/client/#');

      // Subscriber trying to hijack keyA's active clientId is rejected
      await assert.rejects(
        () => connectMqttWsClient(`ws://127.0.0.1:${port}`, sharedClientId, 'viewer', 'viewerpass123'),
        /CONNACK refused/
      );

      // Different JWT publisher trying to hijack keyA's active clientId is rejected
      const jwtB = await createPeerJwt(keyB, 'broker.local', 3600);
      await assert.rejects(
        () =>
          connectMqttWsClient(
            `ws://127.0.0.1:${port}`,
            sharedClientId,
            `v1_${keyB.publicKeyHex}`,
            jwtB
          ),
        /CONNACK refused/
      );

      // Victim remains live and can publish
      await victim.publish(
        `meshcore/client/${lowerKeyA}/uplink`,
        JSON.stringify({ origin_id: lowerKeyA, tag: 'still-connected', channel: '#coredrive' }),
        { qos: 1 }
      );
      await waitForCondition(() => sub.received.some((m) => m.topic === `meshcore/client/${lowerKeyA}/uplink`));
    } finally {
      for (const c of clients) c.close();
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('enforces AbuseDetector mutes on meshcore/client/* (muted observer cannot bypass via client topics)', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-mute-'));
    const port = await getFreePort();
    const obsKey = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const lowerKey = obsKey.publicKeyHex.toLowerCase();

    const { proc } = await spawnBroker('mute', port, 'broker.local', tempDir, {
      ENABLE_CLIENT_TOPICS: 'true',
      ABUSE_ENFORCEMENT_ENABLED: 'true',
      ABUSE_BUCKET_CAPACITY: '2',
      ABUSE_BUCKET_REFILL_RATE: '0.1',
    });

    const clients: MqttWsClient[] = [];
    try {
      const sub = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'sub_mute', 'viewer', 'viewerpass123');
      clients.push(sub);
      await sub.subscribe('meshcore/#');

      const jwt = await createPeerJwt(obsKey, 'broker.local', 3600);
      const client = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        `obs_${lowerKey.slice(0, 8)}`,
        `v1_${obsKey.publicKeyHex}`,
        jwt
      );
      clients.push(client);

      // Exceed observer rate limit (capacity=2 -> 3rd triggers mute)
      for (let i = 0; i < 4; i++) {
        await client.publish(
          `meshcore/SEA/${obsKey.publicKeyHex}/packets`,
          JSON.stringify({ origin_id: obsKey.publicKeyHex, raw: `AA${i.toString(16).padStart(2, '0')}CCDD` }),
          { qos: 1 }
        );
      }

      // Now publish on meshcore/client/{own_pubkey}/packets -> must be silently silenced while muted
      await client.publish(
        `meshcore/client/${lowerKey}/packets`,
        JSON.stringify({ origin_id: lowerKey, raw: 'AABBCCDD', gps: { lat: 10, lon: 20 } }),
        { qos: 1 }
      );
      await new Promise((r) => setTimeout(r, 250));
      assert.strictEqual(
        sub.received.filter((m) => m.topic.startsWith('meshcore/client/')).length,
        0,
        'Muted observer must not bypass mute via meshcore/client/*'
      );
    } finally {
      for (const c of clients) c.close();
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('enforces CLIENT_ALLOWED_PUBKEYS and clientRateLimiter on peer-inbound client topics', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-peer-controls-'));
    const portA = await getFreePort();
    const portB = await getFreePort();
    const peerKeyA = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const peerKeyB = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const allowedKey = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const blockedKey = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const allowedDriver = allowedKey.publicKeyHex.toLowerCase();
    const blockedDriver = blockedKey.publicKeyHex.toLowerCase();

    const procs: ChildProcess[] = [];
    const clients: MqttWsClient[] = [];
    try {
      const b = await spawnBroker('PeerCtrlB', portB, 'b.local', tempDir, {
        ENABLE_CLIENT_TOPICS: 'true',
        PEER_FORWARD_CLIENT_TOPICS: 'true',
        CLIENT_ALLOWED_PUBKEYS: allowedDriver,
        CLIENT_RATE_LIMIT_BURST: '2',
        CLIENT_RATE_LIMIT_PER_SEC: '0.1',
        PEER_PRIVATE_KEY: peerKeyB.privateKeyHex,
        AUTHORIZED_PEERS: peerKeyA.publicKeyHex,
      });
      const a = await spawnBroker('PeerCtrlA', portA, 'a.local', tempDir, {
        ENABLE_CLIENT_TOPICS: 'true',
        PEER_FORWARD_CLIENT_TOPICS: 'true',
        PEER_PRIVATE_KEY: peerKeyA.privateKeyHex,
        PEER_1: `ws://127.0.0.1:${portB}|b.local`,
      });
      procs.push(b.proc, a.proc);

      const subB = await connectMqttWsClient(`ws://127.0.0.1:${portB}`, 'sub_pb', 'viewer', 'viewerpass123');
      const jwt1 = await createPeerJwt(allowedKey, 'a.local', 3600);
      const jwt2 = await createPeerJwt(blockedKey, 'a.local', 3600);
      const d1 = await connectMqttWsClient(
        `ws://127.0.0.1:${portA}`,
        `drv_${allowedDriver.slice(0, 8)}`,
        `v1_${allowedKey.publicKeyHex}`,
        jwt1
      );
      const d2 = await connectMqttWsClient(
        `ws://127.0.0.1:${portA}`,
        `drv_${blockedDriver.slice(0, 8)}`,
        `v1_${blockedKey.publicKeyHex}`,
        jwt2
      );
      clients.push(subB, d1, d2);
      await subB.subscribe('meshcore/#');
      await waitForCondition(() => a.logs().includes('Connected to peer'));

      // 3 distinct packets for allowedDriver (PeerB burst=2 -> 2 delivered, 3rd rate-limited)
      for (let i = 0; i < 3; i++) {
        await d1.publish(
          `meshcore/client/${allowedDriver}/packets`,
          JSON.stringify({ origin_id: allowedDriver, raw: `AA${i.toString(16).padStart(2, '0')}1122`, gps: { lat: 10, lon: 20 } }),
          { qos: 1 }
        );
      }
      // Packet for blockedDriver (allowed on PeerA, NOT in PeerB's CLIENT_ALLOWED_PUBKEYS)
      await d2.publish(
        `meshcore/client/${blockedDriver}/packets`,
        JSON.stringify({ origin_id: blockedDriver, raw: 'BB001122', gps: { lat: 10, lon: 20 } }),
        { qos: 1 }
      );

      await waitForCondition(() =>
        subB.received.filter((m) => m.topic === `meshcore/client/${allowedDriver}/packets`).length >= 2
      );
      await new Promise((r) => setTimeout(r, 300));

      assert.strictEqual(
        subB.received.filter((m) => m.topic === `meshcore/client/${allowedDriver}/packets`).length,
        2,
        'PeerB must enforce clientRateLimiter on peer-inbound client topics'
      );
      assert.strictEqual(
        subB.received.filter((m) => m.topic === `meshcore/client/${blockedDriver}/packets`).length,
        0,
        'PeerB must enforce CLIENT_ALLOWED_PUBKEYS on peer-inbound client topics'
      );
    } finally {
      for (const c of clients) c.close();
      for (const p of procs) {
        p.kill();
        await new Promise((r) => p.once('exit', r));
      }
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('does not leak connection slots when a client drops mid-handshake before registration', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-client-connleak-'));
    const port = await getFreePort();

    const { proc } = await spawnBroker('connleak', port, 'broker.local', tempDir, {
      SUBSCRIBER_4: 'sub_leak:pass123:2:1',
    });

    const clients: MqttWsClient[] = [];
    try {
      // Repeatedly open WS, send CONNECT, and terminate immediately before CONNACK/registerClient
      for (let i = 0; i < 5; i++) {
        await new Promise<void>((resolve, reject) => {
          const ws = new WebSocket(`ws://127.0.0.1:${port}`, ['mqtt']);
          ws.on('open', () => {
            ws.send(
              mqttPacket.generate({
                cmd: 'connect',
                protocolId: 'MQTT',
                protocolVersion: 4,
                clean: true,
                keepalive: 30,
                clientId: `leak_probe_${i}`,
                username: 'sub_leak',
                password: Buffer.from('pass123', 'utf-8'),
              }),
              () => {
                ws.terminate();
                resolve();
              }
            );
          });
          ws.on('error', reject);
        });
      }

      await new Promise((r) => setTimeout(r, 150));

      // Slot must still be free (1/1 available) for a legitimate connection
      const legit = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'sub_leak_legit', 'sub_leak', 'pass123');
      clients.push(legit);
    } finally {
      for (const c of clients) c.close();
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('enforces PUBLISHER_MAX_CONNECTIONS_PER_KEY, supports same-clientId takeover, and cleans up slots', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-pub-keycap-'));
    const port = await getFreePort();
    const keyPair = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));

    const { proc } = await spawnBroker('pub-keycap', port, 'broker.local', tempDir, {
      PUBLISHER_MAX_CONNECTIONS_PER_KEY: '2',
      ENABLE_CLIENT_TOPICS: 'true',
    });

    const clients: MqttWsClient[] = [];
    try {
      const jwt = await createPeerJwt(keyPair, 'broker.local', 3600);
      const user = `v1_${keyPair.publicKeyHex}`;

      // Open 2 distinct clientId sessions for the same public key -> both succeed
      const c1 = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'pub_slot_1', user, jwt);
      const c2 = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'pub_slot_2', user, jwt);
      clients.push(c1, c2);

      // 3rd distinct clientId for the same key is rejected
      await assert.rejects(
        () => connectMqttWsClient(`ws://127.0.0.1:${port}`, 'pub_slot_3', user, jwt),
        /CONNACK refused/
      );

      // Same-clientId same-key replacement succeeds even while at cap (2/2)
      const c1Replaced = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'pub_slot_1', user, jwt);
      clients.push(c1Replaced);

      // Disconnecting c2 frees a slot so pub_slot_3 now connects
      c2.close();
      await c2.waitForClose(3000);
      await new Promise((r) => setTimeout(r, 100));

      const c3 = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'pub_slot_3', user, jwt);
      clients.push(c3);

      // Mid-handshake WS termination must not leak publisher slots
      c3.close();
      await c3.waitForClose(3000);
      await new Promise((r) => setTimeout(r, 100));

      for (let i = 0; i < 4; i++) {
        await new Promise<void>((resolve, reject) => {
          const ws = new WebSocket(`ws://127.0.0.1:${port}`, ['mqtt']);
          ws.on('open', () => {
            ws.send(
              mqttPacket.generate({
                cmd: 'connect',
                protocolId: 'MQTT',
                protocolVersion: 4,
                clean: true,
                keepalive: 30,
                clientId: `pub_leak_${i}`,
                username: user,
                password: Buffer.from(jwt, 'utf-8'),
              }),
              () => {
                ws.terminate();
                resolve();
              }
            );
          });
          ws.on('error', reject);
        });
      }

      await new Promise((r) => setTimeout(r, 150));
      const c4 = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'pub_slot_after_leak', user, jwt);
      clients.push(c4);
    } finally {
      for (const c of clients) c.close();
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('enforces optional PUBLISHER_MAX_CONNECTIONS_PER_IP across distinct keys', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-pub-ipcap-'));
    const port = await getFreePort();
    const k1 = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const k2 = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const k3 = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));

    const { proc } = await spawnBroker('pub-ipcap', port, 'broker.local', tempDir, {
      PUBLISHER_MAX_CONNECTIONS_PER_IP: '2',
    });

    const clients: MqttWsClient[] = [];
    try {
      const c1 = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        'ip_pub_1',
        `v1_${k1.publicKeyHex}`,
        await createPeerJwt(k1, 'broker.local', 3600)
      );
      const c2 = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        'ip_pub_2',
        `v1_${k2.publicKeyHex}`,
        await createPeerJwt(k2, 'broker.local', 3600)
      );
      clients.push(c1, c2);

      const jwt3 = await createPeerJwt(k3, 'broker.local', 3600);
      await assert.rejects(
        () => connectMqttWsClient(`ws://127.0.0.1:${port}`, 'ip_pub_3', `v1_${k3.publicKeyHex}`, jwt3),
        /CONNACK refused/
      );

      c1.close();
      await c1.waitForClose(3000);
      await new Promise((r) => setTimeout(r, 100));

      const c3 = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'ip_pub_3', `v1_${k3.publicKeyHex}`, jwt3);
      clients.push(c3);
    } finally {
      for (const c of clients) c.close();
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('enforces optional AUTH_MAX_TOKEN_AGE_SECONDS on publishers while exempting AUTHORIZED_PEERS', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-pub-maxage-'));
    const port = await getFreePort();
    const pubKey = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const peerKey = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));

    const { proc } = await spawnBroker('pub-maxage', port, 'broker.local', tempDir, {
      AUTH_MAX_TOKEN_AGE_SECONDS: '3600',
      AUTHORIZED_PEERS: peerKey.publicKeyHex,
    });

    const clients: MqttWsClient[] = [];
    try {
      const pubUser = `v1_${pubKey.publicKeyHex}`;
      const nowSec = Math.floor(Date.now() / 1000);

      // 1. Valid 1800s publisher JWT succeeds
      const okJwt = await createPeerJwt(pubKey, 'broker.local', 1800);
      const okClient = await connectMqttWsClient(`ws://127.0.0.1:${port}`, 'pub_ok_age', pubUser, okJwt);
      clients.push(okClient);

      // 2. 7200s publisher JWT exceeds 3600s max age -> rejected
      const tooLongJwt = await createPeerJwt(pubKey, 'broker.local', 7200);
      await assert.rejects(
        () => connectMqttWsClient(`ws://127.0.0.1:${port}`, 'pub_too_long', pubUser, tooLongJwt),
        /CONNACK refused/
      );

      // 3. JWT omitting exp -> rejected when AUTH_MAX_TOKEN_AGE_SECONDS > 0
      const noExpJwt = await Utils.createAuthToken(
        { aud: 'broker.local', iat: nowSec, publicKey: pubKey.publicKeyHex },
        pubKey.privateKeyHex,
        pubKey.publicKeyHex
      );
      await assert.rejects(
        () => connectMqttWsClient(`ws://127.0.0.1:${port}`, 'pub_no_exp', pubUser, noExpJwt),
        /CONNACK refused/
      );

      // 4. Far-future iat (> 300s skew) -> rejected even when exp - iat <= 3600
      const futureIat = nowSec + 7200;
      const futureIatJwt = await Utils.createAuthToken(
        { aud: 'broker.local', iat: futureIat, exp: futureIat + 1800, publicKey: pubKey.publicKeyHex },
        pubKey.privateKeyHex,
        pubKey.publicKeyHex
      );
      await assert.rejects(
        () => connectMqttWsClient(`ws://127.0.0.1:${port}`, 'pub_future_iat', pubUser, futureIatJwt),
        /CONNACK refused/
      );

      // 5. Authorized peer broker using standard 24h (86400s) JWT still succeeds
      const peerJwt = await createPeerJwt(peerKey, 'broker.local', 86400);
      const peerClient = await connectMqttWsClient(
        `ws://127.0.0.1:${port}`,
        'peer_24h_ok',
        `v1_${peerKey.publicKeyHex}`,
        peerJwt
      );
      clients.push(peerClient);
    } finally {
      for (const c of clients) c.close();
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
