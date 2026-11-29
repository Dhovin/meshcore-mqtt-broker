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
import { parseAllowedRegions, isRegionAllowed } from '../src/region-filter.js';
import { IataLimiter } from '../src/region-limiter.js';
import { validatePeerPacket } from '../src/peer-bridge.js';
import { loadMqttConfig, loadRegionConfig, loadScaleConfig } from '../src/config.js';
import { derivePeerKeyPair, createPeerJwt } from '../src/peer-crypto.js';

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
  password: string
): Promise<MqttWsClient> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, ['mqtt']);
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
      ws.send(
        mqttPacket.generate({
          cmd: 'connect',
          protocolId: 'MQTT',
          protocolVersion: 4,
          clean: true,
          keepalive: 30,
          clientId,
          username,
          password: Buffer.from(password, 'utf-8'),
        })
      );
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
  tempDir: string,
  extraEnv: Record<string, string | undefined>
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
    HTTP_REDIRECT_URL: '',
    MQTT_MAX_PACKET_BYTES: '65536',
    MQTT_SYS_INTERVAL_MS: '60000',
    SUBSCRIBER_MAX_CONNECTIONS_DEFAULT: '5',
    SUBSCRIBER_1: 'admin:adminpass123:1:5',
    SUBSCRIBER_2: 'peeruser:peerpass123:4:5',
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

  if (extraEnv.AUTH_EXPECTED_AUDIENCE === undefined && !('AUTH_EXPECTED_AUDIENCE' in extraEnv)) {
    delete env.AUTH_EXPECTED_AUDIENCE;
  }
  for (const [k, v] of Object.entries(extraEnv)) {
    if (v === undefined) delete env[k];
  }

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
    await new Promise((r) => setTimeout(r, 30));
  }
}

describe('Region Filter (ALLOWED_REGIONS): Unit Tests', () => {
  it('returns null when ALLOWED_REGIONS is unset, empty, or whitespace-only', () => {
    assert.strictEqual(parseAllowedRegions(undefined), null);
    assert.strictEqual(parseAllowedRegions(''), null);
    assert.strictEqual(parseAllowedRegions('   ,  , '), null);
  });

  it('normalizes comma-separated region codes and makes test filterable', () => {
    const allowed = parseAllowedRegions(' sea , pdx, ,ord ');
    assert.ok(allowed);
    assert.deepStrictEqual(Array.from(allowed).sort(), ['ORD', 'PDX', 'SEA']);

    assert.strictEqual(isRegionAllowed('SEA', allowed), true);
    assert.strictEqual(isRegionAllowed('sea', allowed), true);
    assert.strictEqual(isRegionAllowed('BOS', allowed), false);
    assert.strictEqual(isRegionAllowed('test', allowed), false);

    const withTest = parseAllowedRegions('SEA,test');
    assert.strictEqual(isRegionAllowed('test', withTest), true);
    assert.strictEqual(isRegionAllowed('TEST', withTest), true);
    assert.strictEqual(isRegionAllowed('PDX', withTest), false);

    assert.strictEqual(isRegionAllowed('test', null), true);
    assert.strictEqual(isRegionAllowed('BOS', null), true);
  });
});

describe('Per-IATA Publisher Limiter (IataLimiter): Unit Tests', () => {
  it('bypasses tracking when disabled', () => {
    const limiter = new IataLimiter({ enabled: false, maxClientsPerIata: 1 });
    assert.strictEqual(limiter.register('SEA', 'KEY1', 'conn1'), true);
    assert.strictEqual(limiter.register('SEA', 'KEY2', 'conn2'), true);
    assert.strictEqual(limiter.count('SEA'), 0);
  });

  it('enforces per-IATA capacity, handles reconnect token overlap, switching, and removal', () => {
    const limiter = new IataLimiter({ enabled: true, maxClientsPerIata: 1 });

    assert.strictEqual(limiter.register('sea', 'KEY1', 'conn1'), true);
    assert.strictEqual(limiter.count('SEA'), 1);

    // Same publisher reconnecting with overlapping old/new sockets keeps slot until both close
    assert.strictEqual(limiter.register('SEA', 'KEY1', 'conn1b'), true);
    assert.strictEqual(limiter.count('SEA'), 1);

    // Different publisher in SEA is rejected
    assert.strictEqual(limiter.register('SEA', 'KEY2', 'conn2'), false);
    assert.strictEqual(limiter.getStats().totalRejected, 1);

    // Different IATA is independent
    assert.strictEqual(limiter.register('PDX', 'KEY2', 'conn2'), true);
    assert.strictEqual(limiter.count('PDX'), 1);

    // Removing one overlapping token keeps KEY1 registered until final token leaves
    limiter.remove('SEA', 'KEY1', 'conn1');
    assert.strictEqual(limiter.count('SEA'), 1);
    limiter.remove('SEA', 'KEY1', 'conn1b');
    assert.strictEqual(limiter.count('SEA'), 0);

    // Now KEY2 can move from PDX to SEA
    limiter.remove('PDX', 'KEY2', 'conn2');
    assert.strictEqual(limiter.register('SEA', 'KEY2', 'conn2'), true);
    assert.strictEqual(limiter.count('PDX'), 0);
    assert.strictEqual(limiter.count('SEA'), 1);
  });
});

describe('Peer Packet Validation with ALLOWED_REGIONS: Unit Tests', () => {
  const pubKey = 'A'.repeat(64);
  const payload = JSON.stringify({ origin_id: pubKey, timestamp: 1700000000 });

  it('filters allowed/disallowed IATA and test regions while leaving client topics unaffected', () => {
    const allowed = parseAllowedRegions('SEA');

    const okSea = validatePeerPacket(`meshcore/SEA/${pubKey}/packets`, payload, (c) => c === 'SEA' || c === 'PDX', {
      allowedRegions: allowed,
    });
    assert.strictEqual(okSea.valid, true);

    const badPdx = validatePeerPacket(`meshcore/PDX/${pubKey}/packets`, payload, (c) => c === 'SEA' || c === 'PDX', {
      allowedRegions: allowed,
    });
    assert.strictEqual(badPdx.valid, false);
    assert.match(badPdx.error || '', /not allowed/i);

    const badTest = validatePeerPacket(`meshcore/test/${pubKey}/packets`, payload, () => true, {
      allowedRegions: allowed,
    });
    assert.strictEqual(badTest.valid, false);
    assert.match(badTest.error || '', /not allowed/i);

    const okTest = validatePeerPacket(`meshcore/test/${pubKey}/packets`, payload, () => true, {
      allowedRegions: parseAllowedRegions('SEA,test'),
    });
    assert.strictEqual(okTest.valid, true);

    const clientRes = validatePeerPacket(
      `meshcore/client/${pubKey.toLowerCase()}/rf`,
      JSON.stringify({ gps: { lat: 47.6, lon: -122.3 }, uptime_secs: 100 }),
      () => true,
      { allowClientTopics: true, allowedRegions: allowed }
    );
    assert.strictEqual(clientRes.valid, true);
  });
});

describe('Configuration & Redis Clustering Modules: Unit Tests', () => {
  it('allows omitted AUTH_EXPECTED_AUDIENCE and parses region and scale configs including db=0', async () => {
    const saved = {
      MQTT_WS_PORT: process.env.MQTT_WS_PORT,
      MQTT_HOST: process.env.MQTT_HOST,
      AUTH_EXPECTED_AUDIENCE: process.env.AUTH_EXPECTED_AUDIENCE,
      ALLOWED_REGIONS: process.env.ALLOWED_REGIONS,
      REGION_ENFORCEMENT_ENABLED: process.env.REGION_ENFORCEMENT_ENABLED,
      REGION_MAX_CLIENTS_PER_IATA: process.env.REGION_MAX_CLIENTS_PER_IATA,
      ENABLE_SCALE: process.env.ENABLE_SCALE,
      SCALE_REDIS_HOST: process.env.SCALE_REDIS_HOST,
      SCALE_REDIS_PORT: process.env.SCALE_REDIS_PORT,
      SCALE_REDIS_DB: process.env.SCALE_REDIS_DB,
      SCALE_INSTANCE_ID: process.env.SCALE_INSTANCE_ID,
    };

    try {
      process.env.MQTT_WS_PORT = '8883';
      process.env.MQTT_HOST = '127.0.0.1';
      delete process.env.AUTH_EXPECTED_AUDIENCE;
      process.env.ALLOWED_REGIONS = 'ord, mdw';
      process.env.REGION_ENFORCEMENT_ENABLED = 'true';
      process.env.REGION_MAX_CLIENTS_PER_IATA = '5';
      process.env.ENABLE_SCALE = 'true';
      process.env.SCALE_REDIS_HOST = 'redis.internal';
      process.env.SCALE_REDIS_PORT = '6380';
      process.env.SCALE_REDIS_DB = '0';
      process.env.SCALE_INSTANCE_ID = '2';

      const mqttCfg = loadMqttConfig();
      assert.strictEqual(mqttCfg.expectedAudience, '');
      assert.deepStrictEqual(Array.from(mqttCfg.allowedRegions || []).sort(), ['MDW', 'ORD']);

      const regionCfg = loadRegionConfig();
      assert.deepStrictEqual(regionCfg, { enabled: true, maxClientsPerIata: 5 });

      const scaleCfg = loadScaleConfig();
      assert.strictEqual(scaleCfg.enableScale, true);
      assert.strictEqual(scaleCfg.redisHost, 'redis.internal');
      assert.strictEqual(scaleCfg.redisPort, 6380);
      assert.strictEqual(scaleCfg.redisDb, 0);
      assert.strictEqual(scaleCfg.instanceId, '2');

      const mqRedis: any = await import('mqemitter-redis');
      const persistRedis: any = await import('aedes-persistence-redis');
      assert.strictEqual(typeof (mqRedis.default ?? mqRedis), 'function');
      assert.strictEqual(typeof (persistRedis.default ?? persistRedis), 'function');
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });
});

describe('Region Filtering, Role 4 Filtering, Optional Audience, and Per-IATA Cap: End-to-End', () => {
  it('skips audience check when AUTH_EXPECTED_AUDIENCE is omitted and filters publishers + Role 4 peers with filterable test', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-region-e2e-'));
    const wsPort = await getFreePort();
    const { proc, logs } = await spawnBroker('region1', wsPort, tempDir, {
      AUTH_EXPECTED_AUDIENCE: undefined,
      ALLOWED_REGIONS: 'SEA',
    });

    const pubSeed = crypto.randomBytes(32).toString('hex');
    const pubKeys = await derivePeerKeyPair(pubSeed);
    const pubJwt = await createPeerJwt(pubKeys, 'any-random-audience.example.com');
    const peerObserverKey = 'B'.repeat(64);

    let sub: MqttWsClient | undefined;
    let pubAllowed: MqttWsClient | undefined;
    let pubBadRegion: MqttWsClient | undefined;
    let pubBadTest: MqttWsClient | undefined;
    let peerClient: MqttWsClient | undefined;

    try {
      const wsUrl = `ws://127.0.0.1:${wsPort}`;
      sub = await connectMqttWsClient(wsUrl, 'admin_sub', 'admin', 'adminpass123');
      await sub.subscribe('meshcore/#');

      // 1. Direct publisher with arbitrary JWT aud publishes to allowed SEA
      pubAllowed = await connectMqttWsClient(wsUrl, 'pub_sea', `v1_${pubKeys.publicKeyHex}`, pubJwt);
      await pubAllowed.publish(
        `meshcore/SEA/${pubKeys.publicKeyHex}/packets`,
        JSON.stringify({ origin_id: pubKeys.publicKeyHex, seq: 1 })
      );
      await waitForCondition(() => sub!.received.some((m) => m.topic.includes(`meshcore/SEA/${pubKeys.publicKeyHex}/packets`)));
      assert.ok(sub.received.some((m) => m.topic === `meshcore/SEA/${pubKeys.publicKeyHex}/packets`));

      // 2. Direct publisher publishing to disallowed PDX is rejected and disconnected
      pubBadRegion = await connectMqttWsClient(wsUrl, 'pub_pdx', `v1_${pubKeys.publicKeyHex}`, pubJwt);
      const pdxClosed = pubBadRegion.waitForClose(3000);
      await pubBadRegion.publish(
        `meshcore/PDX/${pubKeys.publicKeyHex}/packets`,
        JSON.stringify({ origin_id: pubKeys.publicKeyHex, seq: 2 }),
        { qos: 0 }
      );
      await pdxClosed;
      assert.strictEqual(sub.received.some((m) => m.topic.includes('/PDX/')), false);

      // 3. Direct publisher publishing to "test" is ALSO filtered when ALLOWED_REGIONS=SEA
      pubBadTest = await connectMqttWsClient(wsUrl, 'pub_test', `v1_${pubKeys.publicKeyHex}`, pubJwt);
      const testClosed = pubBadTest.waitForClose(3000);
      await pubBadTest.publish(
        `meshcore/test/${pubKeys.publicKeyHex}/packets`,
        JSON.stringify({ origin_id: pubKeys.publicKeyHex, seq: 3 }),
        { qos: 0 }
      );
      await testClosed;
      assert.strictEqual(sub.received.some((m) => m.topic.includes('/test/')), false);

      // 4. Role 4 inbound peer broker: disallowed PDX and test are silently dropped without disconnecting peer; SEA succeeds
      peerClient = await connectMqttWsClient(wsUrl, 'role4_peer', 'peeruser', 'peerpass123');
      await peerClient.publish(
        `meshcore/PDX/${peerObserverKey}/packets`,
        JSON.stringify({ origin_id: peerObserverKey, seq: 10 })
      );
      await peerClient.publish(
        `meshcore/test/${peerObserverKey}/packets`,
        JSON.stringify({ origin_id: peerObserverKey, seq: 11 })
      );
      await peerClient.publish(
        `meshcore/SEA/${peerObserverKey}/packets`,
        JSON.stringify({ origin_id: peerObserverKey, seq: 12 })
      );
      await waitForCondition(() => sub!.received.some((m) => m.topic === `meshcore/SEA/${peerObserverKey}/packets`));
      assert.strictEqual(sub.received.some((m) => m.topic.includes(`/${peerObserverKey}/`) && !m.topic.startsWith('meshcore/SEA/')), false);
      assert.ok(sub.received.some((m) => m.topic === `meshcore/SEA/${peerObserverKey}/packets`));
      assert.strictEqual(peerClient.ws.readyState, WebSocket.OPEN);
      assert.match(logs(), /Token audience validation: skipped/);
    } finally {
      sub?.close();
      pubAllowed?.close();
      pubBadRegion?.close();
      pubBadTest?.close();
      peerClient?.close();
      proc.kill('SIGTERM');
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('allows "test" when included in ALLOWED_REGIONS and enforces optional per-IATA publisher cap', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-iata-cap-e2e-'));
    const wsPort = await getFreePort();
    const { proc } = await spawnBroker('region2', wsPort, tempDir, {
      AUTH_EXPECTED_AUDIENCE: '',
      ALLOWED_REGIONS: 'SEA,PDX,test',
      REGION_ENFORCEMENT_ENABLED: 'true',
      REGION_MAX_CLIENTS_PER_IATA: '1',
    });

    const k1 = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const k2 = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const jwt1 = await createPeerJwt(k1, 'any.aud');
    const jwt2 = await createPeerJwt(k2, 'any.aud');

    let sub: MqttWsClient | undefined;
    let p1: MqttWsClient | undefined;
    let p2: MqttWsClient | undefined;
    let p2Retry: MqttWsClient | undefined;

    try {
      const wsUrl = `ws://127.0.0.1:${wsPort}`;
      sub = await connectMqttWsClient(wsUrl, 'admin_sub2', 'admin', 'adminpass123');
      await sub.subscribe('meshcore/#');

      // k1 publishes to "test" (allowed because test is in ALLOWED_REGIONS) and then to "SEA"
      p1 = await connectMqttWsClient(wsUrl, 'p1', `v1_${k1.publicKeyHex}`, jwt1);
      await p1.publish(`meshcore/test/${k1.publicKeyHex}/packets`, JSON.stringify({ origin_id: k1.publicKeyHex, n: 1 }));
      await waitForCondition(() => sub!.received.some((m) => m.topic === `meshcore/test/${k1.publicKeyHex}/packets`));

      // Switch p1 to SEA (releases "test" slot, acquires "SEA" slot 1/1)
      await p1.publish(`meshcore/SEA/${k1.publicKeyHex}/packets`, JSON.stringify({ origin_id: k1.publicKeyHex, n: 2 }));
      await waitForCondition(() => sub!.received.some((m) => m.topic === `meshcore/SEA/${k1.publicKeyHex}/packets`));

      // k2 can publish to PDX (0/1 -> 1/1)
      p2 = await connectMqttWsClient(wsUrl, 'p2', `v1_${k2.publicKeyHex}`, jwt2);
      await p2.publish(`meshcore/PDX/${k2.publicKeyHex}/packets`, JSON.stringify({ origin_id: k2.publicKeyHex, n: 3 }));
      await waitForCondition(() => sub!.received.some((m) => m.topic === `meshcore/PDX/${k2.publicKeyHex}/packets`));

      // k2 switching to SEA while k1 holds SEA is rejected & disconnected
      const p2Closed = p2.waitForClose(3000);
      await p2.publish(`meshcore/SEA/${k2.publicKeyHex}/packets`, JSON.stringify({ origin_id: k2.publicKeyHex, n: 4 }), { qos: 0 });
      await p2Closed;
      assert.strictEqual(sub.received.some((m) => m.topic === `meshcore/SEA/${k2.publicKeyHex}/packets`), false);

      // After p1 disconnects, SEA slot is released and k2 can publish to SEA
      const p1Closed = p1.waitForClose(3000);
      p1.close();
      await p1Closed;
      await new Promise((r) => setTimeout(r, 100));

      p2Retry = await connectMqttWsClient(wsUrl, 'p2_retry', `v1_${k2.publicKeyHex}`, jwt2);
      await p2Retry.publish(`meshcore/SEA/${k2.publicKeyHex}/packets`, JSON.stringify({ origin_id: k2.publicKeyHex, n: 5 }));
      await waitForCondition(() => sub!.received.some((m) => m.topic === `meshcore/SEA/${k2.publicKeyHex}/packets`));
      assert.ok(sub.received.some((m) => m.topic === `meshcore/SEA/${k2.publicKeyHex}/packets`));
    } finally {
      sub?.close();
      p1?.close();
      p2?.close();
      p2Retry?.close();
      proc.kill('SIGTERM');
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
