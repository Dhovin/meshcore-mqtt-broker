import { describe, it } from 'node:test';
import assert from 'node:assert';
import { createServer } from 'node:net';
import { spawn, ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import crypto from 'node:crypto';
import WebSocket from 'ws';
import mqttPacket from 'mqtt-packet';
import {
  resolveConfigFilePath,
  readBrokerConfigFile,
  resetConfigFileCache,
} from '../src/config-file.js';
import {
  loadMqttConfig,
  loadSubscriberConfig,
  loadSubscriberAccounts,
  loadAbuseConfig,
  loadRegionConfig,
  loadScaleConfig,
  loadClientTopicConfig,
  loadPeerConfig,
} from '../src/config.js';
import { derivePeerKeyPair, createPeerJwt } from '../src/peer-crypto.js';

function getFreePort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolvePort(port)));
    });
    srv.on('error', reject);
  });
}

interface MqttWsClient {
  ws: WebSocket;
  received: Array<{ topic: string; payload: string }>;
  publish: (topic: string, payload: string, opts?: { qos?: 0 | 1 }) => Promise<void>;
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
  return new Promise((resolveClient, reject) => {
    const ws = new WebSocket(url, ['mqtt']);
    const parser = mqttPacket.parser({ protocolVersion: 4 });
    const received: Array<{ topic: string; payload: string }> = [];
    let subWaiter: (() => void) | null = null;
    const pubackWaiters = new Map<number, () => void>();
    let nextMessageId = 1;
    let connected = false;
    let isClosed = false;
    const closeListeners: Array<() => void> = [];

    const timeout = setTimeout(() => {
      ws.terminate();
      reject(new Error(`Timed out connecting ${clientId} to ${url}`));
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
          reject(new Error(`CONNACK refused (${packet.returnCode}) for ${clientId}`));
          return;
        }
        connected = true;
        resolveClient({
          ws,
          received,
          publish: (topic: string, payload: string, opts?: { qos?: 0 | 1 }) =>
            new Promise<void>((res, rej) => {
              const qos = opts?.qos ?? 1;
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
              ws.send(
                mqttPacket.generate({
                  cmd: 'publish',
                  topic,
                  payload: Buffer.from(payload, 'utf-8'),
                  qos,
                  retain: false,
                  dup: false,
                  ...(messageId !== undefined ? { messageId } : {}),
                }),
                (err) => {
                  if (err) {
                    if (ackTimer) clearTimeout(ackTimer);
                    if (messageId !== undefined) pubackWaiters.delete(messageId);
                    rej(err);
                  } else if (qos === 0) {
                    res();
                  }
                }
              );
            }),
          subscribe: (topic: string) =>
            new Promise<void>((res, rej) => {
              subWaiter = res;
              ws.send(
                mqttPacket.generate({
                  cmd: 'subscribe',
                  messageId: nextMessageId++,
                  subscriptions: [{ topic, qos: 0 }],
                }),
                (err) => {
                  if (err) {
                    subWaiter = null;
                    rej(err);
                  }
                }
              );
            }),
          waitForClose: (timeoutMs = 3000) =>
            new Promise<void>((res, rej) => {
              if (isClosed || ws.readyState === WebSocket.CLOSED) {
                res();
                return;
              }
              const timer = setTimeout(() => rej(new Error(`Timed out waiting for ${clientId} close`)), timeoutMs);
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

async function waitForCondition(fn: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!fn() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 30));
  }
}

function buildCleanEnv(overrides: Record<string, string | undefined>): NodeJS.ProcessEnv {
  const env: Record<string, string | undefined> = { ...process.env };
  for (const key of Object.keys(env)) {
    if (
      key.startsWith('MQTT_') ||
      key.startsWith('ABUSE_') ||
      key.startsWith('SUBSCRIBER_') ||
      key.startsWith('AUTH_') ||
      key.startsWith('PEER_') ||
      key.startsWith('CLIENT_') ||
      key.startsWith('SCALE_') ||
      key.startsWith('REGION_') ||
      key === 'ALLOWED_REGIONS' ||
      key === 'ENABLE_SCALE' ||
      key === 'ENABLE_TCP_MQTT' ||
      key === 'ENABLE_CLIENT_TOPICS' ||
      key === 'AUTHORIZED_PEERS' ||
      key === 'HTTP_REDIRECT_URL' ||
      key === 'LOG_LEVEL' ||
      key === 'CONFIG_FILE'
    ) {
      delete env[key];
    }
  }
  for (const [k, v] of Object.entries(overrides)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  return env as NodeJS.ProcessEnv;
}

async function spawnBrokerFromArgs(
  args: string[],
  env: NodeJS.ProcessEnv
): Promise<{ proc: ChildProcess; logs: () => string }> {
  let output = '';
  const proc = spawn(process.execPath, args, {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  await new Promise<void>((resolveStart, reject) => {
    const timeout = setTimeout(() => reject(new Error(`Broker startup timed out: ${output}`)), 8000);
    proc.stdout?.on('data', (chunk) => {
      output += chunk.toString();
      if (output.includes('Ready to accept connections')) {
        clearTimeout(timeout);
        resolveStart();
      }
    });
    proc.stderr?.on('data', (chunk) => {
      output += chunk.toString();
    });
    proc.on('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`Broker exited prematurely (${code}): ${output}`));
    });
  });

  return { proc, logs: () => output };
}

describe('JSON Configuration File Support: Unit Tests', () => {
  it('resolves CLI --config / -c / --config= and falls back to CONFIG_FILE env', () => {
    assert.strictEqual(resolveConfigFilePath(['--config', '/etc/broker.json'], {}), '/etc/broker.json');
    assert.strictEqual(resolveConfigFilePath(['-c', './cfg.json'], {}), './cfg.json');
    assert.strictEqual(resolveConfigFilePath(['--config=/opt/c.json'], {}), '/opt/c.json');
    assert.strictEqual(resolveConfigFilePath([], { CONFIG_FILE: '  /data/config.json  ' }), '/data/config.json');
    assert.strictEqual(resolveConfigFilePath([], {}), null);
  });

  it('throws descriptive errors for missing, invalid JSON, or non-object config files', () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-cfg-err-'));
    try {
      assert.throws(() => readBrokerConfigFile(join(tempDir, 'missing.json')), /Unable to read config file/);

      const badJson = join(tempDir, 'bad.json');
      writeFileSync(badJson, '{ invalid json', 'utf-8');
      assert.throws(() => readBrokerConfigFile(badJson), /Invalid JSON/);

      const arrayJson = join(tempDir, 'arr.json');
      writeFileSync(arrayJson, '[1, 2, 3]', 'utf-8');
      assert.throws(() => readBrokerConfigFile(arrayJson), /top-level JSON object/);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('loads config.example.json cleanly across all config loaders', () => {
    const saved = { ...process.env };
    try {
      resetConfigFileCache();
      process.env.CONFIG_FILE = resolve('config.example.json');

      const mqtt = loadMqttConfig();
      assert.strictEqual(mqtt.wsPort, 8883);
      assert.strictEqual(mqtt.host, '0.0.0.0');
      assert.strictEqual(mqtt.allowedRegions, null);

      const subCfg = loadSubscriberConfig();
      assert.strictEqual(subCfg.defaultMaxConnections, 2);

      const clientCfg = loadClientTopicConfig();
      const accounts = loadSubscriberAccounts(subCfg.defaultMaxConnections, clientCfg.maxConnectionsDefault);
      assert.strictEqual(accounts.length, 3);
      assert.deepStrictEqual(accounts[1], {
        username: 'admin',
        password: 'admin-password-here',
        role: 1,
        maxConnections: 10,
      });

      const abuse = loadAbuseConfig();
      assert.strictEqual(abuse.persistencePath, '/data/abuse-detection.db');
      assert.strictEqual(abuse.muteDurationMs, 14400000);

      const region = loadRegionConfig();
      assert.deepStrictEqual(region, { enabled: false, maxClientsPerIata: 3 });

      const scale = loadScaleConfig();
      assert.strictEqual(scale.enableScale, false);
      assert.strictEqual(scale.redisDb, 0);

      const peer = loadPeerConfig();
      assert.strictEqual(peer.peers.length, 0);
    } finally {
      resetConfigFileCache();
      for (const k of Object.keys(process.env)) {
        if (!(k in saved)) delete process.env[k];
      }
      Object.assign(process.env, saved);
    }
  });

  it('supports minimal JSON config, overrides env defaults, falls back for omitted fields, and parses flexible formats', () => {
    const saved = { ...process.env };
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-cfg-unit-'));
    try {
      resetConfigFileCache();
      const peerKeyA = 'A'.repeat(64);
      const cfgPath = join(tempDir, 'minimal.json');
      writeFileSync(
        cfgPath,
        JSON.stringify({
          allowedRegions: ['sea', 'pdx'],
          regionLimiter: { enabled: true, maxClientsPerIata: 4 },
          scale: { enabled: true, redisHost: 'redis-cluster' },
          subscribers: [
            { username: 'admin', password: 'pw1', role: 'admin', maxConnections: 8 },
            { username: 'p1', password: 'pw2', role: 'peer' },
            { username: 'cd1', password: 'pw3', role: 'client_publisher' },
          ],
          peers: {
            authorizedKeys: [peerKeyA],
            targets: [
              'wss://peer1.example.com:8883|peer1.example.com',
              { id: 'custom_peer', url: 'wss://peer2.example.com', username: 'u2', password: 'p2' },
            ],
          },
        }),
        'utf-8'
      );

      // Clear required env vars and set conflicting Docker-style defaults
      Object.assign(
        process.env,
        buildCleanEnv({
          CONFIG_FILE: cfgPath,
          ALLOWED_REGIONS: '',
          REGION_ENFORCEMENT_ENABLED: 'false',
          ENABLE_SCALE: 'false',
          SCALE_INSTANCE_ID: '7',
        })
      );
      for (const key of Object.keys(process.env)) {
        if (
          key !== 'CONFIG_FILE' &&
          key !== 'ALLOWED_REGIONS' &&
          key !== 'REGION_ENFORCEMENT_ENABLED' &&
          key !== 'ENABLE_SCALE' &&
          key !== 'SCALE_INSTANCE_ID' &&
          (key.startsWith('MQTT_') || key.startsWith('ABUSE_') || key.startsWith('SUBSCRIBER_'))
        ) {
          delete process.env[key];
        }
      }

      const mqtt = loadMqttConfig();
      assert.strictEqual(mqtt.wsPort, 8883);
      assert.deepStrictEqual(Array.from(mqtt.allowedRegions || []).sort(), ['PDX', 'SEA']);

      const region = loadRegionConfig();
      assert.deepStrictEqual(region, { enabled: true, maxClientsPerIata: 4 });

      const scale = loadScaleConfig();
      assert.strictEqual(scale.enableScale, true);
      assert.strictEqual(scale.redisHost, 'redis-cluster');
      // Omitted scale.instanceId in JSON falls back to SCALE_INSTANCE_ID env var
      assert.strictEqual(scale.instanceId, '7');

      const subCfg = loadSubscriberConfig();
      const clientCfg = loadClientTopicConfig();
      const accounts = loadSubscriberAccounts(subCfg.defaultMaxConnections, clientCfg.maxConnectionsDefault);
      assert.deepStrictEqual(accounts, [
        { username: 'admin', password: 'pw1', role: 1, maxConnections: 8 },
        { username: 'p1', password: 'pw2', role: 4, maxConnections: 2 },
        { username: 'cd1', password: 'pw3', role: 5, maxConnections: 50 },
      ]);

      const peer = loadPeerConfig();
      assert.strictEqual(peer.authorizedPeerKeys?.has(peerKeyA), true);
      assert.strictEqual(peer.peers.length, 2);
      assert.strictEqual(peer.peers[0].url, 'wss://peer1.example.com:8883');
      assert.strictEqual(peer.peers[1].id, 'custom_peer');
      assert.strictEqual(peer.peers[1].username, 'u2');

      const abuse = loadAbuseConfig();
      assert.strictEqual(abuse.bucketCapacity, 20);
    } finally {
      resetConfigFileCache();
      for (const k of Object.keys(process.env)) {
        if (!(k in saved)) delete process.env[k];
      }
      Object.assign(process.env, saved);
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

describe('JSON Configuration File Support: End-to-End Compiled Broker', () => {
  it('boots via CONFIG_FILE without .env vars, overrides conflicting env defaults, and enforces JSON rules', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-cfg-e2e-'));
    const wsPort = await getFreePort();
    const cfgPath = join(tempDir, 'config.json');

    writeFileSync(
      cfgPath,
      JSON.stringify({
        logLevel: 'debug',
        mqtt: { host: '127.0.0.1', wsPort, sysIntervalMs: 60000 },
        allowedRegions: ['SEA'],
        regionLimiter: { enabled: true, maxClientsPerIata: 1 },
        subscribers: {
          defaultMaxConnections: 5,
          accounts: [
            { username: 'admin', password: 'admin-json-password', role: 'admin' },
            { username: 'peer_r4', password: 'peer-json-password', role: 'peer' },
          ],
        },
        abuse: { persistencePath: join(tempDir, 'abuse.db') },
      }),
      'utf-8'
    );

    const env = buildCleanEnv({
      CONFIG_FILE: cfgPath,
      ALLOWED_REGIONS: '',
      REGION_ENFORCEMENT_ENABLED: 'false',
    });

    const { proc, logs } = await spawnBrokerFromArgs(['dist/server.js'], env);

    const k1 = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const k2 = await derivePeerKeyPair(crypto.randomBytes(32).toString('hex'));
    const jwt1 = await createPeerJwt(k1, 'no-audience-check.local');
    const jwt2 = await createPeerJwt(k2, 'no-audience-check.local');
    const peerObs = 'C'.repeat(64);

    let sub: MqttWsClient | undefined;
    let pub1: MqttWsClient | undefined;
    let pub2Cap: MqttWsClient | undefined;
    let pubTest: MqttWsClient | undefined;
    let peerR4: MqttWsClient | undefined;

    try {
      const wsUrl = `ws://127.0.0.1:${wsPort}`;
      sub = await connectMqttWsClient(wsUrl, 'json_admin', 'admin', 'admin-json-password');
      await sub.subscribe('meshcore/#');

      // 1. Publisher in allowed SEA succeeds
      pub1 = await connectMqttWsClient(wsUrl, 'json_pub1', `v1_${k1.publicKeyHex}`, jwt1);
      await pub1.publish(`meshcore/SEA/${k1.publicKeyHex}/packets`, JSON.stringify({ origin_id: k1.publicKeyHex, n: 1 }));
      await waitForCondition(() => sub!.received.some((m) => m.topic === `meshcore/SEA/${k1.publicKeyHex}/packets`));
      assert.ok(sub.received.some((m) => m.topic === `meshcore/SEA/${k1.publicKeyHex}/packets`));

      // 2. Second publisher in SEA is rejected & disconnected by JSON regionLimiter (cap=1)
      pub2Cap = await connectMqttWsClient(wsUrl, 'json_pub2', `v1_${k2.publicKeyHex}`, jwt2);
      const capClosed = pub2Cap.waitForClose(3000);
      await pub2Cap.publish(
        `meshcore/SEA/${k2.publicKeyHex}/packets`,
        JSON.stringify({ origin_id: k2.publicKeyHex, n: 2 }),
        { qos: 0 }
      );
      await capClosed;

      // 3. Publisher to "test" is rejected & disconnected by JSON allowedRegions=["SEA"]
      pubTest = await connectMqttWsClient(wsUrl, 'json_pub_test', `v1_${k2.publicKeyHex}`, jwt2);
      const testClosed = pubTest.waitForClose(3000);
      await pubTest.publish(
        `meshcore/test/${k2.publicKeyHex}/packets`,
        JSON.stringify({ origin_id: k2.publicKeyHex, n: 3 }),
        { qos: 0 }
      );
      await testClosed;

      // 4. Role 4 peer drops PDX silently and delivers SEA
      peerR4 = await connectMqttWsClient(wsUrl, 'json_peer', 'peer_r4', 'peer-json-password');
      await peerR4.publish(`meshcore/PDX/${peerObs}/packets`, JSON.stringify({ origin_id: peerObs, n: 4 }));
      await peerR4.publish(`meshcore/SEA/${peerObs}/packets`, JSON.stringify({ origin_id: peerObs, n: 5 }));
      await waitForCondition(() => sub!.received.some((m) => m.topic === `meshcore/SEA/${peerObs}/packets`));
      assert.strictEqual(sub.received.some((m) => m.topic.includes(`/PDX/`)), false);
      assert.ok(sub.received.some((m) => m.topic === `meshcore/SEA/${peerObs}/packets`));

      assert.match(logs(), /Loaded JSON configuration from/);
    } finally {
      sub?.close();
      pub1?.close();
      pub2Cap?.close();
      pubTest?.close();
      peerR4?.close();
      proc.kill('SIGTERM');
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('boots via CLI --config flag and serves /health on the JSON-configured wsPort', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'meshcore-cfg-cli-'));
    const wsPort = await getFreePort();
    const cfgPath = join(tempDir, 'cli-config.json');

    writeFileSync(
      cfgPath,
      JSON.stringify({
        mqtt: { host: '127.0.0.1', wsPort, sysIntervalMs: 60000 },
        abuse: { persistencePath: join(tempDir, 'abuse.db') },
      }),
      'utf-8'
    );

    const env = buildCleanEnv({});
    const { proc } = await spawnBrokerFromArgs(['dist/server.js', '--config', cfgPath], env);

    try {
      const res = await fetch(`http://127.0.0.1:${wsPort}/health`);
      assert.strictEqual(res.status, 200);
      const body: any = await res.json();
      assert.strictEqual(body.status, 'ok');
    } finally {
      proc.kill('SIGTERM');
      await new Promise((r) => proc.once('exit', r));
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
