import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import assert from 'node:assert/strict';
import { verify } from 'node:crypto';
import { TelemetryLedger } from './service.js';
import { PROTOCOL } from './protocol/envelope.js';
import { jsonBytes } from './protocol/canonical.js';

function sample(device, site, sequence, capturedAt, privateKey, metric = 'surface-temperature', value = 70 + sequence) {
  const body = {
    protocol: PROTOCOL,
    device,
    site,
    keyId: 'factory-key',
    sequence,
    capturedAt,
    readings: [{ time: capturedAt, metric, unit: 'celsius', value }],
  };
  return { body, signature: sign(null, jsonBytes(body), privateKey).toString('base64') };
}

function sampleV2(device, site, sequence, capturedAt, privateKey, value = 1000 + sequence) {
  const body = {
    protocol: 'industrial-telemetry/v2',
    device,
    site,
    keyId: 'factory-key',
    sequence,
    capturedAt,
    readings: [{ time: capturedAt, metric: 'thermal-flux', unit: 'kwm2', value }],
  };
  return { body, signature: sign(null, jsonBytes(body), privateKey).toString('base64') };
}

function configure(ledger, now, site, device) {
  const keys = generateKeyPairSync('ed25519');
  ledger.registerSite({
    id: site,
    label: site,
    rules: {
      maxAgeMs: 60_000,
      maxFutureMs: 1000,
      maxGap: 10,
      maxPending: 10,
      metrics: [{ metric: 'surface-temperature', unit: 'celsius', minimum: -10, maximum: 150 }],
    },
  });
  ledger.registerDevice({
    id: device,
    site,
    keyId: 'factory-key',
    publicKey: keys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    validFrom: now - 120_000,
    validUntil: now + 120_000,
  });
  return keys;
}

function demonstrateOriginal(path) {
  let now = 1_800_000_000_000;
  const ledger = new TelemetryLedger(path, { clock: () => now });
  const east = configure(ledger, now, 'east', 'east-sensor');
  const west = configure(ledger, now, 'west', 'west-sensor');
  ledger.registerSubscription({ id: 'forecast', label: 'Forecast service', sites: ['east', 'west'] });

  const delayed = ledger.ingest(sample('east-sensor', 'east', 2, now - 1000, east.privateKey));
  assert.equal(delayed.status, 'pending');
  assert.equal(ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 500 }).status, 'empty');

  const westAccepted = ledger.ingest(sample('west-sensor', 'west', 1, now - 2000, west.privateKey));
  assert.equal(westAccepted.status, 'released');
  const earlier = sample('east-sensor', 'east', 1, now - 2000, east.privateKey);
  const recovered = ledger.ingest(earlier);
  assert.deepEqual(recovered.released.map((record) => record.sequence), [1, 2]);
  const replay = ledger.ingest(earlier);
  assert.equal(replay.outcome, 'duplicate');

  const firstLease = ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 500 });
  assert.deepEqual(firstLease.payload.map((item) => item.site), ['west', 'east', 'east']);
  const changed = ledger.disableSite({ id: 'west', reason: 'Site isolated for maintenance', expectedRevision: 1 });
  assert.deepEqual(changed.affectedSubscriptions, ['forecast']);
  assert.throws(() => ledger.ack({ id: 'forecast', leaseId: firstLease.id, manifest: firstLease.manifest }));

  now += 10;
  const restarted = new TelemetryLedger(path, { clock: () => now });
  const lease = restarted.lease({ id: 'forecast', maximum: 10, ttlMs: 500 });
  assert.deepEqual(lease.payload.map((item) => item.sequence), [1, 2]);
  assert.ok(lease.payload.every((item) => item.site === 'east'));
  const receipt = restarted.ack({ id: 'forecast', leaseId: lease.id, manifest: lease.manifest });
  assert.equal(receipt.received, 2);
  assert.equal(restarted.backlog('forecast').total, 0);
  return { receipt };
}

function demonstrateProtocolTransition(path) {
  const now = 1_800_000_000_000;
  const ledger = new TelemetryLedger(path, { clock: () => now });
  const keys = configure(ledger, now, 'furnace', 'furnace-sensor');

  // Two subscribers: a legacy analyzer still on v1, and the upgraded forecast
  // service allowed the full v2 measurement set.
  ledger.registerSubscription({
    id: 'legacy-analyzer', label: 'Legacy analyzer', sites: ['furnace'],
    versions: [1], metrics: ['surface-temperature'],
  });
  ledger.registerSubscription({
    id: 'forecast-v2', label: 'Upgraded forecast', sites: ['furnace'],
    versions: [1, 2], metrics: ['surface-temperature', 'thermal-flux'],
  });

  // Before management enables v2, the new envelope is authenticated but
  // rejected against the site's compatibility range and quarantined.
  const premature = sampleV2('furnace-sensor', 'furnace', 1, now - 2000, keys.privateKey);
  const refusal = ledger.ingest(premature);
  assert.equal(refusal.reason, 'PROTOCOL_NOT_ENABLED');

  const site = ledger.enableSiteProtocol({
    id: 'furnace',
    expectedRevision: 1,
    version: 2,
    metrics: [{ metric: 'thermal-flux', unit: 'kwm2', minimum: 0, maximum: 5000 }],
  });
  assert.equal(site.revision, 2);

  // Alternating generations arrive on the same device sequence stream.
  const v1First = sample('furnace-sensor', 'furnace', 1, now - 3000, keys.privateKey);
  const v2Second = sampleV2('furnace-sensor', 'furnace', 2, now - 2000, keys.privateKey);
  const v1Third = sample('furnace-sensor', 'furnace', 3, now - 1000, keys.privateKey);
  ledger.ingest(v1First);
  ledger.ingest(v2Second);
  ledger.ingest(v1Third);

  // The legacy client receives untouched v1 originals and value-free skip
  // descriptors; no v2 reading value crosses the compatibility boundary.
  const legacyLease = ledger.lease({ id: 'legacy-analyzer', maximum: 10, ttlMs: 5000 });
  assert.deepEqual(legacyLease.items.map((item) => item.sequence), [1, 3]);
  assert.deepEqual(legacyLease.skipped.map((item) => item.sequence), [2]);
  assert.equal(legacyLease.skipped[0].reason.code, 'PROTOCOL_VERSION_NOT_GRANTED');
  assert.ok(!JSON.stringify(legacyLease.skipped).includes('thermal-flux'));
  const legacyReceipt = ledger.ack({
    id: 'legacy-analyzer', leaseId: legacyLease.id, manifest: legacyLease.manifest,
  });
  assert.equal(legacyReceipt.cursor, 3);
  assert.equal(legacyReceipt.skipped, 1);

  // Same sequence, different generation, is an identity conflict rather than
  // a second business measurement.
  const conflict = ledger.ingest(sampleV2('furnace-sensor', 'furnace', 1, now - 3000, keys.privateKey));
  assert.equal(conflict.reason, 'SEQUENCE_CONFLICT');

  // The upgraded subscriber gets the complete new-generation signed content.
  const modernLease = ledger.lease({ id: 'forecast-v2', maximum: 10, ttlMs: 5000 });
  assert.deepEqual(modernLease.items.map((item) => item.sequence), [1, 2, 3]);
  ledger.ack({ id: 'forecast-v2', leaseId: modernLease.id, manifest: modernLease.manifest });

  // The legacy analyzer upgrades while no further primary lease is open; its
  // earlier receipt stays fixed and the hidden record is reclaimed as a
  // supplementary delivery attributed to the original skip.
  ledger.changeCapability({
    id: 'legacy-analyzer',
    expectedRevision: 1,
    versions: [1, 2],
    metrics: ['surface-temperature', 'thermal-flux'],
  });
  const supplement = ledger.supplement({ id: 'legacy-analyzer', maximum: 10, ttlMs: 5000 });
  assert.equal(supplement.kind, 'supplementary');
  assert.deepEqual(supplement.items.map((item) => item.sequence), [2]);
  assert.equal(supplement.origins[supplement.items[0].recordId], legacyLease.id);
  const supplementReceipt = ledger.ack({
    id: 'legacy-analyzer', leaseId: supplement.id, manifest: supplement.manifest,
  });
  assert.equal(supplementReceipt.baselineCursor, 3);
  assert.equal(ledger.subscription('legacy-analyzer').cursor, 3);
  assert.deepEqual(
    ledger.ack({ id: 'legacy-analyzer', leaseId: legacyLease.id, manifest: legacyLease.manifest }),
    legacyReceipt,
  );

  // Independent verification of the retained signed original and policy pin.
  const record = ledger.record('furnace-sensor', 2);
  assert.equal(record.evidence.protocolVersion, 2);
  assert.equal(record.evidence.policy.protocol.metrics['thermal-flux'].maximum, 5000);
  assert.ok(verify(
    null,
    jsonBytes(record.envelope.body),
    keys.publicKey,
    Buffer.from(record.envelope.signature, 'base64'),
  ));
  assert.deepEqual(record.envelope, v2Second);
  return { refusal: refusal.reason, legacyReceipt, conflict: conflict.reason, supplementReceipt };
}

const directory = mkdtempSync(join(tmpdir(), 'telemetry-ledger-demo-'));
try {
  const original = demonstrateOriginal(join(directory, 'original.json'));
  const transition = demonstrateProtocolTransition(join(directory, 'transition.json'));
  console.log(JSON.stringify({ original, transition }, null, 2));
} finally {
  rmSync(directory, { recursive: true, force: true });
}
