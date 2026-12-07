import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyEnvelope } from '../src/protocol/envelope.js';
import { digest } from '../src/protocol/canonical.js';
import {
  environment, addSite, addDevice, envelope, v2Envelope, enableV2, subscribe,
  lease, ack, rules, NOW, V2_METRICS,
} from './support.js';

function fullClient(ledger, id, site = 'east') {
  return ledger.registerSubscription({
    id, label: 'Full client ' + id, sites: [site], versions: [1, 2],
    metrics: ['temperature', 'pressure', 'thermal_flux', 'oxygen_enrichment'],
  });
}

test('v2 messages are refused before enablement and admitted under their own policy afterwards', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');

  const premature = v2Envelope(device, 1);
  const refusal = ledger.ingest(premature);
  assert.equal(refusal.reason, 'PROTOCOL_NOT_ENABLED');
  assert.equal(refusal.quarantined, true);
  assert.deepEqual(ledger.quarantine(refusal.id).envelope, premature);

  const enabled = enableV2(ledger, 'east', 1);
  assert.equal(enabled.revision, 2);
  assert.deepEqual(enabled.rules.protocols[2].metrics.thermal_flux, V2_METRICS[0]);

  // Alternating generations interleave on one device sequence stream,
  // including gap repair where a later batch waits for its predecessor.
  assert.equal(ledger.ingest(v2Envelope(device, 1)).status, 'released');
  assert.equal(ledger.ingest(envelope(device, 3)).status, 'pending');
  const second = ledger.ingest(v2Envelope(device, 2));
  assert.equal(second.status, 'released');
  assert.deepEqual(second.released.map((item) => item.sequence), [2, 3]);
  const fourth = ledger.ingest(envelope(device, 4));
  assert.equal(fourth.status, 'released');
  assert.deepEqual(fourth.released.map((item) => item.sequence), [4]);

  const v1Record = ledger.record(device.id, 3);
  const v2Record = ledger.record(device.id, 1);
  assert.equal(v1Record.evidence.protocolVersion, 1);
  assert.equal(v2Record.evidence.protocolVersion, 2);
  assert.equal(v2Record.evidence.policy.protocol.version, 2);
  assert.equal(v2Record.evidence.revision, 2);
  assert.equal(verifyEnvelope(v2Record.envelope, device.publicKey), true);

  // Each generation is bounded by its own metric catalogue.
  assert.equal(ledger.ingest(v2Envelope(device, 5, {
    readings: [{ time: NOW - 1000, metric: 'temperature', unit: 'celsius', value: 50 }],
  })).reason, 'UNKNOWN_METRIC');
  assert.equal(ledger.ingest(envelope(device, 5, {
    readings: [{ time: NOW - 1000, metric: 'thermal_flux', unit: 'kwm2', value: 10 }],
  })).reason, 'UNKNOWN_METRIC');
  assert.equal(ledger.ingest(v2Envelope(device, 5, {
    readings: [{ time: NOW - 1000, metric: 'thermal_flux', unit: 'kwm2', value: 9999 }],
  })).reason, 'METRIC_OUTSIDE_POLICY');
  assert.throws(() => ledger.ingest(v2Envelope(device, 5, { protocol: 'industrial-telemetry/v3' })),
    { code: 'INVALID_INPUT' });
});

test('management registers compatibility ranges with revision checks and keeps old evidence stable', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  const first = ledger.ingest(envelope(device, 1));
  assert.equal(first.evidence.policy.protocol.metrics.temperature.maximum, 100);

  assert.throws(() => enableV2(ledger, 'east', 7), { code: 'CONFLICT' });
  assert.throws(() => ledger.enableSiteProtocol({
    id: 'east', expectedRevision: 1, version: 3, metrics: V2_METRICS,
  }), { code: 'INVALID_INPUT' });
  enableV2(ledger, 'east', 1);
  ledger.updateSite({
    id: 'east', expectedRevision: 2,
    rules: rules({ metrics: [{ metric: 'temperature', unit: 'celsius', minimum: -30, maximum: 120 }] }),
  });
  // The v2 policy survives a classic v1 rule update and the original record
  // remains pinned to the policy that admitted it.
  const site = ledger.sites()[0];
  assert.equal(site.rules.protocols[2].metrics.thermal_flux.maximum, 5000);
  const stored = ledger.record(device.id, 1);
  assert.equal(stored.evidence.policy.protocol.metrics.temperature.maximum, 100);
  assert.equal(stored.evidence.revision, 1);
});

test('same sequence across protocol generations is a conflict, never a duplicated measurement', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  enableV2(ledger, 'east', 1);

  const original = envelope(device, 1);
  ledger.ingest(original);
  const upgraded = v2Envelope(device, 1, {
    readings: [{ time: NOW - 999, metric: 'thermal_flux', unit: 'kwm2', value: 900 }],
  });
  const conflict = ledger.ingest(upgraded);
  assert.equal(conflict.reason, 'SEQUENCE_CONFLICT');
  assert.equal(conflict.summary.protocolVersion, 2);
  assert.deepEqual(ledger.quarantine(conflict.id).envelope, upgraded);
  assert.deepEqual(ledger.record(device.id, 1).envelope, original);
  assert.equal(ledger.progress(device.id).through, 1);

  // Identical retries still collapse to the single original record identity.
  const duplicate = ledger.ingest(original);
  assert.equal(duplicate.outcome, 'duplicate');
  assert.equal(duplicate.recordId, ledger.record(device.id, 1).id);
});

test('legacy subscriptions receive v1 originals and explicit, value-free descriptors for blocked records', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  enableV2(ledger, 'east', 1);
  subscribe(ledger, 'legacy', ['east']);
  fullClient(ledger, 'modern');

  const v1First = envelope(device, 1);
  const v2Second = v2Envelope(device, 2);
  const v1Third = envelope(device, 3);
  ledger.ingest(v1First);
  ledger.ingest(v2Second);
  ledger.ingest(v1Third);

  const delivery = lease(ledger, 'legacy');
  assert.deepEqual(delivery.items.map((item) => item.sequence), [1, 3]);
  assert.deepEqual(delivery.skipped.map((item) => item.sequence), [2]);
  const skip = delivery.skipped[0];
  assert.equal(skip.reason.code, 'PROTOCOL_VERSION_NOT_GRANTED');
  assert.equal(skip.protocolVersion, 2);
  assert.deepEqual(Object.keys(skip).sort(),
    ['device', 'digest', 'protocolVersion', 'reason', 'recordId', 'releaseIndex', 'sequence', 'site']);
  const serialized = JSON.stringify(delivery.skipped);
  assert.ok(!serialized.includes('readings') && !serialized.includes('value') && !serialized.includes('1200'));
  assert.deepEqual(delivery.payload.map((item) => item.envelope), [v1First, v1Third]);
  for (const item of delivery.payload) {
    assert.equal(verifyEnvelope(item.envelope, device.publicKey), true);
  }

  const receipt = ack(ledger, 'legacy', delivery);
  assert.equal(receipt.kind, 'primary');
  assert.equal(receipt.received, 2);
  assert.equal(receipt.skipped, 1);
  assert.deepEqual(receipt.scope.versions, [1]);
  assert.ok(receipt.scope.metrics.includes('temperature'));
  assert.ok(!receipt.scope.metrics.includes('thermal_flux'));
  assert.equal(receipt.cursor, 3);

  const modern = lease(ledger, 'modern');
  assert.deepEqual(modern.items.map((item) => item.sequence), [1, 2, 3]);
  assert.deepEqual(modern.skipped, []);
  assert.deepEqual(modern.payload.find((item) => item.sequence === 2).envelope, v2Second);

  const backlog = ledger.backlog('legacy');
  assert.equal(backlog.available, 0);
  assert.equal(backlog.blocked, 0);
  assert.equal(backlog.total, 0);
});

test('metric grants hide out-of-scope values without revealing them through compatibility data', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  enableV2(ledger, 'east', 1);
  ledger.registerSubscription({
    id: 'narrow', label: 'Narrow', sites: ['east'], versions: [2], metrics: ['thermal_flux'],
  });
  const mixed = v2Envelope(device, 1, {
    capturedAt: NOW - 800,
    readings: [
      { time: NOW - 1000, metric: 'thermal_flux', unit: 'kwm2', value: 800 },
      { time: NOW - 900, metric: 'oxygen_enrichment', unit: 'percent', value: 31 },
    ],
  });
  ledger.ingest(mixed);
  const delivery = lease(ledger, 'narrow');
  assert.deepEqual(delivery.items, []);
  assert.equal(delivery.skipped[0].reason.code, 'METRIC_NOT_GRANTED');
  assert.deepEqual(delivery.skipped[0].reason.blockedMetrics, ['oxygen_enrichment']);
  assert.ok(!JSON.stringify(delivery.skipped).includes('31'));
  // A lease consisting only of blocked records is still acknowledgeable so the
  // cursor does not stall on data the subscriber can never understand.
  const receipt = ack(ledger, 'narrow', delivery);
  assert.equal(receipt.received, 0);
  assert.equal(receipt.skipped, 1);
  assert.equal(receipt.cursor, 1);
  assert.equal(lease(ledger, 'narrow').status, 'empty');
});

test('upgrading while a compatible lease is in flight cancels it but preserves the old scope in history', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  enableV2(ledger, 'east', 1);
  subscribe(ledger, 'legacy', ['east']);
  ledger.ingest(envelope(device, 1));
  ledger.ingest(v2Envelope(device, 2));

  const outstanding = lease(ledger, 'legacy');
  assert.equal(outstanding.items.length, 1);
  assert.equal(outstanding.skipped.length, 1);
  const upgraded = ledger.changeCapability({
    id: 'legacy', expectedRevision: 1, versions: [1, 2],
    metrics: ['temperature', 'thermal_flux'],
  });
  assert.equal(upgraded.revision, 2);
  assert.equal(ledger.history('legacy')[0].reason, 'CAPABILITY_CHANGED');
  assert.deepEqual(ledger.history('legacy')[0].scope.versions, [1]);
  assert.throws(() => ack(ledger, 'legacy', outstanding), { code: 'CONFLICT' });
  assert.equal(ledger.subscription('legacy').cursor, 0);

  const replaced = lease(ledger, 'legacy');
  assert.deepEqual(replaced.items.map((item) => item.sequence), [1, 2]);
  assert.deepEqual(replaced.skipped, []);
  assert.equal(replaced.revision, 2);
  const receipt = ack(ledger, 'legacy', replaced);
  assert.equal(receipt.scope.versions.length, 2);
});

test('post-upgrade supplements have clear attribution and never recompute prior receipts', (t) => {
  const { ledger, reopen } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  enableV2(ledger, 'east', 1);
  subscribe(ledger, 'legacy', ['east']);
  ledger.ingest(envelope(device, 1));
  const hidden = v2Envelope(device, 2);
  ledger.ingest(hidden);
  ledger.ingest(envelope(device, 3));

  const firstLease = lease(ledger, 'legacy');
  const firstReceipt = ack(ledger, 'legacy', firstLease);
  assert.equal(firstReceipt.cursor, 3);
  assert.equal(firstReceipt.skipped, 1);
  const originalReceiptDigest = digest(firstReceipt);

  // More v2 traffic arrives after the upgrade but before any new primary lease.
  ledger.changeCapability({
    id: 'legacy', expectedRevision: 1, versions: [1, 2],
    metrics: ['temperature', 'thermal_flux'],
  });
  ledger.ingest(v2Envelope(device, 4));
  assert.equal(ledger.backlog('legacy').supplementAvailable, 1);
  assert.equal(ledger.backlog('legacy').blocked, 0);
  assert.equal(ledger.backlog('legacy').available, 1);

  const supplementary = ledger.supplement({ id: 'legacy', maximum: 10, ttlMs: 1000 });
  assert.equal(supplementary.kind, 'supplementary');
  assert.deepEqual(supplementary.items.map((item) => item.sequence), [2]);
  assert.equal(supplementary.items[0].recordId, firstLease.skipped[0].recordId);
  assert.equal(supplementary.envelope, undefined);
  assert.deepEqual(supplementary.payload[0].envelope, hidden);
  assert.equal(supplementary.origins[supplementary.items[0].recordId], firstLease.id);

  const supplementReceipt = ledger.ack({
    id: 'legacy', leaseId: supplementary.id, manifest: supplementary.manifest,
  });
  assert.equal(supplementReceipt.kind, 'supplementary');
  assert.equal(supplementReceipt.baselineCursor, 3);
  assert.equal(supplementReceipt.cursor, 3);
  assert.equal(ledger.subscription('legacy').cursor, 3);
  assert.equal(supplementReceipt.origins[firstLease.skipped[0].recordId], firstLease.id);

  // The old primary receipt is returned byte-for-byte and was not recalculated.
  assert.deepEqual(ack(ledger, 'legacy', firstLease), firstReceipt);
  assert.equal(digest(ack(ledger, 'legacy', firstLease)), originalReceiptDigest);
  assert.equal(ledger.supplement({ id: 'legacy', maximum: 10, ttlMs: 1000 }).status, 'empty');

  // Restart: every historical decision, receipt and signed original re-verifies.
  const restarted = reopen();
  assert.deepEqual(ack(restarted, 'legacy', firstLease), firstReceipt);
  assert.deepEqual(ack(restarted, 'legacy', supplementary), supplementReceipt);
  const stored = restarted.record(device.id, 2);
  assert.equal(verifyEnvelope(stored.envelope, device.publicKey), true);
  assert.equal(stored.evidence.policy.protocol.version, 2);
  const next = lease(restarted, 'legacy');
  assert.deepEqual(next.items.map((item) => item.sequence), [4]);
  ack(restarted, 'legacy', next);
  const history = restarted.history('legacy');
  assert.deepEqual(history.map((item) => item.kind), ['primary', 'supplementary', 'primary']);
  assert.equal(restarted.backlog('legacy').total, 0);
  assert.equal(restarted.status().audit.count, restarted.audit().length);
});

test('backlog distinguishes available, blocked and supplementable records', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  enableV2(ledger, 'east', 1);
  subscribe(ledger, 'legacy', ['east']);
  ledger.ingest(envelope(device, 1));
  ledger.ingest(v2Envelope(device, 2));
  const backlog = ledger.backlog('legacy');
  assert.equal(backlog.available, 1);
  assert.equal(backlog.blocked, 1);
  assert.equal(backlog.supplementAvailable, 0);
  ack(ledger, 'legacy', lease(ledger, 'legacy'));
  ledger.changeCapability({
    id: 'legacy', expectedRevision: 1, versions: [1, 2],
    metrics: ['temperature', 'thermal_flux'],
  });
  const after = ledger.backlog('legacy');
  assert.equal(after.available, 0);
  assert.equal(after.blocked, 0);
  assert.equal(after.supplementAvailable, 1);
});
