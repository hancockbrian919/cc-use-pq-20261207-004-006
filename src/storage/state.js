import { digest } from '../protocol/canonical.js';
import { requireCondition } from '../protocol/validation.js';

export function initialState() {
  return {
    version: 1,
    sites: {},
    devices: {},
    streams: {},
    released: [],
    attempts: [],
    quarantine: {},
    subscriptions: {},
    leases: {},
    nextAttempt: 1,
    nextRecord: 1,
    nextRelease: 1,
    audit: [],
  };
}

function integrity(condition, message) {
  requireCondition(condition, 'INTEGRITY_FAILURE', message);
}

export function auditEvent(state, { action, input, result, now }) {
  const previous = state.audit.at(-1);
  integrity(!previous || now >= previous.time, 'transaction time precedes previous transaction');
  const event = {
    sequence: state.audit.length + 1,
    time: now,
    action,
    requestDigest: digest(input),
    resultDigest: digest(result),
    previous: previous?.hash ?? null,
  };
  event.hash = digest(event);
  state.audit.push(event);
  return event;
}

function verifyAudit(state) {
  let previous = null;
  let time = 0;
  for (const [index, entry] of state.audit.entries()) {
    const { hash, ...body } = entry;
    integrity(entry.sequence === index + 1, 'audit sequence mismatch');
    integrity(entry.previous === previous && digest(body) === hash, 'audit chain mismatch');
    integrity(entry.time >= time, 'audit time is not monotonic');
    previous = hash;
    time = entry.time;
  }
}

function verifyTrust(state) {
  for (const [id, site] of Object.entries(state.sites)) {
    integrity(site.id === id && Number.isSafeInteger(site.revision), 'site identity mismatch');
    const policies = site.rules?.protocols;
    integrity(policies && policies[1]?.enabled === true && digest(policies[1].metrics) === digest(site.rules.metrics),
      'site v1 protocol policy mismatch');
    for (const policy of Object.values(policies)) {
      integrity(policy.enabled === true && Number.isSafeInteger(policy.version)
        && policy.metrics && Object.keys(policy.metrics).length > 0, 'site protocol policy mismatch');
    }
  }
  for (const [id, device] of Object.entries(state.devices)) {
    integrity(device.id === id && Object.hasOwn(state.sites, device.site), 'device identity mismatch');
    integrity(device.keyFingerprint === digest(device.publicKey), 'device key fingerprint mismatch');
  }
}

function verifyInbox(state) {
  const ids = new Set();
  const indexes = new Set();
  let highestRecord = 0;
  for (const [id, stream] of Object.entries(state.streams)) {
    integrity(stream.device === id && Object.hasOwn(state.devices, id), 'invalid stream device');
    integrity(Number.isSafeInteger(stream.through) && stream.through >= 0, 'stream invalid watermark');
    const records = Object.values(stream.records).sort((a, b) => a.sequence - b.sequence);
    let through = 0;
    let pending = 0;
    let previousCapture = null;
    for (const record of records) {
      integrity(record.id > 0 && !ids.has(record.id), 'duplicate record identity');
      ids.add(record.id);
      highestRecord = Math.max(highestRecord, record.id);
      integrity(record.device === id && record.site === state.devices[id].site, 'record ownership mismatch');
      integrity(stream.records[record.sequence] === record, 'record sequence mismatch');
      integrity(record.digest === digest(record.envelope), 'record digest mismatch');
      const envelopeVersion = /^industrial-telemetry\/v(\d+)$/u.exec(record.envelope.body.protocol)?.[1];
      integrity(envelopeVersion !== undefined
        && record.evidence.protocolVersion === Number(envelopeVersion)
        && record.evidence.protocol === record.envelope.body.protocol
        && record.evidence.policy?.protocol?.version === record.evidence.protocolVersion,
      'record protocol evidence mismatch');
      integrity(previousCapture === null || previousCapture <= record.capturedAt, 'capture order mismatch');
      previousCapture = record.capturedAt;
      if (record.status === 'released') {
        through++;
        integrity(record.sequence === through, 'released stream is not contiguous');
        const reference = state.released[record.releaseIndex - 1];
        integrity(reference && reference.device === id && reference.sequence === record.sequence, 'release reference mismatch');
        integrity(!indexes.has(record.releaseIndex), 'duplicate release index');
        indexes.add(record.releaseIndex);
      } else {
        pending++;
        integrity(record.status === 'pending' && record.releaseIndex === null && record.releasedAt === null,
          'invalid pending record');
        integrity(record.sequence > stream.through + 1, 'contiguous record unexpectedly pending');
      }
    }
    integrity(through === stream.through && pending === stream.pending, 'stream count mismatch');
    const tail = stream.records[stream.through];
    integrity(stream.lastCapturedAt === (tail?.capturedAt ?? null), 'stream last capture mismatch');
  }
  integrity(highestRecord + 1 === state.nextRecord && ids.size === highestRecord, 'record counter mismatch');
  integrity(indexes.size === state.released.length && state.nextRelease === state.released.length + 1,
    'release counter mismatch');

  let attemptId = 1;
  for (const attempt of state.attempts) {
    integrity(attempt.id === attemptId++, 'attempt sequence mismatch');
    if (attempt.recordId !== undefined) {
      const record = state.streams[attempt.summary.device]?.records[attempt.summary.sequence];
      integrity(record?.id === attempt.recordId && record.digest === attempt.summary.digest, 'attempt record mismatch');
    }
    if (attempt.quarantined) {
      const item = state.quarantine[attempt.id];
      integrity(item && item.attemptId === attempt.id && digest(item.envelope) === attempt.summary.digest,
        'quarantine reference mismatch');
    }
  }
  integrity(attemptId === state.nextAttempt, 'attempt counter mismatch');
  for (const key of Object.keys(state.quarantine)) {
    const attempt = state.attempts[Number(key) - 1];
    integrity(attempt?.quarantined, 'orphaned quarantine record');
  }
}

function verifyDelivery(state) {
  for (const [key, subscription] of Object.entries(state.subscriptions)) {
    integrity(subscription.id === key && subscription.sites.every((id) => Object.hasOwn(state.sites, id)),
      'subscription identity mismatch');
    integrity(Array.isArray(subscription.versions) && subscription.versions.length > 0
      && Array.isArray(subscription.metrics) && subscription.metrics.length > 0
      && Array.isArray(subscription.acknowledgedRecords), 'subscription capability mismatch');
    let cursor = 0;
    for (const receipt of subscription.receipts) {
      const lease = state.leases[receipt.leaseId];
      integrity(lease?.status === 'acknowledged' && lease.subscription === subscription.id
        && digest(lease.receipt) === digest(receipt), 'receipt lease mismatch');
      if (receipt.kind === 'primary') {
        integrity(receipt.previousCursor === cursor && receipt.cursor > cursor, 'receipt cursor mismatch');
        cursor = receipt.cursor;
      } else {
        integrity(receipt.kind === 'supplementary' && receipt.cursor === cursor
          && receipt.baselineCursor === cursor, 'supplementary receipt must not move cursor');
      }
    }
    integrity(subscription.cursor === cursor && cursor <= state.released.length, 'subscription cursor mismatch');
    const acknowledged = new Set();
    for (const recordId of subscription.acknowledgedRecords) {
      integrity(!acknowledged.has(recordId), 'duplicate acknowledged record');
      acknowledged.add(recordId);
    }
    if (subscription.activeLease !== null) {
      const lease = state.leases[subscription.activeLease];
      integrity(subscription.active && lease?.subscription === key && lease.status === 'active'
        && lease.revision === subscription.revision, 'active lease mismatch');
      if (lease.kind === 'primary') {
        integrity(lease.from === cursor, 'active primary lease boundary mismatch');
      } else {
        integrity(lease.kind === 'supplementary' && lease.baselineCursor === cursor,
          'active supplementary lease boundary mismatch');
      }
    }
  }
  for (const [key, lease] of Object.entries(state.leases)) {
    const subscription = state.subscriptions[lease.subscription];
    integrity(lease.id === key && subscription, 'lease identity mismatch');
    integrity(lease.manifest === digest(lease.items)
      && lease.skippedManifest === digest(lease.skipped ?? []), 'lease manifest mismatch');
    integrity(lease.scope && Array.isArray(lease.scope.sites)
      && Array.isArray(lease.scope.versions) && Array.isArray(lease.scope.metrics), 'lease scope mismatch');
    let previous = lease.kind === 'supplementary' ? 0 : lease.from;
    for (const item of lease.items) {
      const record = state.streams[item.device]?.records[item.sequence];
      integrity(record && record.id === item.recordId && record.site === item.site
        && record.digest === item.digest && record.releaseIndex === item.releaseIndex
        && record.status === 'released', 'lease record mismatch');
      integrity(item.releaseIndex > previous, 'lease order mismatch');
      previous = item.releaseIndex;
      if (lease.kind === 'supplementary') {
        integrity(item.releaseIndex <= lease.baselineCursor, 'supplementary record outside history');
        integrity(lease.scope.versions.includes(record.evidence.protocolVersion)
          && record.envelope.body.readings.every((reading) => lease.scope.metrics.includes(reading.metric)),
        'supplementary item outside declared scope');
      } else {
        integrity(item.releaseIndex <= lease.through, 'primary item outside lease boundary');
        integrity(lease.scope.versions.includes(record.evidence.protocolVersion)
          && record.envelope.body.readings.every((reading) => lease.scope.metrics.includes(reading.metric)),
        'delivered item outside declared scope');
      }
    }
    if (lease.kind === 'primary') {
      integrity(lease.through > lease.from && (lease.items.length > 0 || (lease.skipped?.length ?? 0) > 0),
        'primary lease boundary mismatch');
      const examined = [...lease.items, ...(lease.skipped ?? [])]
        .map((entry) => entry.releaseIndex).sort((a, b) => a - b);
      integrity(new Set(examined).size === examined.length, 'lease examines a record twice');
      integrity(examined.at(-1) === lease.through
        && examined.every((index) => index > lease.from && index <= lease.through),
        'lease boundary mismatch');
      for (const skip of lease.skipped ?? []) {
        const record = state.streams[skip.device]?.records[skip.sequence];
        integrity(record && record.id === skip.recordId && record.digest === skip.digest
          && record.releaseIndex === skip.releaseIndex, 'skipped record mismatch');
        const versionBlocked = !lease.scope.versions.includes(record.evidence.protocolVersion);
        const metricBlocked = record.envelope.body.readings
          .some((reading) => !lease.scope.metrics.includes(reading.metric));
        integrity(versionBlocked || metricBlocked, 'skipped record is actually deliverable');
        if (versionBlocked) {
          integrity(skip.reason.code === 'PROTOCOL_VERSION_NOT_GRANTED'
            && skip.reason.protocolVersion === record.evidence.protocolVersion, 'skip reason mismatch');
        } else {
          integrity(skip.reason.code === 'METRIC_NOT_GRANTED'
            && skip.reason.blockedMetrics.every((metric) => !lease.scope.metrics.includes(metric)),
          'skip reason mismatch');
        }
      }
    } else {
      integrity(lease.kind === 'supplementary', 'unknown lease kind');
      integrity(lease.items.length > 0 && (lease.skipped?.length ?? 0) === 0
        && Number.isSafeInteger(lease.baselineCursor), 'supplementary lease mismatch');
      if (lease.status === 'active') {
        integrity(lease.baselineCursor === subscription.cursor, 'supplementary lease baseline drifted');
      } else if (lease.status === 'acknowledged') {
        integrity(lease.receipt?.baselineCursor === lease.baselineCursor
          && lease.receipt.cursor === lease.baselineCursor, 'supplementary receipt baseline mismatch');
      }
      for (const [recordId, origin] of Object.entries(lease.origins ?? {})) {
        const originLease = state.leases[origin];
        integrity(originLease && originLease.subscription === lease.subscription
          && originLease.skipped?.some((skip) => String(skip.recordId) === String(recordId)),
        'supplementary origin mismatch');
      }
    }
    if (lease.status === 'active') {
      integrity(subscription.activeLease === key, 'active lease is unreferenced');
    } else if (lease.status === 'acknowledged') {
      integrity(subscription.receipts.some((receipt) => receipt.leaseId === key), 'acknowledged lease missing receipt');
    } else {
      integrity(lease.status === 'cancelled', 'unknown lease status');
    }
  }
}

export function verifyState(state) {
  integrity(state && state.version === 1, 'unsupported state format');
  verifyTrust(state);
  verifyInbox(state);
  verifyDelivery(state);
  verifyAudit(state);
  return state;
}
