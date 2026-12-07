import { randomUUID } from 'node:crypto';
import { digest } from '../protocol/canonical.js';
import { PROTOCOL_VERSIONS } from '../protocol/envelope.js';
import {
  fields, identifier, integer, text, list, uniqueIdentifiers, lookup, requireCondition, clone,
} from '../protocol/validation.js';

const MAX_LEASE_MS = 60 * 60 * 1000;
const MAX_RECORDS_PER_LEASE = 1000;

export class Subscriptions {
  constructor(state, registry, inbox) {
    this.state = state;
    this.registry = registry;
    this.inbox = inbox;
  }

  validateSites(sites) {
    const normalized = uniqueIdentifiers(sites, 'sites', 1, 200).sort();
    for (const id of normalized) {
      requireCondition(this.registry.site(id).active, 'CONFLICT', 'site is disabled', { site: id });
    }
    return normalized;
  }

  validateVersions(versions) {
    list(versions, 'versions', 1, PROTOCOL_VERSIONS.length);
    for (const value of versions) {
      integer(value, 'protocol version', 1);
      requireCondition(PROTOCOL_VERSIONS.includes(value), 'INVALID_INPUT', 'unsupported protocol version');
    }
    requireCondition(new Set(versions).size === versions.length, 'INVALID_INPUT', 'versions contains duplicates');
    return [...versions].sort((a, b) => a - b);
  }

  capability(input) {
    const sites = this.validateSites(input.sites);
    const versions = this.validateVersions(input.versions ?? [1]);
    const metrics = uniqueIdentifiers(
      input.metrics ?? this.defaultV1Metrics(sites), 'metrics', 1, 200,
    ).sort();
    return { sites, versions, metrics };
  }

  defaultV1Metrics(sites) {
    const names = new Set();
    for (const site of sites) {
      for (const metric of Object.keys(this.registry.site(site).rules.protocols[1].metrics)) {
        names.add(metric);
      }
    }
    return [...names];
  }

  register(input, now) {
    fields(input, ['id', 'label', 'sites'], ['versions', 'metrics']);
    const id = identifier(input.id, 'subscription');
    text(input.label, 'label');
    requireCondition(!Object.hasOwn(this.state.subscriptions, id), 'CONFLICT', 'subscription already exists');
    const { sites, versions, metrics } = this.capability(input);
    const subscription = {
      id,
      label: input.label,
      sites,
      versions,
      metrics,
      revision: 1,
      active: true,
      createdAt: now,
      changedAt: now,
      cursor: 0,
      activeLease: null,
      receipts: [],
      acknowledgedRecords: [],
    };
    this.state.subscriptions[id] = subscription;
    return clone(subscription);
  }

  find(id) {
    return lookup(this.state.subscriptions, identifier(id, 'subscription'), 'subscription');
  }

  get(id) {
    return clone(this.find(id));
  }

  list() {
    return Object.values(this.state.subscriptions)
      .map(clone)
      .sort((a, b) => a.id.localeCompare(b.id));
  }

  changeScope(input, now) {
    fields(input, ['id', 'expectedRevision', 'sites'], ['versions', 'metrics']);
    const subscription = this.find(input.id);
    integer(input.expectedRevision, 'expectedRevision', 1);
    requireCondition(subscription.active && subscription.revision === input.expectedRevision,
      'CONFLICT', 'subscription state changed');
    const sites = this.validateSites(input.sites);
    // A subscription may narrow its scope. Adding sites requires a new subscription
    // with a separate historical cursor so earlier eligible records cannot be skipped.
    requireCondition(sites.every((site) => subscription.sites.includes(site)),
      'CONFLICT', 'scope can only be narrowed; use a new subscription to add sites');
    this.cancelActive(subscription, now, 'SCOPE_CHANGED');
    subscription.sites = sites;
    if (input.versions !== undefined || input.metrics !== undefined) {
      subscription.versions = this.validateVersions(input.versions ?? subscription.versions);
      subscription.metrics = uniqueIdentifiers(
        input.metrics ?? subscription.metrics, 'metrics', 1, 200,
      ).sort();
    }
    subscription.revision++;
    subscription.changedAt = now;
    return clone(subscription);
  }

  changeCapability(input, now) {
    fields(input, ['id', 'expectedRevision'], ['versions', 'metrics']);
    const subscription = this.find(input.id);
    integer(input.expectedRevision, 'expectedRevision', 1);
    requireCondition(subscription.active && subscription.revision === input.expectedRevision,
      'CONFLICT', 'subscription state changed');
    requireCondition(input.versions !== undefined || input.metrics !== undefined,
      'INVALID_INPUT', 'capability change requires versions or metrics');
    this.cancelActive(subscription, now, 'CAPABILITY_CHANGED');
    if (input.versions !== undefined) {
      subscription.versions = this.validateVersions(input.versions);
    }
    if (input.metrics !== undefined) {
      subscription.metrics = uniqueIdentifiers(input.metrics, 'metrics', 1, 200).sort();
    }
    subscription.revision++;
    subscription.changedAt = now;
    return clone(subscription);
  }

  deactivate(input, now) {
    fields(input, ['id', 'expectedRevision', 'reason']);
    const subscription = this.find(input.id);
    integer(input.expectedRevision, 'expectedRevision', 1);
    text(input.reason, 'reason');
    requireCondition(subscription.active && subscription.revision === input.expectedRevision,
      'CONFLICT', 'subscription state changed');
    this.cancelActive(subscription, now, 'SUBSCRIPTION_DISABLED');
    subscription.active = false;
    subscription.disabledReason = input.reason;
    subscription.changedAt = now;
    subscription.revision++;
    return clone(subscription);
  }

  effectiveSites(subscription) {
    return subscription.sites.filter((id) => this.registry.site(id).active);
  }

  // A record is deliverable only when the subscription's declared protocol
  // generation covers it and every reading metric is inside its metric grant.
  inScope(subscription, record) {
    return subscription.versions.includes(record.evidence.protocolVersion)
      && record.envelope.body.readings.every((reading) => subscription.metrics.includes(reading.metric));
  }

  blockedReason(subscription, record) {
    if (!subscription.versions.includes(record.evidence.protocolVersion)) {
      return { code: 'PROTOCOL_VERSION_NOT_GRANTED', protocolVersion: record.evidence.protocolVersion };
    }
    const blocked = record.envelope.body.readings
      .map((reading) => reading.metric)
      .filter((metric, index, all) => !subscription.metrics.includes(metric) && all.indexOf(metric) === index)
      .sort();
    return { code: 'METRIC_NOT_GRANTED', blockedMetrics: blocked };
  }

  onSiteDisabled(site, now) {
    const invalidated = [];
    for (const subscription of Object.values(this.state.subscriptions)) {
      const lease = this.active(subscription);
      if (lease && lease.items.some((item) => item.site === site)) {
        this.cancelActive(subscription, now, 'SITE_DISABLED');
        invalidated.push(subscription.id);
      }
    }
    return invalidated;
  }

  active(subscription) {
    return subscription.activeLease === null ? null
      : lookup(this.state.leases, subscription.activeLease, 'lease');
  }

  cancelActive(subscription, now, reason) {
    const lease = this.active(subscription);
    if (lease) {
      lease.status = 'cancelled';
      lease.finishedAt = now;
      lease.reason = reason;
      subscription.activeLease = null;
    }
  }

  expire(subscription, now) {
    const lease = this.active(subscription);
    if (lease && now >= lease.expiresAt) {
      this.cancelActive(subscription, now, 'LEASE_EXPIRED');
    }
  }

  scopeSnapshot(subscription) {
    return {
      sites: clone(subscription.sites),
      versions: clone(subscription.versions),
      metrics: clone(subscription.metrics),
    };
  }

  itemFrom(record) {
    return {
      recordId: record.id,
      device: record.device,
      site: record.site,
      sequence: record.sequence,
      digest: record.digest,
      releaseIndex: record.releaseIndex,
      protocolVersion: record.evidence.protocolVersion,
    };
  }

  skipFrom(record, subscription) {
    // Descriptors never carry readings or values: an out-of-grant metric must
    // not leak through compatibility metadata.
    return {
      recordId: record.id,
      device: record.device,
      site: record.site,
      sequence: record.sequence,
      digest: record.digest,
      releaseIndex: record.releaseIndex,
      protocolVersion: record.evidence.protocolVersion,
      reason: this.blockedReason(subscription, record),
    };
  }

  lease(input, now) {
    fields(input, ['id', 'maximum', 'ttlMs']);
    const subscription = this.find(input.id);
    requireCondition(subscription.active, 'CONFLICT', 'subscription is disabled');
    integer(input.maximum, 'maximum', 1, MAX_RECORDS_PER_LEASE);
    integer(input.ttlMs, 'ttlMs', 1, MAX_LEASE_MS);
    this.expire(subscription, now);
    const active = this.active(subscription);
    if (active) {
      return this.materialize(active);
    }
    const sites = this.effectiveSites(subscription);
    const records = this.inbox.releasedAfter(subscription.cursor, sites, input.maximum);
    if (!records.length) {
      return { status: 'empty', id: subscription.id, cursor: subscription.cursor };
    }
    const items = [];
    const skipped = [];
    for (const record of records) {
      if (this.inScope(subscription, record)) {
        items.push(this.itemFrom(record));
      } else {
        skipped.push(this.skipFrom(record, subscription));
      }
    }
    const end = records.at(-1).releaseIndex;
    const lease = {
      id: randomUUID(),
      subscription: subscription.id,
      kind: 'primary',
      revision: subscription.revision,
      scope: this.scopeSnapshot(subscription),
      from: subscription.cursor,
      through: end,
      createdAt: now,
      expiresAt: now + input.ttlMs,
      status: 'active',
      finishedAt: null,
      items,
      skipped,
      manifest: digest(items),
      skippedManifest: digest(skipped),
    };
    this.state.leases[lease.id] = lease;
    subscription.activeLease = lease.id;
    return this.materialize(lease);
  }

  materialize(lease) {
    const payload = [];
    for (const item of lease.items) {
      const record = this.inbox.record(item.device, item.sequence);
      requireCondition(record.digest === item.digest && record.status === 'released',
        'INTEGRITY_FAILURE', 'lease item no longer matches released telemetry');
      // The delivered envelope is always the untouched device-signed original.
      payload.push({
        ...item,
        evidence: record.evidence,
        envelope: record.envelope,
      });
    }
    return { ...clone(lease), payload };
  }

  ack(input, now) {
    fields(input, ['id', 'leaseId', 'manifest']);
    const subscription = this.find(input.id);
    identifier(input.leaseId, 'lease id');
    const lease = lookup(this.state.leases, input.leaseId, 'lease');
    requireCondition(lease.subscription === subscription.id, 'FORBIDDEN', 'lease belongs to another subscription');
    requireCondition(input.manifest === lease.manifest, 'CONFLICT', 'manifest does not match the lease');
    if (lease.status === 'acknowledged') {
      return clone(lease.receipt);
    }
    this.expire(subscription, now);
    if (lease.kind === 'supplementary') {
      return this.ackSupplementary(subscription, lease, now);
    }
    requireCondition(subscription.active && lease.status === 'active'
      && subscription.activeLease === lease.id && subscription.revision === lease.revision
      && subscription.cursor === lease.from,
    'CONFLICT', 'lease no longer acknowledgeable');
    const sites = this.effectiveSites(subscription);
    requireCondition(lease.items.every((item) => sites.includes(item.site)),
      'FORBIDDEN', 'lease contains inaccessible site');
    const receipt = {
      subscription: subscription.id,
      leaseId: lease.id,
      kind: 'primary',
      manifest: lease.manifest,
      skippedManifest: lease.skippedManifest,
      previousCursor: subscription.cursor,
      cursor: lease.through,
      received: lease.items.length,
      skipped: lease.skipped.length,
      scope: clone(lease.scope),
      acknowledgedAt: now,
    };
    subscription.cursor = lease.through;
    subscription.activeLease = null;
    subscription.receipts.push(clone(receipt));
    for (const item of lease.items) {
      subscription.acknowledgedRecords.push(item.recordId);
    }
    lease.status = 'acknowledged';
    lease.finishedAt = now;
    lease.receipt = receipt;
    return clone(receipt);
  }

  originOfSkipped(subscription, recordId) {
    for (const lease of Object.values(this.state.leases)) {
      if (lease.subscription !== subscription.id) {
        continue;
      }
      if (lease.skipped?.some((item) => item.recordId === recordId)) {
        return lease.id;
      }
    }
    return null;
  }

  supplement(input, now) {
    fields(input, ['id', 'maximum', 'ttlMs']);
    const subscription = this.find(input.id);
    requireCondition(subscription.active, 'CONFLICT', 'subscription is disabled');
    integer(input.maximum, 'maximum', 1, MAX_RECORDS_PER_LEASE);
    integer(input.ttlMs, 'ttlMs', 1, MAX_LEASE_MS);
    this.expire(subscription, now);
    const active = this.active(subscription);
    if (active) {
      return this.materialize(active);
    }
    const sites = new Set(this.effectiveSites(subscription));
    const acknowledged = new Set(subscription.acknowledgedRecords);
    const records = [];
    for (let index = 0; index < subscription.cursor; index++) {
      const location = this.state.released[index];
      const stream = this.state.streams[location.device];
      const record = stream.records[location.sequence];
      if (!sites.has(record.site) || acknowledged.has(record.id) || !this.inScope(subscription, record)) {
        continue;
      }
      records.push(clone(record));
      if (records.length === input.maximum) {
        break;
      }
    }
    if (!records.length) {
      return { status: 'empty', id: subscription.id, kind: 'supplementary', cursor: subscription.cursor };
    }
    const items = records.map((record) => this.itemFrom(record));
    const origins = {};
    for (const record of records) {
      const origin = this.originOfSkipped(subscription, record.id);
      if (origin !== null) {
        origins[record.id] = origin;
      }
    }
    const lease = {
      id: randomUUID(),
      subscription: subscription.id,
      kind: 'supplementary',
      revision: subscription.revision,
      scope: this.scopeSnapshot(subscription),
      baselineCursor: subscription.cursor,
      createdAt: now,
      expiresAt: now + input.ttlMs,
      status: 'active',
      finishedAt: null,
      items,
      skipped: [],
      manifest: digest(items),
      skippedManifest: digest([]),
      origins,
    };
    this.state.leases[lease.id] = lease;
    subscription.activeLease = lease.id;
    return this.materialize(lease);
  }

  ackSupplementary(subscription, lease, now) {
    requireCondition(subscription.active && lease.status === 'active'
      && subscription.activeLease === lease.id && lease.revision === subscription.revision
      && lease.baselineCursor === subscription.cursor,
    'CONFLICT', 'supplementary lease no longer acknowledgeable');
    const sites = this.effectiveSites(subscription);
    requireCondition(lease.items.every((item) => sites.includes(item.site)),
      'FORBIDDEN', 'lease contains inaccessible site');
    const receipt = {
      subscription: subscription.id,
      leaseId: lease.id,
      kind: 'supplementary',
      manifest: lease.manifest,
      baselineCursor: lease.baselineCursor,
      cursor: lease.baselineCursor,
      received: lease.items.length,
      skipped: 0,
      scope: clone(lease.scope),
      origins: clone(lease.origins),
      acknowledgedAt: now,
    };
    subscription.activeLease = null;
    subscription.receipts.push(clone(receipt));
    for (const item of lease.items) {
      subscription.acknowledgedRecords.push(item.recordId);
    }
    lease.status = 'acknowledged';
    lease.finishedAt = now;
    lease.receipt = receipt;
    return clone(receipt);
  }

  abandon(input, now) {
    fields(input, ['id', 'leaseId']);
    const subscription = this.find(input.id);
    const lease = lookup(this.state.leases, identifier(input.leaseId, 'leaseId'), 'lease');
    requireCondition(lease.subscription === subscription.id, 'FORBIDDEN', 'lease belongs to another subscription');
    this.expire(subscription, now);
    if (lease.status === 'cancelled') {
      return this.leaseMetadata(lease);
    }
    requireCondition(subscription.activeLease === lease.id, 'CONFLICT', 'lease is no longer active');
    this.cancelActive(subscription, now, 'ABANDONED');
    return this.leaseMetadata(lease);
  }

  leaseMetadata(lease) {
    return clone(lease);
  }

  history(id) {
    const subscription = this.find(id);
    return Object.values(this.state.leases)
      .filter((lease) => lease.subscription === subscription.id)
      .map((lease) => this.leaseMetadata(lease));
  }

  backlog(id) {
    const subscription = this.find(id);
    const effectiveSites = subscription.active ? this.effectiveSites(subscription) : [];
    const counts = {};
    let available = 0;
    let blocked = 0;
    for (const site of effectiveSites) {
      let cursor = subscription.cursor;
      let siteTotal = 0;
      while (true) {
        const page = this.inbox.releasedAfter(cursor, [site], MAX_RECORDS_PER_LEASE);
        if (page.length === 0) {
          break;
        }
        for (const record of page) {
          siteTotal++;
          if (this.inScope(subscription, record)) {
            available++;
          } else {
            blocked++;
          }
        }
        cursor = page.at(-1).releaseIndex;
      }
      counts[site] = siteTotal;
    }
    let supplementAvailable = 0;
    if (subscription.active) {
      const sites = new Set(effectiveSites);
      const acknowledged = new Set(subscription.acknowledgedRecords);
      for (let index = 0; index < subscription.cursor; index++) {
        const location = this.state.released[index];
        const stream = this.state.streams[location.device];
        const record = stream.records[location.sequence];
        if (sites.has(record.site) && !acknowledged.has(record.id) && this.inScope(subscription, record)) {
          supplementAvailable++;
        }
      }
    }
    return {
      id: subscription.id,
      cursor: subscription.cursor,
      activeLease: subscription.activeLease,
      sites: counts,
      total: Object.values(counts).reduce((sum, value) => sum + value, 0),
      available,
      blocked,
      supplementAvailable,
    };
  }
}
