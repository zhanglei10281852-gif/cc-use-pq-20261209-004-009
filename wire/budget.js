import { demand } from '../lib/contract.js';
import { decodeRecord, RECORD_SIZE } from './record.js';

/* The bench's fixed raw-evidence budget: 128 KiB, exactly 4096 VLOG frames.
 * It is a retention cap on preserved bytes, not a reason to stop draining the
 * emitting devices: the capture path keeps reading FD 3 until every terminal
 * process reaches its normal exit and only then accounts coverage. */
export const RAW_BUDGET_BYTES = 128 * 1024;
export const RAW_BUDGET_FRAMES = RAW_BUDGET_BYTES / RECORD_SIZE;

export const POLICY_AUTHORITY = 'authority-first';
export const POLICY_TAIL = 'tail';
export const RETENTION_POLICIES = Object.freeze([POLICY_AUTHORITY, POLICY_TAIL]);

const OFFICE_AUTHORITY_KINDS = new Set(['open', 'grant', 'revoke', 'close']);
const VISIT_FACT_KINDS = new Set(['arrive', 'verify', 'depart']);
const ROLE_RANK = { revoke: 0, grant: 1, open: 2, close: 3 };

const byPhysical = (left, right) => left.physical - right.physical;

function isEnd(observation) {
  return observation.event.kind === 'end';
}

function isOfficeAuthority(observation) {
  return observation.event.actor === 'office' && OFFICE_AUTHORITY_KINDS.has(observation.event.kind);
}

function isVisitFact(observation) {
  return VISIT_FACT_KINDS.has(observation.event.kind);
}

/* Tolerant streaming framer for a stream larger than the strict tape budget.
 * Unlike TapeReader it never throws on frame-count overflow or on a damaged
 * frame: damage is recorded as coverage evidence and reception continues so
 * the emitting process is never blocked or killed by the forensic tool. */
export class FrameLog {
  #buffer = Buffer.alloc(RECORD_SIZE);
  #filled = 0;
  #physical = 0;
  #frames = [];
  #invalid = [];
  #duplicates = [];
  #conflicts = [];
  #seen = new Map();
  #finished = false;

  push(chunk) {
    demand(Buffer.isBuffer(chunk), 'WIRE', 'Binary chunk required');
    demand(!this.#finished, 'WIRE', 'Frame log is closed');
    for (let offset = 0; offset < chunk.length;) {
      const count = Math.min(RECORD_SIZE - this.#filled, chunk.length - offset);
      chunk.copy(this.#buffer, this.#filled, offset, offset + count);
      this.#filled += count;
      offset += count;
      if (this.#filled === RECORD_SIZE) {
        this.#append(Buffer.from(this.#buffer));
        this.#filled = 0;
      }
    }
  }

  #append(raw) {
    const physical = ++this.#physical;
    let event;
    try {
      event = decodeRecord(raw, physical);
    } catch (error) {
      this.#invalid.push({ physical, code: error.code ?? 'WIRE', message: error.message });
      return;
    }
    const identity = event.actor + '/' + event.sequence;
    const prior = this.#seen.get(identity);
    if (prior) {
      if (prior.raw.equals(raw)) {
        this.#duplicates.push({
          physical, originalPhysical: prior.physical, actor: event.actor, sequence: event.sequence,
        });
      } else {
        this.#conflicts.push({
          physical, originalPhysical: prior.physical, actor: event.actor, sequence: event.sequence,
          code: 'SEQUENCE',
        });
      }
    } else {
      this.#seen.set(identity, { physical, raw: Buffer.from(raw) });
    }
    this.#frames.push({ physical, event });
  }

  finish() {
    demand(!this.#finished, 'WIRE', 'Frame log already finished');
    this.#finished = true;
    return {
      frames: this.#frames.slice(),
      invalid: this.#invalid.slice(),
      duplicates: this.#duplicates.slice(),
      conflicts: this.#conflicts.slice(),
      physicalFrames: this.#physical,
      partialBytes: this.#filled,
    };
  }
}

function authorityFirst(all, budgetFrames) {
  const selected = new Map();
  const take = (observation) => {
    if (selected.size < budgetFrames) selected.set(observation.physical, observation);
  };

  const firstPhysicalByVisit = new Map();
  for (const observation of all) {
    const visit = observation.event.visit;
    if (visit > 0 && (!firstPhysicalByVisit.has(visit) ||
        observation.physical < firstPhysicalByVisit.get(visit))) {
      firstPhysicalByVisit.set(visit, observation.physical);
    }
  }
  const revokedVisits = new Set(
    all.filter((observation) => observation.event.kind === 'revoke').map((observation) => observation.event.visit),
  );

  /* Tier 0: the batch terminator. Without it a retained segment cannot be
   * replayed as a complete batch by the existing adjudication rules. */
  for (const observation of all.filter(isEnd).sort(byPhysical)) take(observation);

  /* Tier 1: every office authority fact (open/grant/revoke/close). These are
   * the dispatch, revocation and closure basis. Under pressure the role order
   * protects the revocation first, then the grant and opening. */
  const office = all.filter(isOfficeAuthority)
    .sort((left, right) => ROLE_RANK[left.event.kind] - ROLE_RANK[right.event.kind] ||
      left.physical - right.physical);
  for (const observation of office) take(observation);

  /* Tier 2: terminal/witness contact facts. Allocate whole visit chains in a
   * deterministic order: sessions carrying a revocation first (the agency's
   * immediate question), then by earliest reception, then visit number. A
   * chain that no longer fits is filled in reception order and its missing
   * tail is reported as pending evidence rather than guessed. */
  const factGroups = new Map();
  for (const observation of all.filter(isVisitFact)) {
    const group = factGroups.get(observation.event.visit) ?? [];
    group.push(observation);
    factGroups.set(observation.event.visit, group);
  }
  const orderedVisits = [...factGroups.entries()].sort(([visitA], [visitB]) => {
    const criticalA = revokedVisits.has(visitA) ? 0 : 1;
    const criticalB = revokedVisits.has(visitB) ? 0 : 1;
    if (criticalA !== criticalB) return criticalA - criticalB;
    const firstA = firstPhysicalByVisit.get(visitA) ?? Number.MAX_SAFE_INTEGER;
    const firstB = firstPhysicalByVisit.get(visitB) ?? Number.MAX_SAFE_INTEGER;
    if (firstA !== firstB) return firstA - firstB;
    return visitA - visitB;
  });
  for (const [, group] of orderedVisits) {
    const chain = group.sort(byPhysical);
    if (selected.size + chain.length <= budgetFrames) {
      for (const observation of chain) take(observation);
    } else {
      for (const observation of chain) {
        if (selected.size >= budgetFrames) break;
        take(observation);
      }
    }
  }
  return [...selected.values()];
}

function visitCoverage(all, ordered, chosenPhysical) {
  const rows = new Map();
  const ensure = (visit, ticket) => {
    let row = rows.get(visit);
    if (!row) {
      row = {
        visit, ticket, received: 0, retained: 0,
        authority: Object.fromEntries(['open', 'grant', 'revoke', 'close'].map((kind) =>
          [kind, { received: 0, retained: 0 }])),
        facts: Object.fromEntries(['arrive', 'verify', 'depart'].map((kind) =>
          [kind, { received: 0, retained: 0 }])),
      };
      rows.set(visit, row);
    }
    if (ticket > 0) row.ticket = ticket;
    return row;
  };
  const accumulate = (observation, isRetained) => {
    const { event } = observation;
    if (event.visit === 0) return;
    const row = ensure(event.visit, event.ticket);
    row.received += 1;
    if (isRetained) row.retained += 1;
    const bucket = OFFICE_AUTHORITY_KINDS.has(event.kind) ? row.authority[event.kind]
      : VISIT_FACT_KINDS.has(event.kind) ? row.facts[event.kind] : null;
    if (bucket) {
      bucket.received += 1;
      if (isRetained) bucket.retained += 1;
    }
  };
  for (const observation of all) accumulate(observation, chosenPhysical.has(observation.physical));
  const result = [...rows.values()].map((row) => {
    const chainKinds = [
      ['open', row.authority.open], ['grant', row.authority.grant], ['revoke', row.authority.revoke],
      ['close', row.authority.close], ['arrive', row.facts.arrive], ['verify', row.facts.verify],
      ['depart', row.facts.depart],
    ];
    const present = chainKinds.filter(([, counts]) => counts.received > 0).map(([kind]) => kind);
    const retainedKinds = chainKinds.filter(([, counts]) => counts.retained > 0).map(([kind]) => kind);
    const complete = present.every((kind) => {
      const counts = chainKinds.find(([candidate]) => candidate === kind)[1];
      return counts.retained === counts.received;
    });
    return { ...row, observedKinds: present, retainedKinds, chainComplete: complete };
  });
  return result.sort((left, right) => left.visit - right.visit);
}

/* Select the frames that fit the fixed raw budget and produce the full
 * coverage/capacity manifest. `raw` is the complete byte stream drained from
 * the device; every selected frame is copied verbatim at its original position. */
export function selectRetention(snapshot, raw, options = {}) {
  const budgetBytes = options.budgetBytes ?? RAW_BUDGET_BYTES;
  const policy = options.policy ?? POLICY_AUTHORITY;
  demand(Number.isSafeInteger(budgetBytes) && budgetBytes >= RECORD_SIZE &&
    budgetBytes % RECORD_SIZE === 0, 'INPUT', 'Invalid evidence budget');
  demand(RETENTION_POLICIES.includes(policy), 'INPUT', 'Unknown retention policy');
  demand(Buffer.isBuffer(raw), 'WIRE', 'Raw stream required');
  const budgetFrames = budgetBytes / RECORD_SIZE;
  const all = snapshot.frames;

  let chosen;
  let dropReason;
  if (policy === POLICY_TAIL) {
    /* The deliberately naive baseline: keep only the last budgetFrames of the
     * reception stream. It is retained so the report can demonstrate the
     * revocation-hiding failure mode and still refuse to approve gaps. */
    chosen = all.slice(Math.max(0, all.length - budgetFrames));
    dropReason = 'outside-tail-window';
  } else {
    chosen = authorityFirst(all, budgetFrames);
    dropReason = 'capacity-priority';
  }

  const chosenPhysical = new Set(chosen.map((observation) => observation.physical));
  const ordered = [...chosen].sort(byPhysical);
  const retainedRaw = Buffer.concat(ordered.map((observation) =>
    raw.subarray((observation.physical - 1) * RECORD_SIZE, observation.physical * RECORD_SIZE)));

  const endObservation = ordered.find(isEnd) ?? null;
  const retainedEvents = ordered.map((observation) => observation.event);
  const dropped = all.filter((observation) => !chosenPhysical.has(observation.physical)).map((observation) => ({
    physical: observation.physical,
    kind: observation.event.kind,
    actor: observation.event.actor,
    sequence: observation.event.sequence,
    visit: observation.event.visit,
    ticket: observation.event.ticket,
    tick: observation.event.tick,
    reason: dropReason,
  }));

  const actorRows = [];
  for (const actor of ['office', 'terminal', 'witness']) {
    const received = all.filter(({ event }) => event.actor === actor).length;
    const retained = ordered.filter(({ event }) => event.actor === actor).length;
    if (received > 0) actorRows.push({ actor, received, retained });
  }
  const kindMap = new Map();
  for (const observation of all) {
    const key = observation.event.kind;
    const row = kindMap.get(key) ?? { kind: key, received: 0, retained: 0 };
    row.received += 1;
    if (chosenPhysical.has(observation.physical)) row.retained += 1;
    kindMap.set(key, row);
  }
  const byKind = [...kindMap.values()].sort((left, right) =>
    left.kind.localeCompare(right.kind, 'en'));
  const byVisit = visitCoverage(all, ordered, chosenPhysical);

  const criticalFacts = all.filter((observation) => observation.event.kind === 'revoke').map((observation) => ({
    kind: 'revoke',
    visit: observation.event.visit,
    ticket: observation.event.ticket,
    tick: observation.event.tick,
    physical: observation.physical,
    retained: chosenPhysical.has(observation.physical),
    frame: chosenPhysical.has(observation.physical) ? observation.event.frame : null,
  }));

  const receivedFrames = snapshot.physicalFrames;
  const validFrames = all.length;
  const retainedFrames = ordered.length;
  const receivedBytes = raw.length;
  const retainedBytes = retainedRaw.length;
  const coverage = {
    policy,
    budget: { bytes: budgetBytes, frames: budgetFrames },
    capacity: {
      budgetBytes,
      budgetFrames,
      receivedBytes,
      receivedFrames,
      validFrames,
      invalidFrames: snapshot.invalid.length,
      receivedDuplicates: snapshot.duplicates.length,
      sequenceConflicts: snapshot.conflicts.length,
      partialBytes: snapshot.partialBytes,
      retainedBytes,
      retainedFrames,
      droppedFrames: dropped.length,
      droppedBytes: dropped.length * RECORD_SIZE,
      overflowBytes: Math.max(0, receivedBytes - budgetBytes),
      overBudget: receivedBytes > budgetBytes,
      budgetFull: retainedBytes === budgetBytes,
      retainedFrameRatio: receivedFrames ? Number((retainedFrames / receivedFrames).toFixed(6)) : 0,
      retainedByteRatio: receivedBytes ? Number((retainedBytes / receivedBytes).toFixed(6)) : 0,
      disposition: policy === POLICY_TAIL ? 'keep-last-segment' : 'authority-chain-priority',
      status: retainedFrames === validFrames && snapshot.invalid.length === 0 ? 'complete'
        : retainedBytes >= budgetBytes ? 'budget-trimmed' : 'selective',
    },
    byActor: actorRows,
    byKind,
    byVisit,
    criticalFacts,
    dropped,
  };

  return {
    policy,
    budgetBytes,
    budgetFrames,
    ordered,
    events: retainedEvents,
    endEvent: endObservation ? endObservation.event : null,
    retainedRaw,
    coverage,
  };
}
