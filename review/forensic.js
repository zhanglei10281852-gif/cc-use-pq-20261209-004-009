import { int } from '../lib/contract.js';
import { projectVisit } from './findings.js';

export const FORENSIC_REPORT_FORMAT = 'visit-witness/forensic-report-1';
/* The training bench's two subject groups, shared by every synthetic load. */
export const BENCH_VISITS = Object.freeze([41, 42]);

function refOf(reference) {
  return reference === null || reference === undefined ? null : {
    frame: reference.frame, actor: reference.actor, sequence: reference.sequence, tick: reference.tick,
  };
}

function coverageRow(coverage, visit) {
  return coverage?.byVisit?.find((row) => row.visit === visit) ?? null;
}

/* Project one adjudicated visit together with what the bounded capture kept
 * versus what the capacity policy dropped. A result of needs-evidence is never
 * promoted: the only outputs are verifiable facts and named pending reasons. */
export function projectVisitForensic(visit, coverage) {
  const projected = projectVisit(visit);
  const row = coverageRow(coverage, visit.visit);
  const knownFacts = [];
  const window = visit.window;
  if (window) {
    if (window.opening) knownFacts.push({ fact: 'open', visit: visit.visit, ticket: window.ticket, ...refOf(window.opening) });
    if (window.granted) knownFacts.push({ fact: 'grant', visit: visit.visit, ticket: window.ticket, ...refOf(window.granted) });
    if (window.revoked) knownFacts.push({ fact: 'revoke', visit: visit.visit, ticket: window.ticket, ...refOf(window.revoked) });
    if (window.closing) knownFacts.push({ fact: 'close', visit: visit.visit, ticket: window.ticket, ...refOf(window.closing) });
  }
  for (const [label, evidence] of Object.entries(visit.witnesses ?? {})) {
    if (evidence) knownFacts.push({ fact: label, visit: visit.visit, ticket: window?.ticket ?? null, ...refOf(evidence) });
  }

  const pendingReasons = visit.issues.map((issue) => ({
    visit: visit.visit, code: issue.code, severity: issue.severity, evidence: issue.evidence ?? [],
  }));
  if (row) {
    for (const [group, buckets] of [['authority', row.authority], ['facts', row.facts]]) {
      for (const [kind, counts] of Object.entries(buckets)) {
        if (counts.received > counts.retained) {
          pendingReasons.push({
            visit: visit.visit,
            code: 'capacity-dropped-' + kind,
            severity: 'unresolved',
            capacity: true,
            group,
            received: counts.received,
            retained: counts.retained,
            detail: 'A ' + kind + ' frame was received but the fixed budget retention did not preserve it',
          });
        }
      }
    }
  }

  return {
    ...projected,
    coverage: row ? {
      received: row.received,
      retained: row.retained,
      chainComplete: row.chainComplete,
      observedKinds: row.observedKinds,
      retainedKinds: row.retainedKinds,
    } : null,
    issueCodes: visit.issues.map(({ code }) => code),
    knownFacts,
    pendingReasons,
  };
}

/* Answers the agency's two questions from the preserved evidence only:
 * 1. did the workbench issue a revocation (and is its frame preserved)?
 * 2. which session still has a provably valid scope?
 * Each answer is scoped to one visit/ticket, so a gap in one session's
 * corroboration cannot borrow or invalidate the other session's scope. */
export function forensicQuestions(review, coverage) {
  const revokedVisit = review.visits.find((visit) => visit.window?.revoked);
  const retainedRevoke = coverage?.criticalFacts?.find((fact) => fact.kind === 'revoke' && fact.retained) ?? null;
  let revocation;
  if (revokedVisit?.window?.revoked && retainedRevoke) {
    const evidence = revokedVisit.window.revoked;
    revocation = {
      status: 'issued-and-preserved',
      kind: 'revoke',
      visit: revokedVisit.visit,
      ticket: revokedVisit.window.ticket,
      atTick: evidence.tick,
      evidence: { kind: 'revoke', ...refOf(evidence) },
      physicalFrame: retainedRevoke.physical,
    };
  } else {
    const droppedRevoke = coverage?.criticalFacts?.find((fact) => fact.kind === 'revoke' && !fact.retained) ?? null;
    if (droppedRevoke) {
      revocation = {
        status: 'received-but-not-preserved',
        visit: droppedRevoke.visit,
        ticket: droppedRevoke.ticket,
        atTick: droppedRevoke.tick,
        physicalFrame: droppedRevoke.physical,
        disposition: coverage.capacity.disposition,
        detail: 'The revocation frame was received but fell outside the retained budget segment',
      };
    } else if ((coverage?.criticalFacts?.length ?? 0) > 0) {
      revocation = { status: 'unresolved', criticalFacts: coverage.criticalFacts };
    } else {
      revocation = { status: 'not-observed' };
    }
  }

  const confirmable = review.visits
    .filter((visit) => visit.result === 'confirmed' && visit.window)
    .map((visit) => ({
      visit: visit.visit,
      ticket: visit.window.ticket,
      opensAt: visit.window.opening.tick,
      grantedAt: visit.window.start,
      effectiveUntil: visit.window.deadline,
      closedAt: visit.window.closing.tick,
      observed: {
        arrival: refOf(visit.witnesses.arrival),
        confirmation: refOf(visit.witnesses.confirmation),
        departure: refOf(visit.witnesses.departure),
      },
    }));

  const benchGroups = BENCH_VISITS.map((id) => {
    const visit = review.visits.find((candidate) => candidate.visit === id);
    return visit ? {
      visit: id,
      result: visit.result,
      ticket: visit.window?.ticket ?? null,
      effectiveUntil: visit.window?.deadline ?? null,
      revokedAt: visit.window?.revoked?.tick ?? null,
    } : { visit: id, result: 'not-observed' };
  });

  return {
    revocation,
    confirmableGroups: confirmable.filter((group) => BENCH_VISITS.includes(group.visit)),
    confirmedVisitCount: confirmable.length,
    benchGroups,
  };
}

/* A bench group with no retained frames still gets a report entry: the only
 * permissible conclusion is needs-evidence with the coverage-derived pending
 * reasons. Absence from the retained segment must never read as approval. */
function absentBenchGroup(visit, coverage) {
  const row = coverageRow(coverage, visit);
  const pendingReasons = [];
  if (row) {
    for (const [group, buckets] of [['authority', row.authority], ['facts', row.facts]]) {
      for (const [kind, counts] of Object.entries(buckets)) {
        if (counts.received > 0 && counts.retained === 0) {
          pendingReasons.push({
            visit, code: 'capacity-dropped-' + kind, severity: 'unresolved', capacity: true,
            group, received: counts.received, retained: 0,
            detail: 'A ' + kind + ' frame was received but the retention segment excluded it',
          });
        }
      }
    }
  }
  if (pendingReasons.length === 0) {
    pendingReasons.push({ visit, code: 'no-preserved-frames', severity: 'unresolved', evidence: [] });
  }
  return {
    visit,
    result: 'needs-evidence',
    window: null,
    elapsed: null,
    observed: {},
    issues: [],
    timeline: [],
    ticket: row?.ticket ?? null,
    coverage: row ? {
      received: row.received, retained: row.retained, chainComplete: row.chainComplete,
      observedKinds: row.observedKinds, retainedKinds: row.retainedKinds,
    } : null,
    issueCodes: pendingReasons.map((reason) => reason.code),
    knownFacts: [],
    pendingReasons,
  };
}

/* Compact agency report for a lodged forensic case. The full per-frame
 * manifest stays in the archive's coverage field; this projection is what
 * `review` and the bench contrast print. */
export function projectForensicReport(body, options = {}) {
  const { visit, limit = 40 } = options;
  if (visit !== undefined) int(visit, 1, 0xffffffff, 'visit number');
  int(limit, 1, 500, 'report visit limit');
  const { review, coverage } = body;
  const questions = forensicQuestions(review, coverage);

  const groupVisits = BENCH_VISITS.map((id) => {
    const found = review.visits.find((candidate) => candidate.visit === id);
    return found ? projectVisitForensic(found, coverage) : absentBenchGroup(id, coverage);
  });

  const scoped = visit === undefined ? review.visits : review.visits.filter((candidate) => candidate.visit === visit);
  const page = scoped.slice(0, limit).map((visit) => {
    const projected = projectVisitForensic(visit, coverage);
    return {
      visit: projected.visit,
      result: projected.result,
      ticket: projected.ticket ?? projected.window?.ticket ?? null,
      effectiveUntil: projected.window?.deadline ?? null,
      issueCodes: projected.issueCodes,
      coverage: projected.coverage,
    };
  });

  const knownFacts = [];
  const pendingReasons = [];
  for (const group of groupVisits) {
    knownFacts.push(...group.knownFacts.map((fact) => ({ scope: 'bench-group', ...fact })));
    pendingReasons.push(...group.pendingReasons.map((reason) => ({ scope: 'bench-group', ...reason })));
  }

  return {
    format: FORENSIC_REPORT_FORMAT,
    id: body.id,
    situation: body.situation,
    recordedAt: body.recordedAt,
    origin: body.origin,
    budget: body.budget,
    policy: body.policy,
    capacity: coverage.capacity,
    coverage: {
      byActor: coverage.byActor,
      byKind: coverage.byKind,
      byVisit: coverage.byVisit,
      criticalFacts: coverage.criticalFacts,
      droppedCount: coverage.dropped.length,
    },
    status: review.status,
    counts: review.counts,
    questions,
    groups: groupVisits,
    knownFacts,
    pendingReasons,
    visits: page,
    visitsReturned: page.length,
    visitsMatched: scoped.length,
    visitsComplete: scoped.length <= limit,
    selectedVisitFound: visit === undefined || scoped.length > 0,
  };
}

export function forensicCoverageView(body, { visit, limit = 100 } = {}) {
  if (visit !== undefined) int(visit, 1, 0xffffffff, 'visit number');
  int(limit, 1, 1000, 'dropped sample limit');
  const coverage = body.coverage;
  const byVisit = visit === undefined ? coverage.byVisit
    : coverage.byVisit.filter((row) => row.visit === visit);
  return {
    format: 'visit-witness/forensic-coverage-1',
    id: body.id,
    situation: body.situation,
    policy: body.policy,
    budget: body.budget,
    capacity: coverage.capacity,
    byActor: coverage.byActor,
    byKind: coverage.byKind,
    byVisit,
    criticalFacts: coverage.criticalFacts,
    dropped: {
      count: coverage.dropped.length,
      complete: coverage.dropped.length <= limit,
      items: coverage.dropped.slice(0, limit),
    },
  };
}
