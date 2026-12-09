import { demand, key, VisitFault } from '../lib/contract.js';
import { withTerminal } from '../native/artifact.js';
import { runBoundedTerminal } from '../native/collection.js';
import { RAW_BUDGET_BYTES } from '../wire/budget.js';
import { projectForensicReport } from '../review/forensic.js';
import { prepareForensicEvidence } from './forensic-envelope.js';

const FORENSIC_SITUATIONS = new Set(['paired', 'congested']);

export function isForensicSituation(situation) {
  return FORENSIC_SITUATIONS.has(situation);
}

async function assertIdFree(cabinet, id) {
  try {
    await cabinet.get(id);
    demand(false, 'CONFLICT', 'Evidence ID is already occupied: ' + id);
  } catch (error) {
    if (error.code !== 'NOT_FOUND') throw error;
  }
}

/* Run one bounded forensic case and lodge its verified archive in the cabinet.
 * The emitting device is drained to exit 0 even when the raw stream overflows
 * the fixed 128 KiB budget. */
export async function collectForensicCase(cabinet, { id, situation, policy = 'authority-first' }) {
  key(id);
  demand(FORENSIC_SITUATIONS.has(situation), 'INPUT', 'Forensic capture supports paired|congested');
  demand(policy === 'authority-first' || policy === 'tail', 'INPUT', 'Unknown retention policy');
  await assertIdFree(cabinet, id);
  const body = await withTerminal(async (workspace) => {
    const run = await runBoundedTerminal(workspace, situation);
    const prepared = prepareForensicEvidence({
      id, situation, artifact: workspace.artifact, run, policy,
    });
    await cabinet.put(prepared);
    return prepared;
  });
  return { ...summarizeForensicBody(body), origin: body.origin, review: body.review };
}

function groupSummary(report) {
  return report.groups.map((group) => ({
    visit: group.visit,
    result: group.result,
    ticket: group.ticket ?? group.window?.ticket ?? null,
    effectiveUntil: group.effectiveUntil ?? group.window?.effectiveUntil ?? null,
    revokedAt: group.revokedAt ?? group.window?.revokedAt ?? null,
    issueCodes: group.issueCodes,
    coverage: group.coverage,
    knownFactCount: group.knownFacts.length,
    pendingReasonCount: group.pendingReasons.length,
  }));
}

export function summarizeForensicBody(body) {
  const report = projectForensicReport(body, { limit: 8 });
  return {
    id: body.id,
    situation: body.situation,
    policy: body.policy,
    capture: body.capture,
    budget: body.budget,
    capacity: body.coverage.capacity,
    coverage: {
      byActor: body.coverage.byActor,
      byKind: body.coverage.byKind,
      visitCount: body.coverage.byVisit.length,
      droppedCount: body.coverage.dropped.length,
      criticalFacts: body.coverage.criticalFacts,
    },
    status: body.review.status,
    counts: body.review.counts,
    questions: report.questions,
    groups: groupSummary(report),
  };
}

function check(name, ok, detail) {
  return { name, ok: Boolean(ok), detail };
}

/* The acceptance criteria from the drill brief, evaluated on real self-built
 * load: fixed budget, both devices finish, the overflow is handled, the
 * revocation is preserved by the priority policy and never releases group
 * 41, while group 42 keeps an independently provable scope; the naive tail
 * policy is shown to hide the revocation but must still refuse approval. */
export function evaluateContrast(cases) {
  const { paired, congested: busy, tail } = cases;
  const checks = [];

  checks.push(check('fixed-128kib-budget',
    RAW_BUDGET_BYTES === 128 * 1024 &&
    paired.budget.bytes === RAW_BUDGET_BYTES &&
    busy.budget.bytes === RAW_BUDGET_BYTES &&
    tail.budget.bytes === RAW_BUDGET_BYTES,
    { budgetBytes: RAW_BUDGET_BYTES, budgetKiB: RAW_BUDGET_BYTES / 1024, budgetFrames: RAW_BUDGET_BYTES / 32 }));

  checks.push(check('normal-run-within-budget-and-complete',
    paired.capacity.receivedBytes <= RAW_BUDGET_BYTES &&
    paired.capacity.retainedFrames === paired.capacity.receivedFrames &&
    paired.capacity.invalidFrames === 0 &&
    paired.capture.exitCode === 0,
    { receivedBytes: paired.capacity.receivedBytes, frames: paired.capacity.receivedFrames,
      retainedFrames: paired.capacity.retainedFrames, exitCode: paired.capture.exitCode }));

  checks.push(check('congested-load-exceeds-budget',
    busy.capacity.receivedBytes > RAW_BUDGET_BYTES &&
    busy.capacity.receivedFrames > RAW_BUDGET_BYTES / 32,
    { receivedBytes: busy.capacity.receivedBytes, receivedFrames: busy.capacity.receivedFrames,
      overflowBytes: busy.capacity.overflowBytes }));

  checks.push(check('retention-respects-budget-and-reports-disposition',
    busy.capacity.retainedBytes <= RAW_BUDGET_BYTES &&
    busy.capacity.retainedFrames <= RAW_BUDGET_BYTES / 32 &&
    busy.capacity.overBudget === true &&
    ['budget-trimmed', 'selective'].includes(busy.capacity.status) &&
    busy.capacity.disposition === 'authority-chain-priority' &&
    busy.coverage.droppedCount > 0,
    { retainedBytes: busy.capacity.retainedBytes, retainedFrames: busy.capacity.retainedFrames,
      droppedFrames: busy.capacity.droppedFrames, status: busy.capacity.status,
      disposition: busy.capacity.disposition, retainedFrameRatio: busy.capacity.retainedFrameRatio }));

  checks.push(check('emitting-devices-finish-normally-under-congestion',
    busy.capture.exitCode === 0 && Number.isFinite(busy.capture.wallMs) && busy.capture.wallMs >= 0,
    { exitCode: busy.capture.exitCode, wallMs: busy.capture.wallMs, emittedBytes: busy.capture.size }));

  const busy41 = busy.groups.find((group) => group.visit === 41);
  const busy42 = busy.groups.find((group) => group.visit === 42);
  checks.push(check('revocation-is-preserved-and-identifiable',
    busy.questions.revocation.status === 'issued-and-preserved' &&
    busy.questions.revocation.visit === 41 &&
    busy.questions.revocation.ticket === 91 &&
    busy.questions.revocation.atTick === 300 &&
    busy.questions.revocation.evidence?.kind === 'revoke',
    busy.questions.revocation));

  checks.push(check('revoked-group-is-not-wrongfully-released',
    Boolean(busy41) && busy41.result === 'outside-authority' &&
    !busy41.issueCodes.includes('confirmed') &&
    busy41.issueCodes.some((code) => code.startsWith('after-revocation-')),
    { group41: busy41 }));

  checks.push(check('other-group-keeps-independent-valid-scope',
    Boolean(busy42) && busy42.result === 'confirmed' &&
    busy42.ticket === 92 && busy42.effectiveUntil === 1800 &&
    busy42.coverage?.chainComplete === true &&
    busy.questions.confirmableGroups.some((group) => group.visit === 42 && group.ticket === 92),
    { group42: busy42, confirmableGroups: busy.questions.confirmableGroups }));

  const tail41 = tail.groups.find((group) => group.visit === 41);
  checks.push(check('naive-tail-hides-revocation-but-report-stays-pending',
    tail.policy === 'tail' &&
    tail.questions.revocation.status === 'received-but-not-preserved' &&
    tail.questions.revocation.physicalFrame === 5 &&
    Boolean(tail41) && tail41.result === 'needs-evidence',
    { revocation: tail.questions.revocation, group41: tail41,
      disposition: tail.capacity.disposition, droppedFrames: tail.capacity.droppedFrames }));

  const independence = checks.find((entry) => entry.name === 'other-group-keeps-independent-valid-scope');
  checks.push(check('session-scopes-are-independent-per-ticket',
    independence.ok && busy41.result === 'outside-authority' && busy42.result === 'confirmed' &&
    busy41.ticket !== busy42.ticket,
    { tickets: { group41: busy41?.ticket, group42: busy42?.ticket } }));

  return checks;
}

/* Run the real self-built normal-vs-congested contrast through the commissioned
 * ELF and the bounded forensic pipeline. When a cabinet is supplied the three
 * cases (normal priority, congested priority, congested naive-tail baseline) are
 * lodged so their facts can be re-queried with review/coverage/frame. */
export async function runForensicContrast(options = {}) {
  const { cabinet = null, prefix = 'bench' } = options;
  if (prefix !== undefined) key(prefix);
  const bodies = await withTerminal(async (workspace) => {
    const normalRun = await runBoundedTerminal(workspace, 'paired');
    const busyRun = await runBoundedTerminal(workspace, 'congested');
    const paired = prepareForensicEvidence({
      id: prefix + '-paired', situation: 'paired', artifact: workspace.artifact, run: normalRun,
    });
    const congested = prepareForensicEvidence({
      id: prefix + '-congested', situation: 'congested', artifact: workspace.artifact, run: busyRun,
    });
    const tail = prepareForensicEvidence({
      id: prefix + '-congested-tail', situation: 'congested', artifact: workspace.artifact,
      run: busyRun, policy: 'tail',
    });
    if (cabinet) {
      await cabinet.put(paired);
      await cabinet.put(congested);
      await cabinet.put(tail);
    }
    return { paired, congested, tail, artifact: workspace.artifact };
  });

  const cases = {
    paired: summarizeForensicBody(bodies.paired),
    congested: summarizeForensicBody(bodies.congested),
    tail: summarizeForensicBody(bodies.tail),
  };
  const checks = evaluateContrast(cases);
  return {
    format: 'visit-witness/forensic-contrast-1',
    generatedAt: new Date().toISOString(),
    budget: { bytes: RAW_BUDGET_BYTES, kib: RAW_BUDGET_BYTES / 1024, frames: RAW_BUDGET_BYTES / 32 },
    artifact: { sha256: bodies.artifact.sha256, buildId: bodies.artifact.buildId },
    cabinet: cabinet?.path ?? null,
    policies: { primary: 'authority-first', baseline: 'tail' },
    cases,
    checks,
    ok: checks.every((check) => check.ok),
  };
}

export function forensicFault(code, message) {
  return new VisitFault(code, message);
}
