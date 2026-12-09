import assert from 'node:assert/strict';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { dispatch } from './visit.js';
const directory = await mkdtemp(join(tmpdir(), 'visit-witness-accept-'));
const run = (command, ...args) => dispatch([command, '--cabinet', directory, ...args]);

function synopsis(report) {
  return {
    id: report.id,
    digest: report.origin.elfSha256,
    receipt: report.capture,
    status: report.review.status,
    visits: report.review.visits.map(({ visit, result, window, issues, witnesses }) => ({
      visit, result, cutoff: window?.deadline, arrived: witnesses.arrival?.tick,
      confirmed: witnesses.confirmation?.tick, issues: issues.map(({ code }) => code),
    })),
  };
}

try {
  const reports = [];
  for (const situation of ['routine', 'revoked', 'unconfirmed', 'late', 'parallel']) {
    const evidence = await run('collect', '--id', situation, '--situation', situation);
    assert.equal(evidence.capture.exitCode, 0);
    assert.ok(evidence.capture.size > 0 && evidence.capture.size % 32 === 0);
    reports.push(evidence);
  }
  const [routine, revoked, unconfirmed, late, parallel] = reports;
  assert.equal(routine.review.status, 'confirmed');
  assert.equal(revoked.review.status, 'outside-authority');
  assert.equal(unconfirmed.review.status, 'needs-evidence');
  assert.equal(late.review.visits[0].issues[0].code, 'after-cutoff-arrive');
  assert.deepEqual(parallel.review.visits.map(({ result }) => result), ['confirmed', 'needs-evidence']);
  assert.equal(new Set(reports.map(({ origin }) => origin.elfSha256)).size, 1);
  assert.equal(routine.review.visits[0].witnesses.arrival.tick, revoked.review.visits[0].witnesses.arrival.tick);
  const reopened = await run('review', '--id', 'revoked');
  assert.deepEqual(reopened.review, revoked.review);
  const record = await run('tape', '--id', 'parallel', '--visit', '42');
  assert.equal(record.selectedVisitFound, true);
  assert.ok(record.physical.items.find(({ kind }) => kind === 'arrive'));
  assert.ok(record.reconstructed[0].outOfArrivalOrder.some(({ kind }) => kind === 'close') ||
    record.reconstructed[0].sorted.at(-1).kind === 'close');
  const comparison = await run('compare', '--a', 'routine', '--b', 'revoked');
  assert.equal(comparison.comparison, 'different-findings');
  const rerun = await run('reproduce', '--id', 'routine');
  assert.equal(rerun.result, 'same-findings');
  await assert.rejects(run('collect', '--id', 'routine', '--situation', 'late'), { code: 'CONFLICT' });
  const physicalFiles = await readdir(directory);
  assert.ok(physicalFiles.every((path) => path.endsWith('.json')));
  const arrivedFrame = revoked.review.visits[0].witnesses.arrival.frame;
  const proof = await run('frame', '--id', 'revoked', '--number', String(arrivedFrame));
  assert.equal(proof.decision.assessment, 'expired');
  assert.ok(proof.decision.affected.includes('after-revocation-arrive'));
  const source = await run('sources', '--id', 'parallel');
  assert.equal(source.sources.find(({ actor }) => actor === 'terminal').clockOrderMatchesReceipt, false);
  const qualified = await run('qualify', '--anchor', 'routine');
  assert.equal(qualified.result, 'qualified-for-fixture');
  const forensic = await run('bench', '--prefix', 'accept');
  assert.equal(forensic.format, 'visit-witness/forensic-contrast-1');
  assert.equal(forensic.budget.bytes, 128 * 1024);
  assert.equal(forensic.ok, true, forensic.checks.filter((check) => !check.ok).map((check) => check.name).join(','));
  assert.equal(forensic.cases.congested.capacity.receivedBytes, 173_248);
  assert.equal(forensic.cases.congested.capacity.retainedBytes, 128 * 1024);
  assert.equal(forensic.cases.congested.groups.find((group) => group.visit === 41).result, 'outside-authority');
  assert.equal(forensic.cases.congested.groups.find((group) => group.visit === 42).result, 'confirmed');
  assert.equal(forensic.cases.tail.questions.revocation.status, 'received-but-not-preserved');
  const forensicReview = await run('review', '--id', 'accept-congested', '--limit', '2');
  assert.equal(forensicReview.format, 'visit-witness/forensic-report-1');
  assert.equal(forensicReview.questions.revocation.status, 'issued-and-preserved');
  const forensicFrame = await run('frame', '--id', 'accept-congested', '--number', '5');
  assert.equal(forensicFrame.executed.kind, 'revoke');
  assert.equal(forensicFrame.executed.bytes.length, 64);
  console.log(JSON.stringify({ proof, source, qualified, forensic: {
    ok: forensic.ok, budget: forensic.budget, checks: forensic.checks.map(({ name, ok }) => ({ name, ok })),
    cases: Object.fromEntries(Object.entries(forensic.cases).map(([key, value]) => [key, {
      status: value.status, counts: value.counts, capacity: value.capacity,
      groups: value.groups.map((group) => ({ visit: group.visit, result: group.result, ticket: group.ticket })),
    }])),
  }, compiledArtifacts: await dispatch(['artifact']), reports: reports.map(synopsis),
    contrast: comparison.reports.map(({ visit, changed }) => ({ visit, changed })),
    reconstruction: record, reproduced: { sameFindings: rerun.result, samePhysicalBytes: rerun.rawMatch } }));
} finally {
  await rm(directory, { recursive: true, force: true });
}
