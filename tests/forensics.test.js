import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readdir, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { after, before, test } from 'node:test';
import { dispatch } from '../bin/visit.js';
import { Cabinet } from '../ledger/cabinet.js';
import { qualify } from '../ledger/qualification.js';
import {
  encodeForensicEvidence, prepareForensicEvidence, verifyForensicEvidence,
} from '../ledger/forensic-envelope.js';
import { runForensicContrast } from '../ledger/forensics.js';
import { runBoundedTerminal } from '../native/collection.js';
import { withTerminal } from '../native/artifact.js';
import { crc32, RECORD_SIZE } from '../wire/record.js';
import {
  FrameLog, RAW_BUDGET_BYTES, RAW_BUDGET_FRAMES, selectRetention,
} from '../wire/budget.js';
import { projectForensicReport } from '../review/forensic.js';
import { auditTape } from '../review/findings.js';
import { explainFrame } from '../review/proofs.js';
import { extractFrames } from '../wire/extract.js';
import { sha256 } from '../lib/contract.js';

const command = promisify(execFile);
const stamp = '2026-12-09T00:00:00.000Z';
const artifactStub = { sha256: 'a'.repeat(64), buildId: 'b'.repeat(40) };

function packet(kind, actor, sequence, visit, ticket, tick, detail = 0) {
  const bytes = Buffer.alloc(RECORD_SIZE);
  Buffer.from('VLOG').copy(bytes);
  bytes.writeUInt8(1, 4);
  bytes.writeUInt8(kind, 5);
  bytes.writeUInt8(actor, 6);
  for (const [index, value] of [sequence, visit, ticket, tick, detail].entries()) {
    bytes.writeUInt32LE(value, 8 + index * 4);
  }
  bytes.writeUInt32LE(crc32(bytes.subarray(0, 28)), 28);
  return bytes;
}

/* The 13 non-end focus frames of the two-group bench (41 revoked/ticket 91,
 * 42 complete/ticket 92), in reception order used by the native fixture. */
function focusFrames({ withoutVerify41 = false } = {}) {
  return [
    packet(1, 1, 1, 41, 0, 100, 2000),
    packet(2, 1, 2, 41, 91, 200, 1100),
    packet(1, 1, 3, 42, 0, 210, 2200),
    packet(2, 1, 4, 42, 92, 260, 1800),
    packet(3, 1, 5, 41, 91, 300, 0),
    packet(4, 2, 1, 41, 91, 400, 0),
    ...(withoutVerify41 ? [] : [packet(5, 3, 1, 41, 91, 440, 0)]),
    packet(4, 2, 2, 42, 92, 520, 0),
    packet(5, 3, 2, 42, 92, 560, 0),
    packet(6, 2, 3, 41, 91, 600, 0),
    packet(6, 2, 4, 42, 92, 825, 0),
    packet(7, 1, 6, 41, 0, 2000, 0),
    packet(7, 1, 7, 42, 0, 2200, 0),
  ];
}

function endFrame(sequence = 8, detail = 2, tick = 2300) {
  return packet(8, 1, sequence, 0, 0, tick, detail);
}

/* Focus pairs plus B background visits (6 frames each), exceeding the 4096
 * frame retention cap while keeping every per-source sequence within protocol. */
function floodedRaw({ background = 1300 } = {}) {
  const frames = focusFrames();
  let officeSeq = 7;
  let terminalSeq = 4;
  let witnessSeq = 2;
  for (let i = 0; i < background; i += 1) {
    const visit = 1000 + i;
    const ticket = 5000 + i;
    const t = 1000 + i * 12;
    frames.push(packet(1, 1, ++officeSeq, visit, 0, t, t + 2000));
    frames.push(packet(2, 1, ++officeSeq, visit, ticket, t + 60, t + 1600));
    frames.push(packet(4, 2, ++terminalSeq, visit, ticket, t + 120, 0));
    frames.push(packet(5, 3, ++witnessSeq, visit, ticket, t + 160, 0));
    frames.push(packet(6, 2, ++terminalSeq, visit, ticket, t + 280, 0));
    frames.push(packet(7, 1, ++officeSeq, visit, 0, t + 320, 0));
  }
  frames.push(endFrame(++officeSeq, background + 2, 13000));
  return Buffer.concat(frames);
}

function logOf(raw, chunkWidth) {
  const log = new FrameLog();
  if (chunkWidth === undefined) log.push(raw);
  else for (let start = 0; start < raw.length; start += chunkWidth) {
    log.push(raw.subarray(start, start + chunkWidth));
  }
  return log.finish();
}

let term;
let releaseLifetime;
let lifetime;
let root;
let cabinet;
let cabPath;
let pairedRun;
let busyRun;
let busyBody;
let tailBody;
let pairBody;

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'visit-witness-forensic-test-'));
  cabPath = join(root, 'cabinet');
  cabinet = new Cabinet(cabPath);
  const ready = Promise.withResolvers();
  const closed = Promise.withResolvers();
  releaseLifetime = closed.resolve;
  lifetime = withTerminal(async (workspace) => {
    term = workspace;
    pairedRun = await runBoundedTerminal(term, 'paired');
    busyRun = await runBoundedTerminal(term, 'congested');
    pairBody = prepareForensicEvidence({
      id: 'pair', situation: 'paired', artifact: term.artifact, run: pairedRun, recordedAt: stamp,
    });
    busyBody = prepareForensicEvidence({
      id: 'busy', situation: 'congested', artifact: term.artifact, run: busyRun, recordedAt: stamp,
    });
    tailBody = prepareForensicEvidence({
      id: 'tail', situation: 'congested', artifact: term.artifact, run: busyRun,
      recordedAt: stamp, policy: 'tail',
    });
    await cabinet.put(pairBody);
    await cabinet.put(busyBody);
    await cabinet.put(tailBody);
    ready.resolve();
    await closed.promise;
  });
  lifetime.catch(ready.reject);
  await ready.promise;
});

after(async () => {
  releaseLifetime?.();
  await lifetime;
  await rm(root, { recursive: true, force: true });
});

test('the forensic raw budget is a fixed 128 KiB = 4096 frames', () => {
  assert.equal(RAW_BUDGET_BYTES, 128 * 1024);
  assert.equal(RAW_BUDGET_FRAMES, 4096);
  assert.equal(RECORD_SIZE * RAW_BUDGET_FRAMES, RAW_BUDGET_BYTES);
});

test('FrameLog frames across byte boundaries and accepts a stream above the strict frame cap', () => {
  const raw = floodedRaw();
  const snapshot = logOf(raw, 1);
  assert.equal(snapshot.physicalFrames, raw.length / RECORD_SIZE);
  assert.equal(snapshot.frames.length, raw.length / RECORD_SIZE);
  assert.equal(snapshot.invalid.length, 0);
  assert.equal(snapshot.partialBytes, 0);
  const wide = logOf(raw, 4096);
  assert.equal(wide.frames.length, snapshot.frames.length);
  assert.deepEqual(wide.frames.map(({ physical, event }) => [physical, event.kind, event.sequence]),
    snapshot.frames.map(({ physical, event }) => [physical, event.kind, event.sequence]));
});

test('authority-first retention protects the revocation and both group chains inside the budget', () => {
  const raw = floodedRaw();
  const snapshot = logOf(raw);
  const selection = selectRetention(snapshot, raw, { policy: 'authority-first' });
  assert.equal(selection.retainedRaw.length, RAW_BUDGET_BYTES);
  assert.equal(selection.coverage.capacity.retainedFrames, RAW_BUDGET_FRAMES);
  assert.ok(selection.coverage.capacity.receivedBytes > RAW_BUDGET_BYTES);
  assert.ok(selection.coverage.capacity.droppedFrames > 0);
  assert.equal(selection.coverage.capacity.status, 'budget-trimmed');

  const retainedPhysical = new Set(selection.ordered.map((entry) => entry.physical));
  /* The focus frames are the first 13 physical frames; chain-aware allocation
   * must keep every one of them even though thousands of background frames
   * compete for the same 4096 slots. */
  for (let physical = 1; physical <= 13; physical += 1) {
    assert.ok(retainedPhysical.has(physical), 'focus frame ' + physical + ' retained');
  }
  const revokeBytes = raw.subarray(4 * RECORD_SIZE, 5 * RECORD_SIZE);
  assert.notEqual(selection.retainedRaw.indexOf(revokeBytes), -1);
  assert.equal(selection.coverage.criticalFacts[0].retained, true);
  assert.equal(selection.coverage.criticalFacts[0].physical, 5);

  const report = projectForensicReport({
    id: 'synthetic', situation: 'congested', recordedAt: stamp, origin: artifactStub,
    budget: { bytes: RAW_BUDGET_BYTES, frames: RAW_BUDGET_FRAMES }, policy: 'authority-first',
    coverage: selection.coverage, review: auditTape({
      records: selection.events.filter((event) => event.kind !== 'end'),
      duplicates: [], physicalFrames: snapshot.physicalFrames, end: selection.endEvent,
    }),
  });
  const group41 = report.groups.find((group) => group.visit === 41);
  const group42 = report.groups.find((group) => group.visit === 42);
  assert.equal(group41.result, 'outside-authority');
  assert.ok(group41.issueCodes.some((code) => code.startsWith('after-revocation-')));
  assert.equal(group42.result, 'confirmed');
  assert.equal(group42.window.ticket, 92);
});

test('tail retention is exactly the last segment and makes the early revocation absent', () => {
  const raw = floodedRaw();
  const snapshot = logOf(raw);
  const tail = selectRetention(snapshot, raw, { policy: 'tail' });
  assert.equal(tail.retainedRaw.length, RAW_BUDGET_BYTES);
  assert.deepEqual(tail.retainedRaw, raw.subarray(raw.length - RAW_BUDGET_BYTES));
  const retainedPhysical = new Set(tail.ordered.map((entry) => entry.physical));
  assert.equal(retainedPhysical.has(5), false);
  const droppedRevoke = tail.coverage.dropped.find((entry) => entry.physical === 5);
  assert.ok(droppedRevoke && droppedRevoke.kind === 'revoke' && droppedRevoke.reason === 'outside-tail-window');
  assert.equal(tail.coverage.criticalFacts[0].retained, false);
  assert.equal(tail.coverage.capacity.disposition, 'keep-last-segment');
});

test('a lost corroborating frame for one session cannot alter the other session scope', () => {
  const raw = Buffer.concat([...focusFrames({ withoutVerify41: true }), endFrame(8, 2)]);
  const snapshot = logOf(raw);
  const run = { raw, log: snapshot, capture: { exitCode: 0, wallMs: 1, size: raw.length } };
  const body = prepareForensicEvidence({
    id: 'gap', situation: 'paired', artifact: artifactStub, run, recordedAt: stamp,
  });
  verifyForensicEvidence(body, 'gap');
  const encoded = encodeForensicEvidence(body);
  const restored = verifyForensicEvidence(JSON.parse(encoded).body, 'gap');
  assert.equal(restored.body.id, 'gap');

  const report = projectForensicReport(body);
  const group41 = report.groups.find((group) => group.visit === 41);
  const group42 = report.groups.find((group) => group.visit === 42);
  /* The missing witness for the revoked session is a pending reason, but the
   * preserved revocation still decides group 41; group 42's own ticket chain
   * is complete and its valid scope is reported independently. */
  assert.equal(group41.result, 'outside-authority');
  assert.ok(group41.pendingReasons.some((reason) => reason.code === 'no-verify'));
  assert.ok(group41.issueCodes.includes('no-verify'));
  assert.equal(group42.result, 'confirmed');
  assert.equal(group42.window.ticket, 92);
  assert.equal(group42.window.effectiveUntil, 1800);
  assert.ok(group42.knownFacts.some((fact) => fact.fact === 'confirmation' && fact.tick === 560));
  assert.deepEqual(report.questions.confirmableGroups.map((group) => group.visit), [42]);
});

test('the real paired and congested loads finish and lodge verifiable bounded archives', async () => {
  assert.equal(pairedRun.capture.exitCode, 0);
  assert.equal(pairedRun.raw.length, 448);
  assert.equal(pairedRun.log.physicalFrames, 14);
  assert.equal(busyRun.capture.exitCode, 0);
  assert.equal(busyRun.raw.length, 173_248);
  assert.equal(busyRun.log.physicalFrames, 5414);
  assert.ok(busyRun.raw.length > RAW_BUDGET_BYTES);
  assert.equal(busyBody.budget.bytes, RAW_BUDGET_BYTES);
  assert.equal(busyBody.tapeBase64 ? Buffer.from(busyBody.tapeBase64, 'base64').length : 0, RAW_BUDGET_BYTES);
  assert.equal(busyBody.coverage.capacity.droppedFrames, 1318);

  const got = await cabinet.get('busy');
  assert.equal(got.body.format, 'visit-witness/forensic-evidence-1');
  assert.deepEqual(got.tape.records.map((event) => event.frame),
    busyBody.frames.map((event) => event.frame));
  const files = await readdir(cabPath);
  for (const file of files) {
    const fileStat = await stat(join(cabPath, file));
    assert.ok(fileStat.size <= 3_145_728, file + ' exceeds archive envelope');
  }

  const report = projectForensicReport(busyBody);
  assert.equal(report.status, 'outside-authority');
  assert.equal(report.questions.revocation.status, 'issued-and-preserved');
  assert.equal(report.questions.revocation.evidence.frame, 5);
  assert.deepEqual(report.questions.benchGroups, [
    { visit: 41, result: 'outside-authority', ticket: 91, effectiveUntil: 300, revokedAt: 300 },
    { visit: 42, result: 'confirmed', ticket: 92, effectiveUntil: 1800, revokedAt: null },
  ]);
  const tailReport = projectForensicReport(tailBody);
  assert.equal(tailReport.questions.revocation.status, 'received-but-not-preserved');
  assert.equal(tailReport.groups.find((group) => group.visit === 41).result, 'needs-evidence');
});

test('frame citations and byte extraction are exact against the forensic index', async () => {
  const { body, tape } = await cabinet.get('busy');
  const revoke = explainFrame(body, tape, 5);
  assert.equal(revoke.found, true);
  assert.equal(revoke.executed.kind, 'revoke');
  assert.equal(revoke.executed.bytes, busyRun.raw.subarray(4 * 32, 5 * 32).toString('hex'));
  assert.equal(revoke.scopeAtEvent.authority, 'expired');

  const droppedPhysical = body.coverage.dropped[0].physical;
  const droppedView = explainFrame(body, tape, droppedPhysical);
  assert.equal(droppedView.found, false);
  assert.equal(droppedView.retained, false);
  assert.equal(droppedView.capacity.kind, body.coverage.dropped[0].kind);

  const extracted = extractFrames(body, tape, { first: 5, last: 5 });
  assert.equal(extracted.sha256, sha256(busyRun.raw.subarray(128, 160)));
  assert.deepEqual(Buffer.from(extracted.base64, 'base64'), busyRun.raw.subarray(128, 160));
  assert.equal(extracted.records[0].kind, 'revoke');
  const fullRange = extractFrames(body, tape, { first: 1, last: body.received.frames });
  assert.equal(fullRange.extent.retainedCount, body.frames.length + 1);
  assert.equal(fullRange.extent.missingCount, body.coverage.dropped.length);
  assert.equal(Buffer.from(fullRange.base64, 'base64').length, RAW_BUDGET_BYTES);
});

test('CLI dispatch serves review, coverage, frame, extract and aliases for forensic cases', async () => {
  const review = await dispatch(['review', '--cabinet', cabPath, '--id', 'busy', '--limit', '3']);
  assert.equal(review.format, 'visit-witness/forensic-report-1');
  assert.equal(review.visitsReturned, 3);
  assert.equal(review.visitsMatched, 902);
  assert.equal(review.questions.revocation.evidence.kind, 'revoke');

  const visit41 = await dispatch(['review', '--cabinet', cabPath, '--id', 'busy', '--visit', '41']);
  assert.equal(visit41.selectedVisitFound, true);
  assert.equal(visit41.groups[0].visit, 41);

  const coverage = await dispatch(['coverage', '--cabinet', cabPath, '--id', 'busy', '--visit', '41']);
  assert.equal(coverage.format, 'visit-witness/forensic-coverage-1');
  assert.equal(coverage.byVisit[0].authority.revoke.retained, 1);

  const alias = await dispatch(['capreport', '--cabinet', cabPath, '--id', 'tail']);
  assert.equal(alias.format, 'visit-witness/forensic-coverage-1');
  assert.equal(alias.policy, 'tail');

  const frame = await dispatch(['frame', '--cabinet', cabPath, '--id', 'busy', '--number', '5']);
  const extracted = await dispatch(['extract', '--cabinet', cabPath, '--id', 'busy', '--first', '5', '--last', '5']);
  assert.equal(Buffer.from(extracted.base64, 'base64').toString('hex'), frame.executed.bytes);
});

test('qualify keeps forensic cases in a separate bounded ledger without breaking fixture slots', async () => {
  const ledger = await qualify(cabinet, 'busy');
  assert.equal(ledger.result, 'incomplete');
  assert.equal(ledger.bounded.length, 3);
  assert.deepEqual(ledger.bounded.map((entry) => entry.id).sort(), ['busy', 'pair', 'tail']);
  assert.ok(ledger.bounded.every((entry) => entry.budgetBytes === RAW_BUDGET_BYTES));
});

test('runForensicContrast runs the real normal/congested load and every drill check', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'visit-witness-contrast-test-'));
  try {
    const contrastCabinet = new Cabinet(join(dir, 'cabinet'));
    const report = await runForensicContrast({ cabinet: contrastCabinet, prefix: 't' });
    assert.equal(report.ok, true);
    assert.equal(report.checks.length, 10);
    for (const check of report.checks) {
      assert.ok(check.ok, check.name + ' failed: ' + JSON.stringify(check.detail));
    }
    assert.deepEqual(await readdir(contrastCabinet.path), [
      't-congested-tail.json', 't-congested.json', 't-paired.json',
    ]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('the CLI entry runs the contrast and collects a congested case through the bounded path', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'visit-witness-cli-forensic-'));
  try {
    const bench = await command(process.execPath, ['bin/visit.js', 'bench', '--cabinet', join(dir, 'bench'), '--prefix', 'cli'], {
      cwd: '/workspace', encoding: 'utf8', timeout: 60_000, maxBuffer: 8_000_000,
    });
    assert.equal(bench.stderr, '');
    const report = JSON.parse(bench.stdout);
    assert.equal(report.ok, true);
    assert.ok(report.checks.every((check) => check.ok));

    const collected = await command(process.execPath, [
      'bin/visit.js', 'collect', '--cabinet', join(dir, 'cases'), '--id', 'z', '--situation', 'congested',
    ], { cwd: '/workspace', encoding: 'utf8', timeout: 60_000, maxBuffer: 8_000_000 });
    assert.equal(collected.stderr, '');
    const summary = JSON.parse(collected.stdout);
    assert.equal(summary.status, 'outside-authority');
    assert.equal(summary.capacity.receivedBytes, 173_248);
    assert.equal(summary.capacity.retainedBytes, RAW_BUDGET_BYTES);

    const reviewed = await command(process.execPath, [
      'bin/visit.js', 'review', '--cabinet', join(dir, 'cases'), '--id', 'z', '--limit', '2',
    ], { cwd: '/workspace', encoding: 'utf8', timeout: 30_000, maxBuffer: 8_000_000 });
    assert.equal(reviewed.stderr, '');
    const review = JSON.parse(reviewed.stdout);
    assert.equal(review.format, 'visit-witness/forensic-report-1');
    assert.equal(review.questions.revocation.status, 'issued-and-preserved');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
