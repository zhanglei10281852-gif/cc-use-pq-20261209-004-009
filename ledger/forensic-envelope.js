import { canonical, demand, key, sha256, shape, validHex } from '../lib/contract.js';
import { validateSituation } from '../native/collection.js';
import { auditTape } from '../review/findings.js';
import { forensicQuestions, projectVisitForensic } from '../review/forensic.js';
import {
  RAW_BUDGET_BYTES, RAW_BUDGET_FRAMES, RETENTION_POLICIES, selectRetention,
} from '../wire/budget.js';
import { decodeRecord } from '../wire/record.js';

export const FORENSIC_VERSION = 'visit-witness/forensic-evidence-1';
export const FORENSIC_ARCHIVE_LIMIT = 3_145_728;
const DateSpec = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function settledTime(value) {
  demand(typeof value === 'string' && DateSpec.test(value), 'ARCHIVE', 'Invalid evidence clock');
  const parsed = new Date(value);
  demand(Number.isFinite(parsed.getTime()) && parsed.toISOString() === value, 'ARCHIVE', 'Invalid evidence clock');
  return value;
}

function originOf(artifact) {
  return { kind: 'commissioned-elf', elfSha256: artifact.sha256, buildId: artifact.buildId };
}

function validateOrigin(origin) {
  shape(origin, ['kind', 'elfSha256', 'buildId'], 'executable origin');
  demand(origin.kind === 'commissioned-elf', 'ARCHIVE', 'Unknown tape origin');
  validHex(origin.elfSha256, 64, 'executable digest');
  validHex(origin.buildId, 40, 'executable build ID');
}

function canonicalFindings(review, coverage) {
  const questions = forensicQuestions(review, coverage);
  const groups = [41, 42]
    .map((id) => review.visits.find((visit) => visit.visit === id))
    .filter(Boolean)
    .map((visit) => projectVisitForensic(visit, coverage));
  const knownFacts = [];
  const pendingReasons = [];
  for (const group of groups) {
    knownFacts.push(...group.knownFacts.map((fact) => ({ scope: 'bench-group', ...fact })));
    pendingReasons.push(...group.pendingReasons.map((reason) => ({ scope: 'bench-group', ...reason })));
  }
  return { questions, groups, knownFacts, pendingReasons };
}

/* Build a bounded forensic case from one fully drained native run. The raw
 * stream may be far larger than 128 KiB; only the selected frames are archived
 * as raw evidence, while the complete reception/coverage accounting is kept. */
export function prepareForensicEvidence(options) {
  const {
    id, situation, artifact, run, recordedAt = new Date().toISOString(),
    budgetBytes = RAW_BUDGET_BYTES, policy = 'authority-first',
  } = options;
  key(id);
  validateSituation(situation);
  settledTime(recordedAt);
  demand(budgetBytes === RAW_BUDGET_BYTES, 'INPUT', 'The raw evidence budget is fixed at 128 KiB');
  demand(RETENTION_POLICIES.includes(policy), 'INPUT', 'Unknown retention policy');
  const origin = originOf(artifact);
  validateOrigin(origin);
  demand(run && Buffer.isBuffer(run.raw) && run.log, 'ARCHIVE', 'Forensic run requires a raw stream and frame log');
  demand(run.capture && run.capture.exitCode === 0, 'CAPTURE', 'Forensic device did not finish normally');

  const selection = selectRetention(run.log, run.raw, { budgetBytes, policy });
  demand(selection.endEvent && selection.endEvent.kind === 'end', 'WIRE',
    'Terminal end marker is missing from the received stream');
  const records = selection.events.filter((event) => event.kind !== 'end');
  const tapeView = {
    records,
    duplicates: [],
    physicalFrames: run.log.physicalFrames,
    end: selection.endEvent,
  };
  const review = auditTape(tapeView);
  const forensic = canonicalFindings(review, selection.coverage);

  return {
    format: FORENSIC_VERSION,
    id,
    situation,
    recordedAt,
    origin,
    budget: { bytes: RAW_BUDGET_BYTES, frames: RAW_BUDGET_FRAMES },
    policy: selection.policy,
    capture: {
      exitCode: run.capture.exitCode,
      wallMs: run.capture.wallMs,
      size: run.capture.size,
    },
    received: {
      bytes: run.raw.length,
      frames: run.log.physicalFrames,
      validFrames: run.log.frames.length,
      invalidFrames: run.log.invalid.length,
      duplicates: run.log.duplicates.length,
      conflicts: run.log.conflicts.length,
      partialBytes: run.log.partialBytes,
    },
    tapeBase64: selection.retainedRaw.toString('base64'),
    tapeSha256: sha256(selection.retainedRaw),
    frames: records,
    end: selection.endEvent,
    coverage: selection.coverage,
    review,
    forensic,
  };
}

const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

export function verifyForensicEvidence(body, expectedId) {
  shape(body, [
    'format', 'id', 'situation', 'recordedAt', 'origin', 'budget', 'policy', 'capture',
    'received', 'tapeBase64', 'tapeSha256', 'frames', 'end', 'coverage', 'review', 'forensic',
  ], 'forensic evidence body');
  demand(body.format === FORENSIC_VERSION && body.id === key(expectedId),
    'ARCHIVE', 'Forensic evidence identity mismatch');
  validateSituation(body.situation);
  settledTime(body.recordedAt);
  validateOrigin(body.origin);
  shape(body.budget, ['bytes', 'frames'], 'forensic budget');
  demand(body.budget.bytes === RAW_BUDGET_BYTES && body.budget.frames === RAW_BUDGET_FRAMES,
    'ARCHIVE', 'Forensic budget must be the fixed 128 KiB');
  demand(RETENTION_POLICIES.includes(body.policy), 'ARCHIVE', 'Unknown forensic retention policy');

  shape(body.capture, ['exitCode', 'wallMs', 'size'], 'collection receipt');
  demand(body.capture.exitCode === 0 && Number.isFinite(body.capture.wallMs) && body.capture.wallMs >= 0 &&
    body.capture.size > 0, 'ARCHIVE', 'Invalid forensic collection receipt');
  shape(body.received, [
    'bytes', 'frames', 'validFrames', 'invalidFrames', 'duplicates', 'conflicts', 'partialBytes',
  ], 'reception accounting');
  demand(body.received.bytes === body.received.frames * 32 + body.received.partialBytes,
    'ARCHIVE', 'Reception byte/frame accounting disagrees');
  demand(body.capture.size === body.received.bytes, 'ARCHIVE', 'Collection receipt size disagrees with reception');

  demand(typeof body.tapeBase64 === 'string' && body.tapeBase64.length > 0 && body.tapeBase64.length % 4 === 0 &&
    BASE64_RE.test(body.tapeBase64), 'ARCHIVE', 'Invalid forensic tape encoding');
  const raw = Buffer.from(body.tapeBase64, 'base64');
  demand(raw.length <= RAW_BUDGET_BYTES && raw.length % 32 === 0 &&
    raw.toString('base64') === body.tapeBase64, 'ARCHIVE', 'Non-canonical or over-budget forensic tape');
  validHex(body.tapeSha256, 64, 'forensic tape digest');
  demand(body.tapeSha256 === sha256(raw), 'ARCHIVE', 'Forensic tape digest mismatch');

  demand(Array.isArray(body.frames), 'ARCHIVE', 'Forensic frame index missing');
  demand(body.frames.length + 1 === raw.length / 32, 'ARCHIVE',
    'Forensic frame index disagrees with retained byte count');
  for (let index = 0; index < body.frames.length; index += 1) {
    const slot = raw.subarray(index * 32, (index + 1) * 32);
    const decoded = decodeRecord(slot, body.frames[index].frame);
    demand(canonical(decoded) === canonical(body.frames[index]),
      'ARCHIVE', 'Retained frame index mismatch at slot ' + index);
  }
  const endSlot = raw.subarray(body.frames.length * 32, raw.length);
  const decodedEnd = decodeRecord(endSlot, body.end?.frame ?? body.frames.length + 1);
  demand(canonical(decodedEnd) === canonical(body.end), 'ARCHIVE', 'Retained end marker mismatch');
  demand(body.end?.kind === 'end', 'ARCHIVE', 'Forensic end marker is not an end frame');

  const tape = { records: body.frames, duplicates: [], physicalFrames: body.received.frames, end: body.end };
  const review = auditTape(tape);
  demand(canonical(body.review) === canonical(review),
    'ARCHIVE', 'Recorded forensic findings disagree with retained frames');

  const capacity = body.coverage?.capacity;
  demand(capacity && capacity.retainedFrames === body.frames.length + 1 &&
    capacity.retainedBytes === raw.length && capacity.receivedFrames === body.received.frames &&
    capacity.budgetBytes === RAW_BUDGET_BYTES, 'ARCHIVE', 'Coverage capacity accounting disagreement');
  demand(Array.isArray(body.coverage.dropped) && Array.isArray(body.coverage.byVisit),
    'ARCHIVE', 'Forensic coverage manifest incomplete');

  return { body, tape };
}

export function encodeForensicEvidence(body) {
  verifyForensicEvidence(body, body.id);
  const text = canonical({ digest: sha256(canonical(body)), body }) + '\n';
  demand(Buffer.byteLength(text) <= FORENSIC_ARCHIVE_LIMIT, 'ARCHIVE',
    'Forensic evidence exceeds storage budget');
  return text;
}
