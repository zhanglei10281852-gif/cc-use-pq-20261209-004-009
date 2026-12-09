import { demand, int, sha256 } from '../lib/contract.js';
import { MAX_FRAMES, RECORD_SIZE } from './record.js';
import { FORENSIC_VERSION } from '../ledger/forensic-envelope.js';

function recordsByPhysicalFrame(tape) {
  const records = new Map(tape.records.map((record) => [record.frame, record]));
  records.set(tape.end.frame, tape.end);
  for (const duplicate of tape.duplicates) {
    const first = records.get(duplicate.originalFrame);
    demand(first, 'WIRE', 'A redelivery has no original');
    records.set(duplicate.frame, { ...first, original: first.frame, frame: duplicate.frame });
  }
  return records;
}

function rangeFor(tape, first, last) {
  int(first, 1, MAX_FRAMES, 'first frame');
  int(last, first, MAX_FRAMES, 'last frame');
  demand(last <= tape.physicalFrames, 'INPUT', 'Tape does not contain all selected frames');
  const count = last - first + 1;
  return { first, last, count, offset: (first - 1) * RECORD_SIZE, length: count * RECORD_SIZE };
}

function inventory(entries, first, last) {
  const result = [];
  for (let frame = first; frame <= last; frame++) {
    const record = entries.get(frame);
    demand(record, 'WIRE', 'Selected frame is missing from verified evidence');
    result.push({ frame, actor: record.actor, sequence: record.sequence, visit: record.visit,
      kind: record.kind, original: record.original ?? frame });
  }
  return result;
}

function extractForensicFrames(body, { first, last = first }) {
  int(first, 1, 0xffffffff, 'first frame');
  int(last, first, 0xffffffff, 'last frame');
  const receivedFrames = body.received.frames;
  demand(last <= receivedFrames, 'INPUT', 'Tape does not contain all selected frames');
  const raw = Buffer.from(body.tapeBase64, 'base64');
  const slotByPhysical = new Map();
  body.frames.forEach((event, slot) => slotByPhysical.set(event.frame, slot));
  slotByPhysical.set(body.end.frame, body.frames.length);

  const parts = [];
  const inventory = [];
  const missing = [];
  for (let physical = first; physical <= last; physical += 1) {
    const slot = slotByPhysical.get(physical);
    if (slot === undefined) {
      const dropped = body.coverage.dropped.find((entry) => entry.physical === physical);
      missing.push({ frame: physical, retained: false,
        ...(dropped ? { kind: dropped.kind, actor: dropped.actor, sequence: dropped.sequence,
          visit: dropped.visit, reason: dropped.reason } : {}) });
      continue;
    }
    const bytes = raw.subarray(slot * RECORD_SIZE, slot * RECORD_SIZE + RECORD_SIZE);
    parts.push(bytes);
    const record = physical === body.end.frame ? body.end : body.frames[slot];
    inventory.push({ frame: physical, actor: record.actor, sequence: record.sequence, visit: record.visit,
      kind: record.kind, original: physical, slot });
  }
  const bytes = Buffer.concat(parts);
  return {
    id: body.id,
    format: 'visit-witness/physical-frames-1',
    forensic: true,
    policy: body.policy,
    source: { buildId: body.origin.buildId, tapeSha256: body.tapeSha256,
      receivedFrameCount: receivedFrames, retainedFrameCount: body.frames.length + 1 },
    extent: { first, last, count: last - first + 1, retainedCount: inventory.length, missingCount: missing.length },
    view: missing.length === 0 && first === 1 && last === receivedFrames ? 'entire-received-range' : 'fragment',
    sha256: sha256(bytes),
    base64: bytes.toString('base64'),
    records: inventory,
    missing,
  };
}

export function extractFrames(body, tape, { first, last = first }) {
  if (body.format === FORENSIC_VERSION) return extractForensicFrames(body, { first, last });
  const extent = rangeFor(tape, first, last);
  const raw = Buffer.from(body.tapeBase64, 'base64');
  const bytes = raw.subarray(extent.offset, extent.offset + extent.length);
  const records = recordsByPhysicalFrame(tape);
  return {
    id: body.id,
    format: 'visit-witness/physical-frames-1',
    source: { buildId: body.origin.buildId, tapeSha256: body.tapeSha256, frameCount: tape.physicalFrames },
    extent,
    view: extent.count === tape.physicalFrames ? 'entire-tape' : 'fragment',
    sha256: sha256(bytes),
    base64: bytes.toString('base64'),
    records: inventory(records, first, last),
  };
}
