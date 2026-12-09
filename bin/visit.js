import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { qualify } from '../ledger/qualification.js';
import { Cabinet } from '../ledger/cabinet.js';
import { contrastEvidence } from '../ledger/contrast.js';
import { prepareEvidence } from '../ledger/envelope.js';
import { collectForensicCase, isForensicSituation, runForensicContrast } from '../ledger/forensics.js';
import { FORENSIC_VERSION, prepareForensicEvidence } from '../ledger/forensic-envelope.js';
import { canonical, demand, key } from '../lib/contract.js';
import { confirmArtifact, withTerminal } from '../native/artifact.js';
import { runBoundedTerminal, runTerminal, validateSituation } from '../native/collection.js';
import { deliveryBreakdown, explainFrame } from '../review/proofs.js';
import { compareDelivery } from '../review/lineage.js';
import { forensicCoverageView, projectForensicReport } from '../review/forensic.js';
import { profileDelivery } from '../wire/delivery.js';
import { extractFrames } from '../wire/extract.js';
import { inspectTape } from '../review/inspect.js';

const commands = {
  collect: { required: ['cabinet', 'id', 'situation'], optional: [] },
  review: { required: ['cabinet', 'id'], optional: ['visit', 'limit'] },
  tape: { required: ['cabinet', 'id'], optional: ['visit', 'limit'] },
  list: { required: ['cabinet'], optional: ['after', 'limit'] },
  compare: { required: ['cabinet', 'a', 'b'], optional: [] },
  reproduce: { required: ['cabinet', 'id'], optional: [] },
  artifact: { required: [], optional: [] },
  frame: { required: ['cabinet', 'id', 'number'], optional: [] },
  sources: { required: ['cabinet', 'id'], optional: ['visit'] },
  qualify: { required: ['cabinet', 'anchor'], optional: ['cap'] },
  extract: { required: ['cabinet', 'id', 'first'], optional: ['last'] },
  timing: { required: ['cabinet', 'id'], optional: ['visit', 'examples'] },
  forensics: { required: ['cabinet', 'id', 'situation'], optional: ['policy'] },
  bench: { required: [], optional: ['cabinet', 'prefix', 'policy'] },
  coverage: { required: ['cabinet', 'id'], optional: ['visit', 'limit'] },
};

/* Vocabulary aliases for the resource-bounded forensics workflow. */
const commandAliases = {
  forensic: 'forensics',
  forensics: 'forensics',
  bounded: 'forensics',
  budget: 'forensics',
  capped: 'forensics',
  capture: 'collect',
  loadbench: 'bench',
  'load-bench': 'bench',
  contrastload: 'bench',
  'contrast-load': 'bench',
  drill: 'bench',
  load: 'bench',
  stress: 'bench',
  capreport: 'coverage',
};

function option(value, label) {
  if (value === undefined) return;
  demand(/^\d{1,10}$/.test(value), 'INPUT', 'Invalid --' + label);
  return Number(value);
}

function argumentsFor(args) {
  const [rawName, ...rest] = args;
  const name = commandAliases[rawName] ?? rawName;
  demand(Object.hasOwn(commands, name), 'INPUT', 'Unknown or missing command');
  const { required, optional } = commands[name];
  const options = Object.fromEntries([...required, ...optional].map((param) => [param, { type: 'string' }]));
  const { values, tokens } = parseArgs({ args: rest, options, strict: true, tokens: true });
  demand(new Set(tokens.map(({ name }) => name)).size === tokens.length, 'INPUT', 'Duplicate option');
  for (const field of required) demand(values[field]?.trim(), 'INPUT', 'Required option --' + field);
  if (values.policy !== undefined) demand(['authority-first', 'tail'].includes(values.policy), 'INPUT', 'Invalid --policy');
  return { name, values };
}

async function collect(cabinet, { id, situation }) {
  key(id);
  validateSituation(situation);
  if (isForensicSituation(situation)) {
    return collectForensicCase(cabinet, { id, situation, policy: 'authority-first' });
  }
  try {
    await cabinet.get(id);
    demand(false, 'CONFLICT', 'Evidence ID is already occupied: ' + id);
  } catch (error) {
    if (error.code !== 'NOT_FOUND') throw error;
  }
  return withTerminal(async (workspace) => {
    const run = await runTerminal(workspace, situation);
    const body = prepareEvidence({ id, situation, artifact: workspace.artifact, run });
    await cabinet.put(body);
    return { id, origin: body.origin, capture: body.capture, review: body.review };
  });
}

async function reproduceForensic(body, tape) {
  return withTerminal(async (workspace) => {
    const { artifact } = workspace;
    if (artifact.sha256 !== body.origin.elfSha256 || artifact.buildId !== body.origin.buildId) {
      return { id: body.id, result: 'different-executable',
        recordedBuild: body.origin.buildId, currentBuild: artifact.buildId };
    }
    const run = await runBoundedTerminal(workspace, body.situation);
    const current = prepareForensicEvidence({
      id: 'reproduction', situation: body.situation, artifact, run, policy: body.policy,
    });
    const groupResults = (candidate) => [41, 42].map((visit) =>
      candidate.review.visits.find((entry) => entry.visit === visit)?.result ?? 'not-observed');
    const originalGroups = groupResults(body);
    const replayGroups = groupResults(current);
    const same = canonical(originalGroups) === canonical(replayGroups) &&
      body.policy === current.policy;
    return {
      id: body.id, result: same ? 'same-findings' : 'different-findings', mode: 'bounded-forensic',
      policy: body.policy, groupResults: { original: originalGroups, replay: replayGroups },
      originalTapeSha256: body.tapeSha256, replayTapeSha256: current.tapeSha256,
      delivery: compareDelivery(tape, { records: current.frames, end: current.end, duplicates: [] }),
    };
  });
}

async function reproduce(body, tape) {
  if (body.format === FORENSIC_VERSION) return reproduceForensic(body, tape);
  return withTerminal(async (workspace) => {
    const { artifact } = workspace;
    if (artifact.sha256 !== body.origin.elfSha256 || artifact.buildId !== body.origin.buildId) {
      return { id: body.id, result: 'different-executable',
        recordedBuild: body.origin.buildId, currentBuild: artifact.buildId };
    }
    const run = await runTerminal(workspace, body.situation);
    const current = prepareEvidence({ id: 'reproduction', situation: body.situation, artifact, run });
    const comparison = contrastEvidence(body.id === current.id ? { ...body, id: 'original' } : body, current);
    return { id: body.id, result: comparison.comparison, rawMatch: comparison.rawMatch,
      reports: comparison.reports, delivery: compareDelivery(tape, run.tape), originalTapeSha256: body.tapeSha256, replayTapeSha256: current.tapeSha256 };
  });
}

export async function dispatch(args) {
  const { name, values } = argumentsFor(args);
  if (name === 'artifact') return withTerminal(({ artifact }) => confirmArtifact(artifact));
  if (name === 'bench') {
    return runForensicContrast({
      cabinet: values.cabinet ? new Cabinet(values.cabinet) : null,
      prefix: values.prefix ?? 'bench',
    });
  }
  const cabinet = new Cabinet(values.cabinet);
  if (name === 'collect') return collect(cabinet, values);
  if (name === 'forensics') {
    return collectForensicCase(cabinet, {
      id: values.id, situation: values.situation, policy: values.policy ?? 'authority-first',
    });
  }
  if (name === 'list') return cabinet.list({ after: values.after, limit: option(values.limit, 'limit') });
  if (name === 'compare') {
    const [a, b] = await Promise.all([cabinet.get(values.a), cabinet.get(values.b)]);
    const result = contrastEvidence(a.body, b.body);
    if (result.comparison === 'different-provenance') return result;
    return { ...result, delivery: compareDelivery(a.tape, b.tape) };
  }
  if (name === 'qualify') return qualify(cabinet, values.anchor, { maxRecords: option(values.cap, 'cap') });
  const { body, tape } = await cabinet.get(values.id);
  if (name === 'review') {
    if (body.format === FORENSIC_VERSION) {
      return projectForensicReport(body, {
        visit: option(values.visit, 'visit'), limit: option(values.limit, 'limit') ?? 40,
      });
    }
    return body;
  }
  if (name === 'coverage') {
    if (body.format === FORENSIC_VERSION) {
      return forensicCoverageView(body, {
        visit: option(values.visit, 'visit'), limit: option(values.limit, 'limit') ?? 100,
      });
    }
    const raw = Buffer.from(body.tapeBase64, 'base64');
    return {
      format: 'visit-witness/coverage-1', id: body.id, situation: body.situation,
      budget: null, policy: 'strict-complete',
      capacity: { complete: true, receivedBytes: raw.length, retainedBytes: raw.length,
        receivedFrames: tape.physicalFrames, retainedFrames: tape.physicalFrames },
      byActor: [], byKind: [], byVisit: [], criticalFacts: [], dropped: { count: 0, complete: true, items: [] },
    };
  }
  if (name === 'frame') return explainFrame(body, tape, option(values.number, 'number'));
  if (name === 'sources') return deliveryBreakdown(body, tape, { visit: option(values.visit, 'visit') });
  if (name === 'tape') return inspectTape(tape, body.review, {
    visit: option(values.visit, 'visit'), limit: option(values.limit, 'limit'),
  });
  if (name === 'timing') return profileDelivery(tape, {
    visit: option(values.visit, 'visit'), sampleLimit: option(values.examples, 'examples'),
  });
  if (name === 'extract') return extractFrames(body, tape, {
    first: option(values.first, 'first'), last: option(values.last, 'last'),
  });
  if (name === 'reproduce') return reproduce(body, tape);
  return body;
}

function exitCode(error) {
  if (error.code?.startsWith('ERR_PARSE_ARGS') || error.code === 'INPUT') return 64;
  if (error.code === 'NOT_FOUND') return 66;
  if (error.code === 'CONFLICT') return 73;
  return 1;
}

const help = [
  'visit-witness',
  'collect   --cabinet DIR --id ID --situation routine|revoked|unconfirmed|late|parallel|paired|congested',
  'review    --cabinet DIR --id ID [--visit N] [--limit N]',
  'tape      --cabinet DIR --id ID [--visit N] [--limit N]',
  'list      --cabinet DIR [--after ID] [--limit N]',
  'compare   --cabinet DIR --a ID --b ID',
  'reproduce --cabinet DIR --id ID',
  'frame     --cabinet DIR --id ID --number N',
  'sources   --cabinet DIR --id ID [--visit N]',
  'qualify   --cabinet DIR --anchor ID [--cap N]',
  'extract   --cabinet DIR --id ID --first N [--last N]',
  'timing    --cabinet DIR --id ID [--visit N] [--examples N]',
  'forensics --cabinet DIR --id ID --situation paired|congested [--policy authority-first|tail]',
  'bench     [--cabinet DIR] [--prefix ID]',
  'coverage  --cabinet DIR --id ID [--visit N] [--limit N]',
  'artifact',
  '',
  'Bounded forensics keeps a fixed 128 KiB (4096 frame) raw evidence budget.',
  'paired is the normal two-group drill; congested adds a self-built burst that',
  'exceeds the budget. The authority-first policy preserves dispatch/revocation/',
  'visit chains; tail is the naive last-segment baseline.',
].join('\n');

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const args = process.argv.slice(2);
  try {
    if (args.length === 1 && args[0] === '--help') {
      process.stdout.write(help + '\n');
    } else {
      const report = await dispatch(args);
      process.stdout.write(JSON.stringify(report) + '\n');
      if (report?.format === 'visit-witness/forensic-contrast-1' && report.ok === false) {
        process.exitCode = 1;
      }
    }
  } catch (error) {
    process.stderr.write(JSON.stringify({ code: error.code ?? 'ERROR', message: error.message }) + '\n');
    process.exitCode = exitCode(error);
  }
}
