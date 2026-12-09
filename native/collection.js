import { spawn } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { demand, int, VisitFault, wrap } from '../lib/contract.js';
import { BYTE_LIMIT, TapeReader } from '../wire/reader.js';
import { FrameLog } from '../wire/budget.js';
import { sameArtifact } from './artifact.js';

const situations = new Set(['routine', 'revoked', 'unconfirmed', 'late', 'parallel', 'paired', 'congested']);

export function validateSituation(situation) {
  demand(situations.has(situation), 'INPUT', 'Unknown synthetic situation');
  return situation;
}

function processGroup(child) {
  if (!child.pid) return;
  try {
    process.kill(-child.pid, 'SIGKILL');
  } catch (error) {
    if (error.code !== 'ESRCH') throw error;
  }
}

function collectChild(child, timeoutMs) {
  return new Promise((resolve, reject) => {
    const reader = new TapeReader();
    const bytes = [];
    let count = 0;
    let diagnostics = Buffer.alloc(0);
    let failure;
    function fail(error) {
      if (failure) return;
      failure = error;
      try {
        processGroup(child);
      } catch (cleanup) {
        child.kill('SIGKILL');
        failure = new VisitFault('CAPTURE', 'Terminal process group could not be closed',
          { cause: new AggregateError([error, cleanup]) });
      }
    }
    const timer = setTimeout(() => fail(new VisitFault('TIMEOUT', 'Terminal exceeded its capture deadline')), timeoutMs);

    child.stdio[3].on('data', (chunk) => {
      if (failure) return;
      try {
        count += chunk.length;
        demand(count <= BYTE_LIMIT, 'BUDGET', 'Terminal byte budget exhausted');
        reader.push(chunk);
        bytes.push(chunk);
      } catch (error) {
        fail(error);
      }
    });
    child.stdio[3].on('error', (error) => fail(wrap('CAPTURE', 'Binary stream failed', error)));
    child.stderr.on('data', (chunk) => {
      const remaining = 4096 - diagnostics.length;
      if (remaining > 0) diagnostics = Buffer.concat([diagnostics, chunk.subarray(0, remaining)]);
    });
    child.stderr.on('error', (error) => fail(wrap('CAPTURE', 'Diagnostics stream failed', error)));
    child.once('error', (error) => fail(wrap('CAPTURE', 'Could not launch synthetic terminal', error)));
    child.once('close', (code, signal) => {
      clearTimeout(timer);
      try {
        if (failure) throw failure;
        demand(code === 0 && signal === null, 'CAPTURE', 'Synthetic terminal did not finish' +
          (diagnostics.length ? ': ' + diagnostics.toString('utf8').trim() : ''));
        resolve({ tape: reader.finish(), raw: Buffer.concat(bytes, count) });
      } catch (error) {
        reject(error);
      }
    });
  });
}

export async function runTerminal(workspace, situation, { timeoutMs = 2500 } = {}) {
  validateSituation(situation);
  int(timeoutMs, 100, 10_000, 'capture deadline');
  const { artifact, directory } = workspace;
  await sameArtifact(artifact);
  const started = performance.now();
  const child = spawn(artifact.path, [situation], {
    cwd: directory,
    env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
    detached: true,
    stdio: ['ignore', 'ignore', 'pipe', 'pipe'],
  });
  const evidence = await collectChild(child, timeoutMs);
  await sameArtifact(artifact);
  return {
    ...evidence,
    capture: {
      exitCode: 0,
      wallMs: Math.round((performance.now() - started) * 1000) / 1000,
      size: evidence.raw.length,
    },
  };
}

/* Resource-bounded forensic capture. Unlike runTerminal this path never kills
 * the device when the raw stream crosses the evidence budget: every FD 3 byte
 * is drained into a tolerant FrameLog so the bench processes (workbench and
 * both terminal workers) run to their normal exit. Budget enforcement happens
 * later, in selectRetention, on the preserved copy. */
function collectBoundedChild(child, timeoutMs) {
  return new Promise((resolve, reject) => {
    const log = new FrameLog();
    const chunks = [];
    let count = 0;
    let diagnostics = Buffer.alloc(0);
    let failure;
    function fail(error) {
      if (failure) return;
      failure = error;
      try {
        processGroup(child);
      } catch (cleanup) {
        child.kill('SIGKILL');
        failure = new VisitFault('CAPTURE', 'Terminal process group could not be closed',
          { cause: new AggregateError([error, cleanup]) });
      }
    }
    const timer = setTimeout(() => fail(new VisitFault('TIMEOUT', 'Terminal exceeded its capture deadline')), timeoutMs);

    child.stdio[3].on('data', (chunk) => {
      if (failure) return;
      try {
        count += chunk.length;
        chunks.push(chunk);
        log.push(chunk);
      } catch (error) {
        fail(error instanceof VisitFault ? error : wrap('CAPTURE', 'Binary framing failed', error));
      }
    });
    child.stdio[3].on('error', (error) => fail(wrap('CAPTURE', 'Binary stream failed', error)));
    child.stderr.on('data', (chunk) => {
      const remaining = 4096 - diagnostics.length;
      if (remaining > 0) diagnostics = Buffer.concat([diagnostics, chunk.subarray(0, remaining)]);
    });
    child.stderr.on('error', (error) => fail(wrap('CAPTURE', 'Diagnostics stream failed', error)));
    child.once('error', (error) => fail(wrap('CAPTURE', 'Could not launch synthetic terminal', error)));
    child.once('close', (code, signal) => {
      clearTimeout(timer);
      try {
        if (failure) throw failure;
        demand(code === 0 && signal === null, 'CAPTURE', 'Synthetic terminal did not finish' +
          (diagnostics.length ? ': ' + diagnostics.toString('utf8').trim() : ''));
        const raw = Buffer.concat(chunks, count);
        resolve({ raw, log: log.finish() });
      } catch (error) {
        reject(error);
      }
    });
  });
}

export async function runBoundedTerminal(workspace, situation, { timeoutMs = 15_000 } = {}) {
  validateSituation(situation);
  int(timeoutMs, 100, 60_000, 'capture deadline');
  const { artifact, directory } = workspace;
  await sameArtifact(artifact);
  const started = performance.now();
  const child = spawn(artifact.path, [situation], {
    cwd: directory,
    env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
    detached: true,
    stdio: ['ignore', 'ignore', 'pipe', 'pipe'],
  });
  const evidence = await collectBoundedChild(child, timeoutMs);
  await sameArtifact(artifact);
  return {
    ...evidence,
    capture: {
      exitCode: 0,
      wallMs: Math.round((performance.now() - started) * 1000) / 1000,
      size: evidence.raw.length,
    },
  };
}
