#!/usr/bin/env node
/* Resource-bounded forensics drill: runs the actual commissioned ELF load in
 * the normal (paired) and receive-congested (congested) conditions against the
 * fixed 128 KiB raw evidence budget, lodges the cases in a cabinet and checks
 * budget enforcement, normal device completion and revocation safety. */
import { mkdtemp, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Cabinet } from '../ledger/cabinet.js';
import { runForensicContrast } from '../ledger/forensics.js';

const here = fileURLToPath(new URL('.', import.meta.url));
const projectRoot = resolve(here, '..');

function optionValue(args, name) {
  const index = args.indexOf(name);
  if (index === -1) return undefined;
  return args[index + 1];
}

async function main() {
  const args = process.argv.slice(2);
  let cabinetPath = optionValue(args, '--cabinet');
  if (!cabinetPath) {
    if (args.includes('--tmp-cabinet')) {
      cabinetPath = await mkdtemp(join(tmpdir(), 'visit-witness-forensic-'));
    } else {
      const stamp = new Date().toISOString().replace(/[-:T.Z]/g, '').slice(0, 14);
      cabinetPath = join(projectRoot, 'work', 'forensic-runs', 'run-' + stamp);
      await mkdir(cabinetPath, { recursive: true, mode: 0o700 });
    }
  }
  const cabinet = new Cabinet(resolve(cabinetPath));
  const prefix = optionValue(args, '--prefix') ?? 'bench';
  const report = await runForensicContrast({ cabinet, prefix });
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  if (!report.ok) {
    process.stderr.write('forensic contrast checks failed:\n' +
      report.checks.filter((check) => !check.ok).map((check) => '  - ' + check.name).join('\n') + '\n');
    process.exitCode = 1;
  } else {
    process.stderr.write(
      'forensic contrast OK: ' + report.checks.length + ' checks; cabinet: ' + report.cabinet + '\n' +
      '  review   : node bin/visit.js review   --cabinet ' + report.cabinet + ' --id ' + prefix + '-congested\n' +
      '  coverage : node bin/visit.js coverage --cabinet ' + report.cabinet + ' --id ' + prefix + '-congested\n' +
      '  tail lane: node bin/visit.js review   --cabinet ' + report.cabinet + ' --id ' + prefix + '-congested-tail\n',
    );
  }
}

main().catch((error) => {
  process.stderr.write(JSON.stringify({ code: error.code ?? 'ERROR', message: error.message }) + '\n');
  process.exitCode = 1;
});
