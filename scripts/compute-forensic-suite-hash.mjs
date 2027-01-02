#!/usr/bin/env node
/**
 * Deterministic golden forensic suite SHA-256 generator and verifier.
 * Uses LF-normalized bytes so Windows and Linux CI produce identical hashes.
 * Zero dependencies.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const SUITE_FILES = [
  'forensics/verify_external.py',
  'tests/fixtures.mjs',
];
const SCHEMA = 'solidredact.forensic-suite/1';

function sha256NormalizedLf(filePath) {
  const raw = fs.readFileSync(filePath);
  const out = [];
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === 0x0d) {
      if (i + 1 < raw.length && raw[i + 1] === 0x0a) continue;
      out.push(0x0a);
      continue;
    }
    out.push(raw[i]);
  }
  return crypto.createHash('sha256').update(Buffer.from(out)).digest('hex');
}

export function computeForensicSuiteHash(coreRoot) {
  const pkg = JSON.parse(fs.readFileSync(path.join(coreRoot, 'package.json'), 'utf8'));
  const files = {};
  const lines = [];
  for (const rel of SUITE_FILES) {
    const full = path.join(coreRoot, rel);
    if (!fs.existsSync(full)) {
      throw new Error(`Missing forensic suite file: ${rel}`);
    }
    const digest = sha256NormalizedLf(full);
    files[rel] = digest;
    lines.push(`${rel}:${digest}`);
  }
  const canonical = `${lines.join('\n')}\n`;
  const forensicSuiteSha256 = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  return {
    schema: SCHEMA,
    version: pkg.version,
    forensic_suite_sha256: forensicSuiteSha256,
    files,
  };
}

function isMain() {
  if (!process.argv[1]) return false;
  return import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
}

if (isMain()) {
  const args = process.argv.slice(2);
  const modeWrite = args.includes('--write');
  const modeCheck = args.includes('--check');
  const coreRoot = path.resolve(import.meta.dirname, '..');
  const outPath = path.join(coreRoot, 'forensics', 'golden-suite.json');

  try {
    const computed = computeForensicSuiteHash(coreRoot);
    if (modeWrite) {
      fs.writeFileSync(outPath, `${JSON.stringify(computed, null, 2)}\n`, 'utf8');
      console.log(`WROTE forensics/golden-suite.json (forensic_suite_sha256=${computed.forensic_suite_sha256})`);
    } else if (modeCheck) {
      if (!fs.existsSync(outPath)) {
        throw new Error('Missing forensics/golden-suite.json; run with --write to generate.');
      }
      const existing = JSON.parse(fs.readFileSync(outPath, 'utf8'));
      if (existing.schema !== SCHEMA) {
        throw new Error(`Schema mismatch: expected ${SCHEMA}, got ${existing.schema}`);
      }
      if (existing.version !== computed.version) {
        throw new Error(`Version mismatch: expected ${computed.version}, got ${existing.version}`);
      }
      if (existing.forensic_suite_sha256 !== computed.forensic_suite_sha256) {
        throw new Error(`forensic_suite_sha256 mismatch: expected ${existing.forensic_suite_sha256}, computed ${computed.forensic_suite_sha256}`);
      }
      for (const rel of SUITE_FILES) {
        if (existing.files?.[rel] !== computed.files[rel]) {
          throw new Error(`File digest mismatch for ${rel}: expected ${existing.files?.[rel]}, computed ${computed.files[rel]}`);
        }
      }
      console.log(`PASS  check:forensic-hash (${computed.forensic_suite_sha256.slice(0, 16)}...)`);
    } else {
      console.log(JSON.stringify(computed, null, 2));
    }
  } catch (err) {
    console.error(`FAIL  check:forensic-hash — ${err?.message || err}`);
    process.exit(1);
  }
}
