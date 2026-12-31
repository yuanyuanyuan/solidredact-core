#!/usr/bin/env node
/**
 * Clean-room static audit for @solidredact/core src/*.mjs.
 * Zero dependencies. Fails closed on DOM/network, unsafe runtime, GFS leakage,
 * or unsupported ESM subset constructs.
 */
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const CLEAN_ROOM_RULES = [
  { name: 'DOM global window', re: /\bwindow\b/ },
  { name: 'DOM global document', re: /\bdocument\b/ },
  { name: 'DOM global HTMLElement', re: /\bHTMLElement\b/ },
  { name: 'Web storage localStorage', re: /\blocalStorage\b/ },
  { name: 'Web storage sessionStorage', re: /\bsessionStorage\b/ },
  { name: 'Browser global navigator', re: /\bnavigator\b/ },
  { name: 'Network API fetch()', re: /\bfetch\s*\(/ },
  { name: 'Network API XMLHttpRequest', re: /\bXMLHttpRequest\b/ },
  { name: 'Network API WebSocket', re: /\bWebSocket\b/ },
  { name: 'Network API sendBeacon', re: /\bsendBeacon\b/ },
  { name: 'Network API EventSource', re: /\bEventSource\b/ },
  { name: 'External URL literal', re: /https?:\/\//i },
  { name: 'Unsafe runtime eval()', re: /\beval\s*\(/ },
  { name: 'Unsafe runtime new Function', re: /\bnew\s+Function\b/ },
  { name: 'Unsafe runtime WebAssembly', re: /\bWebAssembly\b/ },
  { name: 'Bare closing script tag', re: /<\/script/i },
  { name: 'Site/GFS leakage gfs__', re: /\bgfs__/i },
  { name: 'Site/GFS leakage data-gf-', re: /\bdata-gf-/i },
  { name: 'Site/GFS leakage SRCore', re: /\bSRCore\b/ },
];

export const UNSUPPORTED_ESM_RULES = [
  { name: 'Unsupported ESM export default', re: /^\s*export\s+default\b/m },
  { name: 'Unsupported ESM export * from', re: /^\s*export\s+\*\s+from\b/m },
  { name: 'Unsupported ESM dynamic import()', re: /\bimport\s*\(/ },
];

export function auditCleanRoom(srcDir) {
  const files = fs.readdirSync(srcDir).filter((f) => f.endsWith('.mjs')).sort();
  if (files.length === 0) {
    throw new Error(`No .mjs source files found in ${srcDir}`);
  }
  const violations = [];
  for (const fn of files) {
    const raw = fs.readFileSync(path.join(srcDir, fn), 'utf8');
    for (const rule of CLEAN_ROOM_RULES) {
      if (rule.re.test(raw)) {
        violations.push(`src/${fn}: ${rule.name} (${rule.re})`);
      }
    }
    const isBarrel = fn === 'index.mjs';
    if (!isBarrel) {
      for (const rule of UNSUPPORTED_ESM_RULES) {
        if (rule.re.test(raw)) {
          violations.push(`src/${fn}: ${rule.name} (${rule.re})`);
        }
      }
    }
  }
  if (violations.length > 0) {
    throw new Error(`Clean-room audit failed:\n- ${violations.join('\n- ')}`);
  }
  return { ok: true, count: files.length, files };
}

function isMain() {
  if (!process.argv[1]) return false;
  return import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
}

if (isMain()) {
  const idx = process.argv.indexOf('--src-dir');
  const srcDir = idx >= 0 && process.argv[idx + 1]
    ? path.resolve(process.argv[idx + 1])
    : path.resolve(import.meta.dirname, '..', 'src');
  try {
    const res = auditCleanRoom(srcDir);
    console.log(`PASS  audit-clean-room (${res.count} files)`);
  } catch (err) {
    console.error(`FAIL  audit-clean-room — ${err?.message || err}`);
    process.exit(1);
  }
}
