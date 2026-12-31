import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import zlib from 'node:zlib';

import { auditCleanRoom } from '../scripts/audit-clean-room.mjs';

import {
  analyzeImageHighlighterCore,
  buildBoobyTrappedSamplePdf,
  buildCleanBitmapPdf,
  runXRay12,
  scanImageMetadataCore,
  tryRecoverHiddenData,
  verifyOpaqueBlackRects,
} from '../src/index.mjs';
import { buildAllPdfFixtures } from './fixtures.mjs';

const require = createRequire(import.meta.url);
const CORE_ROOT = path.resolve(import.meta.dirname, '..');
const VENDOR_CANDIDATES = [
  process.env.PDFJS_VENDOR_DIR ? path.resolve(process.env.PDFJS_VENDOR_DIR) : null,
  path.join(CORE_ROOT, 'node_modules', 'pdfjs-dist', 'legacy', 'build'),
].filter(Boolean);

function findVendorDir() {
  for (const d of VENDOR_CANDIDATES) {
    if (fs.existsSync(path.join(d, 'pdf.min.js')) || fs.existsSync(path.join(d, 'pdf.js'))) return d;
  }
  return null;
}

function loadPdfjs(vendorDir) {
  if (!vendorDir) return null;
  for (const file of ['pdf.min.js', 'pdf.js']) {
    const full = path.join(vendorDir, file);
    if (fs.existsSync(full)) return require(full);
  }
  return null;
}

const nodeInflate = (s) => { try { return new Uint8Array(zlib.inflateSync(s)); } catch { return null; } };
const nodeDeflate = (s) => new Uint8Array(zlib.deflateSync(s));

test('Clean-room static audit: zero DOM globals, network APIs, unsafe runtime, or GFS leakage in src/', () => {
  const srcDir = path.join(CORE_ROOT, 'src');
  const res = auditCleanRoom(srcDir);
  assert.equal(res.ok, true);
  assert.ok(res.count >= 6);
});

test('Clean-room static audit rejects synthetic forbidden patterns', () => {
  const cases = [
    ['win.mjs', 'export const x = window.location;\n', /DOM global window/],
    ['net.mjs', 'export async function go() { return fetch("/x"); }\n', /Network API fetch/],
    ['ev.mjs', 'export const x = eval("1");\n', /Unsafe runtime eval/],
    ['fn.mjs', 'export const f = new Function("return 1");\n', /Unsafe runtime new Function/],
    ['wa.mjs', 'export const w = WebAssembly;\n', /Unsafe runtime WebAssembly/],
    ['sc.mjs', 'export const s = "</script>";\n', /Bare closing script tag/],
    ['ed.mjs', 'export default function bad() { return 1; }\n', /Unsupported ESM export default/],
  ];
  for (const [fn, content, expectedRe] of cases) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sr-core-audit-'));
    try {
      fs.writeFileSync(path.join(tmp, fn), content, 'utf8');
      assert.throws(() => auditCleanRoom(tmp), expectedRe);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test('12-point X-Ray: 9/9 canaries, 4/4 malformed Fail-Closed, 0% negative-control FP, Try-to-recover', async () => {
  const vendorDir = findVendorDir();
  const pdfjsLib = loadPdfjs(vendorDir);
  const deps = { pdfjsLib, inflateFn: nodeInflate };
  const fixtures = buildAllPdfFixtures();

  const canaryExpect = [
    ['C1_fake_black_rect.pdf', 'X02_fake_black_overlay', false],
    ['C2_annot_overlay.pdf', 'X03_annotation_overlay', true],
    ['C3_hidden_ocr_3tr.pdf', 'X04_hidden_ocr_3tr', true],
    ['C4_micro_and_clipped_text.pdf', 'X05_micro_clipped_camo_text', false],
    ['C5_metadata_info_xmp.pdf', 'X06_metadata_info_xmp', true],
    ['C6_incremental_eof_prev.pdf', 'X07_incremental_revisions', true],
    ['C7_acroform_widgets.pdf', 'X08_acroform_widgets', true],
    ['C8_outlines_links_embedded.pdf', 'X10_embedded_files', true],
    ['C9_objstm_and_form_xobject.pdf', 'X12_objstm_formxobj_fonts', true],
  ];
  for (const [name, mustFail, lexerDecidable] of canaryExpect) {
    const r = await runXRay12(fixtures[name], deps, { reveal: false });
    assert.ok(r.notChecked.includes('raster_baked_text_ocr'), 'Must honestly disclose raster_baked_text_ocr in notChecked');
    if (pdfjsLib) {
      assert.equal(r.verdict, 'LEAKS_FOUND', `${name} must flag LEAKS_FOUND (got ${r.verdict}: ${r.failClosedReasons})`);
      assert.ok(r.failedIds.includes(mustFail), `${name} must fail ${mustFail} (got ${r.failedIds})`);
    } else if (lexerDecidable) {
      assert.equal(r.verdict, 'LEAKS_FOUND', `${name} lexer-only check must flag LEAKS_FOUND (got ${r.verdict})`);
      assert.ok(r.failedIds.includes(mustFail), `${name} lexer-only check must fail ${mustFail} (got ${r.failedIds})`);
    } else {
      assert.ok(r.notChecked.includes('pdfjs_not_provided'), `${name} must disclose pdfjs_not_provided when run without pdf.js`);
    }
  }

  for (const name of ['M1_truncated_eof.pdf', 'M2_broken_xref.pdf', 'M3_corrupt_flate_stream.pdf', 'M4_dangling_contents_ref.pdf']) {
    const r = await runXRay12(fixtures[name], deps);
    assert.equal(r.verdict, 'NOT_CHECKED_FAIL_CLOSED', `${name} MUST fail closed`);
    assert.equal(r.failClosed, true);
  }

  const e3 = await runXRay12(fixtures['E3_non_flate_ascii85.pdf'], deps);
  const e4 = await runXRay12(fixtures['E4_chained_filter_a85_flate.pdf'], deps);
  if (pdfjsLib) {
    assert.equal(e3.verdict, 'LEAKS_FOUND');
    assert.equal(e4.verdict, 'CLEAN');
  } else {
    assert.equal(e3.failClosed, false);
    assert.equal(e4.failClosed, false);
    assert.equal(e4.riskFailureCount, 0);
  }

  for (const name of ['N1_dark_banner_white_text.pdf', 'N2_linearized_clean.pdf', 'N5_styled_table_borders.pdf', 'N6_normal_clean_doc.pdf']) {
    const r = await runXRay12(fixtures[name], deps);
    if (pdfjsLib) {
      assert.equal(r.verdict, 'CLEAN', `${name} must be CLEAN (got ${r.verdict}, fails=${r.failedIds}, fc=${r.failClosedReasons})`);
    } else {
      assert.equal(r.failClosed, false, `${name} must not fail closed in lexer-only mode`);
      assert.equal(r.riskFailureCount, 0, `${name} must have 0 lexer risk failures (got ${r.failedIds})`);
      assert.ok(r.notChecked.includes('pdfjs_not_provided'));
    }
  }

  // Booby-trapped sample & Try to recover (masked vs revealed)
  const sample = buildBoobyTrappedSamplePdf();
  const recMasked = await tryRecoverHiddenData(sample, deps, { reveal: false });
  assert.equal(recMasked.verdict, 'LEAKS_FOUND');
  assert.ok(recMasked.recoveredCount >= 4, `Expected >=4 recoverable items, got ${recMasked.recoveredCount}`);
  assert.equal(recMasked.items.some((it) => it.value.includes('987-65-4321')), false, 'Masked mode must NOT expose full SSN');

  const recPlain = await tryRecoverHiddenData(sample, deps, { reveal: true });
  assert.equal(recPlain.items.some((it) => it.value.includes('987-65-4321') || it.value.includes('142000')), true, 'Reveal mode exposes recovered text');
});

test('Clean bitmap PDF writer: RGB-Flate & JPEG outputs pass X-Ray CLEAN, 1 %%EOF, and qpdf-wasm --check', async () => {
  const vendorDir = findVendorDir();
  const pdfjsLib = loadPdfjs(vendorDir);
  const rgb = new Uint8Array(8 * 8 * 3);
  const outRgb = await buildCleanBitmapPdf([
    { widthPt: 612, heightPt: 792, pixelWidth: 8, pixelHeight: 8, format: 'rgb_flate', data: rgb },
  ], { deflateFn: nodeDeflate });

  const latin = Buffer.from(outRgb).toString('latin1');
  assert.equal((latin.match(/%%EOF/g) || []).length, 1);
  assert.equal(/\/Info\b|\/Metadata\b|\/Outlines\b|\/AcroForm\b|\/Producer\b|pdf-lib/i.test(latin), false);

  const xray = await runXRay12(outRgb, { pdfjsLib, inflateFn: nodeInflate });
  if (pdfjsLib) {
    assert.equal(xray.verdict, 'CLEAN', JSON.stringify(xray));
  } else {
    assert.equal(xray.failClosed, false, JSON.stringify(xray));
    assert.equal(xray.riskFailureCount, 0, JSON.stringify(xray));
  }
  assert.equal(xray.recoverableCount, 0);

  if (vendorDir && fs.existsSync(path.join(vendorDir, 'qpdf-wasm', 'qpdf.js'))) {
    const qpdfFactory = require(path.join(vendorDir, 'qpdf-wasm', 'qpdf.js'));
    const wasmBinary = fs.readFileSync(path.join(vendorDir, 'qpdf-wasm', 'qpdf.wasm'));
    const origLog = console.log;
    console.log = () => {};
    let exitCode = 0;
    try {
      const mod = await qpdfFactory({ wasmBinary, noInitialRun: true, print: () => {}, printErr: () => {} });
      mod.FS.writeFile('/clean.pdf', outRgb);
      exitCode = mod.callMain(['--check', '/clean.pdf']);
    } catch (e) {
      if (typeof e?.status === 'number') exitCode = e.status;
      else throw e;
    } finally {
      console.log = origLog;
    }
    assert.equal(exitCode, 0, 'qpdf-wasm --check must exit 0 on buildCleanBitmapPdf output');
  }

  // Opaque black verifier check
  const rgba = new Uint8Array(16 * 16 * 4);
  assert.equal(verifyOpaqueBlackRects(rgba, 16, 16, [{ x: 2, y: 2, w: 8, h: 8 }]).ok, true);
  rgba[(4 * 16 + 4) * 4] = 12;
  assert.equal(verifyOpaqueBlackRects(rgba, 16, 16, [{ x: 2, y: 2, w: 8, h: 8 }]).ok, false);

  // Image metadata scanner basic smoke (empty PNG IEND + trailing bytes)
  const pngWithTrail = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82, 0xde, 0xad, 0xbe, 0xef]);
  const meta = scanImageMetadataCore(pngWithTrail);
  assert.equal(meta.hasAcropalypseTrailing, true);
  assert.equal(meta.trailingBytes, 4);

  // Pure black image must not false-positive in Gamma 0.35 X-Ray
  assert.equal(analyzeImageHighlighterCore(new Uint8Array(64 * 64 * 4), 64, 64).hasHighlighterLeak, false);
});
