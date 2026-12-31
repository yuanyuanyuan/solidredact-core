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
  lexAndValidatePdfBytes,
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

test('Layer 1 hardening: Linearized 1024B cap, ObjStm paging & compressed prior-rev recovery, /Type /Sig + shadow risk, W n clip path, throwing customInflateFn', async () => {
  const enc = (s) => Buffer.from(s, 'latin1');

  // 1) Tail-spoofed /Linearized past byte 1024 + 2 %%EOF must FAIL X07
  const pad = ' '.repeat(1200);
  const spoofPdf = new Uint8Array(enc(
    `%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n` +
    `2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n` +
    `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n` +
    `%${pad}\n` +
    `4 0 obj\n<< /Linearized 1 >>\nendobj\n` +
    `xref\n0 5\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n0000001380 00000 n \n` +
    `trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n1420\n%%EOF\n%%EOF\n`
  ));
  const spoofLex = await lexAndValidatePdfBytes(spoofPdf, { inflateFn: nodeInflate });
  assert.equal(spoofLex.isLinearized, false);
  const spoofXr = await runXRay12(spoofPdf, { inflateFn: nodeInflate });
  assert.equal(spoofXr.checks.find((c) => c.id === 'X07_incremental_revisions').status, 'fail');

  // 2) PDF 1.5+ compressed /ObjStm paging + compressed prior-revision recovery
  const o1 = '<< /Type /Catalog /Pages 2 0 R >>';
  const o2 = '<< /Type /Pages /Kids [3 0 R] /Count 1 >>';
  const o3 = '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>';
  const objHdr = `1 0 2 ${o1.length + 1} 3 ${o1.length + o2.length + 2}\n`;
  const objStmZ = zlib.deflateSync(enc(objHdr + o1 + '\n' + o2 + '\n' + o3));
  const rev1Z = zlib.deflateSync(enc('BT /F1 12 Tf 50 700 Td (CANARY-XREF-REV1) Tj ET\n'));
  const rev2Z = zlib.deflateSync(enc('BT /F1 12 Tf 50 700 Td (Public Rev 2) Tj ET\n'));
  const p1Parts = [
    enc('%PDF-1.5\n'),
    enc('4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n'),
    enc(`5 0 obj\n<< /Type /ObjStm /N 3 /First ${objHdr.length} /Filter /FlateDecode /Length ${objStmZ.length} >>\nstream\n`), objStmZ, enc('\nendstream\nendobj\n'),
    enc(`6 0 obj\n<< /Filter /FlateDecode /Length ${rev1Z.length} >>\nstream\n`), rev1Z, enc('\nendstream\nendobj\n'),
  ];
  const xref1Pos = Buffer.concat(p1Parts).length;
  const rev1Full = Buffer.concat([
    ...p1Parts,
    enc(`xref\n0 7\n0000000000 65535 f \ntrailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n${xref1Pos}\n%%EOF\n`),
  ]);
  const p2Parts = [
    rev1Full,
    enc(`6 0 obj\n<< /Filter /FlateDecode /Length ${rev2Z.length} >>\nstream\n`), rev2Z, enc('\nendstream\nendobj\n'),
  ];
  const xref2Pos = Buffer.concat(p2Parts).length;
  const adv1Buf = Buffer.concat([
    ...p2Parts,
    enc(`xref\n6 1\n0000000000 00000 n \ntrailer\n<< /Size 7 /Root 1 0 R /Prev ${xref1Pos} >>\nstartxref\n${xref2Pos}\n%%EOF\n`),
  ]);
  const adv1Lex = await lexAndValidatePdfBytes(new Uint8Array(adv1Buf), { inflateFn: nodeInflate });
  assert.equal(adv1Lex.pageCountEstimate, 1, 'Must count /Type /Pages inside compressed /ObjStm');
  const adv1Rec = await tryRecoverHiddenData(new Uint8Array(adv1Buf), { inflateFn: nodeInflate }, { reveal: true });
  assert.equal(adv1Rec.verdict, 'LEAKS_FOUND');
  assert.ok(adv1Rec.items.some((it) => it.source === 'prior_revision' && it.value.includes('CANARY-XREF-REV1')), `Expected CANARY-XREF-REV1 recovery, got ${JSON.stringify(adv1Rec.items)}`);

  // 3) Signed clean PDF -> hasDigitalSignature=true, signatureShadowRisk=false
  const makeSigned = (withShadow) => {
    const base =
      `%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] /SigFlags 3 >> >>\nendobj\n` +
      `2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n` +
      `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Annots [6 0 R] >>\nendobj\n` +
      `4 0 obj\n<< /Length 25 >>\nstream\nBT (Signed Amount) Tj ET\nendstream\nendobj\n` +
      `5 0 obj\n<< /Type /Sig /ByteRange [0 10 20 30] /Contents <deadbeef> >>\nendobj\n` +
      `6 0 obj\n<< /Type /Annot /Subtype /Widget /FT /Sig /V 5 0 R >>\nendobj\n` +
      `xref\n0 7\n0000000000 65535 f \n0000000009 00000 n \n0000000099 00000 n \n0000000156 00000 n \n0000000248 00000 n \n0000000323 00000 n \n0000000399 00000 n \n` +
      `trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n465\n%%EOF\n`;
    if (!withShadow) return new Uint8Array(enc(base));
    return new Uint8Array(enc(base + `4 0 obj\n<< /Length 25 >>\nstream\nBT (Shadow Amount) Tj ET\nendstream\nendobj\ntrailer\n<< /Size 7 /Root 1 0 R /Prev 465 >>\nstartxref\n600\n%%EOF\n`));
  };
  const sigClean = await runXRay12(makeSigned(false), { inflateFn: nodeInflate });
  assert.equal(sigClean.hasDigitalSignature, true);
  assert.equal(sigClean.signatureShadowRisk, false);
  assert.ok(sigClean.advisories.includes('digital_signature_present'));
  assert.ok(!sigClean.advisories.includes('signature_shadow_update_risk'));

  // 4) Signed PDF + incremental update -> signatureShadowRisk=true
  const sigShadow = await runXRay12(makeSigned(true), { inflateFn: nodeInflate });
  assert.equal(sigShadow.hasDigitalSignature, true);
  assert.equal(sigShadow.signatureShadowRisk, true);
  assert.ok(sigShadow.advisories.includes('signature_shadow_update_risk'));
  assert.ok(sigShadow.checks.find((c) => c.id === 'X07_incremental_revisions').detail.includes('Shadow Attack'));

  // 5) Clipped image path (W n in content stream) vs clean bitmap output
  const clipStream = 'q\n10 10 100 50 re W n\n100 0 0 100 10 10 cm\n/Im0 Do\nQ\n';
  const clipPdf = new Uint8Array(enc(
    `%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n` +
    `2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n` +
    `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n` +
    `4 0 obj\n<< /Length ${clipStream.length} >>\nstream\n${clipStream}endstream\nendobj\n` +
    `xref\n0 5\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n0000000192 00000 n \n` +
    `trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n300\n%%EOF\n`
  ));
  const clipXr = await runXRay12(clipPdf, { inflateFn: nodeInflate });
  assert.equal(clipXr.hasClipPath, true);
  assert.ok(clipXr.advisories.includes('clipped_image_path_present'));

  const fakeJpegPayload = new Uint8Array([0xff, 0xd8, 0x20, 0x57, 0x20, 0x6e, 0x20, 0xff, 0xd9]); // literal " W n " inside JPEG image bytes
  const cleanJpgPdf = await buildCleanBitmapPdf([
    { widthPt: 612, heightPt: 792, pixelWidth: 2, pixelHeight: 2, format: 'jpeg', data: fakeJpegPayload },
  ]);
  const cleanJpgLex = await lexAndValidatePdfBytes(cleanJpgPdf, { inflateFn: nodeInflate });
  assert.equal(cleanJpgLex.flags.hasClipPath, false, 'Must NOT false-positive W n inside binary JPEG image streams');

  // 6) Throwing customInflateFn on M3_corrupt_flate_stream.pdf must fail closed without throwing
  const fixtures = buildAllPdfFixtures();
  const m3Lex = await lexAndValidatePdfBytes(fixtures['M3_corrupt_flate_stream.pdf'], {
    inflateFn: () => { throw new Error('Z_DATA_ERROR simulated'); },
  });
  assert.equal(m3Lex.failClosed, true);
});
