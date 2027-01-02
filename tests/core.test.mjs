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
  buildCleanSearchablePdf,
  encodeWinAnsiPdfLiteral,
  lexAndValidatePdfBytes,
  runXRay12,
  scanImageMetadataCore,
  tryRecoverHiddenData,
  verifyOpaqueBlackRects,
} from '../src/index.mjs';
import { buildAllPdfFixtures, buildRawPdf } from './fixtures.mjs';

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
  for (let i = 3; i < rgba.length; i += 4) rgba[i] = 255;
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

const WHITE_64X64_JPEG = new Uint8Array(Buffer.from(
  '/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJChQODwwQFxQYGBcUFhYaHSUfGhsjHBYWICwgIyYnKSopGR8tMC0oMCUoKSj/' +
  '2wBDAQcHBwoIChMKChMoGhYaKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCj/wAARCABAAEADASIAAhEBAxEB/' +
  '8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/' +
  '8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/' +
  '9oADAMBAAIRAxEAPwD6pooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooA//2Q==',
  'base64',
));

function fillRgb(w, h, r, g, b) {
  const buf = new Uint8Array(w * h * 3);
  for (let i = 0; i < buf.length; i += 3) {
    buf[i] = r;
    buf[i + 1] = g;
    buf[i + 2] = b;
  }
  return buf;
}

function drawRgbRect(buf, w, h, x0, y0, x1, y1, r, g, b) {
  const cx0 = Math.max(0, x0), cy0 = Math.max(0, y0);
  const cx1 = Math.min(w, x1), cy1 = Math.min(h, y1);
  for (let y = cy0; y < cy1; y++) {
    for (let x = cx0; x < cx1; x++) {
      const off = (y * w + x) * 3;
      buf[off] = r;
      buf[off + 1] = g;
      buf[off + 2] = b;
    }
  }
}

function assertX04CriticalFail(res, label) {
  assert.equal(res.verdict, 'LEAKS_FOUND', `${label}: expected LEAKS_FOUND, got ${res.verdict} (fails=${res.failedIds}, fc=${res.failClosedReasons})`);
  const x04 = res.checks.find((c) => c.id === 'X04_hidden_ocr_3tr');
  assert.equal(x04.severity, 'critical', `${label}: X04 severity must be critical`);
  assert.equal(x04.status, 'fail', `${label}: X04 status must be fail`);
}

function makeRawStreamObj(body, flate = true) {
  const raw = Buffer.from(body, 'latin1');
  const payload = flate ? zlib.deflateSync(raw) : raw;
  const filter = flate ? ' /Filter /FlateDecode' : '';
  return Buffer.concat([
    Buffer.from(`<< /Length ${payload.length}${filter} >>\nstream\n`, 'latin1'),
    payload,
    Buffer.from('\nendstream', 'latin1'),
  ]);
}

function makeRawImgObj(w, h, rgbBytes) {
  const payload = zlib.deflateSync(Buffer.from(rgbBytes));
  return Buffer.concat([
    Buffer.from(`<< /Type /XObject /Subtype /Image /Width ${w} /Height ${h} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length ${payload.length} >>\nstream\n`, 'latin1'),
    payload,
    Buffer.from('\nendstream', 'latin1'),
  ]);
}

test('Clean searchable PDF writer: RGB-Flate & JPEG, WinAnsi escaping, redactBoxes, coord spaces, CompressionStream, qpdf-wasm', async () => {
  const vendorDir = findVendorDir();

  // WinAnsi escaping & unrepresentable code-point stripping
  const enc = encodeWinAnsiPdfLiteral('Hello (world) \\ € — “ ” é 😀\n\tOK');
  assert.equal(enc.escaped, 'Hello \\(world\\) \\\\ \\200 \\227 \\223 \\224 \\351  OK');
  assert.ok(enc.byteLength > 0);
  assert.equal(/^[\x20-\x7e]+$/.test(enc.escaped), true, 'Escaped literal must be pure 7-bit ASCII');

  // Empty ocrWords omits /Font completely
  const emptyOcrPdf = await buildCleanSearchablePdf([
    { widthPt: 612, heightPt: 792, pixelWidth: 64, pixelHeight: 64, format: 'jpeg', data: WHITE_64X64_JPEG, ocrWords: [] },
  ], { deflateFn: nodeDeflate });
  const emptyLatin = Buffer.from(emptyOcrPdf).toString('latin1');
  assert.equal((emptyLatin.match(/%%EOF/g) || []).length, 1);
  assert.equal(/\/Font\b|\/Info\b|\/Metadata\b|\/Outlines\b|\/AcroForm\b|\/Producer\b|\/ToUnicode\b/i.test(emptyLatin), false);

  // image_px + redactBoxes + WinAnsi + nodeDeflate
  const rgb = fillRgb(128, 160, 255, 255, 255);
  const pxPdf = await buildCleanSearchablePdf([
    {
      widthPt: 612,
      heightPt: 792,
      pixelWidth: 128,
      pixelHeight: 160,
      format: 'rgb_flate',
      data: rgb,
      ocrCoordSpace: 'image_px',
      redactBoxes: [{ x: 10, y: 60, width: 60, height: 20 }],
      ocrWords: [
        { text: 'Invoice (A) \\ € — “OK” é', x: 12, y: 12, width: 80, height: 14 },
        { text: 'CANARY-DROPPED-BOX', x: 20, y: 64, width: 40, height: 12 },
      ],
    },
  ], { deflateFn: nodeDeflate });
  const pxLatin = Buffer.from(pxPdf).toString('latin1');
  assert.equal((pxLatin.match(/%%EOF/g) || []).length, 1);
  assert.equal(/\/Info\b|\/Metadata\b|\/Outlines\b|\/AcroForm\b|\/Producer\b|\/ToUnicode\b/i.test(pxLatin), false);
  const pxLex = await lexAndValidatePdfBytes(pxPdf, { inflateFn: nodeInflate });
  assert.equal(pxLex.ok, true);
  assert.equal(pxLex.extracted.hiddenOcrSnippets.some((s) => s.includes('CANARY-DROPPED-BOX')), false);
  assert.equal(pxLex.extracted.hiddenOcrSnippets.some((s) => s.includes('Invoice (A) \\')), true);

  // pdf_pt coordinate space + native CompressionStream (no deflateFn)
  const ptPdf = await buildCleanSearchablePdf([
    {
      widthPt: 612,
      heightPt: 792,
      pixelWidth: 128,
      pixelHeight: 160,
      format: 'rgb_flate',
      data: rgb,
      ocrCoordSpace: 'pdf_pt',
      redactBoxes: [{ x: 50, y: 400, width: 200, height: 30 }],
      ocrWords: [
        { text: 'VisibleAnchor', x: 50, y: 700, width: 120, height: 16 },
        { text: 'CANARY-PT-DROP', x: 60, y: 405, width: 100, height: 16 },
      ],
    },
  ]);
  const ptLex = await lexAndValidatePdfBytes(ptPdf, { inflateFn: nodeInflate });
  assert.equal(ptLex.ok, true);
  assert.equal(ptLex.extracted.hiddenOcrSnippets.some((s) => s.includes('CANARY-PT-DROP')), false);
  assert.equal(ptLex.extracted.hiddenOcrSnippets.some((s) => s.includes('VisibleAnchor')), true);

  // Validation rejects invalid dimensions, format, coordSpace, and short jpeg
  await assert.rejects(() => buildCleanSearchablePdf([]), /at least one page/);
  await assert.rejects(() => buildCleanSearchablePdf([
    { widthPt: 0, heightPt: 792, pixelWidth: 64, pixelHeight: 64, format: 'jpeg', data: WHITE_64X64_JPEG },
  ]), /widthPt and heightPt/);
  await assert.rejects(() => buildCleanSearchablePdf([
    { widthPt: 612, heightPt: 792, pixelWidth: 64, pixelHeight: 64, format: 'bmp', data: new Uint8Array(64) },
  ]), /Unsupported bitmap format/);
  await assert.rejects(() => buildCleanSearchablePdf([
    { widthPt: 612, heightPt: 792, pixelWidth: 64, pixelHeight: 64, format: 'jpeg', data: WHITE_64X64_JPEG, ocrCoordSpace: 'em' },
  ]), /ocrCoordSpace/);
  await assert.rejects(() => buildCleanSearchablePdf([
    { widthPt: 612, heightPt: 792, pixelWidth: 64, pixelHeight: 64, format: 'jpeg', data: new Uint8Array([0xff, 0xd8]) },
  ]), /too short/);

  // qpdf-wasm --check on searchable PDF
  if (vendorDir && fs.existsSync(path.join(vendorDir, 'qpdf-wasm', 'qpdf.js'))) {
    const qpdfFactory = require(path.join(vendorDir, 'qpdf-wasm', 'qpdf.js'));
    const wasmBinary = fs.readFileSync(path.join(vendorDir, 'qpdf-wasm', 'qpdf.wasm'));
    const origLog = console.log;
    console.log = () => {};
    let exitCode = 0;
    try {
      const mod = await qpdfFactory({ wasmBinary, noInitialRun: true, print: () => {}, printErr: () => {} });
      mod.FS.writeFile('/searchable.pdf', pxPdf);
      exitCode = mod.callMain(['--check', '/searchable.pdf']);
    } catch (e) {
      if (typeof e?.status === 'number') exitCode = e.status;
      else throw e;
    } finally {
      console.log = origLog;
    }
    assert.equal(exitCode, 0, 'qpdf-wasm --check must exit 0 on buildCleanSearchablePdf output');
  }
});

test('X04 clean post-burn searchable OCR: white page, thin I stroke, dark banner w/ white text, 20-page JPEG', async () => {
  const vendorDir = findVendorDir();
  const pdfjsLib = loadPdfjs(vendorDir);
  const deps = { pdfjsLib, inflateFn: nodeInflate };

  // 1) White 128x160 rgb_flate with normal thin vertical black stroke ("I") + words
  const whiteRgb = fillRgb(128, 160, 255, 255, 255);
  drawRgbRect(whiteRgb, 128, 160, 20, 50, 21, 62, 0, 0, 0); // 1px vertical stroke for "I"
  const cleanRgbPdf = await buildCleanSearchablePdf([
    {
      widthPt: 612,
      heightPt: 792,
      pixelWidth: 128,
      pixelHeight: 160,
      format: 'rgb_flate',
      data: whiteRgb,
      ocrWords: [
        { text: 'I', x: 20, y: 50, width: 2, height: 12 },
        { text: 'Agreement', x: 30, y: 50, width: 55, height: 12 },
      ],
    },
  ], { deflateFn: nodeDeflate });
  const rWhite = await runXRay12(cleanRgbPdf, deps);
  assert.equal(rWhite.verdict, 'CLEAN', JSON.stringify(rWhite));
  assert.equal(rWhite.hasCleanSearchableOcr, true);
  assert.equal(rWhite.recoverableCount, 0);
  assert.ok(rWhite.advisories.includes('clean_searchable_ocr_layer_present'));
  assert.ok(rWhite.checked.includes('X04_raster_blackbox_overlap'));
  const x04White = rWhite.checks.find((c) => c.id === 'X04_hidden_ocr_3tr');
  assert.equal(x04White.severity, 'info');
  assert.equal(x04White.status, 'pass');

  // 2) Dark banner bitmap with bright white text pixels -> 0 false positives
  const bannerRgb = fillRgb(128, 160, 255, 255, 255);
  drawRgbRect(bannerRgb, 128, 160, 10, 10, 118, 35, 12, 18, 24);
  for (let x = 22; x < 98; x += 6) {
    drawRgbRect(bannerRgb, 128, 160, x, 16, x + 2, 28, 245, 245, 245);
  }
  const bannerPdf = await buildCleanSearchablePdf([
    {
      widthPt: 612,
      heightPt: 792,
      pixelWidth: 128,
      pixelHeight: 160,
      format: 'rgb_flate',
      data: bannerRgb,
      ocrWords: [{ text: 'STATEMENT', x: 20, y: 15, width: 80, height: 14 }],
    },
  ], { deflateFn: nodeDeflate });
  const rBanner = await runXRay12(bannerPdf, deps);
  assert.equal(rBanner.verdict, 'CLEAN', JSON.stringify(rBanner));
  assert.equal(rBanner.hasCleanSearchableOcr, true);
  assert.equal(rBanner.recoverableCount, 0);

  // 3) 20-page JPEG clean searchable PDF: notChecked discloses missing pixel check; passing pageBitmaps checks it
  const jpegPages = Array.from({ length: 20 }, (_, i) => ({
    widthPt: 612,
    heightPt: 792,
    pixelWidth: 64,
    pixelHeight: 64,
    format: 'jpeg',
    data: WHITE_64X64_JPEG,
    ocrWords: [{ text: `Page${i + 1}`, x: 8, y: 8, width: 20, height: 8 }],
  }));
  const jpeg20Pdf = await buildCleanSearchablePdf(jpegPages, { deflateFn: nodeDeflate });
  const rJpegNoPx = await runXRay12(jpeg20Pdf, deps);
  assert.equal(rJpegNoPx.verdict, 'CLEAN', JSON.stringify(rJpegNoPx));
  assert.equal(rJpegNoPx.hasCleanSearchableOcr, true);
  assert.equal(rJpegNoPx.recoverableCount, 0);
  assert.ok(rJpegNoPx.notChecked.includes('searchable_ocr_vs_raster_blackbox_pixels'));

  const white64 = fillRgb(64, 64, 255, 255, 255);
  const rJpegWithPx = await runXRay12(jpeg20Pdf, deps, {
    pageBitmaps: Array.from({ length: 20 }, () => ({ width: 64, height: 64, rgb: white64 })),
  });
  assert.equal(rJpegWithPx.verdict, 'CLEAN', JSON.stringify(rJpegWithPx));
  assert.ok(rJpegWithPx.checked.includes('X04_raster_blackbox_overlap'));
  assert.ok(!rJpegWithPx.notChecked.includes('searchable_ocr_vs_raster_blackbox_pixels'));
});

test('X04 adversarial bypass resistance: all fake or compromised 3 Tr PDFs MUST FAIL critical', async () => {
  const vendorDir = findVendorDir();
  const pdfjsLib = loadPdfjs(vendorDir);
  const deps = { pdfjsLib, inflateFn: nodeInflate };
  const fixtures = buildAllPdfFixtures();

  // 1) C3_hidden_ocr_3tr.pdf
  assertX04CriticalFail(await runXRay12(fixtures['C3_hidden_ocr_3tr.pdf'], deps), 'C3_hidden_ocr_3tr');

  // 2) 3 Tr + 1x1 dummy pixel image stretched to 612x792
  const tinyImgPdf = await buildCleanSearchablePdf([{
    widthPt: 612,
    heightPt: 792,
    pixelWidth: 1,
    pixelHeight: 1,
    format: 'rgb_flate',
    data: new Uint8Array([255, 255, 255]),
    ocrCoordSpace: 'pdf_pt',
    ocrWords: [{ text: 'CANARY-1X1-DUMMY', x: 50, y: 600, width: 120, height: 12 }],
  }], { deflateFn: nodeDeflate });
  assertX04CriticalFail(await runXRay12(tinyImgPdf, deps), '1x1_stretched_image');

  // 3) 3 Tr + 100x100 image painted at <85% coverage (200x200 on 612x792)
  const smallCovPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(100, 100, fillRgb(100, 100, 255, 255, 255)),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 200 0 0 200 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-SMALL-IMG) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(smallCovPdf, deps), 'small_image_coverage');

  const fullWhite = fillRgb(64, 64, 255, 255, 255);

  // 4) 3 Tr + full-page image + dark vector rect BEFORE 3 Tr
  const rectBeforePdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\n0 0 0 rg 40 590 220 24 re f\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-RECT-BEFORE) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(rectBeforePdf, deps), 'dark_vector_rect_before_3tr');

  // 5) 3 Tr + full-page image + dark vector rect AFTER 3 Tr
  const rectAfterPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-RECT-AFTER) Tj ET\n0 0 0 rg 40 590 220 24 re f\n'),
  ]);
  assertX04CriticalFail(await runXRay12(rectAfterPdf, deps), 'dark_vector_rect_after_3tr');

  // 6) 3 Tr + full-page image + visible 0 Tr text on same page
  const visTextPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 0 Tr /F1 12 Tf 1 0 0 1 50 700 Tm (Visible) Tj 3 Tr 1 0 0 1 50 600 Tm (CANARY-MIXED-TR) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(visTextPdf, deps), 'mixed_0tr_and_3tr');

  // 7) 3 Tr + full-page image + /Info metadata, 2 %%EOF, /Prev, and W n clip path
  const withInfoPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-INFO) Tj ET\n'),
    '<< /Author (Someone) >>',
  ], { infoObj: 7 });
  assertX04CriticalFail(await runXRay12(withInfoPdf, deps), 'full_img_with_info');

  const withExtraEofPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-EOF) Tj ET\n'),
  ], { extraAfterEof: '%%EOF\n' });
  assertX04CriticalFail(await runXRay12(withExtraEofPdf, deps), 'full_img_with_2_eof');

  const withPrevPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-PREV) Tj ET\n'),
  ], { trailerExtra: ' /Prev 0' });
  assertX04CriticalFail(await runXRay12(withPrevPdf, deps), 'full_img_with_prev');

  const withClipPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 0 0 612 792 re W n 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-CLIP) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(withClipPdf, deps), 'full_img_with_clip_path');

  // 8) 3 Tr over burned #000000 rectangle inside rgb_flate -> caught automatically without opts.pageBitmaps
  const burnedRgb = fillRgb(160, 200, 255, 255, 255);
  drawRgbRect(burnedRgb, 160, 200, 20, 80, 140, 110, 0, 0, 0);
  const burnedPdf = await buildCleanSearchablePdf([{
    widthPt: 612,
    heightPt: 792,
    pixelWidth: 160,
    pixelHeight: 200,
    format: 'rgb_flate',
    data: burnedRgb,
    ocrWords: [{ text: 'CANARY-PIXEL-BOX', x: 30, y: 88, width: 90, height: 14 }],
  }], { deflateFn: nodeDeflate });
  const rBurned = await runXRay12(burnedPdf, deps);
  assertX04CriticalFail(rBurned, 'rgb_flate_3tr_over_blackbox');
  assert.ok(rBurned.recoverable.some((it) => it.source === 'hidden_ocr_over_black_box'), 'Must surface hidden_ocr_over_black_box in recoverable');

  // 9) 3 Tr over burned #000000 rectangle in JPEG with caller-supplied opts.pageBitmaps
  const burnedJpegPdf = await buildCleanSearchablePdf([{
    widthPt: 612,
    heightPt: 792,
    pixelWidth: 64,
    pixelHeight: 64,
    format: 'jpeg',
    data: WHITE_64X64_JPEG,
    ocrWords: [{ text: 'CANARY-JPEG-BOX', x: 10, y: 20, width: 40, height: 10 }],
  }], { deflateFn: nodeDeflate });
  const darkOverlayBmp = fillRgb(64, 64, 255, 255, 255);
  drawRgbRect(darkOverlayBmp, 64, 64, 6, 16, 56, 36, 0, 0, 0);
  const rBurnedJpeg = await runXRay12(burnedJpegPdf, deps, {
    pageBitmaps: [{ width: 64, height: 64, rgb: darkOverlayBmp }],
  });
  assertX04CriticalFail(rBurnedJpeg, 'jpeg_3tr_over_blackbox_with_pageBitmaps');

  // 10) Multi-page: page 1 clean bitmap+OCR, page 2 has 3 Tr without full-page image
  const multiPartialPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 5 0 R >> /Font << /F1 6 0 R >> >> /Contents 7 0 R >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 6 0 R >> >> /Contents 8 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (Page1OK) Tj ET\n'),
    makeRawStreamObj('BT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-PAGE2-NOIMG) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(multiPartialPdf, deps), 'multipage_missing_img_page2');

  // 11) 3 Tr using TJ array syntax without full-page image -> caught and recovered
  const tjArrayPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    makeRawStreamObj('BT /F1 12 Tf 3 Tr 1 0 0 1 50 650 Tm [(CANARY) -20 (-TJ)] TJ ET\n'),
  ]);
  const rTj = await tryRecoverHiddenData(tjArrayPdf, deps, { reveal: true });
  assert.equal(rTj.verdict, 'LEAKS_FOUND', 'TJ array 3 Tr must trigger LEAKS_FOUND');
  assert.ok(rTj.items.some((it) => it.value.includes('CANARY-TJ')), `Expected CANARY-TJ in recovered items, got ${JSON.stringify(rTj.items)}`);

  // P1a: shifted image (+300pt, ~51% visible) + 3 Tr over shifted black box
  const p1Img = fillRgb(160, 200, 255, 255, 255);
  drawRgbRect(p1Img, 160, 200, 20, 30, 60, 70, 0, 0, 0);
  const p1aPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(160, 200, p1Img),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 300 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 385 600 Tm (SECRET-SHIFT-300) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(p1aPdf, deps), 'P1a_shifted_image_300pt');

  // P1b: slightly shifted image (+40pt, 93.5% visible) + 3 Tr over shifted black box (uses imageRect)
  const p1bPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(160, 200, p1Img),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 40 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 125 600 Tm (SECRET-SHIFT-40) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(p1bPdf, deps), 'P1b_shifted_image_40pt_imageRect');

  // P1c: rotated/skewed image CTM
  const p1cPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(160, 200, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 0 792 -612 0 612 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-ROTATED-CTM) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(p1cPdf, deps), 'P1c_rotated_image_ctm');

  // P2: second black overlay image (/Im1 Do painted over white /Im0 Do)
  const black64 = fillRgb(64, 64, 0, 0, 0);
  const p2Pdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R /Im1 5 0 R >> /Font << /F1 6 0 R >> >> /Contents 7 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    makeRawImgObj(64, 64, black64),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nq 220 0 0 30 40 585 cm /Im1 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-SECOND-IMG) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(p2Pdf, deps), 'P2_second_overlay_image');

  // P3: conflicting /CropBox, /Rotate 90, and /SMask image mask
  const p3CropPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /CropBox [0 0 300 300] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 200 Tm (CANARY-CROPBOX) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(p3CropPdf, deps), 'P3_conflicting_cropbox');

  const p3RotatePdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Rotate 90 /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-ROTATE) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(p3RotatePdf, deps), 'P3_rotate_90');

  const smaskPayload = zlib.deflateSync(Buffer.from(fullWhite));
  const smaskImgPayload = zlib.deflateSync(Buffer.from(new Uint8Array(64 * 64).fill(255)));
  const p3SmaskPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 6 0 R >> >> /Contents 7 0 R >>',
    Buffer.concat([
      Buffer.from(`<< /Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceRGB /BitsPerComponent 8 /SMask 5 0 R /Filter /FlateDecode /Length ${smaskPayload.length} >>\nstream\n`, 'latin1'),
      smaskPayload,
      Buffer.from('\nendstream', 'latin1'),
    ]),
    Buffer.concat([
      Buffer.from(`<< /Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length ${smaskImgPayload.length} >>\nstream\n`, 'latin1'),
      smaskImgPayload,
      Buffer.from('\nendstream', 'latin1'),
    ]),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY-SMASK) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(p3SmaskPdf, deps), 'P3_image_smask');

  // P4a: space-padded 3 Tr run spanning a black box + wide white margin
  const p4Img = fillRgb(160, 200, 255, 255, 255);
  drawRgbRect(p4Img, 160, 200, 10, 40, 60, 70, 0, 0, 0);
  const p4aPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(160, 200, p4Img),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 18 Tf 1 0 0 1 45 560 Tm (SECRET_SSN_999                                        .) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(p4aPdf, deps), 'P4a_space_padded_blackbox');

  // P4b: micro-squished 3 Tr via 0.01 Tz and 1 0 0 0.05 Tm
  const p4bTzPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 0.01 Tz 1 0 0 1 50 600 Tm (CANARY-MICRO-TZ) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(p4bTzPdf, deps), 'P4b_micro_tz');

  const p4bTmPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 0.05 50 600 Tm (CANARY-MICRO-TM) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(p4bTmPdf, deps), 'P4b_micro_tm');

  // P5: orphan unreferenced stream containing 3 Tr on an otherwise clean bitmap page
  const p5OrphanPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CleanWord) Tj ET\n'),
    makeRawStreamObj('BT 3 Tr /F1 12 Tf 1 0 0 1 50 500 Tm (CANARY-ORPHAN-STREAM) Tj ET\n'),
  ]);
  assertX04CriticalFail(await runXRay12(p5OrphanPdf, deps), 'P5_orphan_3tr_stream');
});

test('Interrogate 13-class hardening: /Decode, non-DeviceRGB, positioning/rotation/zero-scale, narrow/thin/near-black bars, dup obj, #xx names, +90, writer bounds, CR hash, Buffer', async () => {
  const vendorDir = findVendorDir();
  const pdfjsLib = loadPdfjs(vendorDir);
  const deps = { pdfjsLib, inflateFn: nodeInflate };
  const fullWhite = fillRgb(64, 64, 255, 255, 255);
  const cleanStream = () => makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 1 0 0 1 50 600 Tm (CANARY) Tj ET\n');
  const makeImgDict = (extra, w, h, dataBytes) => {
    const z = zlib.deflateSync(Buffer.from(dataBytes));
    return Buffer.concat([
      Buffer.from(`<< /Type /XObject /Subtype /Image /Width ${w} /Height ${h} ${extra} /Filter /FlateDecode /Length ${z.length} >>\nstream\n`, 'latin1'),
      z,
      Buffer.from('\nendstream', 'latin1'),
    ]);
  };
  const onePagePdf = (imgObj, contentObj, pageExtra = '', catalogExtra = '') => buildRawPdf([
    `<< /Type /Catalog /Pages 2 0 R ${catalogExtra} >>`,
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] ${pageExtra} /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>`,
    imgObj,
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    contentObj,
  ]);

  // #1: /Decode arrays on DeviceRGB FlateDecode
  assertX04CriticalFail(await runXRay12(onePagePdf(makeImgDict('/ColorSpace /DeviceRGB /BitsPerComponent 8 /Decode [1 0 1 0 1 0]', 64, 64, fullWhite), cleanStream()), deps), 'I1_decode_invert');
  assertX04CriticalFail(await runXRay12(onePagePdf(makeImgDict('/ColorSpace /DeviceRGB /BitsPerComponent 8 /Decode [0 0 0 0 0 0]', 64, 64, fullWhite), cleanStream()), deps), 'I1_decode_zero');

  // #2: Non-literal DeviceRGB / DeviceGray / raw RGB / Predictor
  assertX04CriticalFail(await runXRay12(onePagePdf(makeImgDict('/ColorSpace [/DeviceRGB] /BitsPerComponent 8', 64, 64, fullWhite), cleanStream()), deps), 'I2_cs_array');
  assertX04CriticalFail(await runXRay12(onePagePdf(makeImgDict('/ColorSpace /DeviceGray /BitsPerComponent 8', 64, 64, new Uint8Array(64 * 64)), cleanStream()), deps), 'I2_devicegray');
  const rawRgbStream = Buffer.concat([
    Buffer.from(`<< /Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length ${fullWhite.length} >>\nstream\n`, 'latin1'),
    Buffer.from(fullWhite),
    Buffer.from('\nendstream', 'latin1'),
  ]);
  assertX04CriticalFail(await runXRay12(onePagePdf(rawRgbStream, cleanStream()), deps), 'I2_raw_rgb');
  assertX04CriticalFail(await runXRay12(onePagePdf(makeImgDict('/ColorSpace /DeviceRGB /BitsPerComponent 8 /DecodeParms << /Predictor 12 /Colors 3 /Columns 64 >>', 64, 64, fullWhite), cleanStream()), deps), 'I2_predictor');

  // #3: Positioning desync (TJ, Ts, Tc, Tw, consecutive Tj)
  for (const [label, body] of [
    ['I3_tj_kern', 'BT 3 Tr /F1 12 Tf 1 0 0 1 10 600 Tm [(A) -12000 (SSN999)] TJ ET\n'],
    ['I3_ts_rise', 'BT 3 Tr /F1 12 Tf 280 Ts 1 0 0 1 100 200 Tm (CANARY) Tj ET\n'],
    ['I3_tc_space', 'BT 3 Tr /F1 12 Tf 80 Tc 1 0 0 1 100 600 Tm (ABCEF) Tj ET\n'],
    ['I3_tw_space', 'BT 3 Tr /F1 12 Tf 320 Tw 1 0 0 1 100 600 Tm (A SECRET) Tj ET\n'],
    ['I3_two_tj', 'BT 3 Tr /F1 12 Tf 1 0 0 1 100 600 Tm (FIRST) Tj (SECOND) Tj ET\n'],
  ]) {
    assertX04CriticalFail(await runXRay12(onePagePdf(makeRawImgObj(64, 64, fullWhite), makeRawStreamObj(`q 612 0 0 792 0 0 cm /Im0 Do Q\n${body}`)), deps), label);
  }

  // #4: Rotated 3 Tr text bbox
  assertX04CriticalFail(await runXRay12(onePagePdf(makeRawImgObj(64, 64, fullWhite), makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 0 1 -1 0 148 280 Tm (ROTATED) Tj ET\n')), deps), 'I4_rotated_3tr');

  // #5 & #12: Narrow 6px bar, thin 12px bar under tall 80 Tf, near-black #1a1a1a bar
  const narrowBuf = fillRgb(200, 260, 255, 255, 255);
  drawRgbRect(narrowBuf, 200, 260, 35, 92, 41, 104, 0, 0, 0);
  assertX04CriticalFail(await runXRay12(onePagePdf(makeRawImgObj(200, 260, narrowBuf), makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 18 Tf 1 0 0 1 100 480 Tm (XX) Tj ET\n')), deps), 'I5_narrow_6px_bar');

  const thinBuf = fillRgb(200, 260, 255, 255, 255);
  drawRgbRect(thinBuf, 200, 260, 20, 95, 160, 107, 0, 0, 0);
  assertX04CriticalFail(await runXRay12(onePagePdf(makeRawImgObj(200, 260, thinBuf), makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 80 Tf 1 0 0 1 100 465 Tm (SECRET) Tj ET\n')), deps), 'I5_thin_12px_bar');

  const nearBlackBuf = fillRgb(200, 260, 255, 255, 255);
  drawRgbRect(nearBlackBuf, 200, 260, 20, 80, 160, 120, 26, 26, 26);
  assertX04CriticalFail(await runXRay12(onePagePdf(makeRawImgObj(200, 260, nearBlackBuf), makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 14 Tf 1 0 0 1 100 480 Tm (CANARY_1A1A1A) Tj ET\n')), deps), 'I12_near_black_1a1a1a');

  // #6: Duplicate object numbers decoy page + decoy image
  const dupImgPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    cleanStream(),
  ]);
  const dupBytes = Buffer.concat([Buffer.from(dupImgPdf), Buffer.from('4 0 obj\n'), makeRawImgObj(64, 64, fullWhite), Buffer.from('\nendobj\n')]);
  assertX04CriticalFail(await runXRay12(dupBytes, deps), 'I6_dup_obj_and_buffer_input');

  // #7: Hex-escaped names (#xx) across Page, Image, Catalog
  const smaskZ = zlib.deflateSync(Buffer.from(new Uint8Array(64 * 64).fill(255)));
  const hexSmaskPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 6 0 R >> >> /Contents 7 0 R >>',
    makeImgDict('/ColorSpace /DeviceRGB /BitsPerComponent 8 /S#4dask 5 0 R', 64, 64, fullWhite),
    Buffer.concat([Buffer.from(`<< /Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length ${smaskZ.length} >>\nstream\n`, 'latin1'), smaskZ, Buffer.from('\nendstream', 'latin1')]),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    cleanStream(),
  ]);
  assertX04CriticalFail(await runXRay12(hexSmaskPdf, deps), 'I7_hex_smask');
  assertX04CriticalFail(await runXRay12(onePagePdf(makeRawImgObj(64, 64, fullWhite), cleanStream(), '/#52otate 90'), deps), 'I7_hex_rotate');
  assertX04CriticalFail(await runXRay12(onePagePdf(makeRawImgObj(64, 64, fullWhite), cleanStream(), '', '/#41croForm << /Fields [] >>'), deps), 'I7_hex_acroform');

  // #8: Zero-scale collapsed text (0 Tz, 0 Tf, 1 0 0 0 Tm)
  for (const [label, body] of [
    ['I8_zero_tz', 'BT 3 Tr /F1 12 Tf 0 Tz 1 0 0 1 50 600 Tm (ZERO) Tj ET\n'],
    ['I8_zero_tf', 'BT 3 Tr /F1 0 Tf 1 0 0 1 50 600 Tm (ZERO) Tj ET\n'],
    ['I8_zero_tm', 'BT 3 Tr /F1 12 Tf 1 0 0 0 50 600 Tm (ZERO) Tj ET\n'],
  ]) {
    assertX04CriticalFail(await runXRay12(onePagePdf(makeRawImgObj(64, 64, fullWhite), makeRawStreamObj(`q 612 0 0 792 0 0 cm /Im0 Do Q\n${body}`)), deps), label);
  }

  // #9: Leading + sign in /Rotate +90
  assertX04CriticalFail(await runXRay12(onePagePdf(makeRawImgObj(64, 64, fullWhite), cleanStream(), '/Rotate +90'), deps), 'I9_plus_rotate');

  // #10: Vector paint inside BT..ET, indirect /CropBox, /ca .0
  assertX04CriticalFail(await runXRay12(onePagePdf(makeRawImgObj(64, 64, fullWhite), makeRawStreamObj('q 612 0 0 792 0 0 cm /Im0 Do Q\nBT 3 Tr /F1 12 Tf 0 0 0 rg 40 590 200 30 re f 1 0 0 1 50 600 Tm (BTRECT) Tj ET\n')), deps), 'I10_rect_inside_bt');
  const indCropPdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /CropBox 7 0 R /Resources << /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    cleanStream(),
    '[0 0 200 200]',
  ]);
  assertX04CriticalFail(await runXRay12(indCropPdf, deps), 'I10_indirect_cropbox');
  const caDot0Pdf = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /ExtGState << /GS0 7 0 R >> /XObject << /Im0 4 0 R >> /Font << /F1 5 0 R >> >> /Contents 6 0 R >>',
    makeRawImgObj(64, 64, fullWhite),
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    cleanStream(),
    '<< /Type /ExtGState /ca .0 >>',
  ]);
  assertX04CriticalFail(await runXRay12(caDot0Pdf, deps), 'I10_ca_dot0');

  // #11: Writer bounds (negative redactBoxes normalized, off-page ocrWords dropped, huge widthPt rejected)
  const negRgb = fillRgb(160, 200, 255, 255, 255);
  drawRgbRect(negRgb, 160, 200, 20, 80, 160, 120, 0, 0, 0);
  const wNegPdf = await buildCleanSearchablePdf([{
    widthPt: 612,
    heightPt: 792,
    pixelWidth: 160,
    pixelHeight: 200,
    format: 'rgb_flate',
    data: negRgb,
    redactBoxes: [{ x: 160, y: 120, width: -140, height: -40 }],
    ocrWords: [
      { text: 'SECRET_NEG_BOX', x: 35, y: 90, width: 90, height: 14 },
      { text: 'OFFPAGE_DROPPED', x: -500, y: -500, width: 80, height: 14 },
    ],
  }], { deflateFn: nodeDeflate });
  const wNegLex = await lexAndValidatePdfBytes(wNegPdf, { inflateFn: nodeInflate });
  assert.equal(wNegLex.extracted.hiddenOcrSnippets.length, 0, 'Negative redactBox and off-page word must both be dropped');
  await assert.rejects(() => buildCleanSearchablePdf([{
    widthPt: 1e21,
    heightPt: 792,
    pixelWidth: 64,
    pixelHeight: 64,
    format: 'rgb_flate',
    data: fullWhite,
  }], { deflateFn: nodeDeflate }), /safe PDF limit/);

  // #13: Standalone CR normalization in compute-forensic-suite-hash.mjs
  const { computeForensicSuiteHash } = await import('../scripts/compute-forensic-suite-hash.mjs');
  const tmpHashDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sr-hash-'));
  try {
    fs.mkdirSync(path.join(tmpHashDir, 'forensics'), { recursive: true });
    fs.mkdirSync(path.join(tmpHashDir, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(tmpHashDir, 'package.json'), JSON.stringify({ version: '0.2.0' }));
    fs.writeFileSync(path.join(tmpHashDir, 'forensics', 'verify_external.py'), 'a\nb\n');
    fs.writeFileSync(path.join(tmpHashDir, 'tests', 'fixtures.mjs'), 'c\nd\n');
    const hLf = computeForensicSuiteHash(tmpHashDir).forensic_suite_sha256;
    fs.writeFileSync(path.join(tmpHashDir, 'forensics', 'verify_external.py'), 'a\r\nb\r\n');
    fs.writeFileSync(path.join(tmpHashDir, 'tests', 'fixtures.mjs'), 'c\r\nd\r\n');
    const hCrlf = computeForensicSuiteHash(tmpHashDir).forensic_suite_sha256;
    fs.writeFileSync(path.join(tmpHashDir, 'forensics', 'verify_external.py'), 'a\rb\r');
    fs.writeFileSync(path.join(tmpHashDir, 'tests', 'fixtures.mjs'), 'c\rd\r');
    const hCr = computeForensicSuiteHash(tmpHashDir).forensic_suite_sha256;
    assert.equal(hCrlf, hLf);
    assert.equal(hCr, hLf);
  } finally {
    fs.rmSync(tmpHashDir, { recursive: true, force: true });
  }
});

test('image-core v0.2.1: opaque alpha, PNG iCCP, WebP post-RIFF/thumb, dual-pass, transparent PNG, strip/tilted/joined highlighter X-Ray', () => {
  // 1. Opaque black alpha enforcement
  const a0 = new Uint8ClampedArray(20 * 20 * 4);
  assert.equal(verifyOpaqueBlackRects(a0, 20, 20, [{ x: 2, y: 2, w: 10, h: 10 }]).ok, false);
  const a128 = new Uint8ClampedArray(20 * 20 * 4);
  for (let i = 3; i < a128.length; i += 4) a128[i] = 128;
  const r128 = verifyOpaqueBlackRects(a128, 20, 20, [{ x: 2, y: 2, w: 10, h: 10 }]);
  assert.equal(r128.ok, false);
  assert.equal(r128.nonOpaqueAlphaPixels, 100);
  const a255 = new Uint8ClampedArray(20 * 20 * 4);
  for (let i = 3; i < a255.length; i += 4) a255[i] = 255;
  assert.equal(verifyOpaqueBlackRects(a255, 20, 20, [{ x: 2, y: 2, w: 10, h: 10 }]).ok, true);

  // 2. PNG iCCP chunk
  const makeChunk = (t, d) => {
    const out = Buffer.alloc(12 + d.length);
    out.writeUInt32BE(d.length, 0);
    out.write(t, 4, 'ascii');
    d.copy(out, 8);
    return out;
  };
  const pngIccp = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    makeChunk('IHDR', Buffer.alloc(13)),
    makeChunk('iCCP', Buffer.from('sRGB\0\0\x78\x9c', 'latin1')),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
  const iccpRes = scanImageMetadataCore(pngIccp);
  assert.equal(iccpRes.hasMetadata, true);
  assert.ok(iccpRes.findings.some((f) => f.markerOrChunk === 'iCCP' && f.category === 'ICC Profile'));

  // 3. WebP post-RIFF trailing bytes + embedded JPEG thumbnail in EXIF
  const exifPayload = Buffer.concat([Buffer.from('Exif\0\0II'), Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 16]), Buffer.alloc(10)]);
  const riffBody = Buffer.concat([
    Buffer.from('WEBP', 'ascii'),
    Buffer.from('EXIF', 'ascii'),
    (() => { const b = Buffer.alloc(4); b.writeUInt32LE(exifPayload.length, 0); return b; })(),
    exifPayload,
    exifPayload.length & 1 ? Buffer.alloc(1) : Buffer.alloc(0),
  ]);
  const riffHdr = Buffer.alloc(8);
  riffHdr.write('RIFF', 0, 'ascii');
  riffHdr.writeUInt32LE(riffBody.length, 4);
  const webpPoisoned = Buffer.concat([riffHdr, riffBody, Buffer.alloc(64, 0x42)]);
  const wRes = scanImageMetadataCore(webpPoisoned);
  assert.equal(wRes.hasAcropalypseTrailing, true);
  assert.equal(wRes.trailingBytes, 64);
  assert.equal(wRes.hasEmbeddedThumbnail, true);
  assert.ok(wRes.findings.some((f) => f.markerOrChunk === 'Post-RIFF'));

  // Synthetic highlighter helper matching rendered text pulse texture under translucent black
  const drawStrip = (rgba, w, h, x0, y0, bw, bh, alpha, { transparentBg = false, tilt = 0 } = {}) => {
    for (let y = 0; y < bh; y++) {
      for (let x = 0; x < bw; x++) {
        const px = Math.round(x0 + x);
        const py = Math.round(y0 + y + x * tilt);
        if (px < 0 || py < 0 || px >= w || py >= h) continue;
        // Alternate dense vertical glyph-like strokes (black text) vs background
        const inGlyph = (x % 6 < 2) && (y >= 2 && y < bh - 2) && (y % 4 < 3);
        const srcGray = inGlyph ? 15 : 255;
        const idx = (py * w + px) * 4;
        if (transparentBg) {
          // Only stroke exists on transparent PNG background
          const outA = inGlyph ? 1 : alpha;
          const outR = inGlyph ? Math.round(15 * (1 - alpha)) : 0;
          rgba[idx] = outR; rgba[idx + 1] = outR; rgba[idx + 2] = outR; rgba[idx + 3] = Math.round(outA * 255);
        } else {
          const out = Math.round(srcGray * (1 - alpha));
          rgba[idx] = out; rgba[idx + 1] = out; rgba[idx + 2] = out; rgba[idx + 3] = 255;
        }
      }
    }
  };
  const makeWhite = (w, h) => {
    const b = new Uint8ClampedArray(w * h * 4);
    b.fill(255);
    return b;
  };

  // 4a. Dual dark (0.72) + medium (0.50) leaks both detected
  const dual = makeWhite(320, 180);
  drawStrip(dual, 320, 180, 20, 24, 220, 28, 0.50);
  drawStrip(dual, 320, 180, 20, 96, 220, 28, 0.72);
  const dualRes = analyzeImageHighlighterCore(dual, 320, 180);
  assert.equal(dualRes.hasHighlighterLeak, true);
  assert.ok(dualRes.suspectCount >= 2, `Expected >=2 dual leaks, got ${dualRes.suspectCount}`);

  // 4b. Transparent-background PNG leak
  const trans = new Uint8ClampedArray(320 * 120 * 4);
  drawStrip(trans, 320, 120, 20, 40, 220, 28, 0.72, { transparentBg: true });
  assert.equal(analyzeImageHighlighterCore(trans, 320, 120).hasHighlighterLeak, true);

  // 4c. Single-line 15px translucent strip
  const strip15 = makeWhite(320, 100);
  drawStrip(strip15, 320, 100, 20, 40, 220, 15, 0.72);
  assert.equal(analyzeImageHighlighterCore(strip15, 320, 100).hasHighlighterLeak, true);

  // 4d. Tilted (~3 deg) and two-line joined translucent strokes
  const tilted = makeWhite(360, 140);
  drawStrip(tilted, 360, 140, 20, 50, 240, 28, 0.72, { tilt: 0.055 });
  assert.equal(analyzeImageHighlighterCore(tilted, 360, 140).hasHighlighterLeak, true);

  const joined = makeWhite(320, 160);
  drawStrip(joined, 320, 160, 20, 30, 220, 28, 0.72);
  drawStrip(joined, 320, 160, 20, 92, 220, 28, 0.72);
  drawStrip(joined, 320, 160, 20, 58, 20, 34, 0.72); // left connector creates C-shape with white interior
  assert.equal(analyzeImageHighlighterCore(joined, 320, 160).hasHighlighterLeak, true);

  // 4e. Negative controls: solid opaque #000, all-zero transparent PNG, dark-mode card with white text
  const solid = makeWhite(320, 120);
  for (let y = 24; y < 96; y++) for (let x = 20; x < 300; x++) {
    const i = (y * 320 + x) * 4; solid[i] = solid[i + 1] = solid[i + 2] = 0; solid[i + 3] = 255;
  }
  assert.equal(analyzeImageHighlighterCore(solid, 320, 120).hasHighlighterLeak, false);
  assert.equal(analyzeImageHighlighterCore(new Uint8ClampedArray(120 * 80 * 4), 120, 80).hasHighlighterLeak, false);

  const darkCard = new Uint8ClampedArray(320 * 120 * 4);
  for (let y = 0; y < 120; y++) for (let x = 0; x < 320; x++) {
    const i = (y * 320 + x) * 4;
    const inside = x >= 16 && x < 304 && y >= 16 && y < 104;
    darkCard[i] = inside ? 31 : 20; darkCard[i + 1] = inside ? 38 : 24; darkCard[i + 2] = inside ? 51 : 32; darkCard[i + 3] = 255;
  }
  for (let y = 48; y < 68; y++) for (let x = 32; x < 240; x++) {
    if ((x % 8 < 3) && (y % 5 < 3)) {
      const i = (y * 320 + x) * 4; darkCard[i] = 248; darkCard[i + 1] = 250; darkCard[i + 2] = 252;
    }
  }
  assert.equal(analyzeImageHighlighterCore(darkCard, 320, 120).hasHighlighterLeak, false);
});
