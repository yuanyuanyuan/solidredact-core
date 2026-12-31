/**
 * 12-item PDF X-Ray detector with dual-parser Fail-Closed semantics,
 * default-masked findings, Checked / Not checked manifests, and Try-to-recover probe.
 * Zero DOM, zero network.
 * License: AGPL-3.0-or-later
 */

import { lexAndValidatePdfBytes } from './pdf-lexer.mjs';

export function maskSecret(value, reveal = false) {
  const s = String(value || '').replace(/\s+/g, ' ').trim();
  if (!s) return '';
  if (reveal) return s.slice(0, 120);
  if (s.length <= 2) return '•'.repeat(s.length);
  if (s.length <= 6) return `${s[0]}${'•'.repeat(s.length - 2)}${s[s.length - 1]}`;
  return `${s.slice(0, 2)}${'•'.repeat(Math.min(10, s.length - 4))}${s.slice(-2)}`;
}

function mulMatrix(m1, m2) {
  return [
    m1[0] * m2[0] + m1[2] * m2[1],
    m1[1] * m2[0] + m1[3] * m2[1],
    m1[0] * m2[2] + m1[2] * m2[3],
    m1[1] * m2[2] + m1[3] * m2[3],
    m1[0] * m2[4] + m1[2] * m2[5] + m1[4],
    m1[1] * m2[4] + m1[3] * m2[5] + m1[5],
  ];
}

function transformPt(m, x, y) {
  return [m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]];
}

function boxesIntersect(a, b) {
  return a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1];
}

function rgbLum(args) {
  if (!args || !args.length) return 0;
  if (typeof args[0] === 'string') {
    const s = args[0].trim();
    if (s[0] === '#' && s.length === 7) {
      return (0.2126 * parseInt(s.slice(1, 3), 16) + 0.7152 * parseInt(s.slice(3, 5), 16) + 0.0722 * parseInt(s.slice(5, 7), 16)) / 255;
    }
    const m = s.match(/rgb\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)/i);
    if (m) return (0.2126 * +m[1] + 0.7152 * +m[2] + 0.0722 * +m[3]) / 255;
  }
  const arr = (args.length === 1 && args[0] && typeof args[0].length === 'number') ? args[0] : args;
  let r = Number(arr[0]) || 0;
  let g = Number(arr[1]) || 0;
  let b = Number(arr[2]) || 0;
  if (r > 1 || g > 1 || b > 1) { r /= 255; g /= 255; b /= 255; }
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function grayLum(args) {
  const g = Number(args && args[0]);
  if (!Number.isFinite(g)) return 0;
  return g > 1 ? g / 255 : g;
}

function cmykLum(args) {
  if (!args || args.length < 4) return 0;
  let c = Number(args[0]) || 0, m = Number(args[1]) || 0, y = Number(args[2]) || 0, k = Number(args[3]) || 0;
  if (c > 1 || m > 1 || y > 1 || k > 1) { c /= 100; m /= 100; y /= 100; k /= 100; }
  return 0.2126 * (1 - c) * (1 - k) + 0.7152 * (1 - m) * (1 - k) + 0.0722 * (1 - y) * (1 - k);
}

function computePathBBox(opsArg, coordsArg, ctm, OPS) {
  const ops = Array.isArray(opsArg) ? opsArg : [];
  const coords = coordsArg || [];
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  let ci = 0;
  const add = (px, py) => {
    const pt = transformPt(ctm, px, py);
    if (pt[0] < minX) minX = pt[0];
    if (pt[1] < minY) minY = pt[1];
    if (pt[0] > maxX) maxX = pt[0];
    if (pt[1] > maxY) maxY = pt[1];
  };
  for (let i = 0; i < ops.length; i++) {
    const op = ops[i];
    if (op === OPS.moveTo || op === OPS.lineTo) { add(coords[ci], coords[ci + 1]); ci += 2; }
    else if (op === OPS.curveTo) { add(coords[ci], coords[ci + 1]); add(coords[ci + 2], coords[ci + 3]); add(coords[ci + 4], coords[ci + 5]); ci += 6; }
    else if (op === OPS.curveTo2 || op === OPS.curveTo3) { add(coords[ci], coords[ci + 1]); add(coords[ci + 2], coords[ci + 3]); ci += 4; }
    else if (op === OPS.rectangle) {
      const rx = coords[ci], ry = coords[ci + 1], rw = coords[ci + 2], rh = coords[ci + 3];
      add(rx, ry); add(rx + rw, ry); add(rx + rw, ry + rh); add(rx, ry + rh);
      ci += 4;
    }
  }
  return Number.isFinite(minX) ? [minX, minY, maxX, maxY] : null;
}

function glyphText(glyphs) {
  if (!Array.isArray(glyphs)) return '';
  let out = '';
  for (let i = 0; i < glyphs.length; i++) {
    const g = glyphs[i];
    if (g && typeof g === 'object') {
      if (typeof g.unicode === 'string') out += g.unicode;
      else if (typeof g.fontChar === 'string') out += g.fontChar;
    }
  }
  return out;
}

export function inspectOpList(opList, textContent, viewBox, OPS, reveal = false) {
  const fnArray = opList.fnArray || [];
  const argsArray = opList.argsArray || [];
  const mb = Array.isArray(viewBox) && viewBox.length === 4 ? viewBox : [0, 0, 612, 792];
  let gs = {
    ctm: [1, 0, 0, 1, 0, 0],
    fillLum: 0,
    strokeLum: 0,
    lineWidth: 1,
    textMode: 0,
    textMatrix: [1, 0, 0, 1, 0, 0],
    textLineMatrix: [1, 0, 0, 1, 0, 0],
    leading: 0,
    fontSize: 12,
    fillAlpha: 1,
  };
  const stack = [];
  let pendingBBox = null;
  let inFormDepth = 0;

  const darkOverlays = [];
  const textRuns = [];
  const hiddenOcr = [];
  const microTexts = [];
  const offpageTexts = [];
  const camoTexts = [];
  const formXObjectTextHits = [];

  for (let i = 0; i < fnArray.length; i++) {
    const fn = fnArray[i];
    const args = argsArray[i];
    if (fn === OPS.save) {
      stack.push({ ...gs, ctm: gs.ctm.slice(), textMatrix: gs.textMatrix.slice(), textLineMatrix: gs.textLineMatrix.slice() });
    } else if (fn === OPS.restore) {
      if (stack.length) gs = stack.pop();
      pendingBBox = null;
    } else if (fn === OPS.transform) {
      gs.ctm = mulMatrix(gs.ctm, args);
    } else if (fn === OPS.paintFormXObjectBegin) {
      inFormDepth++;
      stack.push({ ...gs, ctm: gs.ctm.slice(), textMatrix: gs.textMatrix.slice(), textLineMatrix: gs.textLineMatrix.slice() });
      if (args && Array.isArray(args[0]) && args[0].length === 6) gs.ctm = mulMatrix(gs.ctm, args[0]);
    } else if (fn === OPS.paintFormXObjectEnd) {
      inFormDepth = Math.max(0, inFormDepth - 1);
      if (stack.length) gs = stack.pop();
    } else if (fn === OPS.setGState && Array.isArray(args && args[0])) {
      for (const pair of args[0]) {
        if (pair && pair[0] === 'ca' && typeof pair[1] === 'number') gs.fillAlpha = pair[1];
      }
    } else if (fn === OPS.setFillRGBColor) gs.fillLum = rgbLum(args);
    else if (fn === OPS.setFillGray) gs.fillLum = grayLum(args);
    else if (fn === OPS.setFillCMYKColor) gs.fillLum = cmykLum(args);
    else if (fn === OPS.setStrokeRGBColor) gs.strokeLum = rgbLum(args);
    else if (fn === OPS.setStrokeGray) gs.strokeLum = grayLum(args);
    else if (fn === OPS.setStrokeCMYKColor) gs.strokeLum = cmykLum(args);
    else if (fn === OPS.setLineWidth) gs.lineWidth = Number(args && args[0]) || 1;
    else if (fn === OPS.setTextRenderingMode) gs.textMode = Number(args && args[0]) || 0;
    else if (fn === OPS.setFont) gs.fontSize = Math.abs(Number(args && args[1]) || 12);
    else if (fn === OPS.beginText) { gs.textMatrix = [1, 0, 0, 1, 0, 0]; gs.textLineMatrix = [1, 0, 0, 1, 0, 0]; }
    else if (fn === OPS.setTextMatrix && args && args.length >= 6) {
      gs.textMatrix = args.slice(0, 6); gs.textLineMatrix = args.slice(0, 6);
    } else if (fn === OPS.moveText) {
      gs.textLineMatrix = mulMatrix(gs.textLineMatrix, [1, 0, 0, 1, Number(args[0]) || 0, Number(args[1]) || 0]);
      gs.textMatrix = gs.textLineMatrix.slice();
    } else if (fn === OPS.setLeading) gs.leading = Number(args[0]) || 0;
    else if (fn === OPS.moveSetLeading) {
      gs.leading = -(Number(args[1]) || 0);
      gs.textLineMatrix = mulMatrix(gs.textLineMatrix, [1, 0, 0, 1, Number(args[0]) || 0, Number(args[1]) || 0]);
      gs.textMatrix = gs.textLineMatrix.slice();
    } else if (fn === OPS.nextLine) {
      gs.textLineMatrix = mulMatrix(gs.textLineMatrix, [1, 0, 0, 1, 0, -gs.leading]);
      gs.textMatrix = gs.textLineMatrix.slice();
    } else if (
      fn === OPS.showText || fn === OPS.showSpacedText ||
      fn === OPS.nextLineShowText || fn === OPS.nextLineSetSpacingShowText
    ) {
      if (fn === OPS.nextLineShowText || fn === OPS.nextLineSetSpacingShowText) {
        gs.textLineMatrix = mulMatrix(gs.textLineMatrix, [1, 0, 0, 1, 0, -gs.leading]);
        gs.textMatrix = gs.textLineMatrix.slice();
      }
      const glyphs = (fn === OPS.nextLineSetSpacingShowText && args.length > 2) ? args[2] : args[0];
      const str = glyphText(glyphs).trim();
      if (!str) continue;
      const tm = mulMatrix(gs.ctm, gs.textMatrix);
      const x = tm[4], y = tm[5];
      const effSize = Math.max(Math.hypot(tm[2], tm[3]) || gs.fontSize || 12, 0.01);
      const w = Math.max(effSize * 0.52 * str.length, 4);
      const bbox = [x, y - 0.2 * effSize, x + w, y + 0.85 * effSize];
      const scaledFont = gs.fontSize * (Math.hypot(tm[2], tm[3]) || 1);

      if (gs.textMode === 3) hiddenOcr.push({ raw: str, text: maskSecret(str, reveal) });
      if (scaledFont < 2.2) microTexts.push({ size: Number(scaledFont.toFixed(2)), raw: str, text: maskSecret(str, reveal) });
      if (x < mb[0] - 2 || x > mb[2] + 2 || y < mb[1] - 2 || y > mb[3] + 2) {
        offpageTexts.push({ x: Number(x.toFixed(1)), y: Number(y.toFixed(1)), raw: str, text: maskSecret(str, reveal) });
      }
      if (gs.fillAlpha < 0.05) {
        camoTexts.push({ reason: 'zero_alpha', raw: str, text: maskSecret(str, reveal) });
      } else if (gs.fillLum > 0.96) {
        const onDarkBg = darkOverlays.some((ov) => ov.opIndex < i && boxesIntersect(ov.bbox, bbox));
        if (!onDarkBg) {
          camoTexts.push({ reason: 'white_on_light', raw: str, text: maskSecret(str, reveal) });
        }
      }
      if (inFormDepth > 0) {
        formXObjectTextHits.push({ opIndex: i, raw: str, text: maskSecret(str, reveal) });
      }
      textRuns.push({ opIndex: i, fillLum: gs.fillLum, textMode: gs.textMode, str, bbox, x, y });
    } else if (fn === OPS.constructPath) {
      pendingBBox = computePathBBox(args[0], args[1], gs.ctm, OPS);
    } else if (
      fn === OPS.fill || fn === OPS.eoFill || fn === OPS.fillStroke ||
      fn === OPS.eoFillStroke || fn === OPS.closeFillStroke || fn === OPS.closeEOFillStroke
    ) {
      if (pendingBBox) {
        const bw = pendingBBox[2] - pendingBBox[0];
        const bh = pendingBBox[3] - pendingBBox[1];
        if (gs.fillLum < 0.15 && bw >= 8 && bh >= 6) {
          darkOverlays.push({ opIndex: i, bbox: pendingBBox, kind: 'fill' });
        }
      }
      pendingBBox = null;
    } else if (fn === OPS.stroke || fn === OPS.closeStroke) {
      if (pendingBBox) {
        const scaleAvg = (Math.hypot(gs.ctm[0], gs.ctm[1]) + Math.hypot(gs.ctm[2], gs.ctm[3])) / 2;
        const lw = gs.lineWidth * (scaleAvg || 1);
        const pad = lw / 2;
        const sBox = [pendingBBox[0] - pad, pendingBBox[1] - pad, pendingBBox[2] + pad, pendingBBox[3] + pad];
        if (gs.strokeLum < 0.15 && lw >= 6 && (sBox[2] - sBox[0]) >= 8 && (sBox[3] - sBox[1]) >= 6) {
          darkOverlays.push({ opIndex: i, bbox: sBox, kind: 'stroke' });
        }
      }
      pendingBBox = null;
    } else if (fn === OPS.endPath) {
      pendingBBox = null;
    }
  }

  const tcItems = (textContent && Array.isArray(textContent.items)) ? textContent.items : [];
  const tcBoxes = [];
  for (let t = 0; t < tcItems.length; t++) {
    const it = tcItems[t];
    if (!it || typeof it.str !== 'string' || !it.str.trim() || !Array.isArray(it.transform)) continue;
    const tx = it.transform[4], ty = it.transform[5];
    const th = Math.max(Math.abs(it.height || Math.hypot(it.transform[2], it.transform[3]) || 10), 4);
    const tw = Math.max(Math.abs(it.width || 4), 4);
    tcBoxes.push({ str: it.str.trim(), x: tx, y: ty, bbox: [tx, ty - 0.2 * th, tx + tw, ty + 0.85 * th], matched: false });
  }
  for (const run of textRuns) {
    let best = -1, bestD = Infinity;
    for (let c = 0; c < tcBoxes.length; c++) {
      if (tcBoxes[c].matched) continue;
      const d = Math.hypot(tcBoxes[c].x - run.x, tcBoxes[c].y - run.y);
      if (d < 18 && d < bestD) { bestD = d; best = c; }
    }
    if (best >= 0) { tcBoxes[best].matched = true; run.bbox = tcBoxes[best].bbox; }
  }

  const fakeOverlays = [];
  for (const ov of darkOverlays) {
    for (const tr of textRuns) {
      if (ov.opIndex > tr.opIndex && tr.fillLum < 0.65 && boxesIntersect(ov.bbox, tr.bbox)) {
        fakeOverlays.push({ kind: ov.kind, raw: tr.str, text: maskSecret(tr.str, reveal) });
        break;
      }
    }
  }

  return {
    visibleTextOps: textRuns.length - hiddenOcr.length,
    hiddenOcr,
    microTexts,
    offpageTexts,
    camoTexts,
    fakeOverlays,
    formXObjectTextHits,
    tcBoxes,
    textRuns,
  };
}

export async function runXRay12(inputBytes, deps = {}, opts = {}) {
  const reveal = Boolean(opts.reveal);
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
  const lex = await lexAndValidatePdfBytes(bytes, { inflateFn: deps.inflateFn });

  const checked = [];
  const notChecked = [...lex.notChecked];
  const failClosedReasons = [...lex.failClosedReasons];

  let pdfjsOk = false;
  let pdfjsErr = null;
  let pdflibOk = false;
  let pdflibErr = null;

  let numPages = 0;
  let pdfjsMeta = null;
  let pdfjsOutlines = null;
  const pageAgg = {
    visibleTextOps: 0,
    hiddenOcr: [],
    microTexts: [],
    offpageTexts: [],
    camoTexts: [],
    fakeOverlays: [],
    annotOverlays: [],
    linkUris: [],
    widgetCount: 0,
    formXObjectTextHits: [],
    totalTcBoxes: 0,
  };

  // Parser 1: pdf.js
  if (deps.pdfjsLib) {
    let doc = null;
    try {
      doc = await deps.pdfjsLib.getDocument({ data: bytes.slice(), disableWorker: deps.disableWorker !== false, verbosity: 0 }).promise;
      numPages = doc.numPages;
      pdfjsOk = true;
      const OPS = deps.pdfjsLib.OPS;
      for (let p = 1; p <= numPages; p++) {
        const page = await doc.getPage(p);
        const vp = page.getViewport({ scale: 1 });
        const tc = await page.getTextContent();
        const opList = await page.getOperatorList();
        const res = inspectOpList(opList, tc, vp.viewBox || [0, 0, vp.width, vp.height], OPS, reveal);
        pageAgg.visibleTextOps += res.visibleTextOps;
        pageAgg.hiddenOcr.push(...res.hiddenOcr.map((h) => ({ ...h, page: p })));
        pageAgg.microTexts.push(...res.microTexts.map((h) => ({ ...h, page: p })));
        pageAgg.offpageTexts.push(...res.offpageTexts.map((h) => ({ ...h, page: p })));
        pageAgg.camoTexts.push(...res.camoTexts.map((h) => ({ ...h, page: p })));
        pageAgg.fakeOverlays.push(...res.fakeOverlays.map((h) => ({ ...h, page: p })));
        pageAgg.formXObjectTextHits.push(...res.formXObjectTextHits.map((h) => ({ ...h, page: p })));
        pageAgg.totalTcBoxes += res.tcBoxes.length;

        let annots = [];
        try { annots = await page.getAnnotations(); } catch { annots = []; }
        for (const a of annots) {
          const sub = String(a && a.subtype || '').toLowerCase();
          if (sub === 'widget') pageAgg.widgetCount++;
          if (sub === 'link' && a.url) pageAgg.linkUris.push({ page: p, raw: a.url, text: maskSecret(a.url, reveal) });
          if (sub === 'square' || sub === 'highlight' || sub === 'ink' || sub === 'redact' || sub === 'freetext') {
            if (Array.isArray(a.rect) && a.rect.length === 4) {
              const rBox = [Math.min(a.rect[0], a.rect[2]), Math.min(a.rect[1], a.rect[3]), Math.max(a.rect[0], a.rect[2]), Math.max(a.rect[1], a.rect[3])];
              const overlaps = res.tcBoxes.filter((tb) => boxesIntersect(rBox, tb.bbox));
              if (overlaps.length > 0 || sub === 'redact') {
                pageAgg.annotOverlays.push({
                  page: p,
                  subtype: a.subtype,
                  overlapsText: overlaps.length > 0,
                  coveredText: overlaps.map((o) => o.str).join(' '),
                });
              }
            }
          }
        }
        page.cleanup();
      }
      try { pdfjsMeta = await doc.getMetadata(); } catch {}
      try { pdfjsOutlines = await doc.getOutline(); } catch {}
    } catch (e) {
      pdfjsErr = e && e.message ? e.message : String(e);
      if (/password/i.test(pdfjsErr)) failClosedReasons.push('pdfjs_password_required');
      else failClosedReasons.push('pdfjs_parse_error');
      notChecked.push('pdfjs_layout_analysis');
    } finally {
      if (doc) try { await doc.destroy(); } catch {}
    }
  } else {
    notChecked.push('pdfjs_not_provided');
  }

  // Optional Parser 3: pdf-lib (used when available in Node tests; lexer serves as Parser 2 in browser builds)
  let plInfoCount = 0, plHasXmp = false, plHasOutlines = false, plHasAcroForm = false;
  let plHasEmbedded = false, plWidgetCount = 0, plHasJS = false, plHasOC = false, plPageCount = 0, plAnnotOverlays = 0;
  if (deps.PDFLib) {
    try {
      const { PDFDocument, PDFName } = deps.PDFLib;
      const pdoc = await PDFDocument.load(bytes.slice(), { ignoreEncryption: true, throwOnInvalidObject: true, updateMetadata: false });
      pdflibOk = true;
      plPageCount = pdoc.getPageCount();
      const infoRef = pdoc.context.trailerInfo.Info;
      if (infoRef) {
        const infoDict = pdoc.context.lookup(infoRef);
        plInfoCount = (infoDict && typeof infoDict.entries === 'function') ? infoDict.entries().length : 1;
      }
      plHasXmp = Boolean(pdoc.catalog.get(PDFName.of('Metadata')));
      plHasOutlines = Boolean(pdoc.catalog.get(PDFName.of('Outlines')));
      plHasAcroForm = Boolean(pdoc.catalog.get(PDFName.of('AcroForm')));
      plHasEmbedded = Boolean(pdoc.catalog.get(PDFName.of('AF')));
      const namesRef = pdoc.catalog.get(PDFName.of('Names'));
      if (namesRef) {
        const nd = pdoc.context.lookup(namesRef);
        if (nd && typeof nd.get === 'function') {
          if (nd.get(PDFName.of('EmbeddedFiles'))) plHasEmbedded = true;
          if (nd.get(PDFName.of('JavaScript'))) plHasJS = true;
        }
      }
      if (pdoc.catalog.get(PDFName.of('OpenAction')) || pdoc.catalog.get(PDFName.of('AA'))) plHasJS = true;
      if (pdoc.catalog.get(PDFName.of('OCProperties'))) plHasOC = true;
      for (const pg of pdoc.getPages()) {
        const aRef = pg.node.get(PDFName.of('Annots'));
        if (!aRef) continue;
        const arr = pdoc.context.lookup(aRef);
        if (!arr || typeof arr.asArray !== 'function') continue;
        for (const item of arr.asArray()) {
          const d = pdoc.context.lookup(item);
          const sub = d && typeof d.get === 'function' ? String(d.get(PDFName.of('Subtype')) || '') : '';
          if (sub === '/Widget') plWidgetCount++;
          else if (sub === '/FileAttachment') plHasEmbedded = true;
          else if (/\/(Square|Highlight|Ink|Redact)/.test(sub)) plAnnotOverlays++;
        }
      }
    } catch (e) {
      pdflibErr = e && e.message ? e.message : String(e);
      if (/encrypt/i.test(pdflibErr)) failClosedReasons.push('pdflib_encrypted');
      else failClosedReasons.push('pdflib_parse_error');
      notChecked.push('pdflib_object_graph');
    }
  }

  // Dual-parser agreement checks (pdf.js vs lexer, and vs pdf-lib when present)
  if (pdfjsOk && pdflibOk && numPages !== plPageCount) {
    failClosedReasons.push(`page_count_mismatch:pdfjs=${numPages},pdflib=${plPageCount}`);
  }
  if (pdfjsOk && lex.ok && lex.pageCountEstimate > 0 && numPages !== lex.pageCountEstimate) {
    failClosedReasons.push(`page_count_mismatch:pdfjs=${numPages},lexer=${lex.pageCountEstimate}`);
  }
  if (lex.hasEncrypt) failClosedReasons.push('encrypted_pdf');

  const uniqueFC = [...new Set(failClosedReasons)];
  const isFailClosed = uniqueFC.length > 0 || (lex.unsupportedFilters && lex.unsupportedFilters.length > 0);

  const syntheticMetaKeys = new Set(['PDFFormatVersion', 'IsAcroFormPresent', 'IsXFAPresent', 'IsLinearized', 'IsCollectionPresent', 'IsSignaturesPresent']);
  const pdfjsRealInfoEntries = (pdfjsMeta && pdfjsMeta.info)
    ? Object.entries(pdfjsMeta.info)
        .filter(([k, v]) => !syntheticMetaKeys.has(k) && String(v || '').trim() !== '')
        .map(([k, v]) => ({ key: k, value: String(v) }))
    : [];
  const mergedInfoEntries = pdfjsRealInfoEntries.length ? pdfjsRealInfoEntries : (lex.extracted?.infoEntries || []);

  const makeCheck = (id, title, severity, hit, count, detail, samples = [], forceNotChecked = false) => {
    if (forceNotChecked) {
      notChecked.push(id);
      return { id, title, severity, status: 'not_checked', count: 0, detail, samples: [] };
    }
    checked.push(id);
    return { id, title, severity, status: hit ? 'fail' : 'pass', count, detail, samples: samples.slice(0, 5) };
  };

  const parserDown = !pdfjsOk;
  const f = lex.flags || {};
  const hasDigitalSignature = Boolean(lex.hasDigitalSignature || f.hasDigitalSignature);
  const hasIncrementalRevisions = (!lex.isLinearized && lex.eofCount > 1) || lex.hasPrev || lex.eofCount > 2;
  const signatureShadowRisk = Boolean(hasDigitalSignature && hasIncrementalRevisions);
  const hasClipPath = Boolean(f.hasClipPath);
  const advisories = [];
  if (hasDigitalSignature) advisories.push('digital_signature_present');
  if (signatureShadowRisk) advisories.push('signature_shadow_update_risk');
  if (hasClipPath) advisories.push('clipped_image_path_present');

  const checks = [
    makeCheck('X01_selectable_text', 'Selectable Text Layer', 'info',
      pageAgg.visibleTextOps > 0 || pageAgg.totalTcBoxes > 0,
      Math.max(pageAgg.visibleTextOps, pageAgg.totalTcBoxes),
      `Visible text ops=${pageAgg.visibleTextOps}, extracted items=${pageAgg.totalTcBoxes}`,
      [], parserDown),
    makeCheck('X02_fake_black_overlay', 'Fake Black-Box Overlays (Z-Order)', 'critical',
      pageAgg.fakeOverlays.length > 0,
      pageAgg.fakeOverlays.length,
      pageAgg.fakeOverlays.length ? `${pageAgg.fakeOverlays.length} dark overlay(s) painted above readable text` : '0 fake overlays',
      pageAgg.fakeOverlays.map((h) => h.text), parserDown),
    makeCheck('X03_annotation_overlay', 'Annotation Overlays (Square/Highlight/Redact)', 'critical',
      pageAgg.annotOverlays.length > 0 || Boolean(f.hasSuspiciousAnnots) || plAnnotOverlays > 0,
      Math.max(pageAgg.annotOverlays.length, plAnnotOverlays, f.suspiciousAnnotCount || 0),
      `Suspicious annotations: pdf.js=${pageAgg.annotOverlays.length}, lexer=${f.suspiciousAnnotCount || 0}`,
      pageAgg.annotOverlays.filter((a) => a.coveredText).map((a) => maskSecret(a.coveredText, reveal)), false),
    makeCheck('X04_hidden_ocr_3tr', 'Invisible 3 Tr OCR Text Layer', 'critical',
      pageAgg.hiddenOcr.length > 0 || (f.hiddenOcrOpsRaw || 0) > 0,
      Math.max(pageAgg.hiddenOcr.length, f.hiddenOcrOpsRaw || 0),
      `Hidden 3 Tr ops: pdf.js=${pageAgg.hiddenOcr.length}, lexer=${f.hiddenOcrOpsRaw || 0}`,
      pageAgg.hiddenOcr.length ? pageAgg.hiddenOcr.map((h) => h.text) : (lex.extracted?.hiddenOcrSnippets || []).map((s) => maskSecret(s, reveal)), false),
    makeCheck('X05_micro_clipped_camo_text', 'Micro (<2.2pt), Off-Page & Camouflage Text', 'high',
      (pageAgg.microTexts.length + pageAgg.offpageTexts.length + pageAgg.camoTexts.length + (f.microTextRaw || 0)) > 0,
      pageAgg.microTexts.length + pageAgg.offpageTexts.length + pageAgg.camoTexts.length,
      `micro=${pageAgg.microTexts.length}, offpage=${pageAgg.offpageTexts.length}, camo=${pageAgg.camoTexts.length}`,
      [...pageAgg.microTexts, ...pageAgg.offpageTexts, ...pageAgg.camoTexts].map((x) => x.text), parserDown),
    makeCheck('X06_metadata_info_xmp', 'Document Metadata (/Info & XMP)', 'high',
      plInfoCount > 0 || mergedInfoEntries.length > 0 || plHasXmp || Boolean(f.hasInfo) || Boolean(f.hasXmp),
      mergedInfoEntries.length + (plHasXmp || f.hasXmp ? 1 : 0),
      `Info entries=${mergedInfoEntries.length}, XMP=${Boolean(plHasXmp || f.hasXmp)}`,
      mergedInfoEntries.map((e) => `${e.key}: ${maskSecret(e.value, reveal)}`), false),
    makeCheck('X07_incremental_revisions', 'Incremental Revision History (%%EOF / Prev)', 'critical',
      hasIncrementalRevisions,
      lex.eofCount,
      `%%EOF=${lex.eofCount}, Linearized=${lex.isLinearized}, /Prev=${lex.hasPrev}${signatureShadowRisk ? ' — SIGNED PDF with post-signature incremental update (Shadow Attack risk)' : ''}`,
      (lex.extracted?.priorRevSnippets || []).map((s) => maskSecret(s, reveal)), false),
    makeCheck('X08_acroform_widgets', 'AcroForm Fields & Widget Annotations', 'critical',
      plHasAcroForm || Boolean(f.hasAcroForm) || plWidgetCount > 0 || pageAgg.widgetCount > 0 || Boolean(f.hasWidgets),
      Math.max(plWidgetCount, pageAgg.widgetCount, f.widgetCount || 0, (plHasAcroForm || f.hasAcroForm) ? 1 : 0),
      `AcroForm=${Boolean(plHasAcroForm || f.hasAcroForm)}, widgets=${Math.max(plWidgetCount, pageAgg.widgetCount, f.widgetCount || 0)}${hasDigitalSignature ? ', DigitalSig=true (redaction/rewrite invalidates signature)' : ''}`,
      (lex.extracted?.formValues || []).map((s) => maskSecret(s, reveal)), false),
    makeCheck('X09_outlines_and_links', 'Bookmarks (/Outlines) & URI Links', 'high',
      plHasOutlines || (Array.isArray(pdfjsOutlines) && pdfjsOutlines.length > 0) || Boolean(f.hasOutlines) || pageAgg.linkUris.length > 0 || Boolean(f.hasUriLinks),
      pageAgg.linkUris.length + ((plHasOutlines || f.hasOutlines) ? 1 : 0),
      `Outlines=${Boolean(plHasOutlines || f.hasOutlines)}, URIs=${Math.max(pageAgg.linkUris.length, f.uriCount || 0)}`,
      [
        ...(lex.extracted?.outlineTitles || []).map((t) => maskSecret(t, reveal)),
        ...pageAgg.linkUris.map((u) => u.text),
      ], false),
    makeCheck('X10_embedded_files', 'Embedded File Attachments', 'critical',
      plHasEmbedded || Boolean(f.hasEmbeddedFiles),
      (plHasEmbedded || f.hasEmbeddedFiles) ? 1 : 0,
      `EmbeddedFiles/AF/FileAttachment=${Boolean(plHasEmbedded || f.hasEmbeddedFiles)}`,
      (lex.extracted?.embeddedNames || []).map((s) => maskSecret(s, reveal)), false),
    makeCheck('X11_scripts_actualtext_layers', 'JavaScript, /ActualText & Hidden OCG Layers', 'high',
      plHasJS || Boolean(f.hasJavaScript) || Boolean(f.hasActualText) || plHasOC || Boolean(f.hasOCProperties),
      (plHasJS || f.hasJavaScript ? 1 : 0) + (f.hasActualText ? 1 : 0) + (plHasOC || f.hasOCProperties ? 1 : 0),
      `JS/Action=${Boolean(plHasJS || f.hasJavaScript)}, ActualText=${Boolean(f.hasActualText)}, OCG=${Boolean(plHasOC || f.hasOCProperties)}`,
      (lex.extracted?.actualTexts || []).map((s) => maskSecret(s, reveal)), false),
    makeCheck('X12_objstm_formxobj_fonts', 'ObjStm, Nested Form XObjects, Type3 & ToUnicode', 'high',
      (lex.hasObjStm && (f.hasWidgets || f.hasAcroForm || f.hasOutlines || f.hasEmbeddedFiles)) ||
      Boolean(f.hasFormXObject) || Boolean(f.rawOverlayInFormXObj) || Boolean(f.hasType3) || Boolean(f.hasToUnicode),
      (f.hasFormXObject ? 1 : 0) + (f.hasType3 ? 1 : 0) + (f.hasToUnicode ? 1 : 0) + (lex.hasObjStm ? 1 : 0),
      `ObjStm=${lex.hasObjStm}, FormXObj=${Boolean(f.hasFormXObject)} (rawOverlay=${Boolean(f.rawOverlayInFormXObj)}), Type3=${Boolean(f.hasType3)}, ToUnicode=${Boolean(f.hasToUnicode)}`,
      pageAgg.formXObjectTextHits.map((h) => h.text), false),
  ];

  // Always explicitly disclose what text/structure X-Ray cannot verify
  notChecked.push('raster_baked_text_ocr');

  const riskFailures = checks.filter((c) => c.severity !== 'info' && c.status === 'fail');
  const verdict = isFailClosed
    ? 'NOT_CHECKED_FAIL_CLOSED'
    : (riskFailures.length > 0 ? 'LEAKS_FOUND' : 'CLEAN');

  // Collect structured recoverable findings for Try-to-recover probe
  const recoverable = [];
  const pushRec = (source, page, val) => {
    const clean = String(val || '').trim();
    if (!clean) return;
    if (recoverable.some((r) => r.source === source && r.raw === clean)) return;
    recoverable.push({ source, page: page || 0, raw: clean, value: maskSecret(clean, reveal) });
  };
  for (const h of pageAgg.fakeOverlays) pushRec('under_black_box', h.page, h.raw);
  for (const a of pageAgg.annotOverlays) if (a.coveredText) pushRec(`annot_${a.subtype}`, a.page, a.coveredText);
  for (const h of pageAgg.hiddenOcr) pushRec('hidden_ocr_3tr', h.page, h.raw);
  for (const s of (lex.extracted?.hiddenOcrSnippets || [])) pushRec('hidden_ocr_3tr', 0, s);
  for (const m of pageAgg.microTexts) pushRec('micro_text', m.page, m.raw);
  for (const o of pageAgg.offpageTexts) pushRec('offpage_text', o.page, o.raw);
  for (const c of pageAgg.camoTexts) pushRec('camo_text', c.page, c.raw);
  for (const e of mergedInfoEntries) pushRec(`metadata_${e.key}`, 0, e.value);
  if (lex.extracted?.xmpText) pushRec('metadata_xmp', 0, lex.extracted.xmpText);
  for (const t of (lex.extracted?.outlineTitles || [])) pushRec('bookmark_outline', 0, t);
  for (const v of (lex.extracted?.formValues || [])) pushRec('form_field', 0, v);
  for (const ac of (lex.extracted?.annotContents || [])) pushRec('annot_contents', 0, ac);
  for (const en of (lex.extracted?.embeddedNames || [])) pushRec('embedded_file', 0, en);
  for (const u of (lex.extracted?.uriLinks || [])) pushRec('uri_link', 0, u);
  for (const at of (lex.extracted?.actualTexts || [])) pushRec('actual_text', 0, at);
  for (const pr of (lex.extracted?.priorRevSnippets || [])) pushRec('prior_revision', 0, pr);
  for (const fx of pageAgg.formXObjectTextHits) pushRec('form_xobject', fx.page, fx.raw);

  return {
    verdict,
    failClosed: isFailClosed,
    failClosedReasons: uniqueFC,
    riskFailureCount: riskFailures.length,
    failedIds: riskFailures.map((c) => c.id),
    numPages: numPages || lex.pageCountEstimate || 0,
    byteLength: bytes.length,
    hasDigitalSignature,
    signatureShadowRisk,
    hasClipPath,
    advisories,
    parsers: {
      lexer: { ok: lex.ok, pages: lex.pageCountEstimate, streamCount: lex.streamCount, eofCount: lex.eofCount, hasEncrypt: lex.hasEncrypt, unsupportedFilters: (lex.unsupportedFilters || []).length },
      pdfjs: { ok: pdfjsOk, pages: numPages, error: pdfjsErr },
      pdflib: deps.PDFLib ? { ok: pdflibOk, pages: plPageCount, error: pdflibErr } : { ok: false, skipped: true },
    },
    checked: [...new Set(checked)],
    notChecked: [...new Set(notChecked)],
    recoverableCount: recoverable.length,
    recoverable: recoverable.map(({ source, page, value }) => ({ source, page, value })),
    checks,
  };
}

export async function tryRecoverHiddenData(inputBytes, deps = {}, opts = {}) {
  const reveal = Boolean(opts.reveal);
  const xray = await runXRay12(inputBytes, deps, { reveal });
  return {
    verdict: xray.verdict,
    failClosed: xray.failClosed,
    failClosedReasons: xray.failClosedReasons,
    recoveredCount: xray.recoverableCount,
    items: xray.recoverable,
    revealed: reveal,
    notChecked: xray.notChecked,
  };
}
