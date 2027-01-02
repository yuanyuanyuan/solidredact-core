/**
 * Pure-JS ISO 32000-1 single-revision clean bitmap & searchable PDF builders.
 * Emits 1 %%EOF and 0 /Info, /Metadata, /Outlines, /AcroForm, /EmbeddedFiles,
 * /JavaScript, or /Producer objects. Zero DOM, zero network, zero pdf-lib dependency.
 * License: AGPL-3.0-or-later
 */

const WINANSI_EXT_MAP = new Map([
  [0x20ac, 0x80], // €
  [0x201a, 0x82], // ‚
  [0x0192, 0x83], // ƒ
  [0x201e, 0x84], // „
  [0x2026, 0x85], // …
  [0x2020, 0x86], // †
  [0x2021, 0x87], // ‡
  [0x02c6, 0x88], // ˆ
  [0x2030, 0x89], // ‰
  [0x0160, 0x8a], // Š
  [0x2039, 0x8b], // ‹
  [0x0152, 0x8c], // Œ
  [0x017d, 0x8e], // Ž
  [0x2018, 0x91], // ‘
  [0x2019, 0x92], // ’
  [0x201c, 0x93], // “
  [0x201d, 0x94], // ”
  [0x2022, 0x95], // •
  [0x2013, 0x96], // –
  [0x2014, 0x97], // —
  [0x02dc, 0x98], // ˜
  [0x2122, 0x99], // ™
  [0x0161, 0x9a], // š
  [0x203a, 0x9b], // ›
  [0x0153, 0x9c], // œ
  [0x017e, 0x9e], // ž
  [0x0178, 0x9f], // Ÿ
]);

function encodeAscii(str) {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
  return out;
}

function concatBytes(chunks) {
  let total = 0;
  for (let i = 0; i < chunks.length; i++) total += chunks[i].length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (let i = 0; i < chunks.length; i++) {
    out.set(chunks[i], pos);
    pos += chunks[i].length;
  }
  return out;
}

async function deflateBytes(raw, customDeflateFn) {
  if (typeof customDeflateFn === 'function') {
    const res = await customDeflateFn(raw);
    return res instanceof Uint8Array ? res : new Uint8Array(res);
  }
  if (typeof CompressionStream === 'function') {
    const stream = new Blob([raw]).stream().pipeThrough(new CompressionStream('deflate'));
    const ab = await new Response(stream).arrayBuffer();
    return new Uint8Array(ab);
  }
  throw new Error('No deflate compressor available; provide opts.deflateFn in non-browser runtimes.');
}

function fmtNum(n) {
  const v = Number(n);
  if (!Number.isFinite(v) || Math.abs(v) > 1e7) {
    throw new Error(`PDF numeric value out of safe range: ${n}`);
  }
  const rounded = Math.round(v * 100) / 100;
  if (Object.is(rounded, -0)) return '0';
  return Number.isInteger(rounded) ? String(rounded) : rounded.toFixed(2).replace(/\.?0+$/, '');
}

function clamp(v, min, max) {
  if (v < min) return min;
  if (v > max) return max;
  return v;
}

const HELVETICA_ASCII_WIDTHS = [
  278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
  556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
  1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
  667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
  333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
  556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

/**
 * Sanitize and encode text into a 7-bit ASCII PDF literal body using WinAnsiEncoding.
 * Control chars collapse to spaces. Bytes >= 0x80 are emitted as 3-digit octal escapes.
 * Unrepresentable Unicode code points are skipped cleanly.
 * @param {string} text
 * @returns {{ escaped: string, byteLength: number, emWidth: number }}
 */
export function encodeWinAnsiPdfLiteral(text) {
  const cleaned = String(text ?? '').replace(/[\x00-\x1f\x7f]+/g, ' ').trim();
  if (!cleaned) return { escaped: '', byteLength: 0, emWidth: 0 };
  let escaped = '';
  let byteLength = 0;
  let widthUnits = 0;
  for (const ch of cleaned) {
    const cp = ch.codePointAt(0);
    let byte = -1;
    if (cp >= 0x20 && cp <= 0x7e) {
      byte = cp;
    } else if (cp >= 0xa0 && cp <= 0xff) {
      byte = cp;
    } else if (WINANSI_EXT_MAP.has(cp)) {
      byte = WINANSI_EXT_MAP.get(cp);
    }
    if (byte < 0) continue;
    byteLength++;
    widthUnits += (byte >= 32 && byte <= 126) ? HELVETICA_ASCII_WIDTHS[byte - 32] : 556;
    if (byte === 0x5c) escaped += '\\\\';
    else if (byte === 0x28) escaped += '\\(';
    else if (byte === 0x29) escaped += '\\)';
    else if (byte >= 0x80) escaped += `\\${byte.toString(8).padStart(3, '0')}`;
    else escaped += String.fromCharCode(byte);
  }
  return { escaped, byteLength, emWidth: widthUnits / 1000 };
}

async function preparePageImageObject(pg, pageIndex, opts) {
  if (!pg || typeof pg !== 'object') {
    throw new Error(`Page ${pageIndex + 1} must be an object.`);
  }
  const widthPt = Number(pg.widthPt);
  const heightPt = Number(pg.heightPt);
  const pixelWidth = Number(pg.pixelWidth);
  const pixelHeight = Number(pg.pixelHeight);
  if (!Number.isFinite(widthPt) || widthPt <= 0 || !Number.isFinite(heightPt) || heightPt <= 0) {
    throw new Error(`Page ${pageIndex + 1} widthPt and heightPt must be finite positive numbers.`);
  }
  if (widthPt > 1e6 || heightPt > 1e6) {
    throw new Error(`Page ${pageIndex + 1} widthPt and heightPt exceed safe PDF limit (1e6 pt).`);
  }
  if (!Number.isFinite(pixelWidth) || pixelWidth < 1 || !Number.isFinite(pixelHeight) || pixelHeight < 1) {
    throw new Error(`Page ${pageIndex + 1} pixelWidth and pixelHeight must be finite numbers >= 1.`);
  }
  const pxW = Math.round(pixelWidth);
  const pxH = Math.round(pixelHeight);
  const rawData = pg.data instanceof Uint8Array ? pg.data : new Uint8Array(pg.data);

  let filterName;
  let streamData;
  if (pg.format === 'jpeg') {
    if (rawData.length < 4) {
      throw new Error(`jpeg page ${pageIndex + 1} data too short: got ${rawData.length} bytes.`);
    }
    filterName = '/DCTDecode';
    streamData = rawData;
  } else if (pg.format === 'rgb_flate') {
    const expected = pxW * pxH * 3;
    if (rawData.length !== expected) {
      throw new Error(`rgb_flate page ${pageIndex + 1} byte length mismatch: expected ${expected}, got ${rawData.length}`);
    }
    filterName = '/FlateDecode';
    streamData = await deflateBytes(rawData, opts.deflateFn);
  } else {
    throw new Error(`Unsupported bitmap format: ${pg.format}`);
  }

  const imgDict = `<< /Type /XObject /Subtype /Image /Width ${pxW} /Height ${pxH} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter ${filterName} /Length ${streamData.length} >>\nstream\n`;
  const bodyBytes = concatBytes([encodeAscii(imgDict), streamData, encodeAscii('\nendstream')]);

  return {
    widthPt,
    heightPt,
    wPt: fmtNum(widthPt),
    hPt: fmtNum(heightPt),
    pxW,
    pxH,
    bodyBytes,
  };
}

function assembleSingleRevisionPdf(objects) {
  const chunks = [];
  let pos = 0;
  const push = (u8) => { chunks.push(u8); pos += u8.length; };

  push(new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34, 0x0a, 0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

  const offsets = [0];
  for (let i = 0; i < objects.length; i++) {
    offsets.push(pos);
    push(encodeAscii(`${i + 1} 0 obj\n`));
    push(objects[i]);
    push(encodeAscii('\nendobj\n'));
  }

  const xrefPos = pos;
  const size = objects.length + 1;
  const xrefLines = [`xref\n0 ${size}\n0000000000 65535 f \n`];
  for (let i = 1; i < size; i++) {
    xrefLines.push(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
  }
  push(encodeAscii(xrefLines.join('')));
  push(encodeAscii(`trailer\n<< /Size ${size} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`));

  return concatBytes(chunks);
}

function rectsOverlap(a, b) {
  return a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y;
}

function normalizeValidBoxes(boxes) {
  const out = [];
  for (let i = 0; i < boxes.length; i++) {
    const r = boxes[i];
    if (!r || typeof r !== 'object') continue;
    const x = Number(r.x);
    const y = Number(r.y);
    const width = Number(r.width);
    const height = Number(r.height);
    if (!Number.isFinite(x) || !Number.isFinite(y) || !Number.isFinite(width) || !Number.isFinite(height)) continue;
    const rw = Math.abs(width);
    const rh = Math.abs(height);
    if (rw === 0 || rh === 0) continue;
    const rx = width < 0 ? x + width : x;
    const ry = height < 0 ? y + height : y;
    out.push({ x: rx, y: ry, width: rw, height: rh });
  }
  return out;
}

/**
 * @param {Array<{
 *   widthPt: number,
 *   heightPt: number,
 *   pixelWidth: number,
 *   pixelHeight: number,
 *   format: 'jpeg' | 'rgb_flate',
 *   data: Uint8Array
 * }>} pages
 * @param {{ deflateFn?: (bytes: Uint8Array) => Uint8Array | Promise<Uint8Array> }} [opts]
 * @returns {Promise<Uint8Array>}
 */
export async function buildCleanBitmapPdf(pages, opts = {}) {
  if (!Array.isArray(pages) || pages.length === 0) {
    throw new Error('buildCleanBitmapPdf requires at least one page.');
  }

  const objects = [];
  const addObj = (bodyBytes) => {
    objects.push(bodyBytes);
    return objects.length; // 1-indexed PDF object number
  };

  // Reserve 1 = Catalog, 2 = Pages
  objects.push(null);
  objects.push(null);
  const pageRefs = [];

  for (let i = 0; i < pages.length; i++) {
    const img = await preparePageImageObject(pages[i], i, opts);
    const imgObjNum = addObj(img.bodyBytes);

    const contentStr = `q\n${img.wPt} 0 0 ${img.hPt} 0 0 cm\n/Im0 Do\nQ\n`;
    const contentBytes = encodeAscii(contentStr);
    const contentObjNum = addObj(concatBytes([encodeAscii(`<< /Length ${contentBytes.length} >>\nstream\n`), contentBytes, encodeAscii('\nendstream')]));

    const pageDict = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${img.wPt} ${img.hPt}] /Resources << /XObject << /Im0 ${imgObjNum} 0 R >> >> /Contents ${contentObjNum} 0 R >>`;
    const pageObjNum = addObj(encodeAscii(pageDict));
    pageRefs.push(`${pageObjNum} 0 R`);
  }

  objects[0] = encodeAscii('<< /Type /Catalog /Pages 2 0 R >>');
  objects[1] = encodeAscii(`<< /Type /Pages /Kids [${pageRefs.join(' ')}] /Count ${pages.length} >>`);

  return assembleSingleRevisionPdf(objects);
}

/**
 * Pure-JS ISO 32000-1 single-revision clean searchable PDF builder.
 * Combines flattened page images with optional post-burn invisible 3 Tr Helvetica
 * (WinAnsiEncoding) OCR word layers. Emits 1 %%EOF and 0 metadata/forms/outlines/JS.
 *
 * @param {Array<{
 *   widthPt: number,
 *   heightPt: number,
 *   pixelWidth: number,
 *   pixelHeight: number,
 *   format: 'jpeg' | 'rgb_flate',
 *   data: Uint8Array,
 *   ocrWords?: Array<{ text: string, x: number, y: number, width: number, height: number }>,
 *   ocrCoordSpace?: 'image_px' | 'pdf_pt',
 *   redactBoxes?: Array<{ x: number, y: number, width: number, height: number }>
 * }>} pages
 * @param {{
 *   deflateFn?: (bytes: Uint8Array) => Uint8Array | Promise<Uint8Array>,
 *   compressContentStream?: boolean
 * }} [opts]
 * @returns {Promise<Uint8Array>}
 */
export async function buildCleanSearchablePdf(pages, opts = {}) {
  if (!Array.isArray(pages) || pages.length === 0) {
    throw new Error('buildCleanSearchablePdf requires at least one page.');
  }

  const canCompress = typeof opts.deflateFn === 'function' || typeof CompressionStream === 'function';
  if (opts.compressContentStream === true && !canCompress) {
    throw new Error('compressContentStream requested but no deflate compressor is available; provide opts.deflateFn.');
  }
  const shouldCompress = opts.compressContentStream !== false && canCompress;

  const objects = [];
  const addObj = (bodyBytes) => {
    objects.push(bodyBytes);
    return objects.length;
  };

  // Reserve 1 = Catalog, 2 = Pages
  objects.push(null);
  objects.push(null);
  const pageRefs = [];
  let fontObjNum = 0;

  for (let i = 0; i < pages.length; i++) {
    const pg = pages[i];
    const img = await preparePageImageObject(pg, i, opts);

    const coordSpace = pg.ocrCoordSpace === undefined ? 'image_px' : pg.ocrCoordSpace;
    if (coordSpace !== 'image_px' && coordSpace !== 'pdf_pt') {
      throw new Error(`Page ${i + 1} has unsupported ocrCoordSpace: ${coordSpace}`);
    }
    if (pg.ocrWords !== undefined && !Array.isArray(pg.ocrWords)) {
      throw new Error(`Page ${i + 1} ocrWords must be an array.`);
    }
    if (pg.redactBoxes !== undefined && !Array.isArray(pg.redactBoxes)) {
      throw new Error(`Page ${i + 1} redactBoxes must be an array.`);
    }

    const redactBoxes = pg.redactBoxes ? normalizeValidBoxes(pg.redactBoxes) : [];
    const wordLines = [];
    if (pg.ocrWords && pg.ocrWords.length > 0) {
      const sx = img.widthPt / img.pxW;
      const sy = img.heightPt / img.pxH;
      const maxX = Math.max(0.5, img.widthPt - 1.0);
      const maxY = Math.max(0.5, img.heightPt - 0.5);

      const boundW = coordSpace === 'image_px' ? img.pxW : img.widthPt;
      const boundH = coordSpace === 'image_px' ? img.pxH : img.heightPt;

      for (let j = 0; j < pg.ocrWords.length; j++) {
        const w = pg.ocrWords[j];
        if (!w || typeof w !== 'object') continue;
        const wx = Number(w.x);
        const wy = Number(w.y);
        const ww = Number(w.width);
        const wh = Number(w.height);
        if (!Number.isFinite(wx) || !Number.isFinite(wy) || !Number.isFinite(ww) || !Number.isFinite(wh)) continue;
        if (ww <= 0 || wh <= 0) continue;
        if (wx + ww <= 0 || wx >= boundW || wy + wh <= 0 || wy >= boundH) continue;

        if (redactBoxes.length > 0) {
          const wordRect = { x: wx, y: wy, width: ww, height: wh };
          let overlaps = false;
          for (let k = 0; k < redactBoxes.length; k++) {
            if (rectsOverlap(wordRect, redactBoxes[k])) {
              overlaps = true;
              break;
            }
          }
          if (overlaps) continue;
        }

        const encoded = encodeWinAnsiPdfLiteral(w.text);
        if (encoded.byteLength === 0) continue;

        let xPt;
        let wPtWord;
        let hPtWord;
        let yBottomPt;
        if (coordSpace === 'image_px') {
          xPt = wx * sx;
          wPtWord = ww * sx;
          hPtWord = wh * sy;
          yBottomPt = img.heightPt - (wy + wh) * sy;
        } else {
          xPt = wx;
          wPtWord = ww;
          hPtWord = wh;
          yBottomPt = wy;
        }

        const fs = clamp(hPtWord * 0.88, 3.0, 144.0);
        const xPos = clamp(xPt, 0.5, maxX);
        const yBase = clamp(yBottomPt + hPtWord * 0.12, 0.5, maxY);
        const estW = Math.max(1, fs * encoded.emWidth);
        const tz = clamp(Math.round((wPtWord / estW) * 100), 25, 400);

        wordLines.push(`/F1 ${fmtNum(fs)} Tf ${tz} Tz 1 0 0 1 ${fmtNum(xPos)} ${fmtNum(yBase)} Tm (${encoded.escaped}) Tj`);
      }
    }

    const imgObjNum = addObj(img.bodyBytes);
    const hasWords = wordLines.length > 0;
    if (hasWords && fontObjNum === 0) {
      fontObjNum = addObj(encodeAscii('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>'));
    }

    const contentParts = [`q\n${img.wPt} 0 0 ${img.hPt} 0 0 cm\n/Im0 Do\nQ\n`];
    if (hasWords) {
      contentParts.push('BT\n3 Tr\n');
      contentParts.push(wordLines.join('\n'));
      contentParts.push('\nET\n');
    }
    const rawContentBytes = encodeAscii(contentParts.join(''));
    const contentStreamBytes = shouldCompress ? await deflateBytes(rawContentBytes, opts.deflateFn) : rawContentBytes;
    const filterPart = shouldCompress ? ' /Filter /FlateDecode' : '';
    const contentObjNum = addObj(concatBytes([
      encodeAscii(`<<${filterPart} /Length ${contentStreamBytes.length} >>\nstream\n`),
      contentStreamBytes,
      encodeAscii('\nendstream'),
    ]));

    const fontRes = hasWords ? ` /Font << /F1 ${fontObjNum} 0 R >>` : '';
    const pageDict = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${img.wPt} ${img.hPt}] /Resources << /XObject << /Im0 ${imgObjNum} 0 R >>${fontRes} >> /Contents ${contentObjNum} 0 R >>`;
    const pageObjNum = addObj(encodeAscii(pageDict));
    pageRefs.push(`${pageObjNum} 0 R`);
  }

  objects[0] = encodeAscii('<< /Type /Catalog /Pages 2 0 R >>');
  objects[1] = encodeAscii(`<< /Type /Pages /Kids [${pageRefs.join(' ')}] /Count ${pages.length} >>`);

  return assembleSingleRevisionPdf(objects);
}
