/**
 * Pure-JS ISO 32000-1 single-revision clean bitmap PDF builder.
 * Emits 1 %%EOF and 0 /Info, /Metadata, /Outlines, /AcroForm, /EmbeddedFiles,
 * /JavaScript, or /Producer objects. Zero DOM, zero network, zero pdf-lib dependency.
 * License: AGPL-3.0-or-later
 */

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
  if (!Number.isFinite(v)) return '0';
  return Number.isInteger(v) ? String(v) : v.toFixed(2).replace(/\.?0+$/, '');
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
    const pg = pages[i];
    const wPt = fmtNum(pg.widthPt);
    const hPt = fmtNum(pg.heightPt);
    const pxW = Math.max(1, Math.round(pg.pixelWidth));
    const pxH = Math.max(1, Math.round(pg.pixelHeight));
    const rawData = pg.data instanceof Uint8Array ? pg.data : new Uint8Array(pg.data);

    let filterName;
    let streamData;
    if (pg.format === 'jpeg') {
      filterName = '/DCTDecode';
      streamData = rawData;
    } else if (pg.format === 'rgb_flate') {
      const expected = pxW * pxH * 3;
      if (rawData.length !== expected) {
        throw new Error(`rgb_flate page ${i + 1} byte length mismatch: expected ${expected}, got ${rawData.length}`);
      }
      filterName = '/FlateDecode';
      streamData = await deflateBytes(rawData, opts.deflateFn);
    } else {
      throw new Error(`Unsupported bitmap format: ${pg.format}`);
    }

    const imgDict = `<< /Type /XObject /Subtype /Image /Width ${pxW} /Height ${pxH} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter ${filterName} /Length ${streamData.length} >>\nstream\n`;
    const imgObjNum = addObj(concatBytes([encodeAscii(imgDict), streamData, encodeAscii('\nendstream')]));

    const contentStr = `q\n${wPt} 0 0 ${hPt} 0 0 cm\n/Im0 Do\nQ\n`;
    const contentBytes = encodeAscii(contentStr);
    const contentObjNum = addObj(concatBytes([encodeAscii(`<< /Length ${contentBytes.length} >>\nstream\n`), contentBytes, encodeAscii('\nendstream')]));

    const pageDict = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${wPt} ${hPt}] /Resources << /XObject << /Im0 ${imgObjNum} 0 R >> >> /Contents ${contentObjNum} 0 R >>`;
    const pageObjNum = addObj(encodeAscii(pageDict));
    pageRefs.push(`${pageObjNum} 0 R`);
  }

  objects[0] = encodeAscii('<< /Type /Catalog /Pages 2 0 R >>');
  objects[1] = encodeAscii(`<< /Type /Pages /Kids [${pageRefs.join(' ')}] /Count ${pages.length} >>`);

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
