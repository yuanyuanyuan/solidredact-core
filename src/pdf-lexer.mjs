/**
 * Pure raw-byte PDF lexical & structural validator (second independent parser).
 * Zero DOM, zero network, zero runtime dependencies.
 * License: AGPL-3.0-or-later
 */

export function bytesToLatin1(bytes) {
  const chunks = [];
  const step = 32768;
  for (let i = 0; i < bytes.length; i += step) {
    const end = Math.min(bytes.length, i + step);
    let s = '';
    for (let j = i; j < end; j++) {
      s += String.fromCharCode(bytes[j]);
    }
    chunks.push(s);
  }
  return chunks.join('');
}

function stripPdfComments(text) {
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text.charCodeAt(i);
    if (ch === 40) { // '(' literal string
      let j = i + 1;
      let depth = 1;
      while (j < n && depth > 0) {
        if (text.charCodeAt(j) === 92) { j += 2; continue; }
        if (text.charCodeAt(j) === 40) depth++;
        else if (text.charCodeAt(j) === 41) depth--;
        j++;
      }
      out += text.slice(i, j);
      i = j;
      continue;
    }
    if (ch === 37) { // '%'
      if (text.startsWith('%%EOF', i) || text.startsWith('%PDF-', i)) {
        let j = i;
        while (j < n && text.charCodeAt(j) !== 10 && text.charCodeAt(j) !== 13) j++;
        out += text.slice(i, j);
        i = j;
        continue;
      }
      while (i < n && text.charCodeAt(i) !== 10 && text.charCodeAt(i) !== 13) i++;
      continue;
    }
    out += text[i++];
  }
  return out;
}

function decodePdfNameEscapes(text) {
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text.charCodeAt(i);
    if (ch === 40) { // '(' literal string
      let j = i + 1;
      let depth = 1;
      while (j < n && depth > 0) {
        if (text.charCodeAt(j) === 92) { j += 2; continue; }
        if (text.charCodeAt(j) === 40) depth++;
        else if (text.charCodeAt(j) === 41) depth--;
        j++;
      }
      out += text.slice(i, j);
      i = j;
      continue;
    }
    if (ch === 47) { // '/Name'
      let j = i + 1;
      while (j < n && !isPdfWs(text.charCodeAt(j)) && !isPdfDelim(text.charCodeAt(j))) j++;
      const nameBody = text.slice(i + 1, j).replace(/#([0-9A-Fa-f]{2})/g, (_, hh) => String.fromCharCode(parseInt(hh, 16)));
      out += '/' + nameBody;
      i = j;
      continue;
    }
    out += text[i++];
  }
  return out;
}

function canonicalizePdfSyntax(text) {
  if (!text) return '';
  return decodePdfNameEscapes(stripPdfComments(text));
}

export function parseFiltersFromDict(dictText) {
  const filters = [];
  const arrMatch = dictText.match(/\/Filter\s*\[([^\]]*)\]/);
  if (arrMatch) {
    const names = arrMatch[1].match(/\/[A-Za-z0-9#]+/g) || [];
    for (let i = 0; i < names.length; i++) filters.push(names[i].slice(1));
    return filters;
  }
  const singleMatch = dictText.match(/\/Filter\s*\/([A-Za-z0-9#]+)/);
  if (singleMatch) filters.push(singleMatch[1]);
  return filters;
}

export function findStreamIntervals(latin1) {
  const intervals = [];
  let idx = 0;
  while (true) {
    const sIdx = latin1.indexOf('stream', idx);
    if (sIdx < 0) break;
    const prevCh = sIdx > 0 ? latin1.charCodeAt(sIdx - 1) : 10;
    if (prevCh !== 10 && prevCh !== 13 && prevCh !== 32 && prevCh !== 62 && prevCh !== 93) {
      idx = sIdx + 6;
      continue;
    }
    let dataStart = sIdx + 6;
    if (latin1[dataStart] === '\r' && latin1[dataStart + 1] === '\n') dataStart += 2;
    else if (latin1[dataStart] === '\n') dataStart += 1;
    else {
      idx = sIdx + 6;
      continue;
    }
    const eIdx = latin1.indexOf('endstream', dataStart);
    if (eIdx < 0) {
      const rawStart = Math.max(0, sIdx - 1024);
      const prevEndObj = latin1.lastIndexOf('endobj', sIdx);
      const dictStart = prevEndObj >= rawStart ? prevEndObj + 6 : rawStart;
      intervals.push({
        sIdx,
        dataStart,
        dataEnd: latin1.length,
        endTokenEnd: latin1.length,
        unterminated: true,
        dictHeader: latin1.slice(dictStart, sIdx),
        filters: [],
      });
      break;
    }
    let dataEnd = eIdx;
    if (latin1[dataEnd - 1] === '\n') dataEnd -= 1;
    if (latin1[dataEnd - 1] === '\r') dataEnd -= 1;
    const rawStart = Math.max(0, sIdx - 1024);
    const prevEndObj = latin1.lastIndexOf('endobj', sIdx);
    const dictStart = prevEndObj >= rawStart ? prevEndObj + 6 : rawStart;
    const dictHeader = latin1.slice(dictStart, sIdx);
    const canonDict = canonicalizePdfSyntax(dictHeader);
    const filters = parseFiltersFromDict(canonDict);
    let objNum = null;
    const objMatches = canonDict.match(/(\d+)\s+\d+\s+obj\b/g);
    if (objMatches && objMatches.length > 0) {
      const lastObjM = objMatches[objMatches.length - 1].match(/^(\d+)/);
      if (lastObjM) objNum = Number(lastObjM[1]);
    }
    const isImageXObject = /\/Subtype\s*\/Image\b/.test(canonDict);
    let imgWidth = 0;
    let imgHeight = 0;
    let imgBpc = 0;
    let isDeviceRgb = false;
    let isStrictDeviceRgb = false;
    let hasImageMask = false;
    let hasImageTransform = false;
    let isAllowedCleanImageFilter = false;
    if (isImageXObject) {
      const wm = canonDict.match(/\/Width\s+(\d+)/);
      const hm = canonDict.match(/\/Height\s+(\d+)/);
      const bm = canonDict.match(/\/BitsPerComponent\s+(\d+)/);
      imgWidth = wm ? Number(wm[1]) : 0;
      imgHeight = hm ? Number(hm[1]) : 0;
      imgBpc = bm ? Number(bm[1]) : 0;
      isDeviceRgb = /\/ColorSpace\s*\/DeviceRGB\b/.test(canonDict);
      isStrictDeviceRgb = isDeviceRgb && !/\/ColorSpace\s*\[/.test(canonDict);
      hasImageMask = /\/(SMask|Mask|ImageMask)\b/.test(canonDict);
      hasImageTransform = /\/(SMask|Mask|ImageMask|Decode|DecodeParms|Alternate)\b/.test(canonDict);
      isAllowedCleanImageFilter = filters.length === 1 && (filters[0] === 'FlateDecode' || filters[0] === 'Fl' || filters[0] === 'DCTDecode');
    }
    intervals.push({
      sIdx,
      dataStart,
      dataEnd: Math.max(dataStart, dataEnd),
      endTokenEnd: eIdx + 9,
      unterminated: false,
      dictHeader: canonDict,
      filters,
      objNum,
      isObjStm: /\/Type\s*\/ObjStm\b/.test(canonDict),
      isXRefStm: /\/Type\s*\/XRef\b/.test(canonDict),
      isEmbeddedFile: /\/Type\s*\/EmbeddedFile\b/.test(canonDict),
      isMetadata: /\/Type\s*\/Metadata\b/.test(canonDict),
      isFormXObject: /\/Subtype\s*\/Form\b/.test(canonDict),
      isImageXObject,
      imgWidth,
      imgHeight,
      imgBpc,
      isDeviceRgb,
      isStrictDeviceRgb,
      hasImageMask,
      hasImageTransform,
      isAllowedCleanImageFilter,
    });
    idx = eIdx + 9;
  }
  return intervals;
}

export function buildOutsideStreamText(latin1, intervals) {
  if (!intervals.length) return latin1;
  const parts = [];
  let cursor = 0;
  for (let i = 0; i < intervals.length; i++) {
    const iv = intervals[i];
    if (iv.dataStart > cursor) parts.push(latin1.slice(cursor, iv.dataStart));
    cursor = Math.max(cursor, iv.dataEnd);
  }
  if (cursor < latin1.length) parts.push(latin1.slice(cursor));
  return parts.join('\n');
}

export function decodeHexStrings(text) {
  const decoded = [];
  const re = /<([0-9a-fA-F]{6,})>/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    let hex = m[1];
    if (hex.length % 2 !== 0) hex += '0';
    let out = '';
    for (let i = 0; i < hex.length; i += 2) {
      const code = parseInt(hex.slice(i, i + 2), 16);
      if (code !== 0) out += String.fromCharCode(code);
    }
    if (out) decoded.push(out);
  }
  return decoded.join('\n');
}

export function isLikelyZlibSlice(slice) {
  if (!slice || slice.length < 2) return false;
  const cmf = slice[0];
  const flg = slice[1];
  if ((cmf & 0x0f) !== 8) return false;
  if (((cmf << 8) | flg) % 31 !== 0) return false;
  return true;
}

export function decodeAscii85(bytes) {
  const out = [];
  let group = [];
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    if (c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 0) continue;
    if (c === 126 && i + 1 < bytes.length && bytes[i + 1] === 62) break;
    if (c === 122 && group.length === 0) {
      out.push(0, 0, 0, 0);
      continue;
    }
    if (c < 33 || c > 117) return null;
    group.push(c - 33);
    if (group.length === 5) {
      let val = 0;
      for (let k = 0; k < 5; k++) val = val * 85 + group[k];
      if (val > 0xffffffff) return null;
      out.push((val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff);
      group = [];
    }
  }
  if (group.length === 1) return null;
  if (group.length > 1) {
    const pad = 5 - group.length;
    for (let p = 0; p < pad; p++) group.push(84);
    let val = 0;
    for (let k = 0; k < 5; k++) val = val * 85 + group[k];
    for (let b = 0; b < 4 - pad; b++) out.push((val >>> (24 - b * 8)) & 0xff);
  }
  return new Uint8Array(out);
}

export function decodeAsciiHex(bytes) {
  const hex = [];
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    if (c === 62) break; // '>'
    if (c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 0) continue;
    if ((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)) {
      hex.push(String.fromCharCode(c));
    } else {
      return null;
    }
  }
  if (hex.length % 2 === 1) hex.push('0');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex[i * 2] + hex[i * 2 + 1], 16);
  }
  return out;
}

export async function inflateFlateSlice(slice, customInflateFn) {
  if (typeof customInflateFn === 'function') {
    try {
      return await customInflateFn(slice);
    } catch {
      return null;
    }
  }
  if (typeof DecompressionStream !== 'function' || !isLikelyZlibSlice(slice)) {
    return null;
  }
  try {
    const stream = new Blob([slice]).stream().pipeThrough(new DecompressionStream('deflate'));
    const ab = await new Response(stream).arrayBuffer();
    return new Uint8Array(ab);
  } catch {
    return null;
  }
}

function unescapePdfLiteral(str) {
  return String(str || '')
    .replace(/\\([0-7]{1,3}|n|r|t|b|f|\(|\)|\\|\r\n|\r|\n)/g, (_, esc) => {
      if (esc === 'n') return '\n';
      if (esc === 'r') return '\r';
      if (esc === 't') return '\t';
      if (esc === 'b') return '\b';
      if (esc === 'f') return '\f';
      if (esc === '(' || esc === ')' || esc === '\\') return esc;
      if (esc === '\r\n' || esc === '\r' || esc === '\n') return '';
      return String.fromCharCode(parseInt(esc, 8) & 0xff);
    })
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, ' ')
    .trim();
}

function collectObjectHeaders(outsideText) {
  const objNums = new Set();
  const objMap = new Map();
  let hasDuplicateObjNums = false;
  const re = /(?:^|[\r\n])(\d+)\s+\d+\s+obj\b/g;
  let m;
  while ((m = re.exec(outsideText)) !== null) {
    const num = Number(m[1]);
    if (objNums.has(num)) hasDuplicateObjNums = true;
    objNums.add(num);
    const endIdx = outsideText.indexOf('endobj', m.index);
    const body = outsideText.slice(m.index, endIdx > m.index ? endIdx : outsideText.length);
    if (!objMap.has(num)) objMap.set(num, body);
  }
  return { objNums, objMap, hasDuplicateObjNums };
}

function extractBalancedDict(text, startIdx) {
  if (text[startIdx] !== '<' || text[startIdx + 1] !== '<') return null;
  let depth = 0;
  let i = startIdx;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '(') {
      i++;
      let pd = 1;
      while (i < text.length && pd > 0) {
        if (text[i] === '\\') { i += 2; continue; }
        if (text[i] === '(') pd++;
        else if (text[i] === ')') pd--;
        i++;
      }
      continue;
    }
    if (ch === '<' && text[i + 1] === '<') {
      depth++;
      i += 2;
      continue;
    }
    if (ch === '>' && text[i + 1] === '>') {
      depth--;
      i += 2;
      if (depth === 0) return text.slice(startIdx + 2, i - 2);
      continue;
    }
    i++;
  }
  return null;
}

function resolveDictValue(dictText, key, objMap) {
  if (!dictText) return null;
  const re = new RegExp(`/${key}\\s*`);
  const m = dictText.match(re);
  if (!m) return null;
  let idx = m.index + m[0].length;
  if (dictText[idx] === '<' && dictText[idx + 1] === '<') {
    return extractBalancedDict(dictText, idx);
  }
  const refM = dictText.slice(idx).match(/^(\d+)\s+\d+\s+R\b/);
  if (refM && objMap) {
    const target = objMap.get(Number(refM[1]));
    if (target) {
      const dStart = target.indexOf('<<');
      if (dStart >= 0) return extractBalancedDict(target, dStart);
    }
  }
  return null;
}

function parseBox(text, key) {
  if (!text) return null;
  const re = new RegExp(`/${key}\\s*\\[\\s*(-?(?:\\d+\\.?\\d*|\\.\\d+))\\s+(-?(?:\\d+\\.?\\d*|\\.\\d+))\\s+(-?(?:\\d+\\.?\\d*|\\.\\d+))\\s+(-?(?:\\d+\\.?\\d*|\\.\\d+))\\s*\\]`);
  const m = text.match(re);
  if (!m) return null;
  const a = Number(m[1]), b = Number(m[2]), c = Number(m[3]), d = Number(m[4]);
  if (![a, b, c, d].every(Number.isFinite)) return null;
  const x0 = Math.min(a, c), y0 = Math.min(b, d), x1 = Math.max(a, c), y1 = Math.max(b, d);
  if (x1 <= x0 || y1 <= y0) return null;
  return [x0, y0, x1, y1];
}

function parseRotate(text) {
  if (!text) return null;
  const m = text.match(/\/Rotate\s*([+-]?\d+)\b/);
  return m ? Number(m[1]) : null;
}

function parseUserUnit(text) {
  if (!text) return null;
  const m = text.match(/\/UserUnit\s*([+-]?(?:\d+\.?\d*|\.\d+))\b/);
  return m ? Number(m[1]) : null;
}

function evalFullPageImageRect(ctm, mb) {
  if (!Array.isArray(ctm) || ctm.length < 6 || !mb) return null;
  const [a, b, c, d, e, f] = ctm;
  if (Math.abs(b) > 1e-3 || Math.abs(c) > 1e-3 || a <= 0 || d <= 0) return null;
  const ix0 = e, iy0 = f, ix1 = e + a, iy1 = f + d;
  const mbW = mb[2] - mb[0];
  const mbH = mb[3] - mb[1];
  if (mbW <= 0 || mbH <= 0) return null;
  const visW = Math.max(0, Math.min(ix1, mb[2]) - Math.max(ix0, mb[0]));
  const visH = Math.max(0, Math.min(iy1, mb[3]) - Math.max(iy0, mb[1]));
  if (visW < 0.85 * mbW || visH < 0.85 * mbH) return null;
  return [ix0, iy0, ix1, iy1];
}

function parseContentsRefsFromBlock(block) {
  const refs = [];
  const arr = block.match(/\/Contents\s*\[([^\]]*)\]/);
  if (arr) {
    for (const r of arr[1].matchAll(/(\d+)\s+\d+\s+R\b/g)) refs.push(Number(r[1]));
    return refs;
  }
  const single = block.match(/\/Contents\s+(\d+)\s+\d+\s+R\b/);
  if (single) refs.push(Number(single[1]));
  return refs;
}

function parseXObjectRefs(pageDict, objMap) {
  const map = new Map();
  const resDict = resolveDictValue(pageDict, 'Resources', objMap);
  if (!resDict) return map;
  const xobjDict = resolveDictValue(resDict, 'XObject', objMap);
  if (!xobjDict) return map;
  const re = /\/([^\s()<>[\]{}/%]+)\s+(\d+)\s+\d+\s+R\b/g;
  let m;
  while ((m = re.exec(xobjDict)) !== null) {
    map.set(m[1], Number(m[2]));
  }
  return map;
}

function resolvePages(outsideText, objMap) {
  const pages = [];
  const visited = new Set();

  const parsePageNode = (objNum, body, inheritedMb, inheritedCb, inheritedRot) => {
    const dStart = body.indexOf('<<');
    const dictBody = dStart >= 0 ? (extractBalancedDict(body, dStart) || body) : body;
    const mediaBox = parseBox(dictBody, 'MediaBox') || inheritedMb;
    const hasCropKey = /\/CropBox\b/.test(dictBody);
    const parsedCb = parseBox(dictBody, 'CropBox');
    const cropBox = parsedCb || inheritedCb;
    const hasRotKey = /\/Rotate\b/.test(dictBody);
    const rawRot = parseRotate(dictBody);
    const rotate = rawRot !== null ? rawRot : inheritedRot;
    const hasUserUnitKey = /\/UserUnit\b/.test(dictBody);
    const userUnit = parseUserUnit(dictBody);
    const contentRefs = parseContentsRefsFromBlock(dictBody);
    const xobjectRefs = parseXObjectRefs(dictBody, objMap);
    const hasConflictingCropBox = Boolean(
      (hasCropKey && !parsedCb) ||
      (cropBox && mediaBox && cropBox.some((v, i) => Math.abs(v - mediaBox[i]) > 1))
    );
    const hasNonZeroRotate = Boolean(
      (hasRotKey && rawRot === null) ||
      (rotate && ((rotate % 360) !== 0))
    );
    const hasNonUnitUserUnit = Boolean(
      (hasUserUnitKey && userUnit === null) ||
      (userUnit !== null && Math.abs(userUnit - 1) > 1e-3)
    );
    pages.push({
      objNum,
      mediaBox,
      cropBox,
      rotate,
      userUnit,
      hasConflictingCropBox,
      hasNonZeroRotate,
      hasNonUnitUserUnit,
      contentRefs,
      xobjectRefs,
    });
  };

  const walkNode = (objNum, inheritedMb, inheritedCb, inheritedRot) => {
    if (visited.has(objNum)) return;
    visited.add(objNum);
    const body = objMap.get(objNum);
    if (!body) return;
    const dStart = body.indexOf('<<');
    const dictBody = dStart >= 0 ? (extractBalancedDict(body, dStart) || body) : body;
    const nodeMb = parseBox(dictBody, 'MediaBox') || inheritedMb;
    const nodeCb = parseBox(dictBody, 'CropBox') || inheritedCb;
    const rawRot = parseRotate(dictBody);
    const nodeRot = rawRot !== null ? rawRot : inheritedRot;
    if (/\/Type\s*\/Pages\b/.test(dictBody)) {
      const kidsM = dictBody.match(/\/Kids\s*\[([^\]]*)\]/);
      if (kidsM) {
        for (const rm of kidsM[1].matchAll(/(\d+)\s+\d+\s+R\b/g)) {
          walkNode(Number(rm[1]), nodeMb, nodeCb, nodeRot);
        }
      }
      return;
    }
    if (/\/Type\s*\/Page\b(?![sS])/.test(dictBody)) {
      parsePageNode(objNum, body, nodeMb, nodeCb, nodeRot);
    }
  };

  // Prefer /Catalog -> /Pages -> /Kids tree traversal
  for (const [, body] of objMap) {
    if (/\/Type\s*\/Catalog\b/.test(body)) {
      const pm = body.match(/\/Pages\s+(\d+)\s+\d+\s+R\b/);
      if (pm) {
        walkNode(Number(pm[1]), null, null, null);
        break;
      }
    }
  }

  // Fallback to /Type /Page objects in outsideText order
  if (pages.length === 0) {
    for (const [objNum, body] of objMap) {
      if (/\/Type\s*\/Page\b(?![sS])/.test(body)) {
        parsePageNode(objNum, body, null, null, null);
      }
    }
  }
  return pages;
}

function parseStartXrefAndValidate(latin1, byteLength) {
  const errors = [];
  const startXrefValues = [];
  const sxRe = /startxref\s+(-?\d+)/g;
  let m;
  while ((m = sxRe.exec(latin1)) !== null) startXrefValues.push(Number(m[1]));
  if (startXrefValues.length === 0) {
    errors.push('missing_startxref');
    return { startXrefValues, valid: false, errors };
  }
  const lastSx = startXrefValues[startXrefValues.length - 1];
  if (lastSx < 0 || lastSx >= byteLength) {
    errors.push('startxref_out_of_bounds');
  } else {
    const tail = latin1.slice(lastSx, Math.min(latin1.length, lastSx + 64)).trimStart();
    const looksTable = /^xref\b/.test(tail);
    const looksXRefStm = /^\d+\s+\d+\s+obj\b[\s\S]{0,400}\/Type\s*\/XRef\b/.test(tail);
    if (!looksTable && !looksXRefStm) errors.push('startxref_bad_target');
  }
  return { startXrefValues, valid: errors.length === 0, errors };
}

function extractPageContentsRefs(outsideText) {
  const refs = [];
  const pageRe = /\/Type\s*\/Page\b(?![sS])[\s\S]{0,900}?>>/g;
  let m;
  while ((m = pageRe.exec(outsideText)) !== null) {
    const block = m[0];
    const single = block.match(/\/Contents\s+(\d+)\s+\d+\s+R\b/);
    if (single) refs.push(Number(single[1]));
    const arr = block.match(/\/Contents\s*\[([^\]]*)\]/);
    if (arr) {
      for (const r of arr[1].matchAll(/(\d+)\s+\d+\s+R\b/g)) refs.push(Number(r[1]));
    }
  }
  return refs;
}

function extractInfoEntries(corpus, objMap) {
  const entries = [];
  const infoKeys = ['Title', 'Author', 'Subject', 'Keywords', 'Creator', 'Producer', 'CreationDate', 'ModDate'];
  const searchBlocks = [];
  const infoRefM = corpus.match(/\/Info\s+(\d+)\s+\d+\s+R\b/);
  if (infoRefM && objMap.has(Number(infoRefM[1]))) {
    searchBlocks.push(objMap.get(Number(infoRefM[1])));
  }
  const inlineInfoM = corpus.match(/\/Info\s*<<([\s\S]{0,600}?)>>/);
  if (inlineInfoM) searchBlocks.push(inlineInfoM[1]);

  // Also scan ObjStm/corpus directly for /Author (...) etc. if /Info present
  if (searchBlocks.length === 0 && /\/Info\b/.test(corpus)) {
    searchBlocks.push(corpus);
  }
  for (const blk of searchBlocks) {
    for (const k of infoKeys) {
      const m = blk.match(new RegExp(`/${k}\\s*\\(((?:\\\\.|[^\\\\()])*)\\)`));
      if (m && m[1].trim()) {
        entries.push({ key: k, value: unescapePdfLiteral(m[1]) });
      }
    }
  }
  return entries;
}

function extractNamedValues(corpus, regex) {
  const out = [];
  let m;
  while ((m = regex.exec(corpus)) !== null && out.length < 30) {
    const val = unescapePdfLiteral(m[1]);
    if (val && !out.includes(val)) out.push(val);
  }
  return out;
}

function mulLexMatrix(m1, m2) {
  return [
    m1[0] * m2[0] + m1[2] * m2[1],
    m1[1] * m2[0] + m1[3] * m2[1],
    m1[0] * m2[2] + m1[2] * m2[3],
    m1[1] * m2[2] + m1[3] * m2[3],
    m1[0] * m2[4] + m1[2] * m2[5] + m1[4],
    m1[1] * m2[4] + m1[3] * m2[5] + m1[5],
  ];
}

function decodeHexTokenText(hexStr) {
  let hex = hexStr.replace(/\s+/g, '');
  if (!hex) return '';
  if (hex.length % 2 !== 0) hex += '0';
  let out = '';
  for (let i = 0; i < hex.length; i += 2) {
    const code = parseInt(hex.slice(i, i + 2), 16);
    if (code >= 0x20 || code === 0x09) out += String.fromCharCode(code);
  }
  return out.trim();
}

function isPdfWs(c) {
  return c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 0;
}

function isPdfDelim(c) {
  return c === 40 || c === 41 || c === 60 || c === 62 || c === 91 || c === 93 || c === 123 || c === 125 || c === 47 || c === 37;
}

function readLiteralString(src, startIdx) {
  let i = startIdx + 1;
  let depth = 1;
  while (i < src.length && depth > 0) {
    const ch = src.charCodeAt(i);
    if (ch === 92) { // '\\'
      i += 2;
      continue;
    }
    if (ch === 40) depth++; // '('
    else if (ch === 41) depth--; // ')'
    i++;
  }
  return { raw: src.slice(startIdx + 1, Math.max(startIdx + 1, i - 1)), next: i };
}

function readHexOrDict(src, startIdx) {
  if (src.charCodeAt(startIdx + 1) === 60) {
    return { type: 'dict_open', value: '<<', next: startIdx + 2 };
  }
  const end = src.indexOf('>', startIdx + 1);
  if (end < 0) return { type: 'hex', value: '', next: src.length };
  return { type: 'hex', value: src.slice(startIdx + 1, end), next: end + 1 };
}

function readArrayToken(src, startIdx) {
  let i = startIdx + 1;
  const parts = [];
  while (i < src.length) {
    const c = src.charCodeAt(i);
    if (isPdfWs(c)) { i++; continue; }
    if (c === 37) {
      while (i < src.length && src.charCodeAt(i) !== 10 && src.charCodeAt(i) !== 13) i++;
      continue;
    }
    if (c === 93) { i++; break; } // ']'
    if (c === 40) {
      const lit = readLiteralString(src, i);
      parts.push(unescapePdfLiteral(lit.raw));
      i = lit.next;
      continue;
    }
    if (c === 60) {
      const hd = readHexOrDict(src, i);
      if (hd.type === 'hex') parts.push(decodeHexTokenText(hd.value));
      i = hd.next;
      continue;
    }
    if (c === 91) {
      const nested = readArrayToken(src, i);
      if (nested.text) parts.push(nested.text);
      i = nested.next;
      continue;
    }
    i++;
  }
  return { text: parts.join(''), next: i };
}

function tokenizeContentStream(src) {
  const tokens = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src.charCodeAt(i);
    if (isPdfWs(c)) { i++; continue; }
    if (c === 37) { // '%' comment
      while (i < n && src.charCodeAt(i) !== 10 && src.charCodeAt(i) !== 13) i++;
      continue;
    }
    if (c === 40) { // '(' literal string
      const lit = readLiteralString(src, i);
      tokens.push({ type: 'str', value: unescapePdfLiteral(lit.raw) });
      i = lit.next;
      continue;
    }
    if (c === 60) { // '<' hex or '<<'
      const hd = readHexOrDict(src, i);
      if (hd.type === 'hex') tokens.push({ type: 'hex', value: decodeHexTokenText(hd.value) });
      i = hd.next;
      continue;
    }
    if (c === 62) { // '>' / '>>'
      i += src.charCodeAt(i + 1) === 62 ? 2 : 1;
      continue;
    }
    if (c === 91) { // '[' array
      const arr = readArrayToken(src, i);
      tokens.push({ type: 'arr', value: arr.text });
      i = arr.next;
      continue;
    }
    if (c === 47) { // '/Name'
      let j = i + 1;
      while (j < n && !isPdfWs(src.charCodeAt(j)) && !isPdfDelim(src.charCodeAt(j))) j++;
      tokens.push({ type: 'name', value: src.slice(i + 1, j) });
      i = j;
      continue;
    }
    if (c === 93 || c === 123 || c === 125 || c === 41) { i++; continue; }

    let j = i;
    while (j < n && !isPdfWs(src.charCodeAt(j)) && !isPdfDelim(src.charCodeAt(j))) j++;
    const word = src.slice(i, j);
    i = j;
    if (!word) continue;
    if (/^-?(?:\d+\.?\d*|\.\d+)$/.test(word)) {
      tokens.push({ type: 'num', value: Number(word) });
    } else {
      tokens.push({ type: 'op', value: word });
    }
  }
  return tokens;
}

function extractContentStreamSignals(contentText) {
  let hiddenOcrOps = 0;
  let unsafeOcrTextOps = 0;
  let visibleTextOps = 0;
  let vectorPaintOps = 0;
  let microTextHits = 0;
  let invisibleAlphaHits = 0;
  let whiteOnWhiteHits = 0;
  let inlineImageCount = 0;
  const hiddenOcrSnippets = [];
  const hiddenOcrRuns = [];
  const imageDraws = [];

  if (/(?:^|\s)BI\s[\s\S]*?\sID\s[\s\S]*?\sEI(?:\s|$)/.test(contentText)) {
    inlineImageCount++;
  }
  if (/\/ca\s+(?:0(?:\.0*)?|\.0+)(?=\s|\/|>>|$)/.test(contentText)) invisibleAlphaHits++;

  const tokens = tokenizeContentStream(contentText);
  let gs = {
    ctm: [1, 0, 0, 1, 0, 0],
    trMode: 0,
    fontSize: 12,
    hScale: 100,
    textRise: 0,
    charSpace: 0,
    wordSpace: 0,
    fillIsWhite: false,
    leading: 0,
    textMatrix: [1, 0, 0, 1, 0, 0],
    textLineMatrix: [1, 0, 0, 1, 0, 0],
  };
  const gsStack = [];
  let inText = false;
  let textPosDirty = false;
  let numBuf = [];
  let lastName = '';
  let lastStr = '';
  let lastArrStr = '';

  const pushNum = (v) => {
    numBuf.push(v);
    if (numBuf.length > 6) numBuf.shift();
  };

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok.type === 'num') { pushNum(tok.value); continue; }
    if (tok.type === 'name') { lastName = tok.value; continue; }
    if (tok.type === 'str' || tok.type === 'hex') { lastStr = tok.value; continue; }
    if (tok.type === 'arr') { lastArrStr = tok.value; continue; }

    const op = tok.value;
    if (op === 'q') {
      gsStack.push({
        ...gs,
        ctm: gs.ctm.slice(),
        textMatrix: gs.textMatrix.slice(),
        textLineMatrix: gs.textLineMatrix.slice(),
      });
      numBuf = [];
    } else if (op === 'Q') {
      if (gsStack.length > 0) gs = gsStack.pop();
      numBuf = [];
    } else if (op === 'cm' && numBuf.length >= 6) {
      gs.ctm = mulLexMatrix(gs.ctm, numBuf.slice(-6));
      numBuf = [];
    } else if (op === 'BT') {
      inText = true;
      textPosDirty = false;
      gs.textMatrix = [1, 0, 0, 1, 0, 0];
      gs.textLineMatrix = [1, 0, 0, 1, 0, 0];
      numBuf = [];
    } else if (op === 'ET') {
      inText = false;
      textPosDirty = false;
      numBuf = [];
    } else if (op === 'Tr' && numBuf.length >= 1) {
      gs.trMode = numBuf[numBuf.length - 1];
      numBuf = [];
    } else if (op === 'Tf' && numBuf.length >= 1) {
      gs.fontSize = Math.abs(numBuf[numBuf.length - 1]);
      numBuf = [];
    } else if (op === 'Tz' && numBuf.length >= 1) {
      gs.hScale = Math.abs(numBuf[numBuf.length - 1]);
      numBuf = [];
    } else if (op === 'Ts' && numBuf.length >= 1) {
      gs.textRise = numBuf[numBuf.length - 1];
      numBuf = [];
    } else if (op === 'Tc' && numBuf.length >= 1) {
      gs.charSpace = numBuf[numBuf.length - 1];
      numBuf = [];
    } else if (op === 'Tw' && numBuf.length >= 1) {
      gs.wordSpace = numBuf[numBuf.length - 1];
      numBuf = [];
    } else if (op === 'TL' && numBuf.length >= 1) {
      gs.leading = numBuf[numBuf.length - 1];
      numBuf = [];
    } else if (op === 'Tm' && numBuf.length >= 6) {
      const m = numBuf.slice(-6);
      gs.textMatrix = m.slice();
      gs.textLineMatrix = m.slice();
      textPosDirty = false;
      numBuf = [];
    } else if (op === 'Td' && numBuf.length >= 2) {
      const [tx, ty] = numBuf.slice(-2);
      gs.textLineMatrix = mulLexMatrix(gs.textLineMatrix, [1, 0, 0, 1, tx, ty]);
      gs.textMatrix = gs.textLineMatrix.slice();
      textPosDirty = false;
      numBuf = [];
    } else if (op === 'TD' && numBuf.length >= 2) {
      const [tx, ty] = numBuf.slice(-2);
      gs.leading = -ty;
      gs.textLineMatrix = mulLexMatrix(gs.textLineMatrix, [1, 0, 0, 1, tx, ty]);
      gs.textMatrix = gs.textLineMatrix.slice();
      textPosDirty = false;
      numBuf = [];
    } else if (op === 'T*') {
      gs.textLineMatrix = mulLexMatrix(gs.textLineMatrix, [1, 0, 0, 1, 0, -gs.leading]);
      gs.textMatrix = gs.textLineMatrix.slice();
      textPosDirty = false;
      numBuf = [];
    } else if (op === 'rg' && numBuf.length >= 3) {
      const [r, g, b] = numBuf.slice(-3);
      gs.fillIsWhite = (0.2126 * r + 0.7152 * g + 0.0722 * b) > 0.96;
      numBuf = [];
    } else if (op === 'g' && numBuf.length >= 1) {
      gs.fillIsWhite = numBuf[numBuf.length - 1] > 0.96;
      numBuf = [];
    } else if (op === 'k' && numBuf.length >= 4) {
      const [c, m, y, k] = numBuf.slice(-4);
      const lum = 0.2126 * (1 - c) * (1 - k) + 0.7152 * (1 - m) * (1 - k) + 0.0722 * (1 - y) * (1 - k);
      gs.fillIsWhite = lum > 0.96;
      numBuf = [];
    } else if (!inText && op === 'Do' && lastName) {
      imageDraws.push({
        name: lastName,
        ctm: gs.ctm.slice(),
        widthPt: Math.hypot(gs.ctm[0], gs.ctm[1]),
        heightPt: Math.hypot(gs.ctm[2], gs.ctm[3]),
      });
      lastName = '';
      numBuf = [];
    } else if (
      op === 'f' || op === 'F' || op === 'f*' || op === 'B' || op === 'B*' || op === 'b' || op === 'b*' || op === 'S' || op === 's' || op === 'sh'
    ) {
      vectorPaintOps++;
      numBuf = [];
    } else if (op === 'Tj' || op === 'TJ' || op === "'" || op === '"') {
      if (op === "'" || op === '"') {
        gs.textLineMatrix = mulLexMatrix(gs.textLineMatrix, [1, 0, 0, 1, 0, -gs.leading]);
        gs.textMatrix = gs.textLineMatrix.slice();
        textPosDirty = false;
      }
      const text = (op === 'TJ' ? lastArrStr : lastStr).trim();
      const tm = mulLexMatrix(gs.ctm, gs.textMatrix);
      const x = tm[4];
      const y = tm[5];
      const scaledFont = gs.fontSize * Math.hypot(tm[2], tm[3]);
      const hEffSize = gs.fontSize * Math.hypot(tm[0], tm[1]) * (gs.hScale / 100);
      const effSize = Math.max(scaledFont, 0.01);
      if (gs.trMode === 3) {
        hiddenOcrOps++;
        const isUnsafePos =
          op === 'TJ' ||
          Math.abs(gs.textRise) > 1e-3 ||
          Math.abs(gs.charSpace) > 1e-3 ||
          Math.abs(gs.wordSpace) > 1e-3 ||
          Math.abs(tm[1]) > 1e-3 ||
          Math.abs(tm[2]) > 1e-3 ||
          tm[0] <= 0 ||
          tm[3] <= 0 ||
          textPosDirty;
        if (isUnsafePos) unsafeOcrTextOps++;
        if (text) {
          if (hiddenOcrSnippets.length < 20) hiddenOcrSnippets.push(text);
          const w = Math.max(effSize * 0.68 * text.length * (gs.hScale / 100), 4);
          hiddenOcrRuns.push({
            text,
            x,
            y,
            bbox: [x, y - 0.2 * effSize, x + w, y + 0.85 * effSize],
            fontSize: scaledFont,
          });
        }
      } else {
        visibleTextOps++;
      }
      if (
        gs.fontSize < 2.2 ||
        scaledFont < 2.2 ||
        gs.hScale < 10 ||
        hEffSize < 0.5
      ) {
        microTextHits++;
      }
      if (gs.fillIsWhite) whiteOnWhiteHits++;
      textPosDirty = true;
      numBuf = [];
      lastStr = '';
      lastArrStr = '';
    } else if (op === 'BI') {
      inlineImageCount++;
      while (i < tokens.length && tokens[i].value !== 'EI') i++;
      numBuf = [];
    } else {
      numBuf = [];
    }
  }

  return {
    hiddenOcrOps,
    unsafeOcrTextOps,
    visibleTextOps,
    vectorPaintOps,
    microTextHits,
    invisibleAlphaHits,
    whiteOnWhiteHits,
    inlineImageCount,
    hiddenOcrSnippets,
    hiddenOcrRuns,
    imageDraws,
  };
}

function extractPriorRevisionSnippets(latin1, isLinearized, eofCount, priorRevisionContentTexts = []) {
  if (eofCount <= 1 || (isLinearized && eofCount === 2 && !/\/Prev\b/.test(latin1))) return [];
  const firstEof = latin1.indexOf('%%EOF');
  if (firstEof < 0) return [];
  const after = latin1.slice(firstEof + 5).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, ' ');
  const snippets = [];
  const pushUnique = (val) => {
    const clean = String(val || '').trim();
    if (clean && !snippets.includes(clean) && snippets.length < 10) snippets.push(clean);
  };
  for (const m of after.matchAll(/%\s*([^\r\n]{4,120})/g)) {
    const line = m[1].trim();
    if (line && !line.startsWith('%EOF')) pushUnique(line);
  }
  const before = latin1.slice(0, firstEof);
  for (const m of before.matchAll(/\(([^()\\]{4,120})\)\s*Tj/g)) {
    pushUnique(m[1]);
  }
  for (let i = 0; i < priorRevisionContentTexts.length; i++) {
    const ct = priorRevisionContentTexts[i];
    for (const m of ct.matchAll(/\(([^()\\]{4,120})\)\s*Tj/g)) {
      pushUnique(m[1]);
    }
    for (const arr of ct.matchAll(/\[([^\]]{4,240})\]\s*TJ/g)) {
      const joined = [...arr[1].matchAll(/\(([^()\\]*)\)/g)].map((p) => p[1]).join('').trim();
      if (joined.length >= 4) pushUnique(joined.slice(0, 120));
    }
  }
  return snippets.slice(0, 10);
}

export async function lexAndValidatePdfBytes(inputBytes, opts = {}) {
  const bytes = inputBytes instanceof Uint8Array
    ? new Uint8Array(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength)
    : new Uint8Array(inputBytes);
  const inflateFn = opts.inflateFn || null;
  const failClosedReasons = [];
  const notChecked = [];

  if (bytes.length < 8) {
    return {
      ok: false,
      failClosed: true,
      failClosedReasons: ['file_too_small'],
      notChecked: ['all_checks'],
      flags: {},
      extracted: { infoEntries: [], outlineTitles: [], formValues: [], annotContents: [], embeddedNames: [], uriLinks: [], actualTexts: [], hiddenOcrSnippets: [], priorRevSnippets: [], xmpText: '' },
    };
  }

  const latin1 = bytesToLatin1(bytes);
  const pdfHeaderMatch = latin1.slice(0, 1024).match(/%PDF-(\d+\.\d+)/);
  if (!pdfHeaderMatch) failClosedReasons.push('missing_pdf_header');
  const pdfVersion = pdfHeaderMatch ? pdfHeaderMatch[1] : null;

  const intervals = findStreamIntervals(latin1);
  if (intervals.some((iv) => iv.unterminated)) failClosedReasons.push('unterminated_stream');
  const outsideText = buildOutsideStreamText(latin1, intervals);
  const canonOutside = canonicalizePdfSyntax(outsideText);
  const { objNums, objMap, hasDuplicateObjNums: dupObjHeaders } = collectObjectHeaders(canonOutside);
  let hasDuplicateObjNums = dupObjHeaders;

  const eofMatches = canonOutside.match(/%%EOF/g);
  const eofCount = eofMatches ? eofMatches.length : 0;
  if (eofCount === 0) failClosedReasons.push('missing_eof');

  const xrefInfo = parseStartXrefAndValidate(latin1, bytes.length);
  if (!xrefInfo.valid) {
    for (let i = 0; i < xrefInfo.errors.length; i++) failClosedReasons.push(xrefInfo.errors[i]);
  }

  const hasObjStm = intervals.some((iv) => iv.isObjStm) || /\/Type\s*\/ObjStm\b/.test(canonOutside);
  const contentRefs = extractPageContentsRefs(canonOutside);
  const danglingRefs = [];
  if (!hasObjStm) {
    for (let i = 0; i < contentRefs.length; i++) {
      if (!objNums.has(contentRefs[i])) danglingRefs.push(contentRefs[i]);
    }
    if (danglingRefs.length > 0) failClosedReasons.push(`dangling_contents_ref:${danglingRefs.join(',')}`);
  }

  const hasEncrypt = /\/Encrypt\b/.test(canonOutside);
  if (hasEncrypt) notChecked.push('encrypted_streams');

  const inflatedTexts = [];
  const objStmTexts = [];
  const contentStreamTexts = [];
  const priorRevisionContentTexts = [];
  const streamByObjNum = new Map();
  const firstEofIdx = latin1.indexOf('%%EOF');
  const unsupportedFilters = [];
  const corruptStreams = [];
  const formXObjectStreams = [];
  const hiddenOcrSnippets = [];
  let hiddenOcrOpsRaw = 0;
  let unsafeOcrTextOpsRaw = 0;
  let visibleTextOpsRaw = 0;
  let vectorPaintOpsRaw = 0;
  let microTextRaw = 0;
  let whiteOnWhiteRaw = 0;
  let inlineImagesRaw = 0;
  let xmpText = '';

  for (let i = 0; i < intervals.length; i++) {
    const iv = intervals[i];
    if (iv.unterminated || iv.dataEnd <= iv.dataStart) continue;
    const rawSlice = bytes.subarray(iv.dataStart, iv.dataEnd);
    const isImagePayload = iv.isImageXObject;
    if (isImagePayload && iv.objNum !== null) {
      if (streamByObjNum.has(iv.objNum)) hasDuplicateObjNums = true;
      streamByObjNum.set(iv.objNum, { iv, text: null, rawSlice, signals: null });
    }
    let decoded = rawSlice;
    let decodedOk = true;
    let filterUnsupported = false;

    for (let fi = 0; fi < iv.filters.length; fi++) {
      const f = iv.filters[fi];
      if (f === 'FlateDecode' || f === 'Fl') {
        const inf = await inflateFlateSlice(decoded, inflateFn);
        if (!inf) {
          decodedOk = false;
          corruptStreams.push({ streamIndex: i, filter: f });
          break;
        }
        decoded = inf;
      } else if (f === 'ASCII85Decode' || f === 'A85') {
        const dec = decodeAscii85(decoded);
        if (!dec) {
          decodedOk = false;
          corruptStreams.push({ streamIndex: i, filter: f });
          break;
        }
        decoded = dec;
      } else if (f === 'ASCIIHexDecode' || f === 'AHx') {
        const dec = decodeAsciiHex(decoded);
        if (!dec) {
          decodedOk = false;
          corruptStreams.push({ streamIndex: i, filter: f });
          break;
        }
        decoded = dec;
      } else if (isImagePayload && (f === 'DCTDecode' || f === 'JPXDecode' || f === 'CCITTFaxDecode' || f === 'JBIG2Decode')) {
        decodedOk = true;
        break;
      } else {
        filterUnsupported = true;
        unsupportedFilters.push({ streamIndex: i, filter: f });
        break;
      }
    }

    if (filterUnsupported) {
      notChecked.push(`unsupported_filter:${iv.filters.join('+')}`);
      continue;
    }
    if (!decodedOk) {
      if (!hasEncrypt && !isImagePayload) failClosedReasons.push(`corrupt_stream_${i}`);
      continue;
    }

    if (!isImagePayload) {
      const text = bytesToLatin1(decoded);
      const cleaned = text.replace(/\x00/g, '');
      inflatedTexts.push(cleaned);
      const hexDec = decodeHexStrings(text);
      if (hexDec) inflatedTexts.push(hexDec);
      if (iv.isObjStm) objStmTexts.push(cleaned);
      if (iv.isFormXObject) formXObjectStreams.push(cleaned);
      if (iv.isMetadata || /<x:xmpmeta\b/i.test(cleaned)) {
        const tagMatches = cleaned.match(/<rdf:li[^>]*>([^<]{1,120})<\/rdf:li>/gi) || [];
        const extractedTags = tagMatches.map((t) => t.replace(/<[^>]+>/g, '').trim()).filter(Boolean);
        if (extractedTags.length) xmpText = (xmpText ? xmpText + '; ' : '') + extractedTags.join(', ');
      }
      if (!iv.isObjStm && !iv.isXRefStm && !iv.isMetadata && !iv.isEmbeddedFile) {
        contentStreamTexts.push(cleaned);
        if (firstEofIdx >= 0 && iv.sIdx < firstEofIdx) priorRevisionContentTexts.push(cleaned);
        const sig = extractContentStreamSignals(cleaned);
        if (iv.objNum !== null) {
          if (streamByObjNum.has(iv.objNum)) hasDuplicateObjNums = true;
          streamByObjNum.set(iv.objNum, { iv, text: cleaned, rawSlice, signals: sig });
        }
        hiddenOcrOpsRaw += sig.hiddenOcrOps;
        unsafeOcrTextOpsRaw += sig.unsafeOcrTextOps;
        visibleTextOpsRaw += sig.visibleTextOps;
        vectorPaintOpsRaw += sig.vectorPaintOps;
        microTextRaw += sig.microTextHits;
        whiteOnWhiteRaw += sig.whiteOnWhiteHits;
        inlineImagesRaw += sig.inlineImageCount;
        for (const sn of sig.hiddenOcrSnippets) {
          if (hiddenOcrSnippets.length < 20) hiddenOcrSnippets.push(sn);
        }
      }
    }
  }

  const inflatedCombined = inflatedTexts.join('\n');
  const objStmCombined = objStmTexts.join('\n');
  const canonObjStm = canonicalizePdfSyntax(objStmCombined);
  const structuralCorpus = canonOutside + '\n' + canonObjStm;

  const isLinearized = /\/Linearized\b/.test(canonicalizePdfSyntax(latin1.slice(0, 1024)));
  const hasPrev = /\/Prev\b/.test(canonOutside);
  const hasDigitalSignature = /\/Type\s*\/Sig\b/.test(structuralCorpus) || /\/ByteRange\s*\[/.test(structuralCorpus);
  const hasClipPath = contentStreamTexts.some((s) => /(?:^|[\s\r\n])W\*?\s+n(?:[\s\r\n]|$)/.test(s));
  const hasInfo = /\/Info\b/.test(canonOutside);
  const hasXmp = /\/Type\s*\/Metadata\b/.test(canonOutside) || /<x:xmpmeta\b/i.test(inflatedCombined) || /<x:xmpmeta\b/i.test(canonOutside);
  const hasOutlines = /\/Outlines\b/.test(structuralCorpus);
  const hasAcroForm = /\/AcroForm\b/.test(structuralCorpus);
  const hasWidgets = /\/Subtype\s*\/Widget\b/.test(structuralCorpus);
  const hasEmbeddedFiles = /\/EmbeddedFiles\b/.test(structuralCorpus) || /\/Subtype\s*\/FileAttachment\b/.test(structuralCorpus) || /\/AF\b/.test(structuralCorpus);
  const hasJavaScript = /\/JavaScript\b/.test(structuralCorpus) || /\/JS\s*[\(<]/.test(structuralCorpus) || /\/OpenAction\b/.test(structuralCorpus) || /\/AA\b/.test(structuralCorpus);
  const hasUriLinks = /\/URI\s*[\(<]/.test(structuralCorpus) || /\/Subtype\s*\/Link\b/.test(structuralCorpus);
  const hasActualText = /\/ActualText\b/.test(structuralCorpus) || /\/ActualText\b/.test(inflatedCombined);
  const hasOCProperties = /\/OCProperties\b/.test(structuralCorpus) || /\/Type\s*\/OCG\b/.test(structuralCorpus);
  const hasFormXObject = intervals.some((iv) => iv.isFormXObject) || /\/Subtype\s*\/Form\b/.test(structuralCorpus);
  const hasType3 = /\/Subtype\s*\/Type3\b/.test(structuralCorpus);
  const hasToUnicode = /\/ToUnicode\b/.test(structuralCorpus);
  const hasZeroAlphaGState = /\/ca\s+(?:0(?:\.0*)?|\.0+)(?=\s|\/|>>|$)/.test(structuralCorpus);
  const hasSuspiciousAnnots = /\/Subtype\s*\/(Square|Highlight|Ink|Redact|FreeText|Text|Polygon|PolyLine)\b/.test(structuralCorpus);

  const infoEntries = extractInfoEntries(structuralCorpus, objMap);
  const outlineTitles = extractNamedValues(structuralCorpus, /\/Title\s*\(((?:\\.|[^\\()])*)\)/g)
    .filter((t) => !infoEntries.some((ie) => ie.key === 'Title' && ie.value === t));
  const formValues = extractNamedValues(structuralCorpus, /\/V\s*\(((?:\\.|[^\\()])*)\)/g);
  const annotContents = extractNamedValues(structuralCorpus, /\/Subtype\s*\/(?:Square|Highlight|Ink|Redact|FreeText|Text)[\s\S]{0,200}?\/Contents\s*\(((?:\\.|[^\\()])*)\)/g);
  const embeddedNames = extractNamedValues(structuralCorpus, /\/Filespec[\s\S]{0,160}?\/F\s*\(((?:\\.|[^\\()])*)\)/g);
  const uriLinks = extractNamedValues(structuralCorpus, /\/URI\s*\(((?:\\.|[^\\()])*)\)/g);
  const actualTexts = extractNamedValues(structuralCorpus + '\n' + inflatedCombined, /\/ActualText\s*\(((?:\\.|[^\\()])*)\)/g);
  const priorRevSnippets = extractPriorRevisionSnippets(latin1, isLinearized, eofCount, priorRevisionContentTexts);

  const pageCountMatches = structuralCorpus.match(/\/Type\s*\/Page\b(?![sS])/g);
  const countPropMatch = structuralCorpus.match(/\/Type\s*\/Pages\b[\s\S]{0,200}?\/Count\s+(\d+)/);
  const pageCountEstimate = countPropMatch ? Number(countPropMatch[1]) : (pageCountMatches ? pageCountMatches.length : 0);

  const resolvedPages = resolvePages(canonOutside, objMap);
  const pageHiddenOcrRuns = [];
  const pageRgbBitmaps = [];
  let pagesWithFullPageBitmap = 0;
  let offpageHiddenOcrRaw = 0;
  let resolvedVectorPaintOps = 0;
  let resolvedVisibleTextOps = 0;
  let resolvedHiddenOcrOps = 0;

  for (let pIdx = 0; pIdx < resolvedPages.length; pIdx++) {
    const pg = resolvedPages[pIdx];
    const mb = pg.mediaBox;
    const imageDraws = [];
    const runs = [];
    let pgVectorPaintOps = 0;
    let pgVisibleTextOps = 0;
    let pgHiddenOcrOps = 0;

    if (pg.contentRefs.length > 1) {
      const combinedText = pg.contentRefs
        .map((ref) => streamByObjNum.get(ref)?.text || '')
        .filter(Boolean)
        .join('\n');
      const sig = extractContentStreamSignals(combinedText);
      imageDraws.push(...sig.imageDraws);
      runs.push(...sig.hiddenOcrRuns);
      pgVectorPaintOps = sig.vectorPaintOps;
      pgVisibleTextOps = sig.visibleTextOps;
      pgHiddenOcrOps = sig.hiddenOcrOps;
    } else if (pg.contentRefs.length === 1) {
      const entry = streamByObjNum.get(pg.contentRefs[0]);
      if (entry && entry.signals) {
        imageDraws.push(...entry.signals.imageDraws);
        runs.push(...entry.signals.hiddenOcrRuns);
        pgVectorPaintOps = entry.signals.vectorPaintOps;
        pgVisibleTextOps = entry.signals.visibleTextOps;
        pgHiddenOcrOps = entry.signals.hiddenOcrOps;
      }
    }

    resolvedVectorPaintOps += pgVectorPaintOps;
    resolvedVisibleTextOps += pgVisibleTextOps;
    resolvedHiddenOcrOps += pgHiddenOcrOps;

    let offpageHiddenOcr = 0;
    if (mb) {
      for (let r = 0; r < runs.length; r++) {
        const run = runs[r];
        if (run.x < mb[0] - 2 || run.x > mb[2] + 2 || run.y < mb[1] - 2 || run.y > mb[3] + 2) {
          offpageHiddenOcr++;
        }
      }
    }
    offpageHiddenOcrRaw += offpageHiddenOcr;

    let fullPageImgEntry = null;
    let imgRect = null;
    if (
      mb &&
      !pg.hasConflictingCropBox &&
      !pg.hasNonZeroRotate &&
      !pg.hasNonUnitUserUnit &&
      imageDraws.length === 1
    ) {
      const draw = imageDraws[0];
      const rect = evalFullPageImageRect(draw.ctm, mb);
      if (rect) {
        const imgObjNum = pg.xobjectRefs.get(draw.name);
        if (imgObjNum !== undefined) {
          const imgEntry = streamByObjNum.get(imgObjNum);
          if (
            imgEntry &&
            imgEntry.iv.isImageXObject &&
            imgEntry.iv.isStrictDeviceRgb &&
            imgEntry.iv.imgBpc === 8 &&
            !imgEntry.iv.hasImageTransform &&
            imgEntry.iv.isAllowedCleanImageFilter &&
            imgEntry.iv.imgWidth >= 64 &&
            imgEntry.iv.imgHeight >= 64
          ) {
            fullPageImgEntry = imgEntry;
            imgRect = rect;
          }
        }
      }
    }

    pg.hasFullPageBitmap = Boolean(fullPageImgEntry);
    pg.offpageHiddenOcr = offpageHiddenOcr;
    if (pg.hasFullPageBitmap) pagesWithFullPageBitmap++;
    pageHiddenOcrRuns.push({ mediaBox: mb, imageRect: imgRect, runs });

    let bitmap = null;
    if (hiddenOcrOpsRaw > 0 && fullPageImgEntry) {
      const iv = fullPageImgEntry.iv;
      const expectedRgb = iv.imgWidth * iv.imgHeight * 3;
      if (
        iv.isDeviceRgb &&
        iv.imgBpc === 8 &&
        iv.filters.length === 1 &&
        (iv.filters[0] === 'FlateDecode' || iv.filters[0] === 'Fl') &&
        expectedRgb > 0 &&
        expectedRgb <= 64 * 1024 * 1024
      ) {
        const inflated = await inflateFlateSlice(fullPageImgEntry.rawSlice, inflateFn);
        if (inflated && inflated.length === expectedRgb) {
          bitmap = { width: iv.imgWidth, height: iv.imgHeight, rgb: inflated };
        }
      }
    }
    pageRgbBitmaps.push(bitmap);
  }

  const finalVisibleTextOpsRaw = Math.max(visibleTextOpsRaw, resolvedVisibleTextOps);
  const finalVectorPaintOpsRaw = Math.max(vectorPaintOpsRaw, resolvedVectorPaintOps);

  const cleanSearchableOcrStructure = Boolean(
    hiddenOcrOpsRaw > 0 &&
    !hasDuplicateObjNums &&
    unsafeOcrTextOpsRaw === 0 &&
    resolvedHiddenOcrOps === hiddenOcrOpsRaw &&
    pageCountEstimate >= 1 &&
    resolvedPages.length === pageCountEstimate &&
    resolvedPages.every((p) => p.hasFullPageBitmap && p.offpageHiddenOcr === 0) &&
    finalVisibleTextOpsRaw === 0 &&
    finalVectorPaintOpsRaw === 0 &&
    offpageHiddenOcrRaw === 0 &&
    microTextRaw === 0 &&
    whiteOnWhiteRaw === 0 &&
    inlineImagesRaw === 0 &&
    !hasZeroAlphaGState
  );

  const rawOverlayInFormXObj = formXObjectStreams.some((fs) => {
    const hasText = /\b(Tj|TJ)\b/.test(fs);
    const hasDarkRect = /(?:0\s+0\s+0\s+rg|0\s+g|0\s+0\s+0\s+1\s+k)\b[\s\S]*?\bre\s+(?:f|F|f\*|B)\b/.test(fs);
    return hasText && hasDarkRect;
  });

  const widgetMatches = structuralCorpus.match(/\/Subtype\s*\/Widget\b/g);
  const annotMatches = structuralCorpus.match(/\/Subtype\s*\/(Square|Highlight|Ink|Redact|FreeText|Text)\b/g);

  return {
    ok: failClosedReasons.length === 0,
    failClosed: failClosedReasons.length > 0 || unsupportedFilters.length > 0,
    failClosedReasons,
    notChecked,
    pdfVersion,
    byteLength: bytes.length,
    streamCount: intervals.length,
    eofCount,
    pageCountEstimate,
    isLinearized,
    hasPrev,
    hasDigitalSignature,
    hasEncrypt,
    hasObjStm,
    danglingRefs,
    unsupportedFilters,
    corruptStreams,
    pageHiddenOcrRuns,
    pageRgbBitmaps,
    flags: {
      hasInfo,
      hasXmp,
      hasOutlines,
      hasAcroForm,
      hasWidgets,
      widgetCount: widgetMatches ? widgetMatches.length : 0,
      hasDigitalSignature,
      hasClipPath,
      hasEmbeddedFiles,
      hasJavaScript,
      hasUriLinks,
      uriCount: uriLinks.length,
      hasActualText,
      hasOCProperties,
      hasFormXObject,
      rawOverlayInFormXObj,
      hasType3,
      hasToUnicode,
      hasZeroAlphaGState,
      hasSuspiciousAnnots,
      suspiciousAnnotCount: annotMatches ? annotMatches.length : 0,
      hiddenOcrOpsRaw,
      unsafeOcrTextOpsRaw,
      hasDuplicateObjNums,
      visibleTextOpsRaw: finalVisibleTextOpsRaw,
      vectorPaintOpsRaw: finalVectorPaintOpsRaw,
      offpageHiddenOcrRaw,
      pagesWithFullPageBitmap,
      cleanSearchableOcrStructure,
      microTextRaw,
      whiteOnWhiteRaw,
      inlineImagesRaw,
    },
    extracted: {
      infoEntries,
      outlineTitles,
      formValues,
      annotContents,
      embeddedNames,
      uriLinks,
      actualTexts,
      hiddenOcrSnippets,
      priorRevSnippets,
      xmpText,
    },
    outsideText,
    inflatedCombined,
    objStmCombined,
  };
}
