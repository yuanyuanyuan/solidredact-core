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
    const filters = parseFiltersFromDict(dictHeader);
    intervals.push({
      sIdx,
      dataStart,
      dataEnd: Math.max(dataStart, dataEnd),
      endTokenEnd: eIdx + 9,
      unterminated: false,
      dictHeader,
      filters,
      isObjStm: /\/Type\s*\/ObjStm\b/.test(dictHeader),
      isXRefStm: /\/Type\s*\/XRef\b/.test(dictHeader),
      isEmbeddedFile: /\/Type\s*\/EmbeddedFile\b/.test(dictHeader),
      isMetadata: /\/Type\s*\/Metadata\b/.test(dictHeader),
      isFormXObject: /\/Subtype\s*\/Form\b/.test(dictHeader),
      isImageXObject: /\/Subtype\s*\/Image\b/.test(dictHeader),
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
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\\(/g, '(')
    .replace(/\\\)/g, ')')
    .replace(/\\\\/g, '\\')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, ' ')
    .trim();
}

function collectObjectHeaders(outsideText) {
  const objNums = new Set();
  const objMap = new Map();
  const re = /(?:^|[\r\n])(\d+)\s+\d+\s+obj\b/g;
  let m;
  while ((m = re.exec(outsideText)) !== null) {
    const num = Number(m[1]);
    objNums.add(num);
    const endIdx = outsideText.indexOf('endobj', m.index);
    const body = outsideText.slice(m.index, endIdx > m.index ? endIdx : m.index + 800);
    if (!objMap.has(num)) objMap.set(num, body);
  }
  return { objNums, objMap };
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

function extractContentStreamSignals(contentText) {
  let hiddenOcrOps = 0;
  let microTextHits = 0;
  let invisibleAlphaHits = 0;
  let whiteOnWhiteHits = 0;
  let inlineImageCount = 0;
  const hiddenOcrSnippets = [];

  if (/(?:^|\s)BI\s[\s\S]*?\sID\s[\s\S]*?\sEI(?:\s|$)/.test(contentText)) {
    inlineImageCount++;
  }

  let trMode = 0;
  let fontSize = 12;
  let fillIsWhite = false;
  const btRe = /\bBT\b([\s\S]*?)\bET\b/g;
  let bm;
  while ((bm = btRe.exec(contentText)) !== null) {
    const body = bm[1];
    const tokens = body.match(/(\/[^\s()<>[\]{}/%]+|\((?:\\.|[^\\()])*\)|<[^>]*>|\[[\s\S]*?\]|-?(?:\d+\.?\d*|\.\d+)|[A-Za-z*'"]+)/g) || [];
    let numBuf = [];
    let lastLit = '';
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (/^-?(?:\d+\.?\d*|\.\d+)$/.test(tok)) {
        numBuf.push(Number(tok));
        if (numBuf.length > 6) numBuf.shift();
        continue;
      }
      if (tok.startsWith('(') && tok.endsWith(')')) {
        lastLit = unescapePdfLiteral(tok.slice(1, -1));
        continue;
      }
      if (tok === 'Tr' && numBuf.length >= 1) {
        trMode = numBuf[numBuf.length - 1];
        numBuf = [];
      } else if (tok === 'Tf' && numBuf.length >= 1) {
        fontSize = Math.abs(numBuf[numBuf.length - 1]);
        numBuf = [];
      } else if (tok === 'rg' && numBuf.length >= 3) {
        const [r, g, b] = numBuf.slice(-3);
        fillIsWhite = (0.2126 * r + 0.7152 * g + 0.0722 * b) > 0.96;
        numBuf = [];
      } else if (tok === 'g' && numBuf.length >= 1) {
        fillIsWhite = numBuf[numBuf.length - 1] > 0.96;
        numBuf = [];
      } else if (tok === 'Tj' || tok === 'TJ' || tok === "'" || tok === '"') {
        if (trMode === 3) {
          hiddenOcrOps++;
          if (lastLit && hiddenOcrSnippets.length < 20) hiddenOcrSnippets.push(lastLit);
        }
        if (fontSize > 0 && fontSize < 2.2) microTextHits++;
        if (fillIsWhite) whiteOnWhiteHits++;
        numBuf = [];
        lastLit = '';
      } else if (!tok.startsWith('<') && !tok.startsWith('[') && !tok.startsWith('/')) {
        numBuf = [];
      }
    }
  }

  if (/\/ca\s+0(?:\.0+)?\b/.test(contentText)) invisibleAlphaHits++;
  return { hiddenOcrOps, microTextHits, invisibleAlphaHits, whiteOnWhiteHits, inlineImageCount, hiddenOcrSnippets };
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
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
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
  const { objNums, objMap } = collectObjectHeaders(outsideText);

  const eofMatches = outsideText.match(/%%EOF/g);
  const eofCount = eofMatches ? eofMatches.length : 0;
  if (eofCount === 0) failClosedReasons.push('missing_eof');

  const xrefInfo = parseStartXrefAndValidate(latin1, bytes.length);
  if (!xrefInfo.valid) {
    for (let i = 0; i < xrefInfo.errors.length; i++) failClosedReasons.push(xrefInfo.errors[i]);
  }

  const hasObjStm = intervals.some((iv) => iv.isObjStm) || /\/Type\s*\/ObjStm\b/.test(outsideText);
  const contentRefs = extractPageContentsRefs(outsideText);
  const danglingRefs = [];
  if (!hasObjStm) {
    for (let i = 0; i < contentRefs.length; i++) {
      if (!objNums.has(contentRefs[i])) danglingRefs.push(contentRefs[i]);
    }
    if (danglingRefs.length > 0) failClosedReasons.push(`dangling_contents_ref:${danglingRefs.join(',')}`);
  }

  const hasEncrypt = /\/Encrypt\b/.test(outsideText);
  if (hasEncrypt) notChecked.push('encrypted_streams');

  const inflatedTexts = [];
  const objStmTexts = [];
  const contentStreamTexts = [];
  const priorRevisionContentTexts = [];
  const firstEofIdx = latin1.indexOf('%%EOF');
  const unsupportedFilters = [];
  const corruptStreams = [];
  const formXObjectStreams = [];
  const hiddenOcrSnippets = [];
  let hiddenOcrOpsRaw = 0;
  let microTextRaw = 0;
  let whiteOnWhiteRaw = 0;
  let inlineImagesRaw = 0;
  let xmpText = '';

  for (let i = 0; i < intervals.length; i++) {
    const iv = intervals[i];
    if (iv.unterminated || iv.dataEnd <= iv.dataStart) continue;
    const rawSlice = bytes.subarray(iv.dataStart, iv.dataEnd);
    const isImagePayload = iv.isImageXObject;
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
        hiddenOcrOpsRaw += sig.hiddenOcrOps;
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
  const structuralCorpus = outsideText + '\n' + objStmCombined;

  const isLinearized = /\/Linearized\b/.test(latin1.slice(0, 1024));
  const hasPrev = /\/Prev\b/.test(outsideText);
  const hasDigitalSignature = /\/Type\s*\/Sig\b/.test(structuralCorpus) || /\/ByteRange\s*\[/.test(structuralCorpus);
  const hasClipPath = contentStreamTexts.some((s) => /(?:^|[\s\r\n])W\*?\s+n(?:[\s\r\n]|$)/.test(s));
  const hasInfo = /\/Info\b/.test(outsideText);
  const hasXmp = /\/Type\s*\/Metadata\b/.test(outsideText) || /<x:xmpmeta\b/i.test(inflatedCombined) || /<x:xmpmeta\b/i.test(outsideText);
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
  const hasZeroAlphaGState = /\/ca\s+0(?:\.0+)?\b/.test(structuralCorpus);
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
