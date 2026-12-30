/**
 * Pure Uint8Array image metadata scanner (JPEG/PNG/WebP/Acropalypse),
 * calibrated Gamma 0.35 translucent highlighter X-Ray analyzer,
 * and post-burn opaque-black pixel verifier.
 * Zero DOM, zero network.
 * License: AGPL-3.0-or-later
 */

const ERODE_RADIUS = 4;
const DARK_LUMA_CUTOFF = 85;
const TRANSLUCENT_LUMA_CUTOFF = 185;
const XRAY_GAMMA = 0.35;
const TILE_SCAN_MIN_DIM_PX = 72;
const TILE_SIZE_PX = 48;
const TILE_STEP_PX = 24;

function readU16BE(b, o) {
  return ((b[o] << 8) | b[o + 1]) >>> 0;
}

function readU32BE(b, o) {
  return (b[o] * 16777216 + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3])) >>> 0;
}

function readU32LE(b, o) {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] * 16777216)) >>> 0;
}

function readAscii(b, start, len) {
  const end = Math.min(b.length, start + len);
  let out = '';
  for (let i = start; i < end; i++) out += String.fromCharCode(b[i]);
  return out;
}

function readSafeAscii(b, start, maxLen) {
  const end = Math.min(b.length, start + maxLen);
  let out = '';
  for (let i = start; i < end; i++) {
    const c = b[i];
    if (c === 0) break;
    out += (c >= 32 && c <= 126) ? String.fromCharCode(c) : ' ';
  }
  return out.replace(/\s+/g, ' ').trim();
}

function indexOfBytes(hay, needle, from = 0) {
  const limit = hay.length - needle.length;
  for (let i = from; i <= limit; i++) {
    let ok = true;
    for (let j = 0; j < needle.length; j++) {
      if (hay[i + j] !== needle[j]) { ok = false; break; }
    }
    if (ok) return i;
  }
  return -1;
}

function hasTiffGpsTag(payload) {
  if (payload.length < 14) return false;
  const tiff = 6;
  const le = payload[tiff] === 0x49 && payload[tiff + 1] === 0x49;
  const be = payload[tiff] === 0x4d && payload[tiff + 1] === 0x4d;
  if (!le && !be) return false;
  const r16 = (o) => (le ? (payload[o] | (payload[o + 1] << 8)) : ((payload[o] << 8) | payload[o + 1]));
  const r32 = (o) => (le ? readU32LE(payload, o) : readU32BE(payload, o));
  const ifd0 = tiff + r32(tiff + 4);
  if (ifd0 + 2 > payload.length) return false;
  const count = Math.min(r16(ifd0), 256);
  for (let i = 0; i < count; i++) {
    const off = ifd0 + 2 + i * 12;
    if (off + 12 > payload.length) break;
    if (r16(off) === 0x8825) return true;
  }
  return false;
}

function scanJpeg(bytes, findings) {
  let offset = 2;
  let eoiEnd = -1;
  let hasEmbeddedThumbnail = false;
  let pending = -1;

  while (offset < bytes.length || pending >= 0) {
    let marker;
    let markerStart = offset;
    if (pending >= 0) {
      marker = pending;
      pending = -1;
      markerStart = offset - 2;
    } else {
      if (bytes[offset] !== 0xff) break;
      while (offset < bytes.length && bytes[offset] === 0xff) offset++;
      if (offset >= bytes.length) break;
      marker = bytes[offset++];
    }
    if (marker === 0x00 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0xd8) continue;
    if (marker === 0xd9) { eoiEnd = offset; break; }
    if (offset + 2 > bytes.length) break;
    const segLen = readU16BE(bytes, offset);
    if (segLen < 2) break;
    const pStart = offset + 2;
    const pEnd = Math.min(bytes.length, offset + segLen);
    const payload = bytes.subarray(pStart, pEnd);

    if (marker === 0xda) {
      offset = pEnd;
      while (offset < bytes.length) {
        if (bytes[offset] !== 0xff) { offset++; continue; }
        while (offset < bytes.length && bytes[offset] === 0xff) offset++;
        if (offset >= bytes.length) break;
        const sm = bytes[offset++];
        if (sm === 0x00 || (sm >= 0xd0 && sm <= 0xd7)) continue;
        if (sm === 0xd9) { eoiEnd = offset; break; }
        pending = sm;
        break;
      }
      if (eoiEnd >= 0) break;
      continue;
    }

    if (marker === 0xe1) {
      const isExif = readAscii(payload, 0, 6) === 'Exif\0\0';
      const isXmp = readAscii(payload, 0, 29).includes('/xap/1.0/') || readAscii(payload, 0, 34).includes('/xmp/extension/');
      const hasGps = isExif && (hasTiffGpsTag(payload) || indexOfBytes(payload, [0x47, 0x50, 0x53], 6) >= 0);
      const thumbIdx = indexOfBytes(payload, [0xff, 0xd8, 0xff], 6);
      if (isExif) {
        findings.push({ id: `jpeg_exif_${markerStart}`, category: hasGps ? 'EXIF + GPS' : 'EXIF', markerOrChunk: 'APP1 (FF E1)', severity: 'high', offset: markerStart, length: segLen + 2, summary: hasGps ? 'EXIF with GPS tags detected.' : 'EXIF metadata segment detected.' });
      } else if (isXmp) {
        findings.push({ id: `jpeg_xmp_${markerStart}`, category: 'XMP', markerOrChunk: 'APP1 (FF E1)', severity: 'high', offset: markerStart, length: segLen + 2, summary: 'XMP editing history metadata detected.' });
      } else {
        findings.push({ id: `jpeg_app1_${markerStart}`, category: 'APP1 Metadata', markerOrChunk: 'APP1 (FF E1)', severity: 'medium', offset: markerStart, length: segLen + 2, summary: 'APP1 metadata segment detected.' });
      }
      if (thumbIdx >= 0) {
        hasEmbeddedThumbnail = true;
        findings.push({ id: `jpeg_thumb_${pStart + thumbIdx}`, category: 'Embedded Thumbnail', markerOrChunk: 'APP1 -> FF D8 FF', severity: 'high', offset: pStart + thumbIdx, length: payload.length - thumbIdx, summary: 'Embedded unredacted JPEG thumbnail inside EXIF.' });
      }
    } else if (marker === 0xe2) {
      const isMpf = readAscii(payload, 0, 4) === 'MPF\0';
      const isIcc = readAscii(payload, 0, 12) === 'ICC_PROFILE\0';
      findings.push({ id: `jpeg_app2_${markerStart}`, category: isMpf ? 'MPF Secondary Image' : (isIcc ? 'ICC Profile' : 'APP2 Metadata'), markerOrChunk: 'APP2 (FF E2)', severity: isMpf ? 'high' : 'low', offset: markerStart, length: segLen + 2, summary: isMpf ? 'APP2 MPF secondary image container detected.' : 'APP2 segment detected.' });
    } else if (marker === 0xed) {
      if (indexOfBytes(payload, [0xff, 0xd8, 0xff], 0) >= 0) hasEmbeddedThumbnail = true;
      findings.push({ id: `jpeg_iptc_${markerStart}`, category: 'IPTC / Photoshop', markerOrChunk: 'APP13 (FF ED)', severity: 'high', offset: markerStart, length: segLen + 2, summary: 'IPTC/Photoshop resource block detected.' });
    } else if (marker === 0xeb) {
      findings.push({ id: `jpeg_c2pa_${markerStart}`, category: 'C2PA / JUMBF', markerOrChunk: 'APP11 (FF EB)', severity: 'medium', offset: markerStart, length: segLen + 2, summary: 'C2PA/JUMBF content credentials detected.' });
    } else if (marker === 0xfe) {
      const preview = readSafeAscii(payload, 0, 48);
      findings.push({ id: `jpeg_com_${markerStart}`, category: 'JPEG Comment', markerOrChunk: 'COM (FF FE)', severity: 'medium', offset: markerStart, length: segLen + 2, summary: preview ? `COM comment (${preview.length} chars).` : 'COM comment segment.' });
    }
    offset = pEnd;
  }

  const trailingBytes = (eoiEnd > 0 && eoiEnd < bytes.length) ? (bytes.length - eoiEnd) : 0;
  if (trailingBytes > 0) {
    findings.push({ id: 'jpeg_trailing_eoi', category: 'Trailing Data After EOI', markerOrChunk: 'Post-FF D9', severity: 'high', offset: eoiEnd, length: trailingBytes, summary: `Acropalypse / trailing payload: ${trailingBytes} bytes after EOI.` });
  }
  return { trailingBytes, hasEmbeddedThumbnail };
}

function scanPng(bytes, findings) {
  let offset = 8;
  let sawIend = false;
  while (offset + 12 <= bytes.length) {
    const len = readU32BE(bytes, offset);
    const type = readAscii(bytes, offset + 4, 4);
    const next = offset + 12 + len;
    if (next > bytes.length) break;
    if (type === 'eXIf') findings.push({ id: `png_exif_${offset}`, category: 'PNG EXIF', markerOrChunk: 'eXIf', severity: 'high', offset, length: len + 12, summary: 'PNG eXIf metadata chunk.' });
    else if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') findings.push({ id: `png_text_${offset}`, category: `PNG ${type}`, markerOrChunk: type, severity: 'medium', offset, length: len + 12, summary: `PNG ${type} text metadata chunk.` });
    else if (type === 'tIME') findings.push({ id: `png_time_${offset}`, category: 'PNG Timestamp', markerOrChunk: 'tIME', severity: 'medium', offset, length: len + 12, summary: 'PNG tIME modification timestamp.' });
    else if (type.toLowerCase() === 'c2pa' || type.toLowerCase() === 'cabx') findings.push({ id: `png_c2pa_${offset}`, category: 'C2PA / JUMBF', markerOrChunk: type, severity: 'medium', offset, length: len + 12, summary: `PNG ${type} chunk.` });
    offset = next;
    if (type === 'IEND') { sawIend = true; break; }
  }
  const trailingBytes = (sawIend && offset < bytes.length) ? (bytes.length - offset) : 0;
  if (trailingBytes > 0) {
    findings.push({ id: 'png_acropalypse_iend', category: 'Acropalypse (Post-IEND)', markerOrChunk: 'Post-IEND', severity: 'high', offset, length: trailingBytes, summary: `CVE-2023-21036 residual: ${trailingBytes} bytes after PNG IEND.` });
  }
  return { trailingBytes, hasEmbeddedThumbnail: false };
}

function scanWebp(bytes, findings) {
  let offset = 12;
  while (offset + 8 <= bytes.length) {
    const id = readAscii(bytes, offset, 4);
    const sz = readU32LE(bytes, offset + 4);
    if (id === 'EXIF' || id === 'XMP ') {
      findings.push({ id: `webp_${id.trim()}_${offset}`, category: `WebP ${id.trim()}`, markerOrChunk: id, severity: 'high', offset, length: sz + 8, summary: `WebP ${id.trim()} metadata chunk.` });
    } else if (id === 'ICCP') {
      findings.push({ id: `webp_iccp_${offset}`, category: 'ICC Profile', markerOrChunk: 'ICCP', severity: 'low', offset, length: sz + 8, summary: 'WebP ICC profile.' });
    }
    offset += 8 + sz + (sz & 1);
  }
  return { trailingBytes: 0, hasEmbeddedThumbnail: false };
}

export function scanImageMetadataCore(inputBytes) {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
  const findings = [];
  let format = 'unknown';
  let extra = { trailingBytes: 0, hasEmbeddedThumbnail: false };
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    format = 'jpeg';
    extra = scanJpeg(bytes, findings);
  } else if (bytes.length >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    format = 'png';
    extra = scanPng(bytes, findings);
  } else if (bytes.length >= 12 && readAscii(bytes, 0, 4) === 'RIFF' && readAscii(bytes, 8, 4) === 'WEBP') {
    format = 'webp';
    extra = scanWebp(bytes, findings);
  }
  return {
    format,
    byteLength: bytes.length,
    hasMetadata: findings.length > 0,
    hasPrivacyLeak: findings.some((f) => f.severity === 'high' || f.severity === 'medium'),
    hasAcropalypseTrailing: extra.trailingBytes > 0,
    trailingBytes: extra.trailingBytes,
    hasEmbeddedThumbnail: extra.hasEmbeddedThumbnail,
    findings,
  };
}

function erodeDarkMask(mask, w, h, radius) {
  const n = w * h;
  const win = radius * 2 + 1;
  if (w < win || h < win) return new Uint8Array(n);
  const horiz = new Uint8Array(n);
  for (let y = 0; y < h; y++) {
    const rb = y * w;
    let zeros = 0;
    for (let x = 0; x < win; x++) if (mask[rb + x] === 0) zeros++;
    if (zeros === 0) horiz[rb + radius] = 1;
    for (let x = radius + 1; x < w - radius; x++) {
      if (mask[rb + x - radius - 1] === 0) zeros--;
      if (mask[rb + x + radius] === 0) zeros++;
      if (zeros === 0) horiz[rb + x] = 1;
    }
  }
  const out = new Uint8Array(n);
  for (let x = radius; x < w - radius; x++) {
    let vz = 0;
    for (let y = 0; y < win; y++) if (horiz[y * w + x] === 0) vz++;
    if (vz === 0) out[radius * w + x] = 1;
    for (let y = radius + 1; y < h - radius; y++) {
      if (horiz[(y - radius - 1) * w + x] === 0) vz--;
      if (horiz[(y + radius) * w + x] === 0) vz++;
      if (vz === 0) out[y * w + x] = 1;
    }
  }
  return out;
}

function evalRegion(indices, luma, w, h, translucentOnly) {
  const count = indices.length;
  if (count < 160) return null;
  let minL = 255, maxL = 0, sum = 0, sumSq = 0;
  let minX = w, maxX = 0, minY = h, maxY = 0;
  let below20 = 0;
  for (let i = 0; i < count; i++) {
    const idx = indices[i];
    const lv = luma[idx];
    if (lv < 20) below20++;
    if (lv < minL) minL = lv;
    if (lv > maxL) maxL = lv;
    sum += lv;
    sumSq += lv * lv;
    const px = idx % w;
    const py = (idx / w) | 0;
    if (px < minX) minX = px;
    if (px > maxX) maxX = px;
    if (py < minY) minY = py;
    if (py > maxY) maxY = py;
  }
  const bw = maxX - minX + 1;
  const bh = maxY - minY + 1;
  if (bw < 16 || bh < 10) return null;
  if (below20 < Math.max(4, Math.floor(count * 0.005))) return null;
  const range = maxL - minL;
  if (range < 4.0) return null;

  let bright = 0;
  for (let y = minY; y <= maxY; y++) {
    const rb = y * w;
    for (let x = minX; x <= maxX; x++) if (luma[rb + x] >= 195) bright++;
  }
  if (bright / (bw * bh) > 0.01) return null;

  const mean = sum / count;
  const stdDev = Math.sqrt(Math.max(0, sumSq / count - mean * mean));
  if (stdDev < 1.2) return null;

  const ps = bw * bh;
  const stretched = new Int16Array(ps);
  const pl = new Float32Array(ps);
  stretched.fill(-1);
  for (let i = 0; i < count; i++) {
    const idx = indices[i];
    const lx = (idx % w) - minX;
    const ly = ((idx / w) | 0) - minY;
    const off = ly * bw + lx;
    stretched[off] = Math.round(Math.pow((luma[idx] - minL) / range, XRAY_GAMMA) * 255);
    pl[off] = luma[idx];
  }

  let hEdges = 0, vEdges = 0, hPulses = 0, vPulses = 0;
  for (let y = 0; y < bh; y++) {
    const ro = y * bw;
    let lastSign = 0, lastX = -999;
    for (let x = 0; x < bw; x++) {
      const ci = ro + x;
      const cur = stretched[ci];
      if (cur < 0) { lastSign = 0; continue; }
      if (x > 0 && stretched[ci - 1] >= 0) {
        const dh = cur - stretched[ci - 1];
        if (Math.abs(dh) >= 40 && Math.abs(pl[ci] - pl[ci - 1]) >= 1.5) {
          hEdges++;
          const sign = dh > 0 ? 1 : -1;
          if (lastSign !== 0 && sign !== lastSign && (x - lastX) <= 14) hPulses++;
          lastSign = sign; lastX = x;
        }
      }
      if (y > 0 && stretched[ci - bw] >= 0 && Math.abs(cur - stretched[ci - bw]) >= 40 && Math.abs(pl[ci] - pl[ci - bw]) >= 1.5) {
        vEdges++;
      }
    }
  }
  for (let x = 0; x < bw; x++) {
    let lastSign = 0, lastY = -999;
    for (let y = 1; y < bh; y++) {
      const ci = y * bw + x;
      if (stretched[ci] < 0 || stretched[ci - bw] < 0) { lastSign = 0; continue; }
      const dv = stretched[ci] - stretched[ci - bw];
      if (Math.abs(dv) >= 40 && Math.abs(pl[ci] - pl[ci - bw]) >= 1.5) {
        const sign = dv > 0 ? 1 : -1;
        if (lastSign !== 0 && sign !== lastSign && (y - lastY) <= 14) vPulses++;
        lastSign = sign; lastY = y;
      }
    }
  }
  const edgePixels = hEdges + vEdges;
  const edgeDensity = edgePixels / count;
  const isPrimaryDark = !translucentOnly && mean <= DARK_LUMA_CUTOFF;
  const isShaded = mean > DARK_LUMA_CUTOFF && minL < 55;
  const hasPulses = hPulses >= 15 && vPulses >= 10 && (hPulses + vPulses) >= 35;
  const isLeak = edgePixels >= 50 && edgeDensity >= 0.02 && hasPulses && (isPrimaryDark || isShaded);
  return { x: minX, y: minY, w: bw, h: bh, minLuma: minL, maxLuma: maxL, mean, stdDev, hPulses, vPulses, edgeDensity, isLeak };
}

function inspectMask(mask, luma, w, h, suspects, translucentOnly) {
  const n = w * h;
  const eroded = erodeDarkMask(mask, w, h, ERODE_RADIUS);
  const visited = new Uint8Array(n);
  const queue = new Int32Array(n);
  let evaluatedRegions = 0;
  for (let i = 0; i < n; i++) {
    if (eroded[i] === 0 || visited[i] === 1) continue;
    let head = 0, tail = 0;
    queue[tail++] = i;
    visited[i] = 1;
    const comp = [];
    while (head < tail) {
      const cur = queue[head++];
      comp.push(cur);
      const cx = cur % w;
      const cy = (cur / w) | 0;
      if (cx > 0 && eroded[cur - 1] === 1 && !visited[cur - 1]) { visited[cur - 1] = 1; queue[tail++] = cur - 1; }
      if (cx + 1 < w && eroded[cur + 1] === 1 && !visited[cur + 1]) { visited[cur + 1] = 1; queue[tail++] = cur + 1; }
      if (cy > 0 && eroded[cur - w] === 1 && !visited[cur - w]) { visited[cur - w] = 1; queue[tail++] = cur - w; }
      if (cy + 1 < h && eroded[cur + w] === 1 && !visited[cur + w]) { visited[cur + w] = 1; queue[tail++] = cur + w; }
    }
    if (comp.length < 160) continue;
    const r = evalRegion(comp, luma, w, h, translucentOnly);
    if (!r) continue;
    evaluatedRegions++;
    if (r.isLeak) suspects.push(r);
    else if (r.w > TILE_SCAN_MIN_DIM_PX || r.h > TILE_SCAN_MIN_DIM_PX) {
      for (let ty = r.y; ty < r.y + r.h; ty += TILE_STEP_PX) {
        for (let tx = r.x; tx < r.x + r.w; tx += TILE_STEP_PX) {
          const tyE = Math.min(h, ty + TILE_SIZE_PX);
          const txE = Math.min(w, tx + TILE_SIZE_PX);
          if (txE - tx < 16 || tyE - ty < 10) continue;
          const tile = [];
          for (let py = ty; py < tyE; py++) {
            const rb = py * w;
            for (let px = tx; px < txE; px++) if (eroded[rb + px] === 1) tile.push(rb + px);
          }
          if (tile.length >= 160) {
            const tr = evalRegion(tile, luma, w, h, translucentOnly);
            if (tr) {
              evaluatedRegions++;
              if (tr.isLeak) suspects.push(tr);
            }
          }
        }
      }
    }
  }
  return evaluatedRegions;
}

export function analyzeImageHighlighterCore(rgba, w, h) {
  const n = w * h;
  const luma = new Float32Array(n);
  const darkMask = new Uint8Array(n);
  const transMask = new Uint8Array(n);
  const xrayRgba = new Uint8ClampedArray(n * 4);
  for (let i = 0; i < n; i++) {
    const b = i * 4;
    const lv = 0.2126 * rgba[b] + 0.7152 * rgba[b + 1] + 0.0722 * rgba[b + 2];
    luma[i] = lv;
    if (lv < DARK_LUMA_CUTOFF) darkMask[i] = 1;
    if (lv < TRANSLUCENT_LUMA_CUTOFF) transMask[i] = 1;
    if (lv < DARK_LUMA_CUTOFF) {
      const boosted = Math.round(Math.pow(Math.max(0, lv) / DARK_LUMA_CUTOFF, XRAY_GAMMA) * 255);
      xrayRgba[b] = boosted;
      xrayRgba[b + 1] = boosted;
      xrayRgba[b + 2] = boosted;
      xrayRgba[b + 3] = 255;
    } else {
      xrayRgba[b] = Math.round(rgba[b] * 0.18);
      xrayRgba[b + 1] = Math.round(rgba[b + 1] * 0.18);
      xrayRgba[b + 2] = Math.round(rgba[b + 2] * 0.18);
      xrayRgba[b + 3] = 255;
    }
  }
  const suspects = [];
  let evaluatedRegions = inspectMask(darkMask, luma, w, h, suspects, false);
  if (suspects.length === 0) {
    evaluatedRegions += inspectMask(transMask, luma, w, h, suspects, true);
  }
  return {
    hasHighlighterLeak: suspects.length > 0,
    suspectCount: suspects.length,
    evaluatedRegions,
    suspectRegions: suspects.slice(0, 8),
    xrayRgba,
  };
}

export function verifyOpaqueBlackRects(rgba, w, h, rects) {
  let nonZeroRgbPixels = 0;
  for (const r of rects || []) {
    const x0 = Math.max(0, Math.floor(r.x));
    const y0 = Math.max(0, Math.floor(r.y));
    const x1 = Math.min(w, Math.ceil(r.x + r.w));
    const y1 = Math.min(h, Math.ceil(r.y + r.h));
    for (let y = y0; y < y1; y++) {
      for (let x = x0; x < x1; x++) {
        const b = (y * w + x) * 4;
        if (rgba[b] !== 0 || rgba[b + 1] !== 0 || rgba[b + 2] !== 0) nonZeroRgbPixels++;
      }
    }
  }
  return { ok: nonZeroRgbPixels === 0, nonZeroRgbPixels };
}
