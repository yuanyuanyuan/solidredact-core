# @solidredact/core

Clean-room, **zero-DOM, zero-network** redaction inspection and true-destruction engine powering [SolidRedact](https://solidredact.com).

Licensed under **`AGPL-3.0-or-later`**. External contributions use **DCO v1.1 only** (no CLA); see [CONTRIBUTING.md](./CONTRIBUTING.md) and [COMMERCIAL-LICENSING.md](./COMMERCIAL-LICENSING.md).

## Honest Threat Model

Pixelation, blur, and translucent highlighter strokes retain residual context or luminance variations that humans and AI models can often infer. The only provably safe way to redact sensitive regions is:

1. **100% opaque `#000000` solid burn-in** (expanded past anti-aliased glyph edges),
2. **Physical removal of PDF text layers, hidden `3 Tr` OCR, annotations, metadata, forms, bookmarks, scripts, attachments, and prior incremental revisions** via clean single-revision bitmap rebuild (`buildCleanBitmapPdf`), and
3. **Dual-parser Fail-Closed verification** (if a PDF is truncated, corrupted, encrypted, or uses unsupported stream filters, emit `NOT_CHECKED_FAIL_CLOSED` — never `CLEAN`).

We explicitly list what is **Checked** and **Not checked** (for example, text baked directly into rasterized scanned images without an OCR layer cannot be read by text/structure X-Ray).

## Modules (`src/`)

- `pdf-lexer.mjs`: Independent raw-byte PDF lexical/structural validator (`xref`/`startxref`/`%%EOF`/`/Prev`, dangling `/Contents`, `/FlateDecode`, `/ASCII85Decode`, `/ASCIIHexDecode`, `/ObjStm`, `/Encrypt`, `/Info`, `/Metadata`, `/Outlines`, `/AcroForm`, `/Widget`, `/EmbeddedFiles`, `/JavaScript`, `/OCProperties`, `/ActualText`, `/URI`, annotations).
- `pdf-writer.mjs`: Pure-JS ISO 32000-1 single-revision bitmap PDF builder (`jpeg` `/DCTDecode` and lossless `rgb_flate` `/FlateDecode`) emitting **1 `%%EOF`** and **0** metadata/forms/outlines/producer objects.
- `xray-12.mjs`: 12-point X-Ray detector (`X01`–`X12`), default-masked secret previews (`maskSecret`), explicit `checked[]` / `notChecked[]` manifests, and `tryRecoverHiddenData` probe.
- `image-core.mjs`: JPEG/PNG/WebP EXIF/GPS/embedded thumbnail/Acropalypse trailing-byte scanner, calibrated Gamma 0.35 highlighter X-Ray (`DARK_LUMA_CUTOFF = 85`, `>= 0.5%` min-4 pixel luma `< 20` gate), and `verifyOpaqueBlackRects`.
- `sample-builder.mjs`: Deterministic zero-dependency booby-trapped sample PDF generator.

## Quickstart

```bash
# Standalone zero-dependency run (clean-room audit, lexer checks, writer, image core)
npm test

# Full dual-parser run with a local pdfjs-dist build (9/9 canaries, 4/4 malformed, 4/4 negative controls)
PDFJS_VENDOR_DIR=/path/to/pdfjs-dist/legacy/build npm test

# External non-JS forensic verification (PyMuPDF + Pillow + auto-detected qpdf/pdftotext/pypdf/exiftool)
npm run forensics
```
