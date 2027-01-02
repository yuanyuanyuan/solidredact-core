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

- `pdf-lexer.mjs`: Independent raw-byte PDF lexical/structural validator (`xref`/`startxref`/`%%EOF`/`/Prev`, dangling `/Contents`, `/FlateDecode`, `/ASCII85Decode`, `/ASCIIHexDecode`, `/ObjStm`, `/Encrypt`, `/Info`, `/Metadata`, `/Outlines`, `/AcroForm`, `/Widget`, `/EmbeddedFiles`, `/JavaScript`, `/OCProperties`, `/ActualText`, `/URI`, annotations, page-tree media/bitmap resolution, and content-stream `3 Tr` / vector-paint signals).
- `pdf-writer.mjs`: Pure-JS ISO 32000-1 single-revision bitmap PDF builder (`buildCleanBitmapPdf`) and clean post-burn searchable PDF builder (`buildCleanSearchablePdf` with WinAnsi `3 Tr` OCR layer and defense-in-depth `redactBoxes` filtering) emitting **1 `%%EOF`** and **0** metadata/forms/outlines/producer objects.
- `xray-12.mjs`: 12-point X-Ray detector (`X01`–`X12`), default-masked secret previews (`maskSecret`), explicit `checked[]` / `notChecked[]` manifests, `X04_hidden_ocr_3tr` post-burn searchable OCR distinction (downgraded to `severity: 'info'` + `advisories: ['clean_searchable_ocr_layer_present']` only when single-revision `1 %%EOF`, zero metadata/overlays/vector paints, full-page bitmaps, and zero `3 Tr` black-box pixel overlaps), and `tryRecoverHiddenData` probe.
- `image-core.mjs`: JPEG/PNG/WebP EXIF/GPS/iCCP/embedded thumbnail/Acropalypse trailing-byte scanner (incl. post-RIFF WebP), alpha-aware calibrated Gamma 0.35 highlighter X-Ray (dual dark + translucent pass, row-span bright check, sliding-tile fallback for tilted/joined strokes, narrow-strip erosion pass), and strict RGBA `verifyOpaqueBlackRects`.
- `sample-builder.mjs`: Deterministic zero-dependency booby-trapped sample PDF generator.

## Quickstart

```bash
# Standalone zero-dependency run (clean-room audit, lexer checks, writer, image core)
npm test

# Full dual-parser run with a local pdfjs-dist build (9/9 canaries, 4/4 malformed, 4/4 negative controls)
PDFJS_VENDOR_DIR=/path/to/pdfjs-dist/legacy/build npm test

# External non-JS forensic verification (PyMuPDF + Pillow + auto-detected qpdf/pdftotext/pypdf/exiftool)
npm run forensics

# Verify deterministic LF-normalized golden forensic suite SHA-256 (forensics/golden-suite.json)
npm run check:forensic-hash
```

## X04 Clean Searchable OCR Semantics

A PDF containing invisible `3 Tr` OCR text fails `X04_hidden_ocr_3tr` (`critical`, `LEAKS_FOUND`) unless **every** structural check passes: single revision (`1 %%EOF`, no `/Prev`, not linearized), zero metadata/forms/annotations/outlines/scripts/embedded files/ObjStm/Form XObjects/Type3/ToUnicode, zero visible vector text ops, zero vector path painting ops, every page paints a full-page bitmap (`>= 64x64` px covering `>= 85%` of MediaBox), zero off-page `3 Tr` words, and zero `3 Tr` words overlapping burned `#000000` pixel rectangles.

When all structural checks pass and lossless `rgb_flate` bitmaps (or caller-supplied `opts.pageBitmaps`) are inspected, `checked` includes `X04_raster_blackbox_overlap`. When compressed JPEG bitmaps are scanned without `opts.pageBitmaps`, `notChecked` explicitly includes `searchable_ocr_vs_raster_blackbox_pixels` alongside `raster_baked_text_ocr`.
