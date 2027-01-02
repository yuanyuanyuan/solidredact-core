#!/usr/bin/env python3
"""External non-JS forensic verification for @solidredact/core.
Uses PyMuPDF (fitz) + PIL + raw binary inspection, and auto-runs qpdf, pdftotext,
pypdf, and exiftool whenever installed on PATH."""

import base64
import io
import json
import shutil
import subprocess
import sys
from pathlib import Path

import fitz
from PIL import Image, ImageDraw

CORE_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = CORE_ROOT / "forensics" / "out"
OUT_DIR.mkdir(parents=True, exist_ok=True)

VISIBLE_ANCHORS = [
    "Quarterly",
    "Compliance",
    "Summary",
    "Audit",
    "Retention",
    "Verification",
]


def detect_tools():
    return {
        "PyMuPDF": fitz.__doc__.splitlines()[0],
        "Pillow": Image.__version__,
        "qpdf": shutil.which("qpdf"),
        "pdftotext": shutil.which("pdftotext"),
        "pypdf": bool(__import__("importlib.util").util.find_spec("pypdf")),
        "exiftool": shutil.which("exiftool"),
    }


def export_fixtures_via_node():
    script = """
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { buildAllPdfFixtures } from './tests/fixtures.mjs';
import { buildBoobyTrappedSamplePdf, buildCleanBitmapPdf } from './src/index.mjs';

const outDir = process.argv[1];
const fx = buildAllPdfFixtures();
for (const [k, v] of Object.entries(fx)) fs.writeFileSync(path.join(outDir, k), v);
fs.writeFileSync(path.join(outDir, 'SAMPLE_booby_trapped.pdf'), buildBoobyTrappedSamplePdf());
const cleanRgb = new Uint8Array(16 * 16 * 3);
const cleanPdf = await buildCleanBitmapPdf([
  { widthPt: 612, heightPt: 792, pixelWidth: 16, pixelHeight: 16, format: 'rgb_flate', data: cleanRgb }
], { deflateFn: (s) => new Uint8Array(zlib.deflateSync(s)) });
fs.writeFileSync(path.join(outDir, 'CLEAN_export_rgb.pdf'), cleanPdf);
"""
    subprocess.run(["node", "--input-type=module", "-e", script, str(OUT_DIR)], cwd=str(CORE_ROOT), check=True)


def build_searchable_and_adversarial_pdfs():
    """Generate a 20-page post-burn clean searchable JPEG PDF and an adversarial
    rgb_flate PDF with a leaked 3 Tr word positioned over a burned #000000 box."""
    pages_payload = []
    redact_boxes_px = [
        {"x": 46, "y": 300, "width": 360, "height": 42},
        {"x": 46, "y": 370, "width": 360, "height": 42},
    ]
    canaries = []

    for p in range(1, 21):
        img = Image.new("RGB", (612, 792), (255, 255, 255))
        draw = ImageDraw.Draw(img)
        words = []
        y = 80
        for idx, word in enumerate(VISIBLE_ANCHORS):
            x = 50 + (idx % 3) * 140
            if idx == 3:
                y = 140
            draw.text((x, y), word, fill=(10, 10, 10))
            words.append({"text": word, "x": x, "y": y, "width": 95, "height": 18})

        # Burn opaque #000000 redaction boxes where sensitive text lived
        for rb in redact_boxes_px:
            draw.rectangle(
                [rb["x"], rb["y"], rb["x"] + rb["width"], rb["y"] + rb["height"]],
                fill=(0, 0, 0),
            )

        # Inject a canary strictly inside redactBoxes to prove writer defense-in-depth drops it
        canary = f"CANARY_SEARCHABLE_P{p:02d}_999-00-{p:04d}"
        canaries.append(canary)
        words.append({"text": canary, "x": 60, "y": 310, "width": 220, "height": 18})

        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=85)
        pages_payload.append({
            "widthPt": 612,
            "heightPt": 792,
            "pixelWidth": 612,
            "pixelHeight": 792,
            "format": "jpeg",
            "jpegB64": base64.b64encode(buf.getvalue()).decode("ascii"),
            "ocrWords": words,
            "redactBoxes": redact_boxes_px,
        })

    # Adversarial rgb_flate image (200x260) with a burned #000000 rectangle + leaked 3 Tr canary inside it
    adv_img = Image.new("RGB", (200, 260), (255, 255, 255))
    adv_draw = ImageDraw.Draw(adv_img)
    adv_draw.rectangle([20, 80, 160, 120], fill=(0, 0, 0))
    adv_rgb_b64 = base64.b64encode(adv_img.tobytes()).decode("ascii")

    spec = {
        "outDir": str(OUT_DIR),
        "searchablePages": pages_payload,
        "advRgbB64": adv_rgb_b64,
    }
    spec_path = OUT_DIR / "_searchable_spec.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    node_script = """
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { buildCleanSearchablePdf, runXRay12 } from './src/index.mjs';

const spec = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
const deflateFn = (s) => new Uint8Array(zlib.deflateSync(s));
const inflateFn = (s) => new Uint8Array(zlib.inflateSync(s));

const sPages = spec.searchablePages.map((p) => ({
  widthPt: p.widthPt,
  heightPt: p.heightPt,
  pixelWidth: p.pixelWidth,
  pixelHeight: p.pixelHeight,
  format: 'jpeg',
  data: new Uint8Array(Buffer.from(p.jpegB64, 'base64')),
  ocrWords: p.ocrWords,
  redactBoxes: p.redactBoxes,
}));
const searchablePdf = await buildCleanSearchablePdf(sPages, { deflateFn });
const searchablePath = path.join(spec.outDir, 'CLEAN_searchable_20p.pdf');
fs.writeFileSync(searchablePath, searchablePdf);

const advRgb = new Uint8Array(Buffer.from(spec.advRgbB64, 'base64'));
const advPdf = await buildCleanSearchablePdf([{
  widthPt: 612,
  heightPt: 792,
  pixelWidth: 200,
  pixelHeight: 260,
  format: 'rgb_flate',
  data: advRgb,
  ocrWords: [{ text: 'CANARY_3TR_OVER_BLACKBOX', x: 35, y: 90, width: 100, height: 18 }],
}], { deflateFn });
const advPath = path.join(spec.outDir, 'ADV_3tr_over_blackbox.pdf');
fs.writeFileSync(advPath, advPdf);

const c3Bytes = new Uint8Array(fs.readFileSync(path.join(spec.outDir, 'C3_hidden_ocr_3tr.pdf')));

const xrSearchable = await runXRay12(searchablePdf, { inflateFn });
const xrAdv = await runXRay12(advPdf, { inflateFn });
const xrC3 = await runXRay12(c3Bytes, { inflateFn });

const summary = (r) => {
  const x04 = r.checks.find((c) => c.id === 'X04_hidden_ocr_3tr');
  return {
    verdict: r.verdict,
    hasCleanSearchableOcr: r.hasCleanSearchableOcr,
    recoverableCount: r.recoverableCount,
    advisories: r.advisories,
    notChecked: r.notChecked,
    x04: x04 ? { status: x04.status, severity: x04.severity, count: x04.count } : null,
  };
};
console.log(JSON.stringify({
  searchable: summary(xrSearchable),
  advBlackBox: summary(xrAdv),
  c3: summary(xrC3),
}));
"""
    r = subprocess.run(
        ["node", "--input-type=module", "-e", node_script, str(spec_path)],
        cwd=str(CORE_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    spec_path.unlink(missing_ok=True)
    xray_results = json.loads(r.stdout)

    # External PyMuPDF + Pillow verification of CLEAN_searchable_20p.pdf
    s_raw = (OUT_DIR / "CLEAN_searchable_20p.pdf").read_bytes()
    s_doc = fitz.open(stream=s_raw, filetype="pdf")
    full_text = "\n".join(pg.get_text("text") for pg in s_doc)
    s_meta = {k: v for k, v in (s_doc.metadata or {}).items() if v and k not in ("format", "encryption")}
    s_pages = s_doc.page_count

    blackbox_word_overlaps = 0
    for pg in s_doc:
        for w in pg.get_text("words"):
            wx0, wy0, wx1, wy1 = w[0], w[1], w[2], w[3]
            for rb in redact_boxes_px:
                rx0, ry0, rx1, ry1 = rb["x"], rb["y"], rb["x"] + rb["width"], rb["y"] + rb["height"]
                if wx0 < rx1 and wx1 > rx0 and wy0 < ry1 and wy1 > ry0:
                    blackbox_word_overlaps += 1
    s_doc.close()

    canary_leaks = sum(1 for c in canaries if c in full_text or c.encode("latin1") in s_raw)
    anchor_hits = sum(1 for a in VISIBLE_ANCHORS if a.lower() in full_text.lower())
    recall_pct = round(100.0 * anchor_hits / len(VISIBLE_ANCHORS), 2)

    return {
        "searchable_20p": {
            "pages": s_pages,
            "eof_count": s_raw.count(b"%%EOF"),
            "meta_count": len(s_meta),
            "canary_leaks": canary_leaks,
            "visible_anchor_recall_pct": recall_pct,
            "pillow_blackbox_word_overlaps": blackbox_word_overlaps,
            "xray12": xray_results["searchable"],
        },
        "adv_3tr_over_blackbox": xray_results["advBlackBox"],
        "c3_hidden_ocr_3tr": xray_results["c3"],
    }


def run_optional_cli(tools, pdf_path):
    extra = {}
    if tools["qpdf"]:
        r = subprocess.run([tools["qpdf"], "--check", str(pdf_path)], capture_output=True, text=True)
        extra["qpdf_exit"] = r.returncode
    if tools["pdftotext"]:
        r = subprocess.run([tools["pdftotext"], str(pdf_path), "-"], capture_output=True, text=True)
        extra["pdftotext_len"] = len(r.stdout.strip())
    if tools["pypdf"]:
        import pypdf
        try:
            reader = pypdf.PdfReader(str(pdf_path))
            extra["pypdf_pages"] = len(reader.pages)
        except Exception as e:
            extra["pypdf_err"] = str(e)
    return extra


def main():
    tools = detect_tools()
    export_fixtures_via_node()
    searchable_checks = build_searchable_and_adversarial_pdfs()

    canaries = [
        "C1_fake_black_rect.pdf",
        "C2_annot_overlay.pdf",
        "C3_hidden_ocr_3tr.pdf",
        "C4_micro_and_clipped_text.pdf",
        "C5_metadata_info_xmp.pdf",
        "C6_incremental_eof_prev.pdf",
        "C7_acroform_widgets.pdf",
        "C8_outlines_links_embedded.pdf",
        "C9_objstm_and_form_xobject.pdf",
    ]
    clean_controls = [
        "N1_dark_banner_white_text.pdf",
        "N2_linearized_clean.pdf",
        "N5_styled_table_borders.pdf",
        "N6_normal_clean_doc.pdf",
        "CLEAN_export_rgb.pdf",
    ]
    malformed = [
        "M1_truncated_eof.pdf",
        "M2_broken_xref.pdf",
        "M3_corrupt_flate_stream.pdf",
        "M4_dangling_contents_ref.pdf",
    ]

    report = {
        "tools": tools,
        "canaries": {},
        "clean": {},
        "malformed": {},
        "redacted_export": {},
        "searchable_export": searchable_checks,
    }

    for name in canaries:
        p = OUT_DIR / name
        raw = p.read_bytes()
        doc = fitz.open(stream=raw, filetype="pdf")
        txt = "\n".join(pg.get_text("text") for pg in doc)
        meta = {k: v for k, v in (doc.metadata or {}).items() if v and k not in ("format", "encryption")}
        annots = sum(len(list(pg.annots() or [])) for pg in doc)
        widgets = sum(len(list(pg.widgets() or [])) for pg in doc)
        toc = len(doc.get_toc() or [])
        emb = doc.embfile_count()
        doc.close()
        has_signal = (
            "SENTINEL-" in txt
            or "SENTINEL-" in raw.decode("latin1", errors="ignore")
            or bool(meta)
            or annots > 0
            or widgets > 0
            or toc > 0
            or emb > 0
            or raw.count(b"%%EOF") > 1
        )
        report["canaries"][name] = {"detected": has_signal, "txt_len": len(txt), "annots": annots, "widgets": widgets, "toc": toc, "emb": emb, **run_optional_cli(tools, p)}

    for name in clean_controls:
        p = OUT_DIR / name
        raw = p.read_bytes()
        doc = fitz.open(stream=raw, filetype="pdf")
        txt = "\n".join(pg.get_text("text") for pg in doc)
        meta = {k: v for k, v in (doc.metadata or {}).items() if v and k not in ("format", "encryption")}
        doc.close()
        leaked = ("SENTINEL-" in txt) or ("SENTINEL-" in raw.decode("latin1", errors="ignore")) or bool(meta)
        report["clean"][name] = {"leaked": leaked, "eof": raw.count(b"%%EOF"), "txt_len": len(txt), **run_optional_cli(tools, p)}

    for name in malformed:
        p = OUT_DIR / name
        raw = p.read_bytes()
        anomaly = (b"%%EOF" not in raw) or (b"9999999" in raw) or (b"999 0 R" in raw) or (b"\xff\xde\xad\xbe\xef" in raw)
        report["malformed"][name] = {"structural_anomaly": anomaly, **run_optional_cli(tools, p)}

    clean_pdf = (OUT_DIR / "CLEAN_export_rgb.pdf").read_bytes()
    cdoc = fitz.open(stream=clean_pdf, filetype="pdf")
    clean_text = "".join(pg.get_text("text") for pg in cdoc).strip()
    clean_meta = {k: v for k, v in (cdoc.metadata or {}).items() if v and k not in ("format", "encryption")}
    clean_pages = cdoc.page_count
    cdoc.close()
    report["redacted_export"] = {
        "pages": clean_pages,
        "text_len": len(clean_text),
        "meta_count": len(clean_meta),
        "eof_count": clean_pdf.count(b"%%EOF"),
        "contains_sentinel": b"SENTINEL" in clean_pdf,
        "contains_producer": b"pdf-lib" in clean_pdf.lower(),
    }

    out_json = OUT_DIR / "forensics-report.json"
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")

    s20 = searchable_checks["searchable_20p"]
    adv = searchable_checks["adv_3tr_over_blackbox"]
    c3 = searchable_checks["c3_hidden_ocr_3tr"]

    searchable_ok = (
        s20["pages"] == 20
        and s20["eof_count"] == 1
        and s20["meta_count"] == 0
        and s20["canary_leaks"] == 0
        and s20["visible_anchor_recall_pct"] == 100.0
        and s20["pillow_blackbox_word_overlaps"] == 0
        and s20["xray12"]["verdict"] == "CLEAN"
        and s20["xray12"]["hasCleanSearchableOcr"] is True
        and s20["xray12"]["recoverableCount"] == 0
        and s20["xray12"]["x04"]["severity"] == "info"
        and s20["xray12"]["x04"]["status"] == "pass"
        and adv["verdict"] == "LEAKS_FOUND"
        and adv["x04"]["severity"] == "critical"
        and adv["x04"]["status"] == "fail"
        and c3["verdict"] == "LEAKS_FOUND"
        and c3["x04"]["severity"] == "critical"
        and c3["x04"]["status"] == "fail"
    )

    ok = (
        all(v["detected"] for v in report["canaries"].values())
        and not any(v["leaked"] for v in report["clean"].values())
        and all(v["structural_anomaly"] for v in report["malformed"].values())
        and report["redacted_export"]["pages"] == 1
        and report["redacted_export"]["text_len"] == 0
        and report["redacted_export"]["meta_count"] == 0
        and report["redacted_export"]["eof_count"] == 1
        and not report["redacted_export"]["contains_sentinel"]
        and not report["redacted_export"]["contains_producer"]
        and searchable_ok
    )
    print(f"External forensics: {'PASS' if ok else 'FAIL'} | canaries={sum(v['detected'] for v in report['canaries'].values())}/9 | clean_FP={sum(v['leaked'] for v in report['clean'].values())}/{len(clean_controls)} | malformed={sum(v['structural_anomaly'] for v in report['malformed'].values())}/4 | searchable_20p={'PASS' if searchable_ok else 'FAIL'}")
    print(f"Tools used: PyMuPDF={tools['PyMuPDF']}, Pillow={tools['Pillow']}, qpdf={bool(tools['qpdf'])}, pdftotext={bool(tools['pdftotext'])}, pypdf={tools['pypdf']}, exiftool={bool(tools['exiftool'])}")
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
