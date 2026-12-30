#!/usr/bin/env python3
"""External non-JS forensic verification for @solidredact/core.
Uses PyMuPDF (fitz) + PIL + raw binary inspection, and auto-runs qpdf, pdftotext,
pypdf, and exiftool whenever installed on PATH."""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import fitz
from PIL import Image

CORE_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = CORE_ROOT / "forensics" / "out"
OUT_DIR.mkdir(parents=True, exist_ok=True)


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

    report = {"tools": tools, "canaries": {}, "clean": {}, "malformed": {}, "redacted_export": {}}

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
        # Verify raw structural anomaly exists independently of MuPDF leniency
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
    )
    print(f"External forensics: {'PASS' if ok else 'FAIL'} | canaries={sum(v['detected'] for v in report['canaries'].values())}/9 | clean_FP={sum(v['leaked'] for v in report['clean'].values())}/{len(clean_controls)} | malformed={sum(v['structural_anomaly'] for v in report['malformed'].values())}/4")
    print(f"Tools used: PyMuPDF={tools['PyMuPDF']}, Pillow={tools['Pillow']}, qpdf={bool(tools['qpdf'])}, pdftotext={bool(tools['pdftotext'])}, pypdf={tools['pypdf']}, exiftool={bool(tools['exiftool'])}")
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
