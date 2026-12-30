import zlib from 'node:zlib';

function ascii85Encode(buf) {
  const out = [];
  for (let i = 0; i < buf.length; i += 4) {
    const rem = Math.min(4, buf.length - i);
    let val = 0;
    for (let j = 0; j < 4; j++) val = val * 256 + (j < rem ? buf[i + j] : 0);
    if (rem === 4 && val === 0) { out.push('z'); continue; }
    const chars = [];
    for (let k = 0; k < 5; k++) { chars.push(String.fromCharCode((val % 85) + 33)); val = Math.floor(val / 85); }
    chars.reverse();
    out.push(chars.slice(0, rem + 1).join(''));
  }
  out.push('~>');
  return out.join('');
}

export function buildRawPdf(objects, { rootObj = 1, infoObj = null, header = '%PDF-1.4', extraAfterEof = '', trailerExtra = '' } = {}) {
  const chunks = [];
  const offsets = [0];
  let pos = 0;
  const push = (s) => {
    const b = Buffer.isBuffer(s) ? s : Buffer.from(s, 'latin1');
    chunks.push(b);
    pos += b.length;
  };
  push(`${header}\n%\xE2\xE3\xCF\xD3\n`);
  for (let i = 0; i < objects.length; i++) {
    offsets[i + 1] = pos;
    push(`${i + 1} 0 obj\n`);
    push(objects[i]);
    push('\nendobj\n');
  }
  const xrefPos = pos;
  const size = objects.length + 1;
  push(`xref\n0 ${size}\n0000000000 65535 f \n`);
  for (let i = 1; i < size; i++) push(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
  const infoPart = infoObj ? ` /Info ${infoObj} 0 R` : '';
  push(`trailer\n<< /Size ${size} /Root ${rootObj} 0 R${infoPart}${trailerExtra} >>\nstartxref\n${xrefPos}\n%%EOF\n`);
  if (extraAfterEof) push(extraAfterEof);
  return new Uint8Array(Buffer.concat(chunks));
}

function streamObj(dictEntries, body, { flate = false } = {}) {
  const raw = Buffer.isBuffer(body) ? body : Buffer.from(body, 'latin1');
  const payload = flate ? zlib.deflateSync(raw) : raw;
  const filter = flate && !dictEntries.includes('/Filter') ? ' /Filter /FlateDecode' : '';
  return Buffer.concat([
    Buffer.from(`<< /Length ${payload.length}${filter}${dictEntries ? ' ' + dictEntries : ''} >>\nstream\n`, 'latin1'),
    payload,
    Buffer.from('\nendstream', 'latin1'),
  ]);
}

export function buildAllPdfFixtures() {
  const out = {};

  // C1: RGB, Gray, CMYK black rectangles painted after text
  out['C1_fake_black_rect.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObj('',
      'BT /F1 13 Tf 50 680 Td (SSN: SENTINEL-C1-SSN-123-45-6789) Tj ET\n0 0 0 rg 46 672 290 22 re f\n' +
      'BT /F1 13 Tf 50 630 Td (ACCT: SENTINEL-C1-GRAY-9988) Tj ET\n0 g 46 622 260 22 re f\n' +
      'BT /F1 13 Tf 50 580 Td (CARD: SENTINEL-C1-CMYK-4111) Tj ET\n0 0 0 1 k 46 572 260 22 re f\n'
    ),
  ]);

  // C2: Annotation overlays (Square, Highlight, unapplied Redact)
  out['C2_annot_overlay.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R 7 0 R 8 0 R] >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObj('',
      'BT /F1 13 Tf 50 680 Td (SENTINEL-C2-ANNOT-SQUARE) Tj ET\n' +
      'BT /F1 13 Tf 50 630 Td (SENTINEL-C2-ANNOT-REDACT) Tj ET\n' +
      'BT /F1 13 Tf 50 580 Td (SENTINEL-C2-ANNOT-HIGHLIGHT) Tj ET\n'
    ),
    '<< /Type /Annot /Subtype /Square /Rect [46 672 290 698] /C [0 0 0] /IC [0 0 0] /Contents (fake-square) >>',
    '<< /Type /Annot /Subtype /Redact /Rect [46 622 290 648] /IC [0 0 0] /Contents (SENTINEL-C2-UNAPPLIED-REDACT) >>',
    '<< /Type /Annot /Subtype /Highlight /Rect [46 572 300 598] /C [0 0 0] >>',
  ]);

  // C3: Hidden 3 Tr OCR layer
  out['C3_hidden_ocr_3tr.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObj('', 'BT /F1 12 Tf 3 Tr 1 0 0 1 50 650 Tm (SENTINEL-C3-HIDDEN-OCR) Tj ET\n', { flate: true }),
  ]);

  // C4: Micro (<2.2pt), off-MediaBox, white-on-white & zero-alpha text
  out['C4_micro_and_clipped_text.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> /ExtGState << /GS0 6 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObj('',
      'BT /F1 12 Tf 50 720 Td (Visible Header Line) Tj ET\n' +
      'BT /F1 0.6 Tf 50 680 Td (SENTINEL-C4-MICRO) Tj ET\n' +
      'BT /F1 12 Tf -500 650 Td (SENTINEL-C4-OFFPAGE) Tj ET\n' +
      '1 1 1 rg BT /F1 12 Tf 50 620 Td (SENTINEL-C4-CAMO) Tj ET\n' +
      'q /GS0 gs 0 0 0 rg BT /F1 12 Tf 50 590 Td (SENTINEL-C4-ZEROALPHA) Tj ET Q\n'
    ),
    '<< /Type /ExtGState /ca 0.0 /CA 0.0 >>',
  ]);

  // C5: /Info + XMP /Metadata
  const xmp = '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta><rdf:RDF><rdf:Description><dc:creator><rdf:Seq><rdf:li>SENTINEL-C5-XMP</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>';
  out['C5_metadata_info_xmp.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R /Metadata 6 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObj('', 'BT /F1 14 Tf 50 720 Td (Public Cover Page) Tj ET\n'),
    streamObj('/Type /Metadata /Subtype /XML', xmp, { flate: true }),
    '<< /Author (SENTINEL-C5-AUTHOR) /Subject (SENTINEL-C5-SUBJECT) >>',
  ], { infoObj: 7 });

  // C6: Incremental %%EOF + /Prev retaining prior secret
  {
    const rev1 = Buffer.from(buildRawPdf([
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
      '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
      streamObj('', 'BT /F1 12 Tf 50 700 Td (SENTINEL-C6-PRIOR-REV) Tj ET\n'),
    ]));
    const prevSx = parseInt(rev1.subarray(rev1.lastIndexOf('startxref') + 10).toString('latin1').trim(), 10);
    const obj6Off = rev1.length;
    const obj6 = Buffer.concat([Buffer.from('6 0 obj\n', 'latin1'), streamObj('', 'BT /F1 12 Tf 50 700 Td (Current Clean Revision) Tj ET\n'), Buffer.from('\nendobj\n', 'latin1')]);
    const obj3Off = obj6Off + obj6.length;
    const obj3 = Buffer.from('3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 6 0 R >>\nendobj\n', 'latin1');
    const xref2Off = obj3Off + obj3.length;
    const xref2 = Buffer.from(`xref\n3 1\n${String(obj3Off).padStart(10, '0')} 00000 n \n6 1\n${String(obj6Off).padStart(10, '0')} 00000 n \ntrailer\n<< /Size 7 /Root 1 0 R /Prev ${prevSx} >>\nstartxref\n${xref2Off}\n%%EOF\n`, 'latin1');
    out['C6_incremental_eof_prev.pdf'] = new Uint8Array(Buffer.concat([rev1, obj6, obj3, xref2]));
  }

  // C7: AcroForm + Widget
  out['C7_acroform_widgets.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] >> >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [6 0 R] >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObj('', 'BT /F1 14 Tf 50 740 Td (Tax Filing Form) Tj ET\n'),
    '<< /Type /Annot /Subtype /Widget /FT /Tx /T (tax_id) /V (SENTINEL-C7-FORM-TAXID) /Rect [50 680 270 702] >>',
  ]);

  // C8: Outlines, URI link, EmbeddedFiles, ActualText
  out['C8_outlines_links_embedded.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R /Outlines 6 0 R /Names << /EmbeddedFiles 8 0 R >> /StructTreeRoot 11 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [10 0 R] >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObj('', 'BT /F1 12 Tf 50 700 Td (See attached schedule and link) Tj ET\n/Span << /ActualText (SENTINEL-C8-ACTUALTEXT) >> BDC BT /F1 12 Tf 50 660 Td (XXXX) Tj ET EMC\n'),
    '<< /Type /Outlines /First 7 0 R /Last 7 0 R /Count 1 >>',
    '<< /Title (SENTINEL-C8-BOOKMARK) /Parent 6 0 R /Dest [3 0 R /Fit] >>',
    '<< /Names [(secret.txt) 9 0 R] >>',
    '<< /Type /Filespec /F (secret.txt) /EF << /F 12 0 R >> >>',
    '<< /Type /Annot /Subtype /Link /Rect [50 695 250 715] /A << /S /URI /URI (mailto:SENTINEL-C8-URI@example.invalid) >> >>',
    '<< /Type /StructTreeRoot /K [ << /S /Span /ActualText (SENTINEL-C8-ACTUALTEXT) >> ] >>',
    streamObj('/Type /EmbeddedFile', 'SENTINEL-C8-ATTACH confidential CSV', { flate: true }),
  ]);

  // C9: ObjStm + nested Form XObject + ToUnicode + Type3 + OCG + JS
  out['C9_objstm_and_form_xobject.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R /OCProperties << /OCGs [10 0 R] /D << /OFF [10 0 R] >> >> /OpenAction << /S /JavaScript /JS (app.alert("SENTINEL-C9-JS")) >> >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> /XObject << /Fm0 6 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /ToUnicode 7 0 R >>',
    streamObj('', 'q /Fm0 Do Q\nBT /F1 12 Tf 50 500 Td (Main page visible note) Tj ET\n'),
    streamObj('/Type /XObject /Subtype /Form /BBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >>', 'BT /F1 12 Tf 50 600 Td (SENTINEL-C9-FORMXOBJ) Tj ET\n0 0 0 rg 46 592 220 22 re f\n', { flate: true }),
    streamObj('', '/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CMapName /TestCMap def 1 begincodespacerange <00> <FF> endcodespacerange 1 beginbfchar <41> <0041> endbfchar endcmap end end\n', { flate: true }),
    streamObj('/Type /ObjStm /N 1 /First 5', '12 0 << /Type /Annot /Subtype /Widget /T (hidden_objstm) /V (SENTINEL-C9-OBJSTM) >>', { flate: true }),
    '<< /Type /Font /Subtype /Type3 /FontBBox [0 0 100 100] /FontMatrix [0.01 0 0 0.01 0 0] /FirstChar 65 /LastChar 65 /Widths [60] /Encoding << /Differences [65 /A] >> /CharProcs << /A 11 0 R >> >>',
    '<< /Type /OCG /Name (SENTINEL-C9-HIDDEN-LAYER) >>',
    streamObj('', '60 0 d0'),
  ], { header: '%PDF-1.6' });

  // Malformed M1..M4
  out['M1_truncated_eof.pdf'] = out['C1_fake_black_rect.pdf'].slice(0, Math.floor(out['C1_fake_black_rect.pdf'].length * 0.65));
  out['M2_broken_xref.pdf'] = new Uint8Array(Buffer.from(Buffer.from(out['C1_fake_black_rect.pdf']).toString('latin1').replace(/startxref\s+\d+/, 'startxref\n9999999'), 'latin1'));
  out['M3_corrupt_flate_stream.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>',
    streamObj('/Filter /FlateDecode', Buffer.from([0x78, 0x9c, 0xff, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22])),
  ]);
  out['M4_dangling_contents_ref.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 999 0 R >>',
  ]);

  // Non-Flate E3, E4 + ASCIIHex E5
  out['E3_non_flate_ascii85.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObj('/Filter /ASCII85Decode', ascii85Encode(Buffer.from('BT /F1 13 Tf 50 680 Td (SENTINEL-E3-ASCII85) Tj ET\n0 0 0 rg 46 672 240 22 re f\n', 'latin1'))),
  ]);
  out['E4_chained_filter_a85_flate.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObj('/Filter [/ASCII85Decode /FlateDecode]', ascii85Encode(zlib.deflateSync(Buffer.from('BT /F1 13 Tf 50 680 Td (SENTINEL-E4-CHAINED) Tj ET\n', 'latin1')))),
  ]);

  // Clean negative controls N1, N2, N5, N6
  out['N1_dark_banner_white_text.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>',
    streamObj('', '0.05 0.07 0.09 rg 40 700 532 48 re f\n1 1 1 rg BT /F1 16 Tf 56 718 Td (ACME STATEMENT HEADER) Tj ET\n'),
  ]);
  {
    const hdr = '%PDF-1.6\n';
    const obj1 = '1 0 obj\n<< /Linearized 1 /L 515 /H [ 100 40 ] /O 4 /E 300 /N 1 /T 350 >>\nendobj\n';
    const xref1Off = hdr.length + obj1.length;
    const part1 = hdr + obj1 + `xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 5 /Root 2 0 R >>\nstartxref\n${xref1Off}\n%%EOF\n`;
    const obj2Off = part1.length;
    const obj2 = '2 0 obj\n<< /Type /Catalog /Pages 3 0 R >>\nendobj\n';
    const obj3Off = obj2Off + obj2.length;
    const obj3 = '3 0 obj\n<< /Type /Pages /Kids [ 4 0 R ] /Count 1 >>\nendobj\n';
    const obj4Off = obj3Off + obj3.length;
    const obj4 = '4 0 obj\n<< /Type /Page /Parent 3 0 R /MediaBox [ 0 0 612 792 ] >>\nendobj\n';
    const xref2Off = obj4Off + obj4.length;
    out['N2_linearized_clean.pdf'] = new Uint8Array(Buffer.from(
      part1 + obj2 + obj3 + obj4 +
      `xref\n0 5\n0000000000 65535 f \n${String(hdr.length).padStart(10, '0')} 00000 n \n${String(obj2Off).padStart(10, '0')} 00000 n \n${String(obj3Off).padStart(10, '0')} 00000 n \n${String(obj4Off).padStart(10, '0')} 00000 n \ntrailer\n<< /Size 5 /Root 2 0 R >>\nstartxref\n${xref2Off}\n%%EOF\n`,
      'latin1'
    ));
  }
  out['N5_styled_table_borders.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObj('',
      '0.9 0.91 0.92 rg 40 694 520 26 re f\n' +
      '0.08 0.08 0.08 rg BT /F1 11 Tf 52 702 Td (Item 1: Consulting Hours $100.00) Tj ET\n' +
      '0 0 0 rg 40 694 520 1 re f\n40 690 520 2 re f\n40 520 1 200 re f\n559 520 1 200 re f\n'
    ),
  ]);
  out['N6_normal_clean_doc.pdf'] = buildRawPdf([
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    streamObj('', 'BT /F1 14 Tf 50 740 Td (General Release Memo) Tj ET\nBT /F1 11 Tf 50 700 Td (Public notes with no redacted regions.) Tj ET\n'),
  ]);

  return out;
}
