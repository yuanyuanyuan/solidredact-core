/**
 * Deterministic zero-dependency booby-trapped sample PDF generator.
 * Contains fake black box, /Square annotation overlay, hidden 3 Tr OCR,
 * /Info Author, /Outlines bookmark, and incremental %%EOF revision leak.
 * Zero DOM, zero network.
 * License: AGPL-3.0-or-later
 */

export function buildBoobyTrappedSamplePdf() {
  const chunks = [];
  let pos = 0;
  const offsets = [0];
  const pushStr = (s) => {
    const b = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i) & 0xff;
    chunks.push(b);
    pos += b.length;
  };
  const addObj = (num, body) => {
    offsets[num] = pos;
    pushStr(`${num} 0 obj\n${body}\nendobj\n`);
  };

  pushStr('%PDF-1.4\n');
  const p1Stream =
    'BT /F1 16 Tf 50 730 Td (Confidential Payroll Statement - Page 1) Tj ET\n' +
    'BT /F1 12 Tf 50 680 Td (Employee: Alice Rivera | SSN: 987-65-4321) Tj ET\n' +
    '0 0 0 rg 46 672 280 22 re f\n' +
    'BT /F1 11 Tf 3 Tr 50 640 Td (HIDDEN-OCR-SALARY-142000) Tj ET\n' +
    'BT /F1 12 Tf 0 Tr 50 600 Td (Bank Account: 4455-6677-8899) Tj ET\n';
  const p2Stream =
    'BT /F1 16 Tf 50 730 Td (Confidential Payroll Statement - Page 2) Tj ET\n' +
    'BT /F1 12 Tf 50 680 Td (Wire Routing: 021000021 | Bonus: $18,500) Tj ET\n';

  addObj(1, '<< /Type /Catalog /Pages 2 0 R /Outlines 8 0 R >>');
  addObj(2, '<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>');
  addObj(3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 6 0 R /Annots [11 0 R] >>');
  addObj(4, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 7 0 R >>');
  addObj(5, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>');
  addObj(6, `<< /Length ${p1Stream.length} >>\nstream\n${p1Stream}endstream`);
  addObj(7, `<< /Length ${p2Stream.length} >>\nstream\n${p2Stream}endstream`);
  addObj(8, '<< /Type /Outlines /First 9 0 R /Last 9 0 R /Count 1 >>');
  addObj(9, '<< /Title (Executive Salary Schedule) /Parent 8 0 R /Dest [3 0 R /Fit] >>');
  addObj(10, '<< /Title (Payroll Sample) /Author (Alice Rivera - HR) >>');
  addObj(11, '<< /Type /Annot /Subtype /Square /Rect [46 592 260 618] /C [0 0 0] /IC [0 0 0] /Contents (fake-annot-box) >>');

  const xrefPos = pos;
  pushStr('xref\n0 12\n0000000000 65535 f \n');
  for (let i = 1; i <= 11; i++) {
    pushStr(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
  }
  pushStr(`trailer\n<< /Size 12 /Root 1 0 R /Info 10 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n% Prior unredacted revision: OLD-SSN-000-11-2222\n%%EOF\n`);

  const out = new Uint8Array(pos);
  let cursor = 0;
  for (let c = 0; c < chunks.length; c++) {
    out.set(chunks[c], cursor);
    cursor += chunks[c].length;
  }
  return out;
}
