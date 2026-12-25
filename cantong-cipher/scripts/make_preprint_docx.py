#!/usr/bin/env python3
"""Build a readable DOCX from the Cantong Cipher research preprint Markdown.

Only uses the Python standard library + python-docx. Formatting is intentionally
scholarly and restrained; the Markdown remains the canonical source.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "papers" / "Cantong-Cipher-Preprint-2026-12-26.md"
OUT = ROOT / "papers" / "Cantong-Cipher-Preprint-2026-12-26.docx"

BODY_FONT = "Times New Roman"
BODY_EA = "SimSun"
HEAD_FONT = "Georgia"
HEAD_EA = "Microsoft YaHei"
CODE_FONT = "Consolas"
ACCENT = RGBColor(0x1F, 0x3A, 0x5F)


def set_run_font(run, name=BODY_FONT, ea=BODY_EA, size=None, bold=None,
                 italic=None, color=None):
    run.font.name = name
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.insert(0, rfonts)
    rfonts.set(qn("w:ascii"), name)
    rfonts.set(qn("w:hAnsi"), name)
    rfonts.set(qn("w:eastAsia"), ea)
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic
    if color is not None:
        run.font.color.rgb = color


def shade(element, fill):
    """Shade a paragraph or table cell element."""
    pr = element.get_or_add_pPr() if hasattr(element, "get_or_add_pPr") else element.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    pr.append(shd)


def add_inline(par, text, base_size=10.5, base_bold=False, base_italic=False,
               color=None):
    """Add simple inline Markdown (bold, italic, inline code, links) to a paragraph."""
    # Convert links to their visible text (Markdown source is canonical for URLs).
    text = re.sub(r"!\[([^\]]*)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    token = re.compile(r"(\*\*.+?\*\*|`[^`]+`|\*[^*]+\*)")
    pos = 0
    for m in token.finditer(text):
        if m.start() > pos:
            r = par.add_run(text[pos:m.start()])
            set_run_font(r, size=base_size, bold=base_bold or None,
                         italic=base_italic or None, color=color)
        s = m.group(0)
        if s.startswith("**"):
            r = par.add_run(s[2:-2])
            set_run_font(r, size=base_size, bold=True,
                         italic=base_italic or None, color=color)
        elif s.startswith("`"):
            r = par.add_run(s[1:-1])
            set_run_font(r, name=CODE_FONT, ea=CODE_FONT, size=base_size - 1,
                         bold=base_bold or None, italic=False, color=color)
        elif s.startswith("*"):
            r = par.add_run(s[1:-1])
            set_run_font(r, size=base_size, bold=base_bold or None,
                         italic=True, color=color)
        pos = m.end()
    if pos < len(text):
        r = par.add_run(text[pos:])
        set_run_font(r, size=base_size, bold=base_bold or None,
                     italic=base_italic or None, color=color)


def add_page_field(par):
    """Insert a PAGE field."""
    run = par.add_run()
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin)
    run._r.append(instr)
    run._r.append(fld_end)
    set_run_font(run, size=9, color=RGBColor(0x66, 0x66, 0x66))


def setup_document():
    doc = Document()
    sec = doc.sections[0]
    sec.page_height = Cm(29.7)
    sec.page_width = Cm(21.0)
    sec.top_margin = Cm(2.2)
    sec.bottom_margin = Cm(2.0)
    sec.left_margin = Cm(2.3)
    sec.right_margin = Cm(2.1)
    style = doc.styles["Normal"]
    style.font.name = BODY_FONT
    style.font.size = Pt(10.5)
    style.element.rPr.rFonts.set(qn("w:eastAsia"), BODY_EA)
    pf = style.paragraph_format
    pf.line_spacing = 1.18
    pf.space_after = Pt(4)
    pf.space_before = Pt(0)
    return doc


def add_cover(doc, title_lines):
    for _ in range(2):
        doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("参同密码 / Cantong Cipher")
    set_run_font(r, name=HEAD_FONT, ea=HEAD_EA, size=30, bold=True, color=ACCENT)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("研究预印本 · Research Preprint")
    set_run_font(r, name=HEAD_FONT, ea=HEAD_EA, size=12, italic=True, color=RGBColor(0x55, 0x55, 0x55))
    doc.add_paragraph()
    for line, size, bold in title_lines:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.line_spacing = 1.15
        r = p.add_run(line)
        set_run_font(r, name=HEAD_FONT, ea=HEAD_EA, size=size, bold=bold, color=ACCENT)
    doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("Cantong Cipher Project\nVersion 0.9 · 2026-12-26\nNot peer reviewed · No external human cryptanalysis audit")
    set_run_font(r, size=11, italic=True, color=RGBColor(0x44, 0x44, 0x44))
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(28)
    r = p.add_run("A snapshot of verified results, negative results, and open problems —\nnot a security certification.")
    set_run_font(r, ea=HEAD_EA, size=10.5, italic=True, color=RGBColor(0x66, 0x33, 0x33))
    doc.add_page_break()


def add_table(doc, rows):
    """rows: list of lists of strings; first row header."""
    if not rows:
        return
    ncols = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=ncols)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, row in enumerate(rows):
        cells = table.rows[i].cells
        for j in range(ncols):
            value = row[j] if j < len(row) else ""
            cell = cells[j]
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.0
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            add_inline(p, value, base_size=8.5, base_bold=(i == 0))
            if i == 0:
                shade(cell._tc, "DCE6F1")
    # small spacer
    sp = doc.add_paragraph()
    sp.paragraph_format.space_after = Pt(2)


def add_code_block(doc, lines):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.4)
    p.paragraph_format.space_before = Pt(2)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.line_spacing = 1.0
    shade(p._p, "F2F2F2")
    for i, line in enumerate(lines):
        if i:
            p.add_run().add_break()
        r = p.add_run(line)
        set_run_font(r, name=CODE_FONT, ea=CODE_FONT, size=8.2)


def add_blockquote(doc, lines):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.5)
    p.paragraph_format.right_indent = Cm(0.5)
    p.paragraph_format.space_before = Pt(3)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.line_spacing = 1.08
    shade(p._p, "F4F1E8")
    add_inline(p, " ".join(lines), base_size=9.5, base_italic=True,
               color=RGBColor(0x33, 0x33, 0x33))


def parse_and_add(doc, text):
    lines = text.splitlines()
    i = 0
    skipped_title = False
    pending_list = None
    while i < len(lines):
        line = lines[i]
        s = line.strip()
        # Fenced code
        if s.startswith("```"):
            i += 1
            block = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                block.append(lines[i].rstrip("\n"))
                i += 1
            i += 1
            add_code_block(doc, block)
            pending_list = None
            continue
        # Table
        if s.startswith("|") and i + 1 < len(lines) and re.match(r"^\s*\|?[\s:\-|]+\|", lines[i + 1]):
            table_rows = []
            header = [c.strip() for c in s.strip("|").split("|")]
            table_rows.append(header)
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                table_rows.append(cells)
                i += 1
            add_table(doc, table_rows)
            pending_list = None
            continue
        # Blank
        if not s:
            i += 1
            pending_list = None
            continue
        # Horizontal rule
        if re.fullmatch(r"-{3,}|\*{3,}", s):
            i += 1
            pending_list = None
            continue
        # Headings
        m = re.match(r"^(#{1,4})\s+(.*)$", s)
        if m:
            level = len(m.group(1))
            title = m.group(2).strip()
            if level == 1 and not skipped_title:
                skipped_title = True
                i += 1
                continue
            if level == 1:
                p = doc.add_heading(level=1)
                p.paragraph_format.space_before = Pt(10)
            elif level == 2:
                p = doc.add_heading(level=1)
                p.paragraph_format.space_before = Pt(10)
            elif level == 3:
                p = doc.add_heading(level=2)
                p.paragraph_format.space_before = Pt(8)
            else:
                p = doc.add_heading(level=3)
                p.paragraph_format.space_before = Pt(6)
            for run in list(p.runs):
                run._element.getparent().remove(run._element)
            r = p.add_run(title)
            set_run_font(r, name=HEAD_FONT, ea=HEAD_EA,
                         size={1: 17, 2: 13.5, 3: 11.5, 4: 10.5}[level],
                         bold=True, color=ACCENT)
            p.paragraph_format.keep_with_next = True
            i += 1
            pending_list = None
            continue
        # Blockquote
        if s.startswith(">"):
            block = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                block.append(lines[i].strip()[1:].strip())
                i += 1
            add_blockquote(doc, block)
            pending_list = None
            continue
        # Lists
        m = re.match(r"^([-*])\s+(.*)$", s)
        if m:
            p = doc.add_paragraph(style="List Bullet")
            p.paragraph_format.left_indent = Cm(0.6)
            p.paragraph_format.space_after = Pt(2)
            add_inline(p, m.group(2), base_size=10.3)
            i += 1
            pending_list = "bullet"
            continue
        m = re.match(r"^(\d+)\.\s+(.*)$", s)
        if m:
            p = doc.add_paragraph(style="List Number")
            p.paragraph_format.left_indent = Cm(0.6)
            p.paragraph_format.space_after = Pt(2)
            add_inline(p, m.group(2), base_size=10.3)
            i += 1
            pending_list = "number"
            continue
        # Regular paragraph
        p = doc.add_paragraph()
        add_inline(p, s, base_size=10.5)
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        i += 1
        pending_list = None


def main():
    md = SRC.read_text(encoding="utf-8")
    title_lines = []
    lines = md.splitlines()
    if lines and lines[0].startswith("# "):
        title_lines.append((lines[0][2:].strip(), 20, True))
        # Only the Chinese subtitle and the project line belong on the cover.
        for idx, size in ((2, 12), (4, 11)):
            if idx < len(lines):
                t = lines[idx].strip().strip("*").strip()
                if t:
                    title_lines.append((t, size, False))
    doc = setup_document()
    add_cover(doc, title_lines)
    body_start = md.find("## Abstract")
    parse_and_add(doc, md[body_start:] if body_start >= 0 else md)
    # Footer
    sec = doc.sections[0]
    footer = sec.footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("Cantong Cipher Project · Research Preprint v0.9 · 2026-12-26   |   ")
    set_run_font(r, size=8.5, color=RGBColor(0x66, 0x66, 0x66))
    add_page_field(p)
    # Core properties
    doc.core_properties.title = "Cantong Cipher: A Dual-Plane Archive Encryption Framework"
    doc.core_properties.author = "Cantong Cipher Project"
    doc.core_properties.subject = "Research preprint; not peer reviewed"
    doc.core_properties.comments = "Preprint v0.9, 2026-12-26; uses legacy argoseal identifiers for compatibility."
    doc.save(OUT)
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
