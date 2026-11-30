"""Build the Word reference document for the thesis export (A4, Times New Roman 13, line spacing 1.5).

Usage: python -I make_reference.py PANDOC_EXE OUT_DOCX
Starts from pandoc's own default reference.docx and rewrites fonts, sizes, spacing, colours and page setup.
Margins follow the common Vietnamese thesis layout: top 2 cm, bottom 2 cm, left 3 cm, right 2 cm.
"""

import re
import subprocess
import sys
import zipfile
from pathlib import Path

FONT = "Times New Roman"
BODY_HALF_POINTS = 26  # 13 pt
LINE_15 = 360  # 1.5 lines
HEADINGS = {"Heading1": 32, "Heading2": 28, "Heading3": 26, "Heading4": 26, "Title": 32}


def fonts(xml: str) -> str:
    xml = re.sub(r'w:ascii="[^"]*"', f'w:ascii="{FONT}"', xml)
    xml = re.sub(r'w:hAnsi="[^"]*"', f'w:hAnsi="{FONT}"', xml)
    xml = re.sub(r'w:cs="[^"]*"', f'w:cs="{FONT}"', xml)
    xml = re.sub(r'w:eastAsia="[^"]*"', f'w:eastAsia="{FONT}"', xml)
    xml = re.sub(r'w:(ascii|hAnsi|eastAsia|cs)Theme="[^"]*"\s*', "", xml)
    return xml


def styles(xml: str) -> str:
    xml = fonts(xml)
    # Body defaults: 13 pt, 1.5 lines, 6 pt after.
    xml = re.sub(r"(<w:docDefaults>.*?<w:rPr>)(.*?)(</w:rPr>)",
                 lambda m: m.group(1) + re.sub(r'<w:sz w:val="\d+"/>', "", re.sub(r'<w:szCs w:val="\d+"/>', "", m.group(2)))
                 + f'<w:sz w:val="{BODY_HALF_POINTS}"/><w:szCs w:val="{BODY_HALF_POINTS}"/>' + m.group(3),
                 xml, count=1, flags=re.S)
    xml = re.sub(r"(<w:pPrDefault>\s*<w:pPr>)(.*?)(</w:pPr>)",
                 lambda m: m.group(1) + re.sub(r"<w:spacing[^>]*/>", "", m.group(2))
                 + f'<w:spacing w:after="120" w:line="{LINE_15}" w:lineRule="auto"/>' + m.group(3),
                 xml, count=1, flags=re.S)
    # Headings and title: black, bold, fixed sizes.
    for style, size in HEADINGS.items():
        def heading(m, size=size):
            block = m.group(0)
            block = re.sub(r'<w:color [^>]*/>', '<w:color w:val="000000"/>', block)
            block = re.sub(r'<w:sz w:val="\d+"/>', f'<w:sz w:val="{size}"/>', block)
            block = re.sub(r'<w:szCs w:val="\d+"/>', f'<w:szCs w:val="{size}"/>', block)
            if "<w:b/>" not in block:
                block = block.replace("<w:rPr>", "<w:rPr><w:b/>", 1)
            return block
        xml = re.sub(rf'<w:style [^>]*w:styleId="{style}".*?</w:style>', heading, xml, flags=re.S)
    return xml


def document(xml: str) -> str:
    sect = ('<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
            '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1701" w:header="709" w:footer="709" w:gutter="0"/>'
            '</w:sectPr>')
    return re.sub(r"<w:sectPr.*?</w:sectPr>", sect, xml, count=1, flags=re.S)


def main() -> int:
    pandoc, out = sys.argv[1], Path(sys.argv[2])
    base = out.with_suffix(".base.docx")
    subprocess.run([pandoc, "-o", str(base), "--print-default-data-file", "reference.docx"], check=True)
    with zipfile.ZipFile(base) as src, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename == "word/styles.xml":
                data = styles(data.decode("utf-8")).encode("utf-8")
            elif item.filename == "word/document.xml":
                data = document(data.decode("utf-8")).encode("utf-8")
            elif item.filename == "word/settings.xml" and b"updateFields" not in data:
                # Ask Word to refresh the table of contents when the file is opened.
                data = re.sub(rb"(<w:settings[^>]*>)", rb'\1<w:updateFields w:val="true"/>', data, count=1)
            dst.writestr(item, data)
    base.unlink()
    print("wrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
