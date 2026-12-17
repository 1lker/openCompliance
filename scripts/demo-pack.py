#!/usr/bin/env python3
"""Validate sources, create the small XLSX files, and package deterministic outputs."""
import csv
import hashlib
import json
import re
import sys
import tarfile
import textwrap
import zipfile
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree
from xml.sax.saxutils import escape

ROOT = Path('/repo/demo-content')
WORK = Path('/work')
PACK = WORK / 'pack'
DIST = Path('/dist')
EPOCH = 1790812800
ZIP_TIME = (2026, 10, 1, 0, 0, 0)
MAX_SOURCE = 40_000
MAX_TREE = 2_000_000
MAX_PACK_FILE = 8 * 1024 * 1024
MAX_PACK = 60 * 1024 * 1024
FIELDS = {'key', 'title', 'source', 'output', 'render', 'classification', 'ownerRole', 'kind', 'starterEntry', 'libraryItemId'}
REQUIRED = {'key', 'title', 'source', 'output', 'render', 'classification', 'ownerRole', 'kind'}
KEY = re.compile(r'[a-z0-9_-]{1,40}\Z')
SOURCE = re.compile(r'[a-zA-Z0-9_./-]+\Z')
OUTPUT = re.compile(r'[a-z0-9][a-z0-9_.-]{0,119}\Z')


def fail(message):
    raise ValueError(f'demo pack: {message}')


def zip_entry(archive, name, data):
    info = zipfile.ZipInfo(name, ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100644 << 16
    archive.writestr(info, data)


def xlsx(source, target):
    with source.open(encoding='utf-8-sig', newline='') as stream:
        rows = list(csv.reader(stream))
    if not rows or not any(rows) or len(rows) > 10000 or any(len(row) > 100 for row in rows):
        fail(f'invalid spreadsheet dimensions: {source.name}')
    def column(index):
        result = ''
        while index:
            index, digit = divmod(index - 1, 26)
            result = chr(65 + digit) + result
        return result
    # Excel widths are roughly character counts. Limit wide values and wrap them instead.
    columns = max(map(len, rows))
    header_row = next(index for index, row in enumerate(rows, 1) if len(row) == columns)
    widths = [
        min(48, max(12, max((len(line) for row in rows if index < len(row)
                             for line in row[index].split('\n')), default=0) + 2))
        for index in range(columns)
    ]
    cols = ''.join(f'<col min="{i}" max="{i}" width="{width}" customWidth="1"/>'
                   for i, width in enumerate(widths, 1))
    sheet = []
    for index, row in enumerate(rows, 1):
        cells = ''.join(f'<c r="{column(col)}{index}" s="{2 if index == header_row else 1}" t="inlineStr"><is><t xml:space="preserve">{escape(value)}</t></is></c>' for col, value in enumerate(row, 1))
        lines = max((sum(max(1, len(textwrap.wrap(line, width=widths[col],
                                                     break_long_words=True, break_on_hyphens=False)))
                         for line in value.split('\n')) for col, value in enumerate(row)), default=1)
        height = min(409, 15 * lines)
        sheet.append(f'<row r="{index}" ht="{height}" customHeight="1">{cells}</row>')
    files = {
        '[Content_Types].xml': '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>',
        '_rels/.rels': '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        'xl/workbook.xml': '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><bookViews><workbookView/></bookViews><sheets><sheet name="Register" sheetId="1" r:id="rId1"/></sheets></workbook>',
        'xl/_rels/workbook.xml.rels': '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        'xl/styles.xml': '<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>',
        'xl/worksheets/sheet1.xml': '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0">' + f'<pane ySplit="{header_row}" topLeftCell="A{header_row + 1}" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="A{header_row + 1}" sqref="A{header_row + 1}"/>' + '</sheetView></sheetViews><cols>' + cols + '</cols><sheetData>' + ''.join(sheet) + '</sheetData></worksheet>',
    }
    with zipfile.ZipFile(target, 'w') as archive:
        for name, data in sorted(files.items()):
            zip_entry(archive, name, data.encode())


def prepare():
    total = 0
    for file in ROOT.rglob('*'):
        if file.is_symlink():
            fail(f'symlinks are not allowed: {file.relative_to(ROOT)}')
        if file.is_file():
            total += file.stat().st_size
    if total > MAX_TREE:
        fail('demo-content exceeds 2 MB')
    try:
        manifest = json.loads((ROOT / 'manifest.json').read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        fail(f'cannot read manifest: {error}')
    if not isinstance(manifest, dict) or set(manifest) != {'files'} or not isinstance(manifest['files'], list) or not 1 <= len(manifest['files']) <= 100:
        fail('manifest must contain 1 to 100 files')
    PACK.mkdir(parents=True)
    keys, outputs, plan = set(), set(), []
    for entry in manifest['files']:
        if not isinstance(entry, dict) or not REQUIRED <= set(entry) or not set(entry) <= FIELDS or any(not isinstance(v, str) for v in entry.values()):
            fail('invalid manifest entry fields')
        key, source, output, render = (entry[k] for k in ('key', 'source', 'output', 'render'))
        if not KEY.fullmatch(key) or key in keys:
            fail(f'invalid or duplicate key: {key}')
        if not SOURCE.fullmatch(source) or any(p in ('', '.', '..') for p in source.split('/')) or PurePosixPath(source).is_absolute():
            fail(f'invalid source path: {source}')
        if not OUTPUT.fullmatch(output) or output.lower() in outputs:
            fail(f'invalid or duplicate output: {output}')
        if render not in ('pdf', 'docx', 'pptx', 'xlsx', 'copy'):
            fail(f'unknown render: {render}')
        suffix = PurePosixPath(output).suffix
        if suffix != {'pdf': '.pdf', 'docx': '.docx', 'pptx': '.pptx', 'xlsx': '.xlsx'}.get(render, suffix) or (render == 'copy' and suffix not in ('.txt', '.csv')):
            fail(f'output extension does not match render: {output}')
        if render in ('pdf', 'docx', 'pptx') and not source.endswith('.md'):
            fail(f'{render} requires a Markdown source: {source}')
        if render == 'xlsx' and not source.endswith('.csv'):
            fail(f'xlsx requires a CSV source: {source}')
        if render == 'copy' and (not source.endswith(('.txt', '.csv', '.json', '.md')) or (suffix == '.csv' and not source.endswith('.csv'))):
            fail(f'unsupported copy source: {source}')
        if not entry['title'].strip() or len(entry['title']) > 160 or entry['title'] != entry['title'].strip() or any(ord(c) < 32 for c in entry['title']):
            fail(f'invalid title: {key}')
        if entry['classification'] not in ('internal', 'confidential', 'restricted') or entry['ownerRole'] != 'operator' or entry['kind'] not in ('policy', 'procedure', 'evidence', 'report', 'register', 'deck'):
            fail(f'invalid metadata: {key}')
        library = entry.get('libraryItemId')
        starter = entry.get('starterEntry')
        if starter is not None and not KEY.fullmatch(starter):
            fail(f'invalid starterEntry: {key}')
        if library is not None:
            parts = library.split('/')
            if len(parts) != 2 or not all(KEY.fullmatch(part) for part in parts) or (starter is not None and starter != parts[0]):
                fail(f'invalid libraryItemId: {key}')
        path = ROOT / source
        if not path.is_file():
            fail(f'missing source: {source}')
        if path.stat().st_size > MAX_SOURCE:
            fail(f'source exceeds 40 KB: {source}')
        if path.stat().st_size == 0:
            fail(f'empty source: {source}')
        if render == 'copy':
            (PACK / output).write_bytes(path.read_bytes())
        elif render == 'xlsx':
            xlsx(path, PACK / output)
        else:
            plan.append(f'{source}\t{output}\t{render}\n')
        keys.add(key)
        outputs.add(output.lower())
    (PACK / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    (WORK / 'plan.tsv').write_text(''.join(plan), encoding='utf-8')


def normalize_zip(path):
    with zipfile.ZipFile(path) as archive:
        entries = [(name, archive.read(name)) for name in sorted(archive.namelist())]
    with zipfile.ZipFile(path, 'w') as archive:
        for name, data in entries:
            zip_entry(archive, name, data)


def check_office(path):
    """Reject external embedded content; slides also contain no video or media."""
    presentation = path.suffix == '.pptx'
    with zipfile.ZipFile(path) as package:
        for name in package.namelist():
            if not (name.endswith('.xml') or name.endswith('.rels')):
                continue
            try:
                root = ElementTree.fromstring(package.read(name))
            except ElementTree.ParseError:
                fail(f'invalid Office XML: {path.name}/{name}')
            for element in root.iter():
                tag = element.tag.rsplit('}', 1)[-1].lower()
                if presentation and tag in ('videofile', 'video', 'onlinevideo', 'media'):
                    fail(f'video or media in presentation: {path.name}/{name}')
                if tag != 'relationship':
                    continue
                kind = element.get('Type', '').lower().rsplit('/', 1)[-1]
                target = element.get('Target', '').lower().split('?', 1)[0].split('#', 1)[0]
                external = element.get('TargetMode', '').lower() == 'external'
                if (presentation and kind in ('video', 'media', 'videofile', 'onlinevideo')) or (
                    external and (kind != 'hyperlink' or (presentation and (any(host in target for host in ('youtube.com/', 'youtu.be/', 'vimeo.com/')) or target.endswith(('.mp4', '.webm', '.mov', '.avi')))))
                ):
                    fail(f'linked or online Office content: {path.name}/{name}')
    print(f'Checked {path.name}: no external embedded content' + (' or video' if presentation else ''))


def archive(version):
    files = sorted(PACK.iterdir(), key=lambda path: path.name)
    size = 0
    for path in files:
        if not path.is_file():
            fail(f'not an output file: {path.name}')
        if path.suffix in ('.docx', '.pptx', '.xlsx'):
            normalize_zip(path)
            check_office(path)
        length = path.stat().st_size
        if not length or length > MAX_PACK_FILE:
            fail(f'output exceeds size limits: {path.name}')
        print(f'{path.name}: sha256 {hashlib.sha256(path.read_bytes()).hexdigest()}')
        size += length
    if size > MAX_PACK:
        fail('rendered pack exceeds 60 MiB')
    name = f'open-compliance-demo-pack-{version}.tar.zst'
    target = DIST / name
    with tarfile.open(target, 'w:zst', format=tarfile.USTAR_FORMAT, level=10) as archive:
        for path in files:
            info = archive.gettarinfo(str(path), arcname=path.name)
            info.mtime, info.uid, info.gid, info.uname, info.gname, info.mode = EPOCH, 0, 0, '', '', 0o644
            with path.open('rb') as stream:
                archive.addfile(info, stream)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    (DIST / f'{name}.sha256').write_text(f'{digest}  {name}\n', encoding='ascii')
    documents_size = size - (PACK / 'manifest.json').stat().st_size
    print(f'Built {name}: {len(files)-1} documents, {documents_size} document bytes, {size} total bytes; sha256 {digest}')


try:
    if sys.argv[1:] == ['prepare']:
        prepare()
    elif len(sys.argv) == 3 and sys.argv[1] == 'archive':
        archive(sys.argv[2])
    else:
        fail('expected prepare or archive VERSION')
except (OSError, ValueError, zipfile.BadZipFile) as error:
    print(error, file=sys.stderr)
    sys.exit(1)
