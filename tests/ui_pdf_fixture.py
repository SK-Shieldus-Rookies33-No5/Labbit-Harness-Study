"""Generate synthetic PDFs locally, including a Standard Security R2 fixture."""

import hashlib
import struct

ORIGINAL_MARKER = b"\x81\xb2\xc3\xd4ORIGINAL_BINARY_MARKER_752c"
PAGE_MARKERS = ("PAGE_ONE_880b", "PAGE_TWO_760e", "PAGE_THREE_39ae")
_PAD = bytes.fromhex("28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a")
_FILE_ID = b"synthetic-pdf-id"


def _md5(data):
    return hashlib.md5(data, usedforsecurity=False).digest()


def _rc4(key, data):
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) % 256
        state[i], state[j] = state[j], state[i]
    result = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) % 256
        j = (j + state[i]) % 256
        state[i], state[j] = state[j], state[i]
        result.append(byte ^ state[(state[i] + state[j]) % 256])
    return bytes(result)


def synthetic_pdf(
    pages=PAGE_MARKERS,
    *,
    size=None,
    user_password=None,
    image=False,
    unicode_text=False,
):
    """Build a self-contained PDF 1.4 with independently addressed physical pages.

    When requested, generate a fixture with the PDF 1.4 Standard Security Handler
    V=1/R=2 (40-bit RC4), using fixed synthetic owner password, file ID and permissions.
    No external PDF, tool, or dependency is needed to produce these fixtures.
    """
    pages = tuple(pages)
    page_ids = [6 + index * 2 for index in range(len(pages))]
    kids = b" ".join(f"{identifier} 0 R".encode() for identifier in page_ids)
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [" + kids + f"] /Count {len(pages)} >>".encode(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /Font /Subtype /Type0 /BaseFont /HeiseiKakuGo-W5 /Encoding /Identity-H "
        b"/DescendantFonts [<< /Type /Font /Subtype /CIDFontType0 /BaseFont /HeiseiKakuGo-W5 "
        b"/CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 5 >> >>] "
        b"/ToUnicode 5 0 R >>",
        _stream(
            b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n"
            b"/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
            b"/CMapName /SyntheticUnicode def /CMapType 2 def\n"
            b"1 begincodespacerange <0000> <ffff> endcodespacerange\n"
            b"2 beginbfchar <0001> <d55c> <0002> <ae00> endbfchar\n"
            b"endcmap CMapName currentdict /CMap defineresource pop end end"
        ),
    ]
    key = None
    if user_password is not None:
        user = (user_password + _PAD)[:32]
        owner = _rc4(_md5((b"fixture-owner" + _PAD)[:32])[:5], user)
        key = _md5(user + owner + struct.pack("<i", -4) + _FILE_ID)[:5]
        check = _rc4(key, _PAD)
    for identifier, text in zip(page_ids, pages, strict=True):
        objects.append(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F 3 0 R /U 4 0 R >> >> "
            + f"/Contents {identifier + 1} 0 R >>".encode()
        )
        if image:
            stream = b"q 8 0 0 8 20 20 cm BI /W 1 /H 1 /CS /G /BPC 8 ID \x00 EI Q\n"
        elif unicode_text:
            stream = b"BT /U 16 Tf 50 700 Td <00010002> Tj ET\n"
        elif text:
            lines = text.encode("ascii").splitlines()
            stream = (
                b"BT /F 7 Tf 4 TL 20 720 Td "
                + b" T* ".join(
                    b"("
                    + line.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
                    + b") Tj"
                    for line in lines
                )
                + b" ET\n"
            )
        else:
            stream = b""
        if key is not None:
            stream = _rc4(_md5(key + (identifier + 1).to_bytes(3, "little") + b"\0\0")[:10], stream)
        objects.append(_stream(stream))
    encrypt = b""
    if key is not None:
        # The Unicode font is unused here, but all stream objects must be encrypted.
        cmap = objects[4].split(b"\nstream\n", 1)[1].removesuffix(b"\nendstream")
        objects[4] = _stream(_rc4(_md5(key + b"\x05\0\0\0\0")[:10], cmap))
        encryption = f"/O <{owner.hex()}> /U <{check.hex()}> /P -4"
        objects.append(f"<< /Filter /Standard /V 1 /R 2 {encryption} >>".encode())
        file_id = _FILE_ID.hex()
        encrypt = f" /Encrypt {len(objects)} 0 R /ID [<{file_id}> <{file_id}>]".encode()

    def build(padding):
        data = bytearray(b"%PDF-1.4\n%" + ORIGINAL_MARKER + b"\n")
        # Fill with legal PDF whitespace, ahead of all objects and accounted for by xref.
        data.extend(b" " * padding)
        offsets = []
        for index, body in enumerate(objects, 1):
            offsets.append(len(data))
            data.extend(f"{index} 0 obj\n".encode() + body + b"\nendobj\n")
        xref = len(data)
        data.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode())
        for offset in offsets:
            data.extend(f"{offset:010d} 00000 n \n".encode())
        data.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R".encode()
            + encrypt
            + f" >>\nstartxref\n{xref:010d}\n%%EOF\n".encode()
        )
        return bytes(data)

    raw = build(0)
    if size is None:
        return raw
    assert size >= len(raw)
    result = build(size - len(raw))
    assert len(result) == size
    return result


def _stream(data):
    return f"<< /Length {len(data)} >>\nstream\n".encode() + data + b"\nendstream"
