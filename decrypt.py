"""
Last AFK / AFK Merge (com.heliumgames.heroesbang) asset tool - UNPACK + REPACK.

Reverse-engineered from libcocos2dlua.so (arm64-v8a) via IDA Pro static analysis.
Relevant native functions:
  - cocos2d::caesars::Packager::Packager        (0x6FA44C) -> TOC / header parsing
  - cocos2d::caesars::Packager::getFileData      (0x6FB0CC) -> per-file decode
  - cocos2d::caesars::PackageTextureReader::createTextureWithData (0x6FB5E8)
  - LzmaDecode                                   (0x70AC28) -> fixed LZMA1 params

FORMAT SUMMARY ("cpf" package):
  Header: 3 bytes magic "cpf" + 1 byte version + 2 bytes BE entry count.
  Per entry: substitution-decoded filename + 0x00 terminator, then
    fieldA/fieldB/fieldC (4 bytes BE each: index, uncompressed size,
    compressed size) + 1 byte flag.
  flag==3: stored raw. Otherwise: LZMA1 (lc=3, lp=0, pb=2, dict=8MB, no
  header/end-marker needed) then, if flag==1, substitution-decode bytes<0x80.
  version even -> data lives in "f_<pkgname>/<fieldA>.pf"; version odd ->
  data is embedded in the .pkg file itself right after the TOC.

  Some ".png" entries are custom texture containers. Alongside GPU formats,
  this game uses format IDs above 99 whose payload is a regular PNG/JPEG.
  Edited embedded images are written back as lossless PNG data.

Requirements:
    pip install pillow texture2ddecoder etcpak

Usage:
    # 1) unpack - writes decoded files + manifest.json + lossless payload cache
    python3 decrypt.py unpack <project_root> <output_dir> [--pkg name.pkg ...]

    # 2) ...edit whatever files you want inside <output_dir>...

    # 3) repack - reuses unchanged payloads, rebuilds edits, then verifies output
    python3 decrypt.py repack <output_dir> <rebuilt_project_dir> [--pkg name ...]
"""

import argparse
import concurrent.futures
import hashlib
import io
import json
import lzma
import ntpath
import os
import shutil
import struct
import sys
import tempfile

try:
    import texture2ddecoder
except ImportError:
    texture2ddecoder = None

try:
    from PIL import Image
except ImportError:
    Image = None

try:
    import etcpak
except ImportError:
    etcpak = None

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
JPG_MAGIC = b"\xff\xd8\xff"
MANIFEST_VERSION = 3
CACHE_DIR_NAME = ".cpf-cache"

SUBST_TABLE = bytes([
    0x31, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x30, 0x31, 0x32, 0x33, 0x34,
    0x35, 0x36, 0x37, 0x38, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
    0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x21,
    0x40, 0x23, 0x24, 0x25, 0x5e, 0x26, 0x2a, 0x28, 0x29, 0x2d, 0x5f, 0x3d, 0x2b, 0x5b, 0x7b, 0x7d,
    0x5d, 0x5c, 0x7c, 0x3b, 0x3a, 0x22, 0x27, 0x3c, 0x2c, 0x3e, 0x2e, 0x2f, 0x3f, 0x60, 0x7e, 0x20,
    0x0a, 0x09,
])

# Inverse lookup for repacking: real byte value -> substitution-table index.
# The table has one duplicate value ('1' at index 0 and 28); either preimage
# decodes back correctly, so we just keep the first one found.
INV_TABLE = {}
for _i, _v in enumerate(SUBST_TABLE):
    INV_TABLE.setdefault(_v, _i)

_decode_table = bytearray(range(256))
for _i, _v in enumerate(SUBST_TABLE):
    _decode_table[_i] = _v
DECODE_TRANS_TABLE = bytes(_decode_table)

_encode_table = bytearray(range(256))
for _value, _index in INV_TABLE.items():
    _encode_table[_value] = _index
ENCODE_TRANS_TABLE = bytes(_encode_table)
ENCODE_ALLOWED_BYTES = bytes(sorted(set(INV_TABLE) | set(range(0x80, 0x100))))

LZMA_FILTERS = [{
    "id": lzma.FILTER_LZMA1,
    "dict_size": 0x800000,
    "lc": 3,
    "lp": 0,
    "pb": 2,
}]


# ======================================================================
# Shared: TOC / substitution / LZMA
# ======================================================================

def decode_bytes(buf):
    return buf.translate(DECODE_TRANS_TABLE)


def encode_bytes(buf: bytes) -> bytes:
    """Inverse of decode_bytes(). Raises ValueError if a byte < 0x80 has no
    representation in the 98-symbol alphabet (shouldn't happen for files
    that only ever contain printable ASCII - lua/json/txt)."""
    invalid = buf.translate(None, ENCODE_ALLOWED_BYTES)
    if invalid:
        bad = invalid[0]
        raise ValueError(
            f"byte 0x{bad:02x} at offset {buf.find(bytes([bad]))} isn't "
            "representable (not in the original 98-symbol alphabet)"
        )
    return buf.translate(ENCODE_TRANS_TABLE)


def decode_name(data, pos):
    start = pos
    while pos < len(data) and data[pos] != 0:
        pos += 1
    if pos >= len(data):
        raise ValueError("unterminated filename in package table of contents")
    raw = data[start:pos]
    out = bytearray()
    for b in raw:
        out.append(SUBST_TABLE[b] if (b < 0x80 and b < len(SUBST_TABLE)) else b)
    return out.decode("latin1"), raw, pos + 1


def parse_pkg(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 6:
        raise ValueError(f"{path}: truncated package header")
    if data[0:3] != b"cpf":
        raise ValueError(f"{path}: bad magic (not a cpf package)")
    version = data[3]
    count = struct.unpack(">H", data[4:6])[0]
    pos = 6
    entries = []
    for _ in range(count):
        name, raw_name, pos = decode_name(data, pos)
        if pos + 13 > len(data):
            raise ValueError(f"{path}: truncated table-of-contents entry for {name!r}")
        fieldA, fieldB, fieldC = struct.unpack(">III", data[pos:pos + 12])
        pos += 12
        flag = data[pos]
        pos += 1
        entries.append({
            "name": name, "raw_name_hex": raw_name.hex(), "fieldA": fieldA,
            "fieldB": fieldB, "fieldC": fieldC, "flag": flag,
        })
    return version, entries, data, pos


def lzma_decompress(raw, expected_size):
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    result = dec.decompress(raw)
    if len(result) < expected_size:
        raise ValueError(
            f"LZMA output is truncated: expected {expected_size} bytes, got {len(result)}"
        )
    padding = result[expected_size:]
    if any(padding):
        raise ValueError(
            f"LZMA output has {len(padding)} unexpected non-zero trailing byte(s)"
        )
    return result[:expected_size]


def lzma_compress(data: bytes) -> bytes:
    comp = lzma.LZMACompressor(format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    return comp.compress(data) + comp.flush()


def get_entry_bytes(pkg_path, pkg_data, data_start, version, base_name, entry):
    if version & 1:
        offset = data_start + entry["fieldA"]
        raw = pkg_data[offset:offset + entry["fieldC"]]
    else:
        pf_dir = os.path.join(os.path.dirname(pkg_path), f"f_{base_name}")
        pf_path = os.path.join(pf_dir, f"{entry['fieldA']}.pf")
        with open(pf_path, "rb") as f:
            raw = f.read(entry["fieldC"])
    if len(raw) != entry["fieldC"]:
        raise ValueError(
            f"{entry['name']}: stored-size mismatch; expected "
            f"{entry['fieldC']} bytes, got {len(raw)}"
        )
    return raw


def get_package_trailer(version, entries, pkg_data, data_start):
    if version & 1:
        payload_size = max(
            (entry["fieldA"] + entry["fieldC"] for entry in entries),
            default=0,
        )
        trailer_start = data_start + payload_size
    else:
        trailer_start = data_start
    if trailer_start > len(pkg_data):
        raise ValueError("embedded package data extends beyond end of file")
    return pkg_data[trailer_start:]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def safe_asset_path(root: str, asset_name: str) -> str:
    """Resolve a package entry below root without allowing path traversal."""
    normalized = asset_name.replace("\\", "/")
    drive, _ = ntpath.splitdrive(normalized)
    parts = normalized.split("/")
    if drive or normalized.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"unsafe asset path: {asset_name!r}")
    root_abs = os.path.abspath(root)
    result = os.path.abspath(os.path.join(root_abs, *parts))
    if os.path.commonpath([root_abs, result]) != root_abs:
        raise ValueError(f"asset path escapes output directory: {asset_name!r}")
    return result


def atomic_write(path: str, data: bytes):
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".cpf-write-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
        os.replace(temp_path, path)
    except Exception:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
        raise


# ======================================================================
# Shared: GPU texture container ("fake .png")
# ======================================================================

def parse_texture_header(data: bytes):
    if len(data) < 12:
        return None
    if data[:8] == PNG_MAGIC or data[:3] == JPG_MAGIC:
        return None

    b = data
    tex_w = b[1] + (b[0] << 8)
    tex_h = b[3] + (b[2] << 8)

    if b[4] != 0:
        return {
            "variant": "compact", "fmt": b[4] & 0xF,
            "packed_byte": b[4], "tex_w": tex_w, "tex_h": tex_h,
            "header_size": 5,
        }

    fmt = b[5]
    flags = b[6]
    byte7 = b[7]
    if flags & 0x20:
        base_header_size = 12
        content_w = b[9] + (b[8] << 8)
        content_h = b[11] + (b[10] << 8)
    else:
        base_header_size = 10
        content_w = content_h = None

    header_size = base_header_size
    alpha_size = 0
    if flags & 0x10:
        if len(data) < base_header_size + 4:
            return None
        alpha_size = struct.unpack(">I", data[base_header_size:base_header_size + 4])[0]
        header_size += 4
    if fmt <= 99 and fmt not in (1, 2, 3, 4, 5, 6, 7, 9):
        return None

    return {
        "variant": "standard", "fmt": fmt, "flags_byte": flags, "byte7": byte7,
        "tex_w": tex_w, "tex_h": tex_h, "content_w": content_w, "content_h": content_h,
        "base_header_size": base_header_size, "header_size": header_size,
        "alpha_size": alpha_size,
    }


def decode_pixel_data(meta, pixel_data):
    fmt, w, h = meta["fmt"], meta["tex_w"], meta["tex_h"]
    alpha_size = meta.get("alpha_size", 0)
    if alpha_size:
        if alpha_size > len(pixel_data):
            return None
        main_data = pixel_data[:-alpha_size]
        alpha_data = pixel_data[-alpha_size:]
    else:
        main_data = pixel_data
        alpha_data = None
    if fmt > 99:
        try:
            return Image.open(io.BytesIO(main_data))
        except Exception:
            return None
    try:
        if fmt == 7 and texture2ddecoder:
            rgba = texture2ddecoder.decode_etc1(main_data, w, h)
            image = Image.frombytes("RGBA", (w, h), rgba, "raw", "BGRA")
        elif fmt == 9 and texture2ddecoder:
            rgba = texture2ddecoder.decode_bc1(main_data, w, h)
            image = Image.frombytes("RGBA", (w, h), rgba, "raw", "BGRA")
        elif fmt == 3:
            image = Image.frombytes("RGBA", (w, h), main_data[:w * h * 4])
        elif fmt == 1:
            image = Image.frombytes("RGB", (w, h), main_data[:w * h * 3])
        elif fmt == 6:
            image = Image.frombytes("L", (w, h), main_data[:w * h])
        elif fmt == 2:
            image = _decode_rgb565(main_data, w, h)
        elif fmt == 4:
            image = _decode_rgba4444(main_data, w, h)
        elif fmt == 5:
            image = _decode_rgba5551(main_data, w, h)
        else:
            return None

        if alpha_data is not None:
            if fmt == 7 and texture2ddecoder:
                decoded_alpha = texture2ddecoder.decode_etc1(alpha_data, w, h)
            elif fmt == 9 and texture2ddecoder:
                decoded_alpha = texture2ddecoder.decode_bc1(alpha_data, w, h)
            else:
                return None
            alpha_image = Image.frombytes(
                "RGBA", (w, h), decoded_alpha, "raw", "BGRA"
            ).getchannel("R")
            image = image.convert("RGBA")
            image.putalpha(alpha_image)
        return image
    except Exception:
        return None


def image_pixel_sha256(image) -> str:
    rgba = image.convert("RGBA")
    digest = hashlib.sha256()
    digest.update(struct.pack(">II", *rgba.size))
    digest.update(rgba.tobytes())
    return digest.hexdigest()


def image_file_pixel_sha256(path: str) -> str:
    with Image.open(path) as image:
        return image_pixel_sha256(image)


def build_texture_container(current_path: str, tex_meta: dict, target_fmt=None) -> bytes:
    if Image is None:
        raise RuntimeError("Pillow not installed (pip install pillow)")

    fmt = tex_meta["fmt"] if target_fmt is None else target_fmt
    flags = tex_meta.get("flags_byte", 0)
    header_hex = tex_meta.get("header_hex")
    if not header_hex:
        raise ValueError(
            "texture metadata has no original header; run unpack again with "
            "the current tool before repacking"
        )
    header = bytearray.fromhex(header_hex)
    if len(header) != tex_meta["header_size"] or len(header) < 5:
        raise ValueError("invalid cached texture header metadata")

    with Image.open(current_path) as opened:
        img = opened.copy()
    w, h = img.size

    if fmt in (7, 9) and (w % 4 or h % 4):
        raise ValueError(f"{current_path}: {w}x{h} is not a multiple of 4 "
                          f"(required for ETC1/DXT1); pad/crop the image first")

    struct.pack_into(">HH", header, 0, w, h)
    variant = tex_meta["variant"]
    if variant == "compact":
        if fmt > 0xF:
            raise ValueError(f"format {fmt} cannot be stored in a compact texture header")
        header[4] = (header[4] & 0xF0) | fmt
    elif variant == "standard":
        header[4] = 0
        header[5] = fmt
    else:
        raise ValueError(f"unsupported texture header variant {variant!r}")

    content_w = tex_meta.get("content_w")
    content_h = tex_meta.get("content_h")
    if content_w is not None:
        if not (flags & 0x20) or len(header) < 12:
            raise ValueError("inconsistent extended texture header metadata")
        orig_w, orig_h = tex_meta["tex_w"], tex_meta["tex_h"]
        if (w, h) == (orig_w, orig_h):
            new_cw, new_ch = content_w, content_h
        else:
            new_cw = round(content_w * w / orig_w)
            new_ch = round(content_h * h / orig_h)
        struct.pack_into(">HH", header, 8, new_cw, new_ch)

    source_alpha_size = tex_meta.get("alpha_size", 0)
    alpha_data = None
    if source_alpha_size and target_fmt == 3:
        base_header_size = tex_meta.get("base_header_size")
        if base_header_size not in (10, 12):
            raise ValueError("invalid alpha-texture header metadata")
        header = header[:base_header_size]
        header[6] &= ~0x10

    if fmt > 99:
        encoded = io.BytesIO()
        img.save(encoded, format="PNG")
        pixel_data = encoded.getvalue()
    elif fmt == 7:
        if etcpak is None:
            raise RuntimeError("etcpak not installed (pip install etcpak) - needed for ETC1 re-encode")
        pixel_data = etcpak.compress_etc1_rgb(img.convert("RGBA").tobytes(), w, h)
        if source_alpha_size:
            alpha = img.convert("RGBA").getchannel("A")
            alpha_rgba = Image.merge("RGBA", (alpha, alpha, alpha, alpha))
            alpha_data = etcpak.compress_etc1_rgb(alpha_rgba.tobytes(), w, h)
    elif fmt == 9:
        if etcpak is None:
            raise RuntimeError("etcpak not installed (pip install etcpak) - needed for DXT1 re-encode")
        pixel_data = etcpak.compress_to_dxt1(img.convert("RGBA").tobytes(), w, h)
        if source_alpha_size:
            alpha = img.convert("RGBA").getchannel("A")
            alpha_rgba = Image.merge("RGBA", (alpha, alpha, alpha, alpha))
            alpha_data = etcpak.compress_to_dxt1(alpha_rgba.tobytes(), w, h)
    elif fmt == 3:
        pixel_data = img.convert("RGBA").tobytes()
    elif fmt == 1:
        pixel_data = img.convert("RGB").tobytes()
    elif fmt == 6:
        pixel_data = img.convert("L").tobytes()
    elif fmt == 2:
        pixel_data = _encode_rgb565(img)
    elif fmt == 4:
        pixel_data = _encode_rgba4444(img)
    elif fmt == 5:
        pixel_data = _encode_rgba5551(img)
    else:
        raise ValueError(f"unsupported texture format id {fmt} for re-encode")

    if alpha_data is not None:
        base_header_size = tex_meta.get("base_header_size")
        if base_header_size not in (10, 12):
            raise ValueError("invalid alpha-texture header metadata")
        struct.pack_into(">I", header, base_header_size, len(alpha_data))
        pixel_data += alpha_data

    return bytes(header) + pixel_data


def _decode_rgb565(data, w, h):
    px = struct.unpack(f">{w*h}H", data[:w * h * 2])
    out = bytearray(w * h * 3)
    for i, v in enumerate(px):
        out[i*3+0] = (((v >> 11) & 0x1F) * 255) // 31
        out[i*3+1] = (((v >> 5) & 0x3F) * 255) // 63
        out[i*3+2] = ((v & 0x1F) * 255) // 31
    return Image.frombytes("RGB", (w, h), bytes(out))


def _decode_rgba4444(data, w, h):
    px = struct.unpack(f">{w*h}H", data[:w * h * 2])
    out = bytearray(w * h * 4)
    for i, v in enumerate(px):
        out[i*4+0] = ((v >> 12) & 0xF) * 17
        out[i*4+1] = ((v >> 8) & 0xF) * 17
        out[i*4+2] = ((v >> 4) & 0xF) * 17
        out[i*4+3] = (v & 0xF) * 17
    return Image.frombytes("RGBA", (w, h), bytes(out))


def _decode_rgba5551(data, w, h):
    px = struct.unpack(f">{w*h}H", data[:w * h * 2])
    out = bytearray(w * h * 4)
    for i, v in enumerate(px):
        out[i*4+0] = (((v >> 11) & 0x1F) * 255) // 31
        out[i*4+1] = (((v >> 6) & 0x1F) * 255) // 31
        out[i*4+2] = (((v >> 1) & 0x1F) * 255) // 31
        out[i*4+3] = 255 if (v & 1) else 0
    return Image.frombytes("RGBA", (w, h), bytes(out))


def _encode_rgb565(img):
    img = img.convert("RGB")
    out = bytearray()
    for r, g, b in img.getdata():
        v = ((r * 31 // 255) << 11) | ((g * 63 // 255) << 5) | (b * 31 // 255)
        out += struct.pack(">H", v)
    return bytes(out)


def _encode_rgba4444(img):
    img = img.convert("RGBA")
    out = bytearray()
    for r, g, b, a in img.getdata():
        v = ((r * 15 // 255) << 12) | ((g * 15 // 255) << 8) | ((b * 15 // 255) << 4) | (a * 15 // 255)
        out += struct.pack(">H", v)
    return bytes(out)


def _encode_rgba5551(img):
    img = img.convert("RGBA")
    out = bytearray()
    for r, g, b, a in img.getdata():
        v = ((r * 31 // 255) << 11) | ((g * 31 // 255) << 6) | ((b * 31 // 255) << 1) | (1 if a >= 128 else 0)
        out += struct.pack(">H", v)
    return bytes(out)


# ======================================================================
# UNPACK
# ======================================================================

def prepare_unpack_entry(
    index, entry, pkg_path, pkg_data, data_start, version, base_name,
    package_trailer, cache_id, output_dir, decoded_relpath,
):
    name = entry["name"]
    try:
        cache_relpath = f"{CACHE_DIR_NAME}/{cache_id}/{index}.bin"
        man_entry = {
            "name": name, "raw_name_hex": entry["raw_name_hex"],
            "fieldA": entry["fieldA"], "fieldB": entry["fieldB"],
            "fieldC": entry["fieldC"], "flag": entry["flag"],
            "cache": cache_relpath, "decoded_path": decoded_relpath,
            "texture": None,
        }

        if version & 1:
            raw = get_entry_bytes(
                pkg_path, pkg_data, data_start, version, base_name, entry
            )
        else:
            pf_path = os.path.join(
                os.path.dirname(pkg_path), f"f_{base_name}", f"{entry['fieldA']}.pf"
            )
            with open(pf_path, "rb") as f:
                physical = f.read()
            if len(physical) < entry["fieldC"]:
                raise ValueError(
                    f"stored-size mismatch; expected {entry['fieldC']} bytes, "
                    f"got {len(physical)}"
                )
            raw = physical[:entry["fieldC"]]
            if physical[entry["fieldC"]:] != package_trailer:
                raise ValueError(".pf trailer does not match its package trailer")

        man_entry["stored_sha256"] = sha256_bytes(raw)
        cache_path = safe_asset_path(output_dir, cache_relpath)
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        with open(cache_path, "wb") as f:
            f.write(raw)

        if entry["flag"] == 3:
            content = raw
        else:
            content = lzma_decompress(raw, entry["fieldB"])
            if entry["flag"] == 1:
                content = decode_bytes(content)
        man_entry["original_content_sha256"] = sha256_bytes(content)

        out_path = safe_asset_path(output_dir, decoded_relpath)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        output_bytes = None
        if out_path.lower().endswith((".png", ".jpg", ".jpeg")) and Image is not None:
            meta = parse_texture_header(content)
            if meta is not None:
                img = decode_pixel_data(meta, content[meta["header_size"]:])
                if img is not None:
                    meta["header_hex"] = content[:meta["header_size"]].hex()
                    meta["pixel_sha256"] = image_pixel_sha256(img)
                    embedded = content[meta["header_size"]:]
                    if not meta.get("alpha_size") and (
                        embedded.startswith(PNG_MAGIC) or embedded.startswith(JPG_MAGIC)
                    ):
                        output_bytes = embedded
                    else:
                        png = io.BytesIO()
                        img.save(png, format="PNG")
                        output_bytes = png.getvalue()
                    man_entry["texture"] = meta

        if output_bytes is None:
            output_bytes = content
        atomic_write(out_path, output_bytes)
        man_entry["decoded_sha256"] = sha256_bytes(output_bytes)
        return index, man_entry
    except Exception as ex:
        raise RuntimeError(f"failed to unpack {name!r}: {ex}") from ex


def unpack_pkg(pkg_path, parsed, output_dir, manifest, workers):
    base_name = os.path.splitext(os.path.basename(pkg_path))[0]
    version, entries, pkg_data, data_start = parsed
    print(f"[{base_name}] version={version} entries={len(entries)}")

    cache_id = hashlib.sha256(base_name.encode("utf-8")).hexdigest()[:16]
    package_trailer = get_package_trailer(version, entries, pkg_data, data_start)
    pkg_manifest = {
        "version": version,
        "package_sha256": sha256_file(pkg_path),
        "trailer_hex": package_trailer.hex(),
        "extra_pf": [],
        "entries": [],
    }
    manifest["pkgs"][base_name] = pkg_manifest

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(
                prepare_unpack_entry, index, entry, pkg_path, pkg_data,
                data_start, version, base_name, package_trailer, cache_id,
                output_dir, f"packages/{base_name}/{entry['name'].replace(chr(92), '/')}",
            )
            for index, entry in enumerate(entries)
        ]
        prepared = [future.result() for future in futures]
    prepared.sort(key=lambda item: item[0])
    pkg_manifest["entries"] = [item[1] for item in prepared]
    ok = len(prepared)

    if not (version & 1):
        pf_dir = os.path.join(os.path.dirname(pkg_path), f"f_{base_name}")
        referenced = {f"{entry['fieldA']}.pf".casefold() for entry in entries}
        for filename in sorted(os.listdir(pf_dir), key=str.casefold):
            source_path = os.path.join(pf_dir, filename)
            if not os.path.isfile(source_path) or filename.casefold() in referenced:
                continue
            if os.path.basename(filename) != filename:
                raise ValueError(f"unsafe extra payload filename: {filename!r}")
            cache_relpath = f"{CACHE_DIR_NAME}/{cache_id}/extras/{filename}"
            with open(source_path, "rb") as f:
                physical = f.read()
            atomic_write(safe_asset_path(output_dir, cache_relpath), physical)
            pkg_manifest["extra_pf"].append({
                "filename": filename,
                "cache": cache_relpath,
                "size": len(physical),
                "sha256": sha256_bytes(physical),
            })

    extras = len(pkg_manifest["extra_pf"])
    suffix = f", {extras} unreferenced .pf preserved" if extras else ""
    print(f"[{base_name}] done: {ok} ok, 0 failed{suffix}\n")
    return ok


def cmd_unpack(args):
    if args.pkg:
        pkg_files = [os.path.join(args.project_root, p) for p in args.pkg]
    else:
        pkg_files = []
        for root, _, files in os.walk(args.project_root):
            for fn in files:
                if fn.lower().endswith(".pkg"):
                    pkg_files.append(os.path.join(root, fn))
    pkg_files = sorted(os.path.abspath(p) for p in pkg_files)

    if not pkg_files:
        raise RuntimeError("No .pkg files found.")

    parsed_packages = []
    seen_bases = {}
    seen_paths = {}
    for pkg in pkg_files:
        if not os.path.isfile(pkg):
            raise FileNotFoundError(pkg)
        base_name = os.path.splitext(os.path.basename(pkg))[0]
        base_key = base_name.casefold()
        if base_key in seen_bases:
            raise ValueError(
                f"duplicate package basename {base_name!r}: {seen_bases[base_key]} and {pkg}"
            )
        seen_bases[base_key] = pkg
        parsed = parse_pkg(pkg)
        for entry in parsed[1]:
            decoded_relpath = f"packages/{base_name}/{entry['name'].replace(chr(92), '/')}"
            safe_asset_path(args.output_dir, decoded_relpath)
            key = decoded_relpath.casefold()
            if key in seen_paths:
                other_pkg, other_name = seen_paths[key]
                raise ValueError(
                    f"decoded-path collision: {other_pkg}:{other_name!r} and "
                    f"{base_name}:{entry['name']!r}"
                )
            seen_paths[key] = (base_name, entry["name"])
        parsed_packages.append((pkg, parsed))

    manifest = {"manifest_version": MANIFEST_VERSION, "pkgs": {}}
    workers = args.workers or min(8, os.cpu_count() or 1)
    total_ok = 0
    for pkg, parsed in parsed_packages:
        total_ok += unpack_pkg(pkg, parsed, args.output_dir, manifest, workers)

    os.makedirs(args.output_dir, exist_ok=True)
    manifest_path = os.path.join(args.output_dir, "manifest.json")
    manifest_bytes = (json.dumps(manifest, indent=1) + "\n").encode("utf-8")
    atomic_write(manifest_path, manifest_bytes)
    print(f"Manifest written: {manifest_path}")
    print(f"Payload cache: {os.path.join(args.output_dir, CACHE_DIR_NAME)}")
    print(f"TOTAL: {total_ok} ok, 0 failed")


# ======================================================================
# REPACK
# ======================================================================

def load_cached_payload(entry, decoded_dir):
    cache_relpath = entry.get("cache")
    if not cache_relpath:
        raise ValueError("manifest entry has no cached payload path")
    cache_path = safe_asset_path(decoded_dir, cache_relpath)
    with open(cache_path, "rb") as f:
        stored = f.read()
    if len(stored) != entry["fieldC"]:
        raise ValueError(
            f"cached payload size mismatch: expected {entry['fieldC']}, got {len(stored)}"
        )
    expected_hash = entry.get("stored_sha256")
    if not expected_hash or sha256_bytes(stored) != expected_hash:
        raise ValueError("cached payload checksum mismatch")
    return stored


def asset_is_unchanged(entry, current_path):
    expected_hash = entry.get("decoded_sha256")
    if not expected_hash:
        raise ValueError("manifest entry has no decoded-file checksum")
    if sha256_file(current_path) == expected_hash:
        return True

    texture = entry.get("texture")
    if texture and texture.get("pixel_sha256"):
        if Image is None:
            raise RuntimeError("Pillow not installed (pip install pillow)")
        return image_file_pixel_sha256(current_path) == texture["pixel_sha256"]
    return False


def prepare_repack_entry(index, entry, decoded_dir, texture_policy):
    name = entry["name"]
    try:
        current_path = safe_asset_path(decoded_dir, entry.get("decoded_path", name))
        if not os.path.isfile(current_path):
            raise FileNotFoundError(current_path)

        if asset_is_unchanged(entry, current_path):
            stored = load_cached_payload(entry, decoded_dir)
            return {
                "index": index,
                "name": name,
                "raw_name": bytes.fromhex(entry["raw_name_hex"]),
                "fieldA": entry["fieldA"],
                "fieldB": entry["fieldB"],
                "fieldC": entry["fieldC"],
                "flag": entry["flag"],
                "stored": stored,
                "content_sha256": entry["original_content_sha256"],
                "reused": True,
            }

        texture = entry.get("texture")
        if texture is not None:
            source_fmt = texture["fmt"]
            target_fmt = None
            if source_fmt in (7, 9):
                if texture_policy == "reject":
                    raise ValueError(
                        "edited ETC1/DXT1 texture requires lossy recompression; "
                        "use --texture-policy preserve or --texture-policy rgba8888"
                    )
                if texture_policy == "rgba8888":
                    target_fmt = 3
            final_content = build_texture_container(current_path, texture, target_fmt)
        else:
            with open(current_path, "rb") as f:
                final_content = f.read()

        flag = entry["flag"]
        if flag == 3:
            pre_compress = final_content
            stored = pre_compress
        elif flag == 1:
            pre_compress = encode_bytes(final_content)
            stored = lzma_compress(pre_compress)
        else:
            pre_compress = final_content
            stored = lzma_compress(pre_compress)

        return {
            "index": index,
            "name": name,
            "raw_name": bytes.fromhex(entry["raw_name_hex"]),
            "fieldA": entry["fieldA"],
            "fieldB": len(pre_compress),
            "fieldC": len(stored),
            "flag": flag,
            "stored": stored,
            "content_sha256": sha256_bytes(final_content),
            "reused": False,
        }
    except Exception as ex:
        raise RuntimeError(f"failed to prepare {name!r}: {ex}") from ex


def verify_repacked_pkg(pkg_path, base_name, expected, expected_trailer):
    version, entries, pkg_data, data_start = parse_pkg(pkg_path)
    if len(entries) != len(expected):
        raise ValueError(
            f"verification entry-count mismatch: expected {len(expected)}, got {len(entries)}"
        )

    trailer = get_package_trailer(version, entries, pkg_data, data_start)
    if trailer != expected_trailer:
        raise ValueError("verification package-trailer mismatch")

    for actual, wanted in zip(entries, expected):
        if actual["name"] != wanted["name"] or actual["flag"] != wanted["flag"]:
            raise ValueError(f"verification table mismatch for {wanted['name']!r}")
        if actual["fieldB"] != wanted["fieldB"] or actual["fieldC"] != wanted["fieldC"]:
            raise ValueError(f"verification size mismatch for {wanted['name']!r}")
        raw = get_entry_bytes(pkg_path, pkg_data, data_start, version, base_name, actual)
        if not (version & 1):
            pf_path = os.path.join(
                os.path.dirname(pkg_path), f"f_{base_name}", f"{actual['fieldA']}.pf"
            )
            with open(pf_path, "rb") as f:
                f.seek(actual["fieldC"])
                if f.read() != expected_trailer:
                    raise ValueError(
                        f"verification .pf-trailer mismatch for {wanted['name']!r}"
                    )
        if wanted["reused"]:
            if raw != wanted["stored"]:
                raise ValueError(
                    f"verification cached-payload mismatch for {wanted['name']!r}"
                )
            continue
        if actual["flag"] == 3:
            content = raw
        else:
            content = lzma_decompress(raw, actual["fieldB"])
            if actual["flag"] == 1:
                content = decode_bytes(content)
        if sha256_bytes(content) != wanted["content_sha256"]:
            raise ValueError(f"verification content mismatch for {wanted['name']!r}")


def repack_pkg(base_name, pkg_manifest, decoded_dir, stage_root, workers, texture_policy):
    version = pkg_manifest["version"]
    entries = pkg_manifest["entries"]
    print(f"[{base_name}] version={version} entries={len(entries)}")
    if len(entries) > 0xFFFF:
        raise ValueError(f"{base_name}: package has more than 65535 entries")
    trailer_hex = pkg_manifest.get("trailer_hex")
    if trailer_hex is None:
        raise ValueError(f"{base_name}: manifest has no package trailer")
    package_trailer = bytes.fromhex(trailer_hex)

    res_dir = os.path.join(stage_root, "assets", "res")
    pf_dir = os.path.join(res_dir, f"f_{base_name}")
    os.makedirs(res_dir, exist_ok=True)
    if not (version & 1):
        os.makedirs(pf_dir, exist_ok=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(
                prepare_repack_entry, index, entry, decoded_dir, texture_policy
            )
            for index, entry in enumerate(entries)
        ]
        prepared = [future.result() for future in futures]
    prepared.sort(key=lambda item: item["index"])

    toc_records = []
    embedded_blob = bytearray()
    for item in prepared:
        fieldA = item["fieldA"]
        if version & 1:
            fieldA = len(embedded_blob)
            embedded_blob += item["stored"]
        else:
            pf_path = os.path.join(pf_dir, f"{fieldA}.pf")
            with open(pf_path, "wb") as f:
                f.write(item["stored"])
                f.write(package_trailer)
        toc_records.append((
            item["raw_name"], fieldA, item["fieldB"], item["fieldC"], item["flag"]
        ))

    extra_pf = pkg_manifest.get("extra_pf", [])
    if version & 1 and extra_pf:
        raise ValueError(f"{base_name}: embedded package cannot contain extra .pf files")
    for extra in extra_pf:
        filename = extra["filename"]
        if os.path.basename(filename) != filename:
            raise ValueError(f"{base_name}: unsafe extra payload filename {filename!r}")
        cache_path = safe_asset_path(decoded_dir, extra["cache"])
        with open(cache_path, "rb") as f:
            physical = f.read()
        if len(physical) != extra["size"] or sha256_bytes(physical) != extra["sha256"]:
            raise ValueError(f"{base_name}: cached extra payload failed validation: {filename}")
        atomic_write(os.path.join(pf_dir, filename), physical)

    out = bytearray()
    out += b"cpf" + bytes([version]) + struct.pack(">H", len(toc_records))
    for raw_name, fieldA, fieldB, fieldC, flag in toc_records:
        out += raw_name + b"\x00" + struct.pack(">III", fieldA, fieldB, fieldC) + bytes([flag])
    if version & 1:
        out += bytes(embedded_blob)
    out += package_trailer

    pkg_out_path = os.path.join(res_dir, f"{base_name}.pkg")
    with open(pkg_out_path, "wb") as f:
        f.write(out)

    verify_repacked_pkg(pkg_out_path, base_name, prepared, package_trailer)
    reused = sum(item["reused"] for item in prepared)
    rebuilt = len(prepared) - reused
    if reused == len(prepared):
        expected_package_hash = pkg_manifest.get("package_sha256")
        if not expected_package_hash or sha256_file(pkg_out_path) != expected_package_hash:
            raise ValueError(f"{base_name}: unchanged package is not byte-identical")
    print(
        f"[{base_name}] verified: {len(prepared)} ok "
        f"({reused} reused, {rebuilt} rebuilt)\n"
    )
    return len(prepared), reused, rebuilt


def commit_staged_packages(names, manifest, stage_root, output_root):
    source_res = os.path.join(stage_root, "assets", "res")
    target_res = os.path.join(output_root, "assets", "res")
    os.makedirs(target_res, exist_ok=True)

    for name in names:
        version = manifest["pkgs"][name]["version"]
        if not (version & 1):
            source_pf = os.path.join(source_res, f"f_{name}")
            target_pf = os.path.join(target_res, f"f_{name}")
            os.makedirs(target_pf, exist_ok=True)
            for filename in os.listdir(source_pf):
                os.replace(
                    os.path.join(source_pf, filename),
                    os.path.join(target_pf, filename),
                )
        os.replace(
            os.path.join(source_res, f"{name}.pkg"),
            os.path.join(target_res, f"{name}.pkg"),
        )


def cmd_repack(args):
    manifest_path = os.path.join(args.decoded_assets_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(f"manifest.json not found in {args.decoded_assets_dir}")
    with open(manifest_path, encoding="utf-8") as f:
        manifest = json.load(f)
    if manifest.get("manifest_version") != MANIFEST_VERSION:
        raise ValueError(
            "legacy or unsupported manifest; run unpack again with the current tool "
            "to create the lossless payload cache"
        )

    names = args.pkg if args.pkg else list(manifest["pkgs"].keys())
    if not names:
        raise ValueError("no packages selected")
    for name in names:
        if name not in manifest["pkgs"]:
            raise ValueError(f"package {name!r} not found in manifest")

    workers = args.workers or min(8, os.cpu_count() or 1)
    os.makedirs(args.output_project_dir, exist_ok=True)
    stage_root = tempfile.mkdtemp(prefix=".cpf-stage-", dir=args.output_project_dir)
    total_ok = total_reused = total_rebuilt = 0
    try:
        for name in names:
            ok, reused, rebuilt = repack_pkg(
                name, manifest["pkgs"][name], args.decoded_assets_dir,
                stage_root, workers, args.texture_policy,
            )
            total_ok += ok
            total_reused += reused
            total_rebuilt += rebuilt
        commit_staged_packages(names, manifest, stage_root, args.output_project_dir)
    finally:
        shutil.rmtree(stage_root, ignore_errors=True)

    print(
        f"TOTAL: {total_ok} verified, {total_reused} reused, "
        f"{total_rebuilt} rebuilt, 0 failed"
    )


# ======================================================================
# CLI
# ======================================================================

def positive_int(value):
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_unpack = sub.add_parser("unpack", help="Decode .pkg/.pf files into readable assets + manifest.json")
    p_unpack.add_argument("project_root", help="Folder containing *.pkg files and their f_<name> folders")
    p_unpack.add_argument("output_dir", help="Where to write decoded assets + manifest.json")
    p_unpack.add_argument("--pkg", nargs="*", help="Specific .pkg filenames to process (default: all found)")
    p_unpack.add_argument(
        "--workers", type=positive_int, default=None,
        help="Parallel decode/write workers (default: up to 8)",
    )
    p_unpack.set_defaults(func=cmd_unpack)

    p_repack = sub.add_parser("repack", help="Rebuild .pkg/.pf files from (edited) assets + manifest.json")
    p_repack.add_argument("decoded_assets_dir", help="Folder from 'unpack' (contains manifest.json), after edits")
    p_repack.add_argument("output_project_dir", help="Where to write assets/res/*.pkg + f_*/*.pf")
    p_repack.add_argument("--pkg", nargs="*", help="Specific pkg basenames to rebuild (default: all in manifest)")
    p_repack.add_argument(
        "--workers", type=positive_int, default=None,
        help="Parallel preparation/compression workers (default: up to 8)",
    )
    p_repack.add_argument(
        "--texture-policy", choices=("reject", "preserve", "rgba8888"),
        default="reject",
        help=(
            "How to handle edited ETC1/DXT1 textures: reject (default), "
            "preserve their lossy format, or store lossless RGBA8888"
        ),
    )
    p_repack.set_defaults(func=cmd_repack)

    args = ap.parse_args()
    try:
        args.func(args)
    except KeyboardInterrupt:
        print("ERROR: interrupted", file=sys.stderr)
        sys.exit(130)
    except Exception as ex:
        print(f"ERROR: {ex}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
