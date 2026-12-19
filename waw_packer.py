"""Self-contained browser/host WAW IPA validator, HD asset merger, and PSARC 1.4 packer.

Runs identically in standard Python 3.8+ and in Pyodide (WebAssembly) with only
the Python standard library (including lzma). Contains zero game assets.
"""
from __future__ import annotations

import hashlib
import io
import lzma
import plistlib
import struct
import zipfile
import zlib
from xml.parsers.expat import ExpatError

# ---- Marmalade / DTRZ constants (identical to tools/waw_hd_assets.py) ----
RESOURCES = 0xDC3C2177
TEXTURE, MATERIAL, MODEL = 0x3521F539, 0x2544F997, 0x89546ED9
GRAPHICS = {TEXTURE, MATERIAL, MODEL, 0xE1CCAF5C, 0xE1CCAFE2}
SHADERS = {0x108F79AE, 0x5A319A19}
GROUPS = (
    "ingame/player/player.group.bin",
    "ingame/zombiesmodelsger/zombiesmodelsger.group.bin",
)

IPHONE_BUNDLE_ID = "com.activision.callofduty"
IPAD_BUNDLE_ID = "com.activision.kiwipad"
IPHONE_VERSIONS = ("1.5.0",)
IPAD_VERSIONS = ("1.5.0",)

APP_ARCHIVES = (
    ("_main.dz", "main.dz"),
    ("_nacht.dz", "nacht.dz"),
    ("_verruckt.dz", "verruckt.dz"),
)
IPHONE_MAP_FILES = (
    ("_nacht.dz", "Nacht der Untoten"),
    ("_verruckt.dz", "Verrückt"),
    ("_shinonuma.dz", "Shi No Numa"),
    ("_derriese.dz", "Der Riese"),
)
IPAD_MAP_FILES = (
    ("nacht.dz", "Nacht der Untoten"),
    ("verruckt.dz", "Verrückt"),
)

# ---- PSARC 1.4 constants (identical to tools/pack_psarc.py) ----
PSARC_HEADER = struct.Struct(">4sHH4sIIIII")
PSARC_ENTRY_SIZE = 30
PSARC_BLOCK_SIZE = 65536


def u32(data: bytes, offset: int = 0) -> int:
    return struct.unpack_from("<I", data, offset)[0]


# ---- Mach-O FairPlay decryption check ----
def _check_macho_slice_decrypted(data: bytes, offset: int, size: int) -> bool:
    if offset + 28 > len(data) or size < 28:
        raise ValueError("Mach-O executable is truncated")
    magic = struct.unpack_from("<I", data, offset)[0]
    if magic == 0xFEEDFACE:  # 32-bit LE
        ncmds = struct.unpack_from("<I", data, offset + 16)[0]
        cursor = offset + 28
    elif magic == 0xFEEDFACF:  # 64-bit LE
        ncmds = struct.unpack_from("<I", data, offset + 16)[0]
        cursor = offset + 32
    else:
        raise ValueError(f"Unsupported Mach-O header magic: 0x{magic:08x}")
    end = offset + size
    for _ in range(ncmds):
        if cursor + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from("<II", data, cursor)
        if cmdsize < 8 or cursor + cmdsize > end:
            break
        # LC_ENCRYPTION_INFO (0x21) or LC_ENCRYPTION_INFO_64 (0x2C)
        if cmd in (0x21, 0x2C) and cmdsize >= 20:
            cryptid = struct.unpack_from("<I", data, cursor + 16)[0]
            if cryptid != 0:
                return False
        cursor += cmdsize
    return True


def is_macho_decrypted(data: bytes) -> bool:
    if len(data) < 28:
        raise ValueError("Executable file 'kiwi' is too small to be a Mach-O binary")
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be == 0xCAFEBABE:  # FAT binary
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or 8 + nfat * 20 > len(data):
            raise ValueError("Corrupt universal (FAT) Mach-O header")
        for i in range(nfat):
            _, _, off, sz, _ = struct.unpack_from(">IIIII", data, 8 + i * 20)
            if not _check_macho_slice_decrypted(data, off, sz):
                return False
        return True
    return _check_macho_slice_decrypted(data, 0, len(data))


def _decompress_lzma_alone(data: bytes, offset: int, expected: int) -> bytes:
    """Decompress a legacy LZMA (.lzma / FORMAT_ALONE) entry using FORMAT_RAW.

    Pyodide's WebAssembly liblzma rejects FORMAT_ALONE streams whose 13-byte
    header specifies an explicit uncompressed size (raising 'Corrupt input
    data'). Parsing the 13-byte header explicitly and decoding via FORMAT_RAW
    with FILTER_LZMA1 works identically in both CPython and Pyodide.
    """
    if offset + 13 > len(data):
        raise ValueError("Truncated LZMA header")
    props = data[offset]
    if props >= 225:
        raise ValueError(f"Invalid LZMA properties byte: {props:#x}")
    pb = props // 45
    rem = props % 45
    lp = rem // 9
    lc = rem % 9
    dict_size = struct.unpack_from("<I", data, offset + 1)[0]
    hdr_size = struct.unpack_from("<Q", data, offset + 5)[0]
    if hdr_size != 0xFFFFFFFFFFFFFFFF and hdr_size != expected:
        raise ValueError(f"LZMA header size {hdr_size} != expected {expected}")
    dec = lzma.LZMADecompressor(
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": dict_size}],
    )
    out = dec.decompress(memoryview(data)[offset + 13 :], max_length=expected)
    if len(out) != expected:
        raise ValueError(f"Decompressed size {len(out)} != expected {expected}")
    return out


# ---- DTRZ & Marmalade group binary helpers (from tools/waw_hd_assets.py) ----
def archive_entries(data: bytes) -> dict[str, tuple[bytes, int]]:
    if data[:4] != b"DTRZ":
        raise ValueError("Archive is not a valid DTRZ (.dz) file")
    count, folders_count = struct.unpack_from("<HH", data, 4)
    cursor = 9

    def read_string() -> str:
        nonlocal cursor
        end = data.index(b"\0", cursor)
        value = data[cursor:end].decode("latin1")
        cursor = end + 1
        return value

    names = [read_string() for _ in range(count)]
    folders = [""] + [read_string() for _ in range(folders_count - 1)]
    indices = [struct.unpack_from("<H", data, cursor + i * 6)[0] for i in range(count)]
    table = cursor + count * 6 + 4
    result: dict[str, tuple[bytes, int]] = {}
    for i, (name, folder) in enumerate(zip(names, indices)):
        offset, size_a, size_b, method = struct.unpack_from("<4I", data, table + i * 16)
        if not (table + count * 16 <= offset < len(data)):
            raise ValueError(f"Corrupt DTRZ offset for {name}")
        expected = size_b or size_a
        if method == 0x200:
            payload = _decompress_lzma_alone(data, offset, expected)
        elif method == 0x100:
            payload = data[offset : offset + expected]
        else:
            raise ValueError(f"Unsupported WAW archive method: {method:#x}")
        if len(payload) != expected:
            raise ValueError(f"Decompressed size mismatch for {name}")
        full_name = "/".join(filter(None, (folders[folder].replace("\\", "/"), name)))
        if full_name in result:
            raise ValueError(f"Duplicate DTRZ entry: {full_name}")
        result[full_name] = (payload, table + i * 16)
    return result


def group_sections(data: bytes):
    assert data[0] == 0x3D
    cursor, sections = 6, []
    while (kind := u32(data, cursor)):
        size = u32(data, cursor + 4)
        assert size >= 4 and cursor + 4 + size <= len(data)
        sections.append((kind, data[cursor + 8 : cursor + 4 + size]))
        cursor += 4 + size
    assert data[cursor:] == b"\0" * 4
    return data[:6], sections


def resource_classes(payload: bytes):
    cursor, classes = 4, []
    for _ in range(u32(payload)):
        kind, count, omitted, sized = struct.unpack_from("<IIBB", payload, cursor)
        cursor += 10
        assert sized == 1
        records = []
        for _ in range(count):
            size, name = struct.unpack_from("<II", payload, cursor)
            assert size >= (8 if omitted else 12)
            record = payload[cursor : cursor + size]
            assert len(record) == size
            records.append((name, record))
            cursor += size
        classes.append((kind, omitted, sized, records))
    assert cursor == len(payload)
    return classes


def classes_in(data: bytes):
    return resource_classes(dict(group_sections(data)[1])[RESOURCES])


def pack_group(base: bytes, classes) -> bytes:
    header, sections = group_sections(base)
    payload = struct.pack("<I", len(classes)) + b"".join(
        struct.pack("<IIBB", kind, len(records), omitted, sized)
        + b"".join(record for _, record in records)
        for kind, omitted, sized, records in classes
    )
    return (
        header
        + b"".join(
            struct.pack("<II", kind, len(payload if kind == RESOURCES else body) + 4)
            + (payload if kind == RESOURCES else body)
            for kind, body in sections
        )
        + b"\0" * 4
    )


def repack_dz_stored(original: bytes, replacements: dict[str, bytes] | None = None) -> bytes:
    """Repack a DTRZ archive with all entries stored uncompressed (method 0x100).

    Eliminates slow guest ARMv6 LZMA decompression on PS Vita; compression is
    handled much faster at the outer PSARC 1.4 zlib block layer instead.
    """
    replacements = replacements or {}
    entries = archive_entries(original)
    assert replacements.keys() <= entries.keys()
    max_slot = max(slot for _, slot in entries.values())
    header_end = max_slot + 16
    output = bytearray(original[:header_end])
    for name, (old, slot) in entries.items():
        body = replacements.get(name, old)
        struct.pack_into("<4I", output, slot, len(output), len(body), len(body), 0x100)
        output.extend(body)
    rebuilt = archive_entries(bytes(output))
    assert rebuilt.keys() == entries.keys()
    for name, (old, _) in entries.items():
        assert rebuilt[name][0] == replacements.get(name, old), name
    return bytes(output)


def replace_entries(original: bytes, replacements: dict[str, bytes]) -> bytes:
    return repack_dz_stored(original, replacements)


def merge_resource_classes(base: bytes, donor: bytes, selected: set[int], prepend: bool = False) -> bytes:
    """Merge graphics resources, retaining current-version entries absent in HD.

    Shared materials keep the original engine's software/hardware depth offsets.
    Weapon overrides already retain those offsets: replacing the arm material's
    offset with the iPad value would put the gun and hands in different depth
    ranges, making the gun show through the hand despite correct skinning.
    """
    assert group_sections(base)[0] == group_sections(donor)[0]
    incoming = {
        kind: (omitted, sized, rows)
        for kind, omitted, sized, rows in classes_in(donor)
        if kind in selected
    }
    result = []
    for kind, omitted, sized, rows in classes_in(base):
        if kind in incoming:
            dn, ds, donated = incoming.pop(kind)
            assert (dn, ds) == (omitted, sized)
            replacements, previous = dict(donated), dict(rows)
            if kind == MATERIAL:
                for name in replacements.keys() & previous.keys():
                    old, new = previous[name], replacements[name]
                    body_offset = 8 if omitted else 12
                    if (
                        len(old) < body_offset + 9
                        or len(new) < body_offset + 9
                        or old[body_offset]
                        or new[body_offset]
                    ):
                        raise ValueError(f"Unsupported HD material depth layout: {name:08x}")
                    replacement = bytearray(new)
                    replacement[body_offset + 5 : body_offset + 9] = old[
                        body_offset + 5 : body_offset + 9
                    ]
                    replacements[name] = bytes(replacement)
            rows = [(name, replacements.get(name, raw)) for name, raw in rows]
            rows += [(name, raw) for name, raw in donated if name not in previous]
        result.append((kind, omitted, sized, rows))
    extra = [(kind, *value) for kind, value in incoming.items()]
    return pack_group(base, extra + result if prepend else result + extra)


def resource_bodies(group: bytes) -> dict[int, dict[int, bytes]]:
    return {
        kind: {name: raw[8 if omitted else 12 :] for name, raw in rows}
        for kind, omitted, _, rows in classes_in(group)
    }


def model_materials(body: bytes, known) -> tuple[int, ...]:
    """CIwModel ends in its counted array of material resource references."""
    matches = []
    for count in range(1, 33):
        offset = len(body) - 4 * (count + 1)
        if offset < 0 or u32(body, offset) != count:
            continue
        refs = struct.unpack_from("<" + "I" * count, body, offset + 4)
        if all(name in known for name in refs):
            matches.append(refs)
    if len(matches) != 1:
        raise ValueError("Unsupported or ambiguous model material array")
    return matches[0]


def adapt_weapon_material_sets(original: bytes, donor: bytes, merged: bytes):
    """Retain override artwork while matching the HD model's surface layout.

    The serialized CItemGun prefix maps models at 12/20/28/36 to material sets
    at 44/48/52/56. Verified against its ARM Serialise and Resolve methods.
    This also handles the older HD models splitting or removing mesh surfaces.
    """
    material_set, gun_class = 0x13D5A75F, 0x81C32701
    old, hd, current = map(resource_bodies, (original, donor, merged))
    materials = current[MATERIAL]
    sets = {}
    for name, body in old[material_set].items():
        count = u32(body)
        assert len(body) == 4 + count * 4
        sets[name] = list(struct.unpack_from("<" + "I" * count, body, 4))
    new_materials, replacements, links = {}, {}, []
    pap_bases = {
        name
        for name, body in old[MATERIAL].items()
        if not body[0] and u32(body, 33) == 0x91F20DA3
    }
    by_body = {body: name for name, body in materials.items() if name not in pap_bases}
    for gun, body in old[gun_class].items():
        assert len(body) >= 64
        for model_offset, set_offset in ((12, 44), (20, 48), (28, 52), (36, 56)):
            model, set_id = u32(body, model_offset), u32(body, set_offset)
            assert model == 0 or model in old[MODEL]
            assert set_id == 0 or set_id in sets
            if not set_id or model not in hd[MODEL]:
                continue
            old_order = model_materials(old[MODEL][model], old[MATERIAL])
            hd_order = model_materials(hd[MODEL][model], hd[MATERIAL])
            overrides = sets[set_id]
            assert len(old_order) == len(overrides)
            new_refs = []
            for source in hd_order:
                if source in old_order:
                    positions = [old_order.index(source)]
                elif source in old[MATERIAL]:
                    positions = [
                        i
                        for i, name in enumerate(old_order)
                        if old[MATERIAL][name] == old[MATERIAL][source]
                    ]
                elif len(old_order) == 1:
                    positions = [0]
                else:
                    positions = []
                choices = {(old_order[i], overrides[i]) for i in positions}
                if len(choices) != 1:
                    raise ValueError(
                        f"Ambiguous material mapping for model {model:08x}, material {source:08x}"
                    )
                old_source, target = next(iter(choices))
                hd_body, old_body, override = (
                    hd[MATERIAL][source],
                    old[MATERIAL][old_source],
                    old[MATERIAL][target],
                )
                result = bytearray(override)
                shader = u32(hd_body, len(hd_body) - 4)
                diffuse = (
                    u32(hd_body, 29)
                    if u32(override, 29) == u32(old_body, 29)
                    else u32(override, 29)
                )
                second = (
                    u32(hd_body, 33)
                    if u32(override, 33) in (0, u32(old_body, 33))
                    else u32(override, 33)
                )
                if shader in SHADERS and second != u32(hd_body, 33):
                    raise ValueError(f"Unsupported second-texture override: {target:08x}")
                mask = 0x01F80007
                struct.pack_into(
                    "<I", result, 1, (u32(result, 1) & ~mask) | (u32(hd_body, 1) & mask)
                )
                struct.pack_into("<II", result, 29, diffuse, second)
                struct.pack_into("<I", result, len(result) - 4, shader)
                result = bytes(result)
                if result in by_body:
                    new_id = by_body[result]
                else:
                    salt = 0
                    while True:
                        new_id = int.from_bytes(
                            hashlib.sha256(
                                b"WAW HD material" + struct.pack("<I", salt) + result
                            ).digest()[:4],
                            "little",
                        )
                        if new_id and new_id not in materials and new_id not in new_materials:
                            break
                        salt += 1
                    new_materials[new_id] = result
                    by_body[result] = new_id
                new_refs.append(new_id)
                links.append(
                    {
                        "gun": f"{gun:08x}",
                        "model": f"{model:08x}",
                        "set": f"{set_id:08x}",
                        "source_material": f"{source:08x}",
                        "old_override": f"{target:08x}",
                        "new_override": f"{new_id:08x}",
                    }
                )
            if set_id in replacements and replacements[set_id] != new_refs:
                raise ValueError(f"Conflicting shared material set: {set_id:08x}")
            replacements[set_id] = new_refs
    result = []
    for kind, omitted, sized, rows in classes_in(merged):
        if kind == MATERIAL:
            assert omitted == 1
            rows += [
                (name, struct.pack("<II", len(body) + 8, name) + body)
                for name, body in new_materials.items()
            ]
        elif kind == material_set:
            assert omitted == 1
            changed = []
            for name, raw in rows:
                if name in replacements:
                    refs = replacements[name]
                    body = struct.pack("<I", len(refs)) + struct.pack("<" + "I" * len(refs), *refs)
                    raw = struct.pack("<II", len(body) + 8, name) + body
                changed.append((name, raw))
            rows = changed
        result.append((kind, omitted, sized, rows))
    return pack_group(merged, result), {
        "material_sets": len(replacements),
        "new_materials": len(new_materials),
        "links": links,
    }


def adapt_shader_sources(vertex: bytes, fragment: bytes) -> tuple[bytes, bytes]:
    def replace_once(text: str, before: str, after: str) -> str:
        if text.count(before) != 1:
            raise ValueError("Unsupported HD shader source signature")
        return text.replace(before, after)

    v_txt, f_txt = vertex.decode("utf-8"), fragment.decode("utf-8")
    v_txt = replace_once(v_txt, "uniform mediump mat4\tinPMVMat", "uniform highp mat4\tinPMVMat")
    v_txt = (
        "uniform bool wawSkinning;\n"
        "attribute mediump vec4 inSkinWeights;\n"
        "attribute mediump vec4 inSkinIndices;\n"
        "uniform highp mat4 inSkinMats[32];\n" + v_txt
    )
    v_txt = replace_once(
        v_txt,
        "gl_Position = inPMVMat * inVert;",
        """highp vec4 modelVert = inVert;
            mediump vec3 modelNorm = inNorm / 4096.0;
            mediump vec3 modelTangent = inTangent / 4096.0;
            mediump vec3 modelBiTangent = inBiTangent / 4096.0;
            if (wawSkinning) {
                highp mat4 skin = inSkinMats[int(inSkinIndices.x)] * inSkinWeights.x
                               + inSkinMats[int(inSkinIndices.y)] * inSkinWeights.y
                               + inSkinMats[int(inSkinIndices.z)] * inSkinWeights.z
                               + inSkinMats[int(inSkinIndices.w)] * inSkinWeights.w;
                modelVert = inVert * skin;
                modelNorm = (vec4(modelNorm, 0.0) * skin).xyz;
                modelTangent = (vec4(modelTangent, 0.0) * skin).xyz;
                modelBiTangent = (vec4(modelBiTangent, 0.0) * skin).xyz;
            }
            gl_Position = inPMVMat * modelVert;""",
    )
    basis = ", ".join(
        name + " * inversesqrt(max(dot(" + name + ", " + name + "), 0.00010000))"
        for name in ("modelTangent", "modelNorm", "modelBiTangent")
    )
    v_txt = replace_once(
        v_txt,
        "mat3(inTangent / 4096.0, inNorm / 4096.0, inBiTangent / 4096.0)",
        "mat3(" + basis + ")",
    )
    v_txt = replace_once(v_txt, "inVert.xyz - inEyePos", "modelVert.xyz - inEyePos")
    v_txt = replace_once(
        v_txt,
        "normalize(inDiffuseDir)",
        "inDiffuseDir * inversesqrt(max(dot(inDiffuseDir, inDiffuseDir), 0.00010000))",
    )
    f_txt = replace_once(
        f_txt,
        "mediump float fogFactor = clamp((outZPos - inFogNear) / inFogRange, 0.0, 1.0);",
        "mediump float fogFactor = 0.0;\n            if (inFogRange > 0.0) fogFactor = clamp((outZPos - inFogNear) / inFogRange, 0.0, 1.0);",
    )
    return v_txt.encode("utf-8"), f_txt.encode("utf-8")


def adapt_shader_group(group: bytes) -> bytes:
    result = []
    for kind, omitted, sized, rows in classes_in(group):
        assert kind == 0x62AB11C4 and omitted == 1
        changed = []
        for name, raw in rows:
            assert name in SHADERS
            body = raw[8:]
            old_vertex_size = u32(body)
            cursor = old_vertex_size + 5
            assert body[cursor - 1] == 0
            old_fragment_size = u32(body, cursor)
            assert body[cursor + 4 + old_fragment_size] == 0
            tail = body[cursor + 5 + old_fragment_size :]
            vertex, fragment = adapt_shader_sources(
                body[4 : 4 + old_vertex_size],
                body[cursor + 4 : cursor + 4 + old_fragment_size],
            )
            body = (
                struct.pack("<I", len(vertex))
                + vertex
                + b"\0"
                + struct.pack("<I", len(fragment))
                + fragment
                + b"\0"
                + tail
            )
            changed.append((name, struct.pack("<II", len(body) + 8, name) + body))
        result.append((kind, omitted, sized, changed))
    return pack_group(group, result)


def normal_main_archive(original: bytes, donor: bytes):
    old, hd = archive_entries(original), archive_entries(donor)
    changes, details = {}, {}
    for name in GROUPS:
        changes[name] = merge_resource_classes(old[name][0], hd[name][0], GRAPHICS)
    player = GROUPS[0]
    changes[player], details[player] = adapt_weapon_material_sets(
        old[player][0], hd[player][0], changes[player]
    )
    shader = adapt_shader_group(hd["ingame/shaders/shaders.group.bin"][0])
    fixed = "fixed/fixed.group.bin"
    changes[fixed] = merge_resource_classes(old[fixed][0], shader, {0x62AB11C4}, prepend=True)
    result = replace_entries(original, changes)
    return result, {
        "groups": details,
        "changed_files": list(changes),
        "unchanged_files": len(old) - len(changes),
    }


def normal_map_archive(original: bytes, donor: bytes, map_name: str):
    old, hd = archive_entries(original), archive_entries(donor)
    name = f"levels/{map_name}/environment/environment.group.bin"
    changed = merge_resource_classes(old[name][0], hd[name][0], {0xFA48BA70})
    count = len(resource_bodies(changed)[0xFA48BA70])
    return replace_entries(original, {name: changed}), {
        "dynamic_lights": count,
        "changed_files": [name],
    }


# ---- IPA extraction & validation ----
def _find_app_prefix(zf: zipfile.ZipFile) -> str:
    """Locate the Payload/<name>.app/ prefix inside an IPA."""
    candidates = []
    for name in zf.namelist():
        if name.startswith("__MACOSX/"):
            continue
        if name.endswith(".app/Info.plist") and "/Payload/" in ("/" + name):
            candidates.append(name[: -len("Info.plist")])
    if len(candidates) == 1:
        return candidates[0]
    if not candidates:
        raise ValueError("No iOS .app/Info.plist found inside this file. Make sure you selected a valid .ipa archive.")
    raise ValueError(f"Multiple .app bundles found in IPA: {', '.join(candidates)}")


def _read_app_files(zf: zipfile.ZipFile, prefix: str) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for info in zf.infolist():
        name = info.filename
        if info.is_dir() or name.startswith("__MACOSX/") or not name.startswith(prefix):
            continue
        rel = name[len(prefix) :]
        if not rel or rel.endswith("/") or "\n" in rel or "\r" in rel:
            continue
        if rel.split("/")[-1].startswith("._"):
            continue
        files[rel] = zf.read(info)
    return files


def inspect_ipa(ipa_bytes: bytes, expected_role: str | None = None) -> dict:
    """Validate an uploaded IPA quickly and return structured metadata for the UI.

    expected_role: 'iphone', 'ipad', or None (auto-detect).
    """
    try:
        zf = zipfile.ZipFile(io.BytesIO(ipa_bytes))
    except zipfile.BadZipFile:
        return {
            "ok": False,
            "error": "Not a valid .ipa (ZIP) archive.",
            "hint": "Select an unmodified .ipa file (not a .rar, .7z, or folder).",
        }

    with zf:
        try:
            prefix = _find_app_prefix(zf)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

        plist_raw = zf.read(prefix + "Info.plist")
        try:
            plist = plistlib.loads(plist_raw)
        except (ValueError, TypeError, plistlib.InvalidFileException, ExpatError) as exc:
            return {"ok": False, "error": f"Info.plist is unreadable: {exc}"}

        if not isinstance(plist, dict):
            return {"ok": False, "error": "Info.plist does not contain a dictionary."}

        bundle_id = str(plist.get("CFBundleIdentifier") or "")
        version = str(plist.get("CFBundleVersion") or "")
        short_ver = plist.get("CFBundleShortVersionString")
        executable = str(plist.get("CFBundleExecutable") or "")
        display_name = str(plist.get("CFBundleDisplayName") or plist.get("CFBundleName") or "")

        if bundle_id == IPHONE_BUNDLE_ID:
            detected_role = "iphone"
        elif bundle_id == IPAD_BUNDLE_ID:
            detected_role = "ipad"
        else:
            extra = ""
            if "blackops" in bundle_id.lower() or "boz" in bundle_id.lower() or "black" in display_name.lower():
                extra = " This looks like Call of Duty: Black Ops Zombies — you need World at War: Zombies instead."
            return {
                "ok": False,
                "bundle_id": bundle_id,
                "version": version,
                "display_name": display_name,
                "error": f"Wrong game ({bundle_id or 'unknown'})." + extra,
                "hint": f"Expected {IPHONE_BUNDLE_ID} (iPhone v1.5.0) or {IPAD_BUNDLE_ID} (iPad HD v1.5.0).",
            }

        swapped = expected_role is not None and detected_role != expected_role
        names_in_app = {
            n[len(prefix) :]
            for n in zf.namelist()
            if n.startswith(prefix) and not n.endswith("/") and not n.startswith("__MACOSX/")
        }

        expected_versions = IPHONE_VERSIONS if detected_role == "iphone" else IPAD_VERSIONS
        if version not in expected_versions:
            role_label = "iPhone (Base)" if detected_role == "iphone" else "iPad HD"
            return {
                "ok": False,
                "role": detected_role,
                "swapped": swapped,
                "bundle_id": bundle_id,
                "version": version,
                "display_name": display_name,
                "error": f"Unsupported {role_label} version {version or 'unknown'} (need {' or '.join(expected_versions)}).",
                "hint": "Use Call of Duty: World at War: Zombies v1.5.0 (iPhone) and v1.5.0 (iPad HD).",
            }

        if short_ver is not None and str(short_ver) != version:
            return {
                "ok": False,
                "role": detected_role,
                "bundle_id": bundle_id,
                "version": version,
                "error": f"Conflicting Info.plist versions (CFBundleVersion={version}, CFBundleShortVersionString={short_ver}).",
            }

        if executable != "kiwi" or "kiwi" not in names_in_app:
            return {
                "ok": False,
                "role": detected_role,
                "bundle_id": bundle_id,
                "version": version,
                "error": f"Unexpected executable {executable!r}; expected 'kiwi'.",
            }

        decrypted = True
        if detected_role == "iphone":
            try:
                decrypted = is_macho_decrypted(zf.read(prefix + "kiwi"))
            except ValueError as exc:
                return {
                    "ok": False,
                    "role": detected_role,
                    "bundle_id": bundle_id,
                    "version": version,
                    "error": f"Invalid 'kiwi' executable: {exc}",
                }
            if not decrypted:
                return {
                    "ok": False,
                    "role": detected_role,
                    "bundle_id": bundle_id,
                    "version": version,
                    "decrypted": False,
                    "error": "This IPA is FairPlay-encrypted (cryptid != 0) and cannot run on PS Vita.",
                    "hint": "Provide a decrypted v1.5.0 iPhone IPA.",
                }

        required = (
            [t for t, _ in APP_ARCHIVES] if detected_role == "iphone" else [d for _, d in APP_ARCHIVES]
        )
        missing = [r for r in required if r not in names_in_app]
        if missing:
            return {
                "ok": False,
                "role": detected_role,
                "bundle_id": bundle_id,
                "version": version,
                "error": f"IPA is incomplete — missing: {', '.join(missing)}",
            }

        already_merged = False
        if detected_role == "iphone":
            try:
                main_dz = zf.read(prefix + "_main.dz")
                fixed = archive_entries(main_dz)["fixed/fixed.group.bin"][0]
                already_merged = any(
                    kind == 0x62AB11C4 and name in SHADERS and b"wawSkinning" in raw
                    for kind, _, _, rows in classes_in(fixed)
                    for name, raw in rows
                )
            except Exception as exc:
                return {
                    "ok": False,
                    "role": detected_role,
                    "bundle_id": bundle_id,
                    "version": version,
                    "error": f"Failed to inspect _main.dz: {exc}",
                }

        map_list = IPHONE_MAP_FILES if detected_role == "iphone" else IPAD_MAP_FILES
        maps = [label for fname, label in map_list if fname in names_in_app]
        total_bytes = sum(
            zi.file_size
            for zi in zf.infolist()
            if zi.filename.startswith(prefix) and not zi.is_dir() and not zi.filename.startswith("__MACOSX/")
        )

        return {
            "ok": True,
            "role": detected_role,
            "swapped": swapped,
            "bundle_id": bundle_id,
            "version": version,
            "display_name": display_name or ("WAW Zombies (iPhone)" if detected_role == "iphone" else "WAW Zombies HD (iPad)"),
            "decrypted": decrypted,
            "already_merged": already_merged,
            "maps": maps,
            "file_count": len(names_in_app),
            "total_bytes": total_bytes,
            "app_prefix": prefix,
        }


# ---- PSARC 1.4 in-memory packer (exact format of tools/pack_psarc.py) ----
def pack_psarc_bytes(
    file_map: dict[str, bytes],
    block_size: int = PSARC_BLOCK_SIZE,
    use_zlib: bool = True,
    min_saving: int = 10,
) -> bytes:
    """Pack a {relative_path: bytes} dictionary into a PSARC 1.4 archive."""
    items = sorted(file_map.items(), key=lambda kv: kv[0])
    if not items:
        raise ValueError("Nothing to pack into PSARC")

    width = 2 if block_size <= 0x10000 else 3 if block_size <= 0x1000000 else 4
    manifest = "\n".join(rel for rel, _ in items).encode("utf-8")

    entries = []
    blocks: list[int] = []
    chunks: list[bytes] = []
    data_offset = 0

    def add_blob(payload: bytes, name: str) -> None:
        nonlocal data_offset
        first = len(blocks)
        offset = data_offset
        size = len(payload)
        pos = 0
        while pos < size:
            chunk = payload[pos : pos + block_size]
            pos += len(chunk)
            packed = zlib.compress(chunk, 6) if use_zlib else None
            if (
                packed is not None
                and len(packed) < len(chunk)
                and len(packed) * 100 <= len(chunk) * (100 - min_saving)
            ):
                chunks.append(packed)
                data_offset += len(packed)
                blocks.append(len(packed))
            else:
                chunks.append(chunk)
                data_offset += len(chunk)
                blocks.append(0 if len(chunk) >= (1 << (8 * width)) else len(chunk))
        digest = hashlib.md5(name.encode("utf-8")).digest() if name else bytes(16)
        entries.append((digest, first, size, offset))

    add_blob(manifest, "")
    for rel, payload in items:
        add_blob(payload, rel)

    toc_length = PSARC_HEADER.size + len(entries) * PSARC_ENTRY_SIZE + len(blocks) * width
    out = io.BytesIO()
    out.write(
        PSARC_HEADER.pack(
            b"PSAR", 1, 4, b"zlib", toc_length, PSARC_ENTRY_SIZE, len(entries), block_size, 0
        )
    )
    for digest, first, size, offset in entries:
        out.write(
            digest
            + struct.pack(">I", first)
            + size.to_bytes(5, "big")
            + (offset + toc_length).to_bytes(5, "big")
        )
    for value in blocks:
        out.write(value.to_bytes(width, "big"))
    for chunk in chunks:
        out.write(chunk)
    return out.getvalue()


def verify_psarc_bytes(psarc_bytes: bytes, expected_count: int) -> None:
    magic, major, minor, compression, toc_length, entry_size, count, block_size, _ = (
        PSARC_HEADER.unpack_from(psarc_bytes, 0)
    )
    assert magic == b"PSAR" and major == 1 and minor == 4 and compression == b"zlib"
    assert entry_size == PSARC_ENTRY_SIZE and count == expected_count + 1
    assert toc_length < len(psarc_bytes)


def build_psarc(
    iphone_bytes: bytes,
    ipad_bytes: bytes | None = None,
    progress=None,
) -> tuple[bytes, dict]:
    """Build waw.psarc from iPhone IPA + optional iPad HD IPA.

    Returns (psarc_bytes, report_dict).
    """
    def emit(pct: int, msg: str) -> None:
        if progress is not None:
            progress(pct, msg)

    emit(5, "Validating iPhone base IPA...")
    phone_info = inspect_ipa(iphone_bytes, expected_role="iphone")
    if not phone_info["ok"]:
        raise ValueError(phone_info["error"])
    if ipad_bytes is not None and phone_info.get("already_merged"):
        raise ValueError(
            "This iPhone IPA already contains merged HD shaders. Use the original unmodified iPhone v1.5.0 IPA."
        )

    ipad_info = None
    if ipad_bytes is not None:
        emit(12, "Validating iPad HD IPA...")
        ipad_info = inspect_ipa(ipad_bytes, expected_role="ipad")
        if not ipad_info["ok"]:
            raise ValueError(ipad_info["error"])

    emit(20, "Extracting kiwi.app from iPhone IPA...")
    with zipfile.ZipFile(io.BytesIO(iphone_bytes)) as z_phone:
        app_files = _read_app_files(z_phone, phone_info["app_prefix"])

    # kiwi's CAppStoreDB parses Info.plist as plain XML text looking for
    # CFBundleIdentifier between '>' and '<'. If an IPA ships a binary
    # bplist00 Info.plist, CAppStoreDB fails to read the bundle ID and forces
    # "Preview mode: 2 rounds". Always normalize Info.plist to XML.
    if "Info.plist" in app_files and app_files["Info.plist"].startswith(b"bplist"):
        plist_obj = plistlib.loads(app_files["Info.plist"])
        app_files["Info.plist"] = plistlib.dumps(plist_obj, fmt=plistlib.FMT_XML)

    merge_stats: dict = {"hd_enabled": ipad_bytes is not None}
    if ipad_bytes is not None:
        with zipfile.ZipFile(io.BytesIO(ipad_bytes)) as z_pad:
            pad_prefix = ipad_info["app_prefix"]
            hd_main = z_pad.read(pad_prefix + "main.dz")
            hd_nacht = z_pad.read(pad_prefix + "nacht.dz")
            hd_verruckt = z_pad.read(pad_prefix + "verruckt.dz")

        emit(35, "Merging HD textures, models, normal maps & shaders into _main.dz (this takes a few seconds)...")
        merged_main, main_detail = normal_main_archive(app_files["_main.dz"], hd_main)
        app_files["_main.dz"] = merged_main

        emit(65, "Merging HD dynamic lighting into _nacht.dz...")
        merged_nacht, nacht_detail = normal_map_archive(app_files["_nacht.dz"], hd_nacht, "nacht")
        app_files["_nacht.dz"] = merged_nacht

        emit(78, "Merging HD dynamic lighting into _verruckt.dz...")
        merged_verruckt, verruckt_detail = normal_map_archive(
            app_files["_verruckt.dz"], hd_verruckt, "verruckt"
        )
        app_files["_verruckt.dz"] = merged_verruckt

        player_detail = main_detail["groups"].get("ingame/player/player.group.bin", {})
        merge_stats.update(
            {
                "material_sets": player_detail.get("material_sets", 0),
                "new_materials": player_detail.get("new_materials", 0),
                "nacht_lights": nacht_detail["dynamic_lights"],
                "verruckt_lights": verruckt_detail["dynamic_lights"],
            }
        )

    repacked_dz = {"_main.dz", "_nacht.dz", "_verruckt.dz"} if ipad_bytes is not None else set()
    # Never repack *_full.dz: kiwi checksums those tiny (~2 KiB) entitlement
    # archives against expected hashes and falls back to "Preview mode" if altered.
    other_dz = sorted(
        k
        for k in app_files
        if k.endswith(".dz") and not k.endswith("_full.dz") and k not in repacked_dz
    )
    if other_dz:
        emit(82, f"Unpacking {len(other_dz)} remaining .dz archives for faster Vita loading...")
        for dz_name in other_dz:
            app_files[dz_name] = repack_dz_stored(app_files[dz_name])

    emit(88, f"Packing {len(app_files)} files into waw.psarc (zlib)...")
    psarc = pack_psarc_bytes(app_files, use_zlib=True)

    emit(96, "Verifying PSARC archive & computing SHA-256...")
    verify_psarc_bytes(psarc, len(app_files))
    digest = hashlib.sha256(psarc).hexdigest()

    emit(100, "Done! waw.psarc is ready to download.")
    report = {
        "filename": "waw.psarc",
        "file_count": len(app_files),
        "bytes": len(psarc),
        "sha256": digest,
        "iphone_version": phone_info["version"],
        "ipad_version": ipad_info["version"] if ipad_info else None,
        "maps": phone_info["maps"],
        **merge_stats,
    }
    return psarc, report
