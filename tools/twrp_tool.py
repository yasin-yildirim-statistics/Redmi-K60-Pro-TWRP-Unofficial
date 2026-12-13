#!/usr/bin/env python3
"""
TWRP Boot Image v4 (ramdisk-only, LZ4-Legacy CPIO, AVB0) unpack / pack / verify tool
for Redmi K60 Pro (socrates).
"""
import argparse
import hashlib
import json
import os
import stat
import struct
import sys
import lz4.block

PAGE_SIZE = 4096
PARTITION_SIZE = 104857600  # 100 MB recovery partition
LZ4_LEGACY_MAGIC = b"\x02\x21\x4c\x18"
LZ4_LEGACY_CHUNK = 8 * 1024 * 1024  # 8 MiB


def encode_os_version(ver_str: str, patch_str: str) -> int:
    parts = [int(x) for x in ver_str.split(".")]
    while len(parts) < 3:
        parts.append(0)
    a, b, c = parts[:3]
    y_str, m_str = patch_str.split("-")[:2]
    y = int(y_str) - 2000
    m = int(m_str)
    os_ver = ((a & 0x7F) << 14) | ((b & 0x7F) << 7) | (c & 0x7F)
    os_patch = ((y & 0x7F) << 4) | (m & 0xF)
    return (os_ver << 11) | os_patch


def decode_os_version(val: int):
    os_ver = val >> 11
    os_patch = val & 0x7FF
    a = (os_ver >> 14) & 0x7F
    b = (os_ver >> 7) & 0x7F
    c = os_ver & 0x7F
    y = ((os_patch >> 4) & 0x7F) + 2000
    m = os_patch & 0xF
    return f"{a}.{b}.{c}", f"{y:04d}-{m:02d}"


def lz4_legacy_decompress(data: bytes) -> bytes:
    if data[:4] != LZ4_LEGACY_MAGIC:
        raise ValueError(f"Bad LZ4 legacy magic: {data[:4]!r}")
    pos = 4
    n = len(data)
    out = bytearray()
    while pos + 4 <= n:
        bsz = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        if bsz == 0 or pos + bsz > n:
            break
        block = data[pos : pos + bsz]
        pos += bsz
        out.extend(lz4.block.decompress(block, uncompressed_size=LZ4_LEGACY_CHUNK * 2))
    return bytes(out)


def lz4_legacy_compress(data: bytes) -> bytes:
    out = bytearray(LZ4_LEGACY_MAGIC)
    for i in range(0, len(data), LZ4_LEGACY_CHUNK):
        chunk = data[i : i + LZ4_LEGACY_CHUNK]
        comp = lz4.block.compress(
            chunk, mode="high_compression", compression=9, store_size=False
        )
        out.extend(struct.pack("<I", len(comp)))
        out.extend(comp)
    return bytes(out)


def parse_cpio(cpio: bytes):
    pos = 0
    n = len(cpio)
    entries = []
    while pos + 110 <= n:
        if cpio[pos : pos + 6] != b"070701":
            raise ValueError(f"Invalid CPIO magic at {pos:#x}: {cpio[pos:pos+6]!r}")
        hdr = cpio[pos : pos + 110]
        fields = [int(hdr[6 + i * 8 : 14 + i * 8], 16) for i in range(13)]
        (
            ino,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            filesize,
            devmajor,
            devminor,
            rdevmajor,
            rdevminor,
            namesize,
            check,
        ) = fields
        name = cpio[pos + 110 : pos + 110 + namesize - 1].decode("utf-8", "surrogateescape")
        data_off = (pos + 110 + namesize + 3) & ~3
        data = cpio[data_off : data_off + filesize]
        pos = (data_off + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries.append(
            {
                "name": name,
                "ino": ino,
                "mode": mode,
                "uid": uid,
                "gid": gid,
                "nlink": nlink,
                "mtime": mtime,
                "devmajor": devmajor,
                "devminor": devminor,
                "rdevmajor": rdevmajor,
                "rdevminor": rdevminor,
                "data": data,
            }
        )
    return entries


def build_cpio(entries) -> bytes:
    out = bytearray()
    for e in entries:
        name_b = e["name"].encode("utf-8", "surrogateescape") + b"\x00"
        data_b = e["data"]
        hdr = (
            f"070701"
            f"{e['ino']:08x}"
            f"{e['mode']:08x}"
            f"{e['uid']:08x}"
            f"{e['gid']:08x}"
            f"{e['nlink']:08x}"
            f"{e['mtime']:08x}"
            f"{len(data_b):08x}"
            f"{e['devmajor']:08x}"
            f"{e['devminor']:08x}"
            f"{e['rdevmajor']:08x}"
            f"{e['rdevminor']:08x}"
            f"{len(name_b):08x}"
            f"{0:08x}"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(name_b)
        while len(out) % 4 != 0:
            out.append(0)
        out.extend(data_b)
        while len(out) % 4 != 0:
            out.append(0)
    # TRAILER!!!
    t_name = b"TRAILER!!!\x00"
    t_hdr = (
        f"070701"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(t_name):08x}{0:08x}"
    ).encode("ascii")
    out.extend(t_hdr)
    out.extend(t_name)
    while len(out) % 256 != 0:
        out.append(0)
    return bytes(out)


def _pad8(b: bytes) -> bytes:
    rem = len(b) % 8
    return b if rem == 0 else b + b"\x00" * (8 - rem)


def make_avb_descriptor(tag: int, body: bytes) -> bytes:
    padded = _pad8(body)
    return struct.pack(">QQ", tag, len(padded)) + padded


def build_avb_vbmeta(image_size: int, image_data: bytes, props: dict) -> bytes:
    salt = hashlib.sha256(b"socrates-twrp-salt" + str(image_size).encode()).digest()[:32]
    digest = hashlib.sha256(salt + image_data).digest()
    part_name = b"recovery"
    alg_name = b"sha256".ljust(32, b"\x00")
    hash_body = (
        struct.pack(">Q", image_size)
        + alg_name
        + struct.pack(">IIII", len(part_name), len(salt), len(digest), 0)
        + bytes(60)
        + part_name
        + salt
        + digest
    )
    descs = bytearray(make_avb_descriptor(2, hash_body))  # tag 2 = HASH
    for k, v in props.items():
        kb = k.encode("utf-8")
        vb = v.encode("utf-8")
        prop_body = struct.pack(">QQ", len(kb), len(vb)) + kb + b"\x00" + vb + b"\x00"
        descs.extend(make_avb_descriptor(0, prop_body))  # tag 0 = PROPERTY

    aux = _pad8(bytes(descs))
    # Pad aux to multiple of 64 bytes
    while len(aux) % 64 != 0:
        aux += b"\x00"

    desc_sz = len(descs)
    release_str = b"avbtool 1.3.0".ljust(48, b"\x00")
    hdr = struct.pack(
        ">4sIIQQIQQQQQQQQQQQII48s80x",
        b"AVB0",
        1, 0,          # required_libavb_version 1.0
        0,             # authentication_data_block_size
        len(aux),      # auxiliary_data_block_size
        0,             # algorithm_type = NONE
        0, 0,          # hash_offset, hash_size
        0, 0,          # signature_offset, signature_size
        desc_sz, 0,    # public_key_offset, public_key_size
        desc_sz, 0,    # public_key_metadata_offset, public_key_metadata_size
        0, desc_sz,    # descriptors_offset, descriptors_size
        0,             # rollback_index (uint64)
        0,             # flags (uint32)
        0,             # rollback_index_location (uint32)
        release_str,   # release_string at offset 128..176
    )
    assert len(hdr) == 256
    return hdr + aux


def cmd_unpack(args):
    os.makedirs(args.out_dir, exist_ok=True)
    rd_dir = os.path.join(args.out_dir, "ramdisk")
    os.makedirs(rd_dir, exist_ok=True)

    with open(args.img, "rb") as f:
        hdr = f.read(PAGE_SIZE)
    if hdr[:8] != b"ANDROID!":
        raise ValueError("Not an ANDROID! boot image")
    k_sz, r_sz, os_ver_raw, hdr_sz = struct.unpack_from("<IIII", hdr, 8)
    hdr_ver = struct.unpack_from("<I", hdr, 40)[0]
    cmdline = hdr[44 : 44 + 1536].split(b"\x00", 1)[0].decode("utf-8", "replace")
    sig_sz = struct.unpack_from("<I", hdr, 1580)[0] if hdr_ver == 4 else 0
    os_ver, os_patch = decode_os_version(os_ver_raw)

    with open(args.img, "rb") as f:
        f.seek(PAGE_SIZE + ((k_sz + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE)
        rd_comp = f.read(r_sz)

    cpio = lz4_legacy_decompress(rd_comp)
    entries = parse_cpio(cpio)

    manifest = []
    for e in entries:
        name = e["name"]
        mode = e["mode"]
        ftype = stat.S_IFMT(mode)
        rel = name.lstrip("/")
        target_path = os.path.join(rd_dir, rel.replace("/", os.sep)) if rel and rel != "." else rd_dir

        meta = {k: e[k] for k in ("name", "ino", "mode", "uid", "gid", "nlink", "mtime", "devmajor", "devminor", "rdevmajor", "rdevminor")}
        if ftype == stat.S_IFDIR:
            meta["type"] = "dir"
            os.makedirs(target_path, exist_ok=True)
        elif ftype == stat.S_IFLNK:
            meta["type"] = "symlink"
            meta["target"] = e["data"].decode("utf-8", "surrogateescape")
        elif ftype == stat.S_IFREG:
            meta["type"] = "file"
            os.makedirs(os.path.dirname(target_path), exist_ok=True)
            with open(target_path, "wb") as out_f:
                out_f.write(e["data"])
        else:
            meta["type"] = "special"
            meta["data_hex"] = e["data"].hex()
        manifest.append(meta)

    info = {
        "source": os.path.abspath(args.img),
        "header_version": hdr_ver,
        "header_size": hdr_sz,
        "kernel_size": k_sz,
        "ramdisk_size": r_sz,
        "sig_size": sig_sz,
        "os_version": os_ver,
        "os_patch": os_patch,
        "cmdline": cmdline,
        "entry_count": len(manifest),
    }
    with open(os.path.join(args.out_dir, "boot_info.json"), "w", encoding="utf-8") as f:
        json.dump(info, f, indent=2)
    with open(os.path.join(args.out_dir, "cpio_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"Unpacked {args.img} -> {args.out_dir} ({len(manifest)} entries, os={os_ver}, patch={os_patch}, hdr_sz={hdr_sz})")


def cmd_pack(args):
    with open(os.path.join(args.work_dir, "boot_info.json"), "r", encoding="utf-8") as f:
        info = json.load(f)
    with open(os.path.join(args.work_dir, "cpio_manifest.json"), "r", encoding="utf-8") as f:
        manifest = json.load(f)

    rd_dir = os.path.join(args.work_dir, "ramdisk")
    entries = []
    stripped = 0
    for meta in manifest:
        name = meta["name"]
        if args.strip_modules and name.startswith("vendor/lib/modules/1.1/") and name.endswith(".ko"):
            stripped += 1
            continue
        mtype = meta["type"]
        if mtype == "dir":
            data = b""
        elif mtype == "symlink":
            data = meta["target"].encode("utf-8", "surrogateescape")
        elif mtype == "file":
            rel = name.lstrip("/")
            fpath = os.path.join(rd_dir, rel.replace("/", os.sep))
            if not os.path.exists(fpath):
                continue
            with open(fpath, "rb") as in_f:
                data = in_f.read()
        else:
            data = bytes.fromhex(meta.get("data_hex", ""))

        entries.append(
            {
                "name": name,
                "ino": meta["ino"],
                "mode": meta["mode"],
                "uid": meta["uid"],
                "gid": meta["gid"],
                "nlink": meta["nlink"],
                "mtime": meta["mtime"],
                "devmajor": meta["devmajor"],
                "devminor": meta["devminor"],
                "rdevmajor": meta["rdevmajor"],
                "rdevminor": meta["rdevminor"],
                "data": data,
            }
        )

    cpio = build_cpio(entries)
    rd_comp = lz4_legacy_compress(cpio)

    os_ver_val = encode_os_version(args.os_version, args.os_patch)
    cmdline_b = info["cmdline"].encode("utf-8")[:1536].ljust(1536, b"\x00")
    hdr = bytearray(PAGE_SIZE)
    struct.pack_into(
        "<8sIIII16xI",
        hdr,
        0,
        b"ANDROID!",
        0,                  # kernel_size
        len(rd_comp),       # ramdisk_size
        os_ver_val,         # os_version
        args.header_size,   # header_size (1584 for v4)
        4,                  # header_version
    )
    hdr[44 : 44 + 1536] = cmdline_b
    struct.pack_into("<I", hdr, 1580, args.sig_size)

    rd_pad_len = ((len(rd_comp) + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE
    img_core = bytes(hdr) + rd_comp + b"\x00" * (rd_pad_len - len(rd_comp)) + b"\x00" * args.sig_size
    orig_sz = len(img_core)

    patch_prop = "2099-12-31" if args.os_patch == "2099-12" else f"{args.os_patch}-01"
    avb_props = {
        "com.android.build.recovery.fingerprint": args.avb_fingerprint,
        "com.android.build.boot.os_version": args.os_version.split(".")[0],
        "com.android.build.boot.security_patch": patch_prop,
    }
    vbmeta = build_avb_vbmeta(orig_sz, img_core, avb_props)
    vbm_off = orig_sz
    vbm_sz = len(vbmeta)

    if orig_sz + vbm_sz + 64 > PARTITION_SIZE:
        raise ValueError(f"Image too large for 100 MB partition: {orig_sz + vbm_sz + 64} > {PARTITION_SIZE}")

    out_buf = bytearray(PARTITION_SIZE)
    out_buf[0:orig_sz] = img_core
    out_buf[vbm_off : vbm_off + vbm_sz] = vbmeta
    footer = struct.pack(">4sIIQQQ", b"AVBf", 1, 0, orig_sz, vbm_off, vbm_sz).ljust(64, b"\x00")
    out_buf[PARTITION_SIZE - 64 :] = footer

    with open(args.out_img, "wb") as f:
        f.write(out_buf)

    print(
        f"Packed {args.out_img}: entries={len(entries)} (stripped_ko={stripped}), "
        f"cpio={len(cpio)/1024/1024:.2f} MB, ramdisk={len(rd_comp)/1024/1024:.2f} MB, "
        f"os={args.os_version}, patch={args.os_patch}, hdr_sz={args.header_size}"
    )


def cmd_verify(args):
    sz = os.path.getsize(args.img)
    assert sz == PARTITION_SIZE, f"Expected {PARTITION_SIZE} bytes, got {sz}"
    with open(args.img, "rb") as f:
        hdr = f.read(PAGE_SIZE)
        assert hdr[:8] == b"ANDROID!", "Bad ANDROID! magic"
        k_sz, r_sz, os_ver_raw, hdr_sz = struct.unpack_from("<IIII", hdr, 8)
        hdr_ver = struct.unpack_from("<I", hdr, 40)[0]
        sig_sz = struct.unpack_from("<I", hdr, 1580)[0]
        assert hdr_ver == 4, f"Expected header_version=4, got {hdr_ver}"
        assert hdr_sz == 1584, f"Expected header_size=1584, got {hdr_sz}"
        assert sig_sz in (0, 4096), f"Expected sig_size in (0, 4096), got {sig_sz}"
        os_ver, os_patch = decode_os_version(os_ver_raw)

        f.seek(PAGE_SIZE)
        rd_comp = f.read(r_sz)
        cpio = lz4_legacy_decompress(rd_comp)
        entries = parse_cpio(cpio)

        f.seek(sz - 64)
        footer = f.read(64)
        f_magic, f_maj, f_min, orig_sz, vbm_off, vbm_sz = struct.unpack_from(">4sIIQQQ", footer, 0)
        assert f_magic == b"AVBf", f"Bad AVBf magic: {f_magic!r}"

        f.seek(0)
        img_core = f.read(orig_sz)
        f.seek(vbm_off)
        vbm = f.read(vbm_sz)
        assert vbm[:4] == b"AVB0", f"Bad AVB0 magic: {vbm[:4]!r}"
        assert len(vbm) >= 256
        assert vbm[128:136] == b"avbtool ", f"release_string misaligned: {vbm[124:140]!r}"
        rb_idx, vbm_flags, rb_loc = struct.unpack_from(">QII", vbm, 112)
        assert (rb_idx, vbm_flags, rb_loc) == (0, 0, 0), f"Unexpected vbmeta tail fields: {(rb_idx, vbm_flags, rb_loc)}"
        auth_sz = struct.unpack_from(">Q", vbm, 12)[0]
        aux_start = 256 + auth_sz
        d_tag, d_num = struct.unpack_from(">QQ", vbm, aux_start)
        assert d_tag == 2, f"Expected hash descriptor tag 2, got {d_tag}"
        img_sz = struct.unpack_from(">Q", vbm, aux_start + 16)[0]
        p_len, s_len, d_len, _ = struct.unpack_from(">IIII", vbm, aux_start + 56)
        off = aux_start + 132
        salt = vbm[off + p_len : off + p_len + s_len]
        digest = vbm[off + p_len + s_len : off + p_len + s_len + d_len]
        calc = hashlib.sha256(salt + img_core).digest()
        assert img_sz == orig_sz, f"AVB image_size mismatch: {img_sz} vs {orig_sz}"
        assert calc == digest, "AVB0 SHA-256 digest mismatch!"

    print(
        f"VERIFY OK: {args.img} | size={sz} | hdr_ver=4 hdr_sz={hdr_sz} sig_sz={sig_sz} | "
        f"os={os_ver} patch={os_patch} | ramdisk={r_sz} bytes | cpio_entries={len(entries)} | AVB0 SHA-256 MATCH"
    )


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    u = sub.add_parser("unpack")
    u.add_argument("img")
    u.add_argument("out_dir")

    pk = sub.add_parser("pack")
    pk.add_argument("work_dir")
    pk.add_argument("out_img")
    pk.add_argument("--header-size", type=int, default=1584)
    pk.add_argument("--sig-size", type=int, default=4096)
    pk.add_argument("--os-version", default="14.0.0")
    pk.add_argument("--os-patch", default="2099-12")
    pk.add_argument("--strip-modules", action="store_true")
    pk.add_argument(
        "--avb-fingerprint",
        default="Xiaomi/twrp_socrates/fuxi:14/SP2A.220405.004/sekaiacg07042157:eng/test-keys",
    )

    v = sub.add_parser("verify")
    v.add_argument("img")

    args = p.parse_args()
    if args.cmd == "unpack":
        cmd_unpack(args)
    elif args.cmd == "pack":
        cmd_pack(args)
    elif args.cmd == "verify":
        cmd_verify(args)


if __name__ == "__main__":
    main()
