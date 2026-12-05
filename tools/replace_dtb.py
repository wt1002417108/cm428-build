#!/usr/bin/env python3
# Replace the DTB inside a ramips sysupgrade image with the CM428 32MB DTB.
# Usage: python3 replace_dtb.py <base-sysupgrade.bin> <donor-32mb.bin> <output.bin>
import sys
import struct
import zlib
import lzma


def split_fw(path):
    data = bytearray(open(path, "rb").read())
    if data[:4] != b"\x27\x05\x19\x56":
        raise SystemExit("not a uImage: " + path)
    dsize = struct.unpack_from(">I", data, 12)[0]
    kern = bytes(data[64:64 + dsize])
    rootfs = bytes(data[64 + dsize:])
    return data, kern, rootfs


def decomp(kern):
    props = kern[0]
    lc = props % 9
    rest = props // 9
    lp = rest % 5
    pb = rest // 5
    dict_size = struct.unpack_from("<I", kern, 1)[0]
    usize = struct.unpack_from("<Q", kern, 5)[0]
    raw = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(kern)
    if len(raw) != usize:
        raise SystemExit("decompressed size mismatch")
    return raw, (lc, lp, pb, dict_size)


def recomp(raw, params):
    lc, lp, pb, dict_size = params
    filters = [{
        "id": lzma.FILTER_LZMA1,
        "lc": lc, "lp": lp, "pb": pb,
        "dict_size": dict_size,
        "mode": lzma.MODE_NORMAL,
        "nice_len": 273,
        "mf": lzma.MF_BT4,
        "depth": 0,
    }]
    out = bytearray(lzma.compress(raw, format=lzma.FORMAT_ALONE, filters=filters))
    struct.pack_into("<Q", out, 5, len(raw))  # write exact uncompressed size
    return bytes(out)


def last_dtb(raw):
    pos = raw.rfind(b"\xd0\x0d\xfe\xed")
    if pos < 0:
        raise SystemExit("DTB magic d00dfeed not found")
    return pos


def rebuild(header, kern, rootfs):
    out = bytearray(header)
    struct.pack_into(">I", out, 12, len(kern))
    struct.pack_into(">I", out, 24, zlib.crc32(kern) & 0xffffffff)
    struct.pack_into(">I", out, 4, 0)
    h = bytearray(out[0:64])
    h[4:8] = b"\x00\x00\x00\x00"
    struct.pack_into(">I", out, 4, zlib.crc32(bytes(h)) & 0xffffffff)
    return bytes(out[:64]) + kern + rootfs


base_hdr, base_kern, base_rootfs = split_fw(sys.argv[1])
donor_hdr, donor_kern, _ = split_fw(sys.argv[2])

raw_donor, _ = decomp(donor_kern)
pos_donor = last_dtb(raw_donor)
dtb = raw_donor[pos_donor:]
print("donor DTB: offset=%s size=%d" % (hex(pos_donor), len(dtb)))

raw_base, base_params = decomp(base_kern)
pos_base = last_dtb(raw_base)
print("base DTB:  offset=%s size=%d" % (hex(pos_base), len(raw_base) - pos_base))
new_raw = raw_base[:pos_base] + dtb
new_kern = recomp(new_raw, base_params)

out = rebuild(base_hdr, new_kern, base_rootfs)
open(sys.argv[3], "wb").write(out)

# verify
v = open(sys.argv[3], "rb").read()
vh = struct.unpack_from(">I", v, 4)[0]
_h = bytearray(v[0:64]); _h[4:8] = b"\x00\x00\x00\x00"
calc_h = zlib.crc32(bytes(_h)) & 0xffffffff
vd = struct.unpack_from(">I", v, 12)[0]
vc = struct.unpack_from(">I", v, 24)[0]
calc_d = zlib.crc32(v[64:64 + vd]) & 0xffffffff
assert vh == calc_h and vc == calc_d, "header/data CRC mismatch"
print("OK: %s (%d bytes), hcrc/dcrc verified" % (sys.argv[3], len(out)))
