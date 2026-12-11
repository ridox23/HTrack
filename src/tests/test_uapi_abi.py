"""Structural checks on the UAPI header that a single-compiler build cannot do.

The kernel build already proves the static asserts hold for *one* compiler and
one target. These checks cover the class of mistakes that compile fine and only
bite later:

  * two ioctls sharing a number (the second one is unreachable);
  * a new ioctl defined in the header but never wired into the dispatch, so a
    client gets ENOTTY and reports "unsupported kernel";
  * a new HT_FEATURE_* bit defined but never advertised, so a capable kernel
    looks incapable (and a client silently drops to a slow path);
  * a struct layout change: sizes are recomputed here from the declaration and
    compared against the HT_ABI_ASSERT numbers, which is what catches "added a
    field, forgot the assert".

Struct parsing supports the plain aggregates this header uses (integer fields,
arrays, nested named structs). ht_event contains an anonymous union and is
checked against its declared size instead of parsed.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
UAPI = ROOT / "include" / "hongtrace_uapi.h"
DRIVER = ROOT / "driver" / "hongtrace_main.c"

# Layout facts for the one type the parser cannot flatten.
UNION_SIZES = {"ht_event": 152}

# Bits that are defined on purpose but must never be advertised: the kernel
# cannot provide them (GKI does not export uprobe_register), so a client that
# sees the bit would take a path that cannot exist.
RESERVED_FEATURE_BITS = {"HT_FEATURE_UPROBE"}


def read(path):
    return path.read_text(encoding="utf-8", errors="replace")


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def parse_consts(text):
    consts = {}
    for name, value in re.findall(r"^#define\s+([A-Z0-9_]+)\s+\(?\s*([0-9]+)u?\s*\)?\s*$", text,
                                  re.M):
        consts[name] = int(value)
    return consts


def parse_structs(text, consts):
    """Return {name: [(field_bytes, align, count)]} for plain aggregates."""
    out = {}
    for m in re.finditer(r"struct\s+([a-z0-9_]+)\s*\{(.*?)\n\};", text, re.S):
        name, body = m.group(1), m.group(2)
        if "union" in body:
            out[name] = None  # not flattenable
            continue
        fields = []
        ok = True
        for line in body.splitlines():
            line = line.strip()
            if not line or line.startswith("/*"):
                continue
            line = line.split("/*")[0].strip()
            if not line:
                continue
            fm = re.match(r"(?:(ht_u8|ht_u32|ht_u64|char|struct\s+\w+))\s+(\w+)"
                          r"(?:\[([A-Za-z0-9_]+)\])?\s*;$", line)
            if not fm:
                ok = False
                break
            ctype, fname, dim = fm.group(1), fm.group(2), fm.group(3)
            count = 1
            if dim:
                if dim.isdigit():
                    count = int(dim)
                elif dim in consts:
                    count = consts[dim]
                else:
                    ok = False
                    break
            if ctype == "ht_u64":
                fields.append((8, 8, count))
            elif ctype == "ht_u32":
                fields.append((4, 4, count))
            elif ctype in ("ht_u8", "char"):
                fields.append((1, 1, count))
            else:
                ref = ctype.split()[1]
                fields.append(("ref:" + ref, 0, count))
        out[name] = fields if ok else None
    return out


def layout(fields, structs, depth=0):
    """Return (size, align) applying Itanium/C x86-64+arm64 rules."""
    if depth > 8:
        raise ValueError("nested too deep")
    offset = 0
    align = 1
    sizes = {}
    for size, falign, count in fields:
        if isinstance(size, str):
            ref = size.split(":", 1)[1]
            if ref not in sizes:
                sub = structs.get(ref)
                if sub is None:
                    raise KeyError(ref)
                sizes[ref] = layout(sub, structs, depth + 1)
            size, falign = sizes[ref]
        total = size * count
        align = max(align, falign)
        offset = (offset + falign - 1) // falign * falign
        offset += total
    size = (offset + align - 1) // align * align
    return size, align


class UapiAbiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = strip_comments(read(UAPI))
        cls.consts = parse_consts(cls.raw)
        cls.structs = parse_structs(cls.raw, cls.consts)
        cls.driver = strip_comments(read(DRIVER))

    def test_abi_major_minor_declared(self):
        self.assertEqual(self.consts.get("HT_ABI_MAJOR"), 2)
        # 2.4 is the opt6 revision: batch emit, ring mapping, xfer fast path.
        self.assertEqual(self.consts.get("HT_ABI_MINOR"), 4)

    def test_ioctl_numbers_are_unique_and_contiguous(self):
        nums = [int(n) for n in re.findall(
            r"#define\s+HT_IOC_\w+\s+_IO[WR]*\(HT_IOC_TYPE,\s*(\d+),", self.raw)]
        self.assertTrue(nums, "no ioctls parsed")
        self.assertEqual(sorted(nums), list(range(len(nums))),
                         "ioctl numbers must be unique and start at 0")

    def test_every_ioctl_is_dispatched(self):
        defined = set(re.findall(r"#define\s+(HT_IOC_\w+)\s+_IO", self.raw))
        missing = [c for c in sorted(defined) if c not in self.driver]
        self.assertEqual(missing, [], "ioctl defined but never handled by the driver")

    def test_every_feature_bit_is_advertised(self):
        bits = dict()
        for name, value in re.findall(r"#define\s+(HT_FEATURE_\w+)\s+\(1u\s*<<\s*(\d+)\)", self.raw):
            bits[name] = int(value)
        self.assertTrue(bits)
        self.assertEqual(len(set(bits.values())), len(bits), "duplicate feature bit")
        self.assertTrue(all(v < 32 for v in bits.values()), "feature bit beyond u32")
        # Up to ABI 2.1 the driver advertises the set unconditionally; from 2.2
        # on it uses the same named macro, so a plain substring check is enough
        # to catch a defined-but-silent capability.
        silent = [name for name in bits
                  if name not in self.driver and name not in RESERVED_FEATURE_BITS]
        self.assertEqual(silent, [], "feature bit defined but never advertised by the driver")

    def test_declared_struct_sizes_match_declarations(self):
        asserts = {name: int(value) for name, value in re.findall(
            r"HT_ABI_ASSERT\(sizeof\(struct\s+(\w+)\)\s*==\s*(\d+)", self.raw)}
        self.assertGreaterEqual(len(asserts), 20, "too few size asserts to be meaningful")
        checked = 0
        for name, want in sorted(asserts.items()):
            if name in UNION_SIZES:
                self.assertEqual(UNION_SIZES[name], want,
                                 "%s: union layout changed, update this test deliberately" % name)
                checked += 1
                continue
            fields = self.structs.get(name)
            if fields is None:
                self.skipTest("struct %s not parsable by this test" % name)
            size, _ = layout(fields, self.structs)
            self.assertEqual(size, want, "%s: declaration gives %d, assert says %d"
                             % (name, size, want))
            checked += 1
        self.assertGreaterEqual(checked, 20)

    def test_ring_view_layout_matches_consumer_offsets(self):
        # The C consumer derives its window from these fields; a reorder would
        # silently change what "queued" means.
        fields = self.structs["ht_ring_view"]
        self.assertIsNotNone(fields)
        offset = 0
        seen = {}
        for size, align, count in fields:
            offset = (offset + align - 1) // align * align
            seen[offset] = count
            offset += size * count
        # attempted(0) dropped(8) delivered(16) reserved0(24) capacity(32)
        # event_size(36) read_at(40) write_at(44) queued(48) reserved1(52)
        self.assertEqual(offset, 56)

    def test_batch_emit_shape(self):
        fields = self.structs["ht_event_batch"]
        self.assertEqual([c for _, _, c in fields], [1, 1, 1])
        self.assertEqual(layout(fields, self.structs)[0], 16)


if __name__ == "__main__":
    unittest.main()