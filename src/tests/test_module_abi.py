import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_arm64_module import AbiError, compare, exports, imports


def fixture(*, machine=183, vermagic=b"5.10.237-android12-9-hongtrace-thin-ref modversions aarch64",
            records=None):
    # Small in-memory ELF fixture for parser tests; no executable sections.
    if records is None:
        records = struct.pack("<Q56sQ56s", 0x123456, b"module_layout", 0x111111, b"misc_register")
    names = b"\0.shstrtab\0.modinfo\0__versions\0"
    info = b"vermagic=" + vermagic + b"\0"
    elf = struct.Struct("<16sHHIQQQIHHHHHH")
    section = struct.Struct("<IIQQQQIIQQ")
    pos_names = elf.size
    pos_info = pos_names + len(names)
    pos_records = pos_info + len(info)
    header = elf.pack(b"\x7fELF\x02\x01\x01", 1, machine, 1, 0, 0, pos_records + len(records),
                      0, elf.size, 0, 0, section.size, 4, 1)

    def sh(name, kind, addr, size):
        return section.pack(names.index(name + b"\0"), kind, 0, 0, addr, size, 0, 0, 1, 0)

    return (header + names + info + records + bytes(section.size) +
            sh(b".shstrtab", 3, pos_names, len(names)) + sh(b".modinfo", 1, pos_info, len(info)) +
            sh(b"__versions", 1, pos_records, len(records)))


class ModuleAbiTests(unittest.TestCase):
    def test_reference_match(self):
        report = compare(fixture(), b"0x00123456\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\n"
                         b"0x00111111\tmisc_register\tvmlinux\tEXPORT_SYMBOL\n")
        self.assertTrue(report["match"])
        self.assertEqual(report["versioned_imports"], 2)

    def test_missing_and_mismatch(self):
        report = compare(fixture(), b"0x00000001\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\n")
        self.assertFalse(report["match"])
        self.assertEqual(report["missing"], ["misc_register"])
        self.assertEqual(report["crc_mismatch"], ["module_layout"])

    def test_reject_x86_and_truncation(self):
        for blob in (fixture(machine=62), fixture()[:-1], b"\x7fELF"):
            with self.subTest(size=len(blob)), self.assertRaises(AbiError):
                imports(blob)

    def test_reject_missing_modversions(self):
        with self.assertRaisesRegex(AbiError, "vermagic"):
            imports(fixture(vermagic=b"5.10.237 aarch64"))

    def test_reject_malformed_version_records(self):
        for records in (b"\0", struct.pack("<Q56s", 0, b"x" * 56)):
            with self.subTest(size=len(records)), self.assertRaises(AbiError):
                imports(fixture(records=records))

    def test_reject_conflicting_exports(self):
        with self.assertRaisesRegex(AbiError, "conflicting"):
            exports(b"0x00000001 name vmlinux EXPORT_SYMBOL\n"
                    b"0x00000002 name vmlinux EXPORT_SYMBOL\n")
