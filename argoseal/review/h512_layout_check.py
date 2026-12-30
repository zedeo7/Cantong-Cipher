"""Synthetic H512 layout checks; no production parser or cryptographic operations."""
import struct
import unittest

PREFIX_FIELDS = (
    ("magic", 8), ("version", 2), ("suite_id", 2), ("flags", 2),
    ("payload_kind", 1), ("transform_id", 1), ("header_len", 4),
    ("chunk_size", 4), ("nonce_prefix", 16), ("slot_count", 2),
    ("reserved0", 2), ("reserved1", 4),
)
SLOT_FIELDS = (
    ("hint", 16), ("nonce", 24), ("ct1", 1120), ("ct2", 1120),
    ("wrapped_ak", 48), ("C", 128), ("T", 64),
)
PREFIX = struct.Struct(">8sHHHBBII16sHHI")


def layout(fields):
    offset = 0
    for name, width in fields:
        yield name, offset, offset + width
        offset += width


def specimen(n):
    prefix = PREFIX.pack(
        b"ARGSEAL4", 4, 6, 0, 1, 3, 64 + 2520 * n, 1048576,
        bytes(range(16)), n, 0, 0,
    )
    slot = b"".join(bytes([i]) * width for i, (_, width) in enumerate(SLOT_FIELDS, 1))
    return prefix + slot * n + bytes([8]) * 16


def inspect_specimen(raw):
    if len(raw) < PREFIX.size:
        raise ValueError("truncated prefix")
    values = PREFIX.unpack_from(raw)
    if values[:3] != (b"ARGSEAL4", 4, 6) or values[3] or values[10] or values[11]:
        raise ValueError("identifier or reserved fields")
    n = values[9]
    if not 1 <= n <= 256 or values[6] != len(raw) or len(raw) != 64 + 2520 * n:
        raise ValueError("slot count or header length")
    # Both the packer and checker operate only on synthetic test specimens.
    return n, raw[PREFIX.size:-16], raw[-16:]


class LayoutTests(unittest.TestCase):
    def test_field_offsets(self):
        self.assertEqual([start for _, start, _ in layout(PREFIX_FIELDS)],
                         [0, 8, 10, 12, 14, 15, 16, 20, 24, 40, 42, 44])
        self.assertEqual([start for _, start, _ in layout(SLOT_FIELDS)],
                         [0, 16, 40, 1160, 2280, 2328, 2456])
        self.assertEqual(list(layout(PREFIX_FIELDS))[-1][2], 48)
        self.assertEqual(list(layout(SLOT_FIELDS))[-1][2], 2520)
        self.assertEqual(PREFIX.size, 48)

    def test_all_slot_counts(self):
        for n in range(1, 257):
            with self.subTest(n=n):
                raw = specimen(n)
                count, slots, tag = inspect_specimen(raw)
                self.assertEqual(count, n)
                self.assertEqual(PREFIX.pack(*PREFIX.unpack_from(raw)) + slots + tag, raw)
                self.assertEqual(len(slots), 2520 * n)
                for i in (0, n - 1):
                    for marker, (_, start, stop) in enumerate(layout(SLOT_FIELDS), 1):
                        base = 48 + 2520 * i
                        self.assertEqual(raw[base+start:base+stop], bytes([marker]) * (stop-start))
                self.assertEqual(tag, bytes([8]) * 16)

    def test_boundary_header_bytes(self):
        for n, tag_start, total, expected in (
            (1, 2568, 2584, "00000a18"),
            (2, 5088, 5104, "000013f0"),
            (256, 645168, 645184, "0009d840"),
        ):
            raw = specimen(n)
            self.assertEqual(len(raw), total)
            self.assertEqual(raw[16:20].hex(), expected)
            self.assertEqual(raw[tag_start:], bytes([8]) * 16)
            self.assertEqual(raw[40:42], n.to_bytes(2, "big"))

    def test_rejects_bad_length_count_and_reserved_bytes(self):
        raw = specimen(1)
        invalid = [raw[:47], raw[:-1], raw + b"\x00"]
        for offset, value in ((12, b"\x01"), (19, b"\x00"), (40, b"\x00\x00"),
                              (40, b"\x01\x01"), (42, b"\x01"), (44, b"\x01")):
            invalid.append(raw[:offset] + value + raw[offset+len(value):])
        for item in invalid:
            with self.assertRaises(ValueError):
                inspect_specimen(item)


if __name__ == "__main__":
    unittest.main(verbosity=2)
