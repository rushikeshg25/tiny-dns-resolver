import io
import struct

import pytest

from tiny_dns_resolver.packet import DNSPacket, DNSRecord, decode_name, encode_name


def test_absolute_and_root_names():
    assert encode_name(".") == b"\0"
    assert encode_name("example.org.") == encode_name("example.org")
    for name in ("bad..org", "x" * 64, ".".join(["x" * 63] * 4)):
        with pytest.raises(ValueError):
            encode_name(name)


@pytest.mark.parametrize("wire", [b"\xc0\x00", b"\xc0", b"\x03ab", b"\x80", b"\xc0\xff"])
def test_invalid_name(wire):
    with pytest.raises(ValueError):
        decode_name(io.BytesIO(wire))


def test_compressed_nameserver_preserves_record_boundary():
    suffix = encode_name("example.org")
    data = b"\x02ns\xc0\x00"
    record = b"\xc0\x00" + struct.pack("!HHIH", 2, 1, 300, len(data)) + data
    reader = io.BytesIO(suffix + record + b"next")
    reader.seek(len(suffix))
    parsed = DNSRecord.from_bytes(reader)
    assert parsed.data == data
    assert parsed.ns_name == b"ns.example.org"
    assert reader.read() == b"next"


def test_truncated_records():
    with pytest.raises(ValueError):
        DNSPacket.from_bytes(b"\x00")
    with pytest.raises(ValueError):
        DNSRecord.from_bytes(io.BytesIO(b"\0" + struct.pack("!HHIH", 1, 1, 0, 4) + b"ab"))
