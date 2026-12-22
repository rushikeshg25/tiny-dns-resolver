import struct
import io
from dataclasses import dataclass
from typing import List

TYPE_A = 1
TYPE_NS = 2
CLASS_IN = 1

@dataclass
class DNSHeader:
    id: int
    flags: int
    num_questions: int = 0
    num_answers: int = 0
    num_authorities: int = 0
    num_additionals: int = 0

    @classmethod
    def from_bytes(cls, data: bytes):
        items = struct.unpack("!HHHHHH", data[:12])
        return cls(*items)

    def to_bytes(self) -> bytes:
        return struct.pack("!HHHHHH", self.id, self.flags, self.num_questions, self.num_answers, self.num_authorities, self.num_additionals)

@dataclass
class DNSQuestion:
    name: bytes
    type_: int
    class_: int

    def to_bytes(self) -> bytes:
        return self.name + struct.pack("!HH", self.type_, self.class_)

@dataclass
class DNSRecord:
    name: bytes
    type_: int
    class_: int
    ttl: int
    data: bytes
    ns_name: bytes | None = None

    @classmethod
    def from_bytes(cls, reader: io.BytesIO):
        name = decode_name(reader)
        type_, class_, ttl, data_len = struct.unpack("!HHIH", read_exact(reader, 10))
        start = reader.tell()
        data = read_exact(reader, data_len)
        ns_name = None
        if type_ == TYPE_NS:
            # Pointers inside RDATA are relative to the whole packet.
            reader.seek(start)
            ns_name = decode_name(reader)
            if reader.tell() != start + data_len:
                raise ValueError("invalid NS record length")
        if type_ == TYPE_A and class_ == CLASS_IN and data_len != 4:
            raise ValueError("invalid IPv4 record length")
        return cls(name, type_, class_, ttl, data, ns_name)


def read_exact(reader: io.BytesIO, size: int) -> bytes:
    data = reader.read(size)
    if len(data) != size:
        raise ValueError("truncated DNS packet")
    return data


def encode_name(domain: str) -> bytes:
    if domain in ("", "."):
        return b"\0"
    parts = domain.removesuffix(".").encode("ascii").split(b".")
    if any(not 1 <= len(part) <= 63 for part in parts):
        raise ValueError("invalid DNS label length")
    encoded = b"".join(bytes([len(part)]) + part for part in parts) + b"\0"
    if len(encoded) > 255:
        raise ValueError("DNS name too long")
    return encoded


def decode_name(reader: io.BytesIO) -> bytes:
    parts = []
    resume = None
    seen = set()
    size = 1  # Root terminator.
    while True:
        offset = reader.tell()
        if offset in seen:
            raise ValueError("cyclic DNS pointer")
        seen.add(offset)
        length = read_exact(reader, 1)[0]
        if length == 0:
            break
        if length & 0xC0 == 0xC0:
            pointer = ((length & 0x3F) << 8) | read_exact(reader, 1)[0]
            if resume is None:
                resume = reader.tell()
            reader.seek(pointer)
            continue
        size += length + 1
        if length > 63 or size > 255:
            raise ValueError("invalid DNS name")
        parts.append(read_exact(reader, length))
    if resume is not None:
        reader.seek(resume)
    return b".".join(parts)


@dataclass
class DNSPacket:
    header: DNSHeader
    questions: List[DNSQuestion]
    answers: List[DNSRecord]
    authorities: List[DNSRecord]
    additionals: List[DNSRecord]

    @classmethod
    def from_bytes(cls, data: bytes):
        reader = io.BytesIO(data)
        header = DNSHeader.from_bytes(read_exact(reader, 12))
        questions = []
        for _ in range(header.num_questions):
            name = decode_name(reader)
            type_, class_ = struct.unpack("!HH", read_exact(reader, 4))
            questions.append(DNSQuestion(name, type_, class_))
        
        answers = [DNSRecord.from_bytes(reader) for _ in range(header.num_answers)]
        authorities = [DNSRecord.from_bytes(reader) for _ in range(header.num_authorities)]
        additionals = [DNSRecord.from_bytes(reader) for _ in range(header.num_additionals)]
        
        return cls(header, questions, answers, authorities, additionals)
