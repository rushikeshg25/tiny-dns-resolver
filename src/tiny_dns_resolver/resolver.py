import socket
import random
from tiny_dns_resolver.packet import (
    DNSHeader, DNSQuestion, DNSPacket, encode_name, 
    TYPE_A, TYPE_NS, CLASS_IN
)

def build_query(domain: str, record_type: int = TYPE_A) -> bytes:
    header = DNSHeader(id=random.randint(0, 65535), flags=0x0100, num_questions=1)
    question = DNSQuestion(name=encode_name(domain), type_=record_type, class_=CLASS_IN)
    return header.to_bytes() + question.to_bytes()

def send_query(query: bytes, server: str, port: int = 53) -> bytes:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    try:
        sock.sendto(query, (server, port))
        data, _ = sock.recvfrom(1024)
        return data
    finally:
        sock.close()

def resolve(domain: str, record_type: int = TYPE_A) -> str:
    return _resolve(domain, record_type, set())


def _resolve(domain: str, record_type: int, visited: set) -> str:
    nameserver = "198.41.0.4"
    
    while len(visited) < 32:
        key = (domain.lower().rstrip("."), record_type, nameserver)
        if key in visited:
            break
        visited.add(key)
        print(f"Querying {nameserver} for {domain}...")
        query = build_query(domain, record_type)
        response_data = send_query(query, nameserver)
        packet = DNSPacket.from_bytes(response_data)
        
        for record in packet.answers:
            if record.type_ == TYPE_A:
                return socket.inet_ntoa(record.data)
        
        referrals = [r.ns_name for r in packet.authorities if r.type_ == TYPE_NS and r.ns_name]
        if not referrals:
            break
        targets = {name.lower() for name in referrals}
        glue = next((r for r in packet.additionals
                     if r.type_ == TYPE_A and r.name.lower() in targets), None)
        if glue is not None:
            nameserver = socket.inet_ntoa(glue.data)
            continue

        nameserver = _resolve(referrals[0].decode("ascii"), TYPE_A, visited)
        if nameserver == "Not found":
            break

    return "Not found"
