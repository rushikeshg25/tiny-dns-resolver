from tiny_dns_resolver.resolver import resolve

def test_resolve_google():
    ip = resolve("google.com")
    assert ip != "Not found"
    parts = ip.split(".")
    assert len(parts) == 4
    assert all(part.isdigit() for part in parts)


def test_repeated_referral_is_bounded(monkeypatch):
    from tiny_dns_resolver import resolver
    from tiny_dns_resolver.packet import DNSHeader, encode_name
    import struct

    name = encode_name("ns.example")
    header = DNSHeader(1, 0, num_authorities=1, num_additionals=1)
    authority = b"\0" + struct.pack("!HHIH", 2, 1, 300, len(name)) + name
    glue = name + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([198, 41, 0, 4])
    calls = []

    def reply(query, server):
        calls.append(server)
        assert len(calls) == 1
        return header.to_bytes() + authority + glue

    monkeypatch.setattr(resolver, "send_query", reply)
    assert resolve("example") == "Not found"
    assert calls == ["198.41.0.4"]
