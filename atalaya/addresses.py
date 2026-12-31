"""Lists of addresses: one address or network per line, with # or ; for comments."""
import ipaddress


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = [line.replace(";", "#").partition("#")[0].split() for line in f]
    return [ipaddress.ip_network(words[0], strict=False) for words in lines if words]


class Lookup:
    """Lists of attackers have thousands of lines, so ask once per size of network and not once per line."""

    def __init__(self, nets):
        self.sizes = {}
        for n in nets:
            self.sizes.setdefault((n.version, n.prefixlen), set()).add(int(n.network_address))

    def __contains__(self, source):
        net = ipaddress.ip_network(source)
        value, bits = int(net.network_address), net.max_prefixlen
        for (version, size), found in self.sizes.items():
            if version == net.version:
                if (value >> bits - size << bits - size) in found:
                    return True
                if size > net.prefixlen and any(v >> bits - net.prefixlen == value >> bits - net.prefixlen for v in found):
                    return True    # the list names one address of the IPv6 network that we count as one client
        return False
