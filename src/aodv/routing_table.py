"""AODV routing table logic (RFC 3561 6.1-6.2), pure data structure: no sockets, no kernel."""


def seq_gt(a, b):
    """a > b in 32-bit wrap-around sequence-number arithmetic."""
    d = (a - b) & 0xFFFFFFFF
    return d != 0 and d < 0x80000000


class Route:
    __slots__ = (
        "dst",
        "expiry",
        "hops",
        "nh",
        "precursors",
        "seq",
        "seq_valid",
        "valid",
    )

    def __init__(self, dst, nh, hops, seq, seq_valid, expiry):
        self.dst, self.nh, self.hops = dst, nh, hops
        self.seq, self.seq_valid, self.expiry = seq, seq_valid, expiry
        self.valid = True
        self.precursors = set()


class RoutingTable:
    def __init__(self):
        self.routes = {}

    def get(self, dst):
        return self.routes.get(dst)

    def valid(self, dst, now=None):
        r = self.routes.get(dst)
        if r and r.valid and (now is None or r.expiry > now):
            return r
        return None

    def update(self, dst, nh, hops, seq, seq_valid, expiry):
        """Create/refresh a route following the RFC acceptance rule. Returns the Route if the
        entry was created or changed (route info accepted), else None (only lifetime extended)."""
        r = self.routes.get(dst)
        if r is None:
            r = self.routes[dst] = Route(dst, nh, hops, seq, seq_valid, expiry)
            return r
        if not r.valid:
            better = True
        elif seq_valid:
            better = (
                not r.seq_valid
                or seq_gt(seq, r.seq)
                or (seq == r.seq and hops < r.hops)
            )
        else:  # no sequence info (neighbour learned from any message)
            better = hops < r.hops
        if better:
            if not r.valid or nh != r.nh:
                r.precursors = set()
            r.nh, r.hops, r.valid = nh, hops, True
            if seq_valid:
                r.seq, r.seq_valid = seq, True
            r.expiry = expiry
            return r
        if r.valid and nh == r.nh and expiry > r.expiry:
            r.expiry = expiry
        return None

    def invalidate(self, dst, seq=None):
        """Mark invalid (seq incremented, or set to the given larger RERR seq). Returns Route."""
        r = self.routes.get(dst)
        if r is None or not r.valid:
            return None
        r.valid = False
        r.seq = (
            seq
            if (seq is not None and seq_gt(seq, r.seq))
            else (r.seq + 1) & 0xFFFFFFFF
        )
        r.seq_valid = True
        return r

    def routes_via(self, nh):
        return [r for r in self.routes.values() if r.valid and r.nh == nh]

    def expired(self, now):
        return [r for r in self.routes.values() if r.valid and r.expiry <= now]
