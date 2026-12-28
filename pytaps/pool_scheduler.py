"""Per-Message scheduling for unordered pools of local and remote paths."""

from collections import defaultdict

from .tcp_metrics import read_delivery_counters


def path_key(local, remote):
    # Private sockets can have different ephemeral ports on the same path.
    return local.interface, local.address, local._attachment, remote.address, remote.port


class PoolScheduler:
    def __init__(self, owner):
        self.owner = owner
        self._service = {}
        self._pending = {}

    def remove(self, member):
        self._pending.pop(member, None)
        self._service.pop(path_key(member.local_endpoint, member.remote_endpoint), None)

    def reset(self):
        self._service.clear()

    def assigned(self, member, size):
        self._pending[member] = self._pending.get(member, 0) + size

    def completed(self, member, size):
        if member in self._pending:
            self._pending[member] -= size

    def _backlog(self, member):
        queued = self._pending.get(member, 0)
        if member.protocol == "quic":
            # A Sent event can precede packetization. Include the provider
            # queue once, without charging the current write twice.
            return max(queued, member.quic_association.queued_stream_bytes())
        if member.protocol in {"tcp", "tls-tcp"}:
            transport = member.transports[0]
            if transport._write_paused:
                return float("inf")
            counters = read_delivery_counters(transport._transport_socket())
            if counters is not None:
                queued += counters.notsent
            queued += transport.transport.get_write_buffer_size()
        return queued

    def _metrics(self, member):
        local, peer = member.local_endpoint, member.remote_endpoint
        args = (local.address, (peer.address, peer.port), member.protocol)
        network = member._performance_network_id()
        # A private transport has live kernel samples. The pool may also
        # have recent, scoped observations predating this socket.
        metrics = member.connection_context.get_performance_metrics(*args, network_id=network) or {}
        history = self.owner.connection_context.get_performance_metrics(*args, network_id=network) or {}
        rate = metrics.get("maxSendThroughputBps") or history.get("maxSendThroughputBps")
        rtt = metrics.get("smoothedRtt")
        if rtt is None:
            rtt = history.get("smoothedRtt")
        return rate, rtt

    def _cost(self, device):
        policy = self.owner.connection_context.interface_policy.get(device, {})
        # Local scheduling trade-off in seconds, not a measured RTT.
        cost = {"low": 0, "normal": .005, "high": .030}
        return cost.get(str(policy.get("relativeCost")).lower(), .005) + (.050 if policy.get("metered") else 0)

    def choose(self, live, size, policy):
        paths = defaultdict(list)
        for member in live:
            paths[path_key(member.local_endpoint, member.remote_endpoint)].append(member)
        if len(paths) == 1:
            return live[0]

        # Weight a path once even if it has several private sockets.
        queued = {member: self._backlog(member) for member in live}
        best = {key: min(group, key=queued.get) for key, group in paths.items()}
        metrics = {key: self._metrics(member) for key, member in best.items()}
        known = [rate for rate, _ in metrics.values() if rate]
        # Neutral weights with missing evidence. The fallback is only for
        # estimating queue delay; never publish it as observed capacity.
        fallback = sum(known) / len(known) if known else 8_000_000
        rates = {k: rate or fallback for k, (rate, _) in metrics.items()}
        unknown_rtt = max((rtt for _, rtt in metrics.values() if rtt is not None), default=0)

        def score(key):
            backlog = queued[best[key]]
            if policy == "Interactive":
                rtt = metrics[key][1]
                latency = unknown_rtt if rtt is None else rtt
                return latency + self._cost(best[key].local_endpoint.interface) + 8 * (backlog + size) / rates[key]
            # UDP has no transport backpressure: its pending application
            # bytes were already charged to virtual service at dispatch.
            # Counting them again biases every short burst toward 50:50.
            pressure = 0 if best[key].protocol == "udp" else max(0, backlog - size)
            return (pressure / rates[key], self._service.get(key, 0))

        chosen = min(paths, key=score)
        if policy == "Aggregate":
            self._service[chosen] = self._service.get(chosen, 0) + size / rates[chosen]
            floor = min(self._service.get(key, 0) for key in paths)
            for key in paths:
                self._service[key] = self._service.get(key, 0) - floor
        return best[chosen]
