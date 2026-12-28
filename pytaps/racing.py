"""Incremental address racing within the service tiers of RFC 9623 Section 4."""
import asyncio
import socket
import time
from collections import Counter, defaultdict, deque
from dataclasses import replace
from functools import partial

from . import ipv6_sources, nat64, resolver
from .utility import (
    ConnectionState, has_path_constraints, order_candidates_for_racing, path_satisfies_constraints, setup_logger,
    source_entry,
)

logger = setup_logger(__name__)

RESOLUTION_DELAY = 0.050
ATTEMPT_FLOOR = 0.010
MAX_BRANCHES = 32
MAX_TARGETS = 16
MAX_ADDRESSES = 16
MAX_CANDIDATES = 256
MAX_ATTEMPTS = 4
ATTEMPT_TIMEOUT = 10.0
LOCAL_SYNTHESIS_DELAY = 2.0


class AddressRace:
    """Unstarted addresses for one path, transport and service target."""

    def __init__(self, connection, index, start, offset, target):
        self.connection = connection
        self.index = index
        self.start = start
        self.tier_start = connection.loop.time()
        self.offset = offset
        self.target = target
        policy = connection.connection_context.address_family_policy
        self.preferred = socket.AF_INET if policy["ipv4"] > policy["ipv6"] else socket.AF_INET6
        self.pending_preferred = 0
        self.first_answer = None
        self.last_family = None
        self.last_start = None
        self.launches = 0
        self.next_start = None
        self.queue = []
        self.seen = set()

    def add(self, candidates, now):
        for candidate in candidates:
            key = (candidate.local_address, candidate.remote_address, candidate.remote_endpoint.port)
            if key not in self.seen:
                self.seen.add(key)
                self.queue.append(candidate)
        if not self.queue:
            return
        if self.first_answer is None:
            self.first_answer = now
        # Preserve path scores and profile preferences within each family.
        # Never reorder or restart an attempt already in progress.
        self.queue = order_candidates_for_racing(self.connection, self.queue)

    def _next(self):
        if self.last_family is None:
            return next((c for c in self.queue if c.address_family == self.preferred), self.queue[0])
        return next((c for c in self.queue if c.address_family != self.last_family), self.queue[0])

    def deadline(self):
        if self.last_start is not None:
            return self.next_start
        first = self._next()
        delay = self.connection._candidate_racing_delay(first)
        due = self.next_start
        if due is None:
            due = self.start + self.offset * delay
            if self.target:
                due = max(due, self.tier_start) + self.target.rank * delay
        if self.pending_preferred and first.address_family != self.preferred:
            due = max(due, self.first_answer + RESOLUTION_DELAY)
        return due

    def advance(self, now):
        # A refusal releases one slot, not the entire queue (RFC 8305 Section 5).
        self.next_start = now if self.last_start is None else max(now, self.last_start + ATTEMPT_FLOOR)

    def pop(self, now):
        candidate = self._next()
        self.queue.remove(candidate)
        self.last_start = now
        self.launches += 1
        self.last_family = candidate.address_family
        self.next_start = now + max(ATTEMPT_FLOOR, self.connection._candidate_racing_delay(candidate))
        return candidate


def _paths(branches):
    """Pair concrete v4/v6 sources on the same interface, never across paths."""
    groups = {}
    for branch in branches:
        local = branch.local_endpoint
        if local and local.interface and branch.remote_address is None:
            key = (local.interface, local._attachment, local.port, branch.protocol, branch.remote_endpoint._identifiers())
        else:
            key = branch.branch_id
        groups.setdefault(key, []).append(branch)
    return list(groups.values())


class _Turns:
    """Prefer the least served path, then transport, then endpoint on it."""

    def __init__(self):
        self.counts = Counter()

    def rank(self, branch):
        return (self.counts[branch.path], self.counts[branch.path, branch.protocol],
                self.counts[branch.branch_id])

    def record(self, branch):
        self.counts[branch.path] += 1
        self.counts[branch.path, branch.protocol] += 1
        self.counts[branch.branch_id] += 1


class CandidateRace:
    """One owner for DNS and connection tasks, including late arrivals."""

    def __init__(self, connection, branches):
        self.connection = connection
        self.loop = connection.loop
        self.paths = _paths(branches)
        # Reserve space before issuing DNS, so late answers and backups
        # don't compete with the first reply for the last available leaf.
        self.share = MAX_CANDIDATES // len(branches)
        self.target_counts = defaultdict(lambda: 1)
        self.stats = connection._race_stats = {
            "branchesDiscarded": connection._race_stats.get("branchesDiscarded", 0),
            "targetsDiscarded": 0, "addressesDiscarded": 0,
            "candidates": 0, "peakLookups": 0, "peakAttempts": 0,
            "lookupTimeouts": 0, "attemptTimeouts": 0,
        }
        self.started = self.loop.time()
        self.waiting = defaultdict(deque)
        self.dns_turns = _Turns()
        self.open_turns = _Turns()
        self.lookups = {}
        self.resolution_error = None
        self.attempts = {}
        self.gates = connection._race_gates
        self.services = {}
        self.backups = {}
        self.synthesis = defaultdict(list)
        self.expiry_timer = None

    def _addresses(self, index, target=None, *, first_tier=True):
        start = self.started if first_tier else self.loop.time()
        race = AddressRace(self.connection, index, start, index if first_tier else 0, target)
        self.gates.append(race)
        for branch in self.paths[index]:
            family = self.connection._branch_address_family(branch)
            if family == socket.AF_UNSPEC and branch.remote_address is None:
                families = (socket.AF_INET6, socket.AF_INET)
            else:
                families = (family,)
            limit = self.share // self.target_counts[index] // len(families)
            branch = replace(branch, address_limit=min(MAX_ADDRESSES, limit))
            for af in families:
                if af == race.preferred:
                    race.pending_preferred += 1
                args = (branch, target) if target else (branch,)
                options = {"family": af} if family != af else {}
                query = partial(self.connection._resolve_candidate_branch, *args, **options)
                self.waiting[index].append((race, af, query, branch.local_endpoint))

    def _start(self):
        by_scope = {}
        for index, paths in enumerate(self.paths):
            branch = paths[0]
            if not branch.remote_endpoint.needs_discovery:
                self._addresses(index)
                continue
            try:
                scope = resolver.service_scope(self.connection, branch)
            except (ValueError, OSError) as error:
                self.resolution_error = error
                continue
            members = by_scope.setdefault(scope, [])
            members.append(index)
            if len(members) == 1:
                self.services[index] = members
                query = partial(resolver.service_tiers, self.connection, branch.local_endpoint,
                                branch.remote_endpoint, branch.protocol,
                                limit=min(MAX_TARGETS, self.share // 2), stats=self.stats)
                self.waiting[index].append((None, None, query, branch.local_endpoint))

    @staticmethod
    async def _lookup(query):
        return await asyncio.wait_for(query(), resolver.LOOKUP_TIMEOUT)

    def _dispatch_queries(self):
        def slots(index, race):
            # A single DNS-SD job can open both multicast families. Reserve
            # both slots up front; never wait holding half of a pair.
            if race is None and self.paths[index][0].remote_endpoint.dns_sd:
                return min(2, resolver.MAX_LOOKUPS)
            return 1

        used = sum(slots(index, race) for index, race, _, _ in self.lookups.values())
        while self.waiting and used < resolver.MAX_LOOKUPS:
            # At equal turn counts, avoid giving the last free slot to
            # the path whose first family is still blocking a resolver.
            active = Counter(self.paths[i][0].path for i, _, _, _ in self.lookups.values())
            index = min(self.waiting, key=lambda i: (
                self.dns_turns.rank(self.paths[i][0]), active[self.paths[i][0].path],
            ))
            used += slots(index, self.waiting[index][0][0])
            if used > resolver.MAX_LOOKUPS:
                break
            self.dns_turns.record(self.paths[index][0])
            race, family, query, source = self.waiting[index].popleft()
            if not self.waiting[index]:
                del self.waiting[index]
            task = self.loop.create_task(self._lookup(query))
            self.lookups[task] = (index, race, family, source)
        self.stats["peakLookups"] = max(self.stats["peakLookups"], len(self.lookups))
        self.connection._resolution_tasks = list(self.lookups)

    def _resolve(self, task):
        index, race, family, _ = self.lookups.pop(task)
        if race and family == race.preferred:
            race.pending_preferred -= 1
        if task.cancelled():
            return
        error = task.exception()
        if error is not None:
            if isinstance(error, asyncio.TimeoutError):
                self.stats["lookupTimeouts"] += 1
            # A missing family is normal on single-stack networks.
            logger.debug("Resolution failed on %s: %s", self.paths[index][0].branch_id, error)
            self.resolution_error = error
        elif race:
            candidates = task.result()
            self.stats["candidates"] += len(candidates)
            race.add(candidates, self.loop.time())
            if candidates and family == socket.AF_INET6:
                self._reserve_synthesis(race, candidates)
        else:
            tiers = task.result()
            for member in self.services[index]:
                self.target_counts[member] = sum(map(len, tiers))
            self.backups[index] = iter(tiers), True

    def _reserve_synthesis(self, race, candidates):
        first = candidates[0]
        if (first.protocol not in ("tcp", "tls-tcp", "quic")
                or first.resolution_source not in ("dns", "cache")
                or not first.dns_view or not first.dns_view.servers
                or not nat64.enabled(self.connection, first.local_endpoint)):
            return
        branch = next(b for b in self.paths[race.index] if b.branch_id == first.branch_id)
        remaining = min(MAX_ADDRESSES, self.share // self.target_counts[race.index]) - len(candidates)
        if remaining > 0:
            query = partial(self.connection._synthesize_fallback, replace(branch, address_limit=remaining), first)
            self.synthesis[race].append((query, branch.local_endpoint))

    def _schedule_synthesis(self):
        # RFC 8305 Section 7.2: wait for the last native attempt. Waiting
        # on the timer must not occupy a DNS slot or advance a service tier.
        now = self.loop.time()
        for race, queries in list(self.synthesis.items()):
            if race.queue or race.last_start is None:
                continue
            if race in self.attempts.values() and now < race.last_start + LOCAL_SYNTHESIS_DELAY:
                continue
            for query, source in queries:
                self.waiting[race.index].append((race, socket.AF_INET6, query, source))
            del self.synthesis[race]

    def _advance_tiers(self, gather_only):
        # Pending DNS, queued addresses *and* live handshakes keep a tier busy.
        busy = set(self.waiting)
        busy.update(info[0] for info in self.lookups.values())
        busy.update(race.index for race in self.attempts.values())
        if not gather_only:
            busy.update(race.index for race in self.gates if race.queue)
            busy.update(race.index for race in self.synthesis)
        for root, (tiers, first) in list(self.backups.items()):
            members = self.services[root]
            if not busy.isdisjoint(members):
                continue
            for tier in tiers:
                for index in members:
                    if (gather_only and tier[0].fallback
                            and any(g.index == index and g.queue for g in self.gates)):
                        continue
                    for target in tier:
                        if target.supports(self.paths[index][0].protocol):
                            self._addresses(index, target, first_tier=first)
                            busy.add(index)
                if not busy.isdisjoint(members):
                    self.backups[root] = tiers, False
                    break
            else:
                del self.backups[root]

    def _failed(self, race):
        now = self.loop.time()
        if not race.queue:
            waiting = [other for other in self.gates if other.queue and other.deadline() > now]
            if waiting:
                race = min(waiting, key=AddressRace.deadline)
        # If no other address is ready, remember the refusal for a late reply.
        race.advance(now)

    async def _open(self, candidate):
        # Keep the attempt in this task: the transport marks its owner
        # before publishing Ready, which can precede _open_candidate's return.
        task = asyncio.current_task()
        expired = False

        def expire():
            nonlocal expired
            if self.connection.state is ConnectionState.ESTABLISHING:
                expired = True
                self.stats["attemptTimeouts"] += 1
                task.cancel()

        timer = self.loop.call_later(ATTEMPT_TIMEOUT, expire)
        try:
            return await self.connection._open_candidate(candidate)
        except asyncio.CancelledError:
            if expired:
                raise asyncio.TimeoutError("Candidate establishment timed out") from None
            raise
        finally:
            timer.cancel()

    def _launch(self):
        while len(self.attempts) < MAX_ATTEMPTS and self.connection.state is ConnectionState.ESTABLISHING:
            now = self.loop.time()
            queued = [(gate.deadline(), gate) for gate in self.gates if gate.queue]
            ready = [gate for due, gate in queued if due <= now]
            if not ready:
                return min((due for due, _ in queued), default=None)
            race = min(ready, key=lambda gate: (self.open_turns.rank(self.paths[gate.index][0]), gate.launches))
            self.open_turns.record(self.paths[race.index][0])
            candidate = race.pop(now)
            task = self.loop.create_task(self._open(candidate))
            task._pytaps_candidate = candidate
            self.connection.pending.append(task)
            task.add_done_callback(self.connection._handle_attempt_done)
            self.attempts[task] = race
            self.stats["peakAttempts"] = max(self.stats["peakAttempts"], len(self.attempts))
        # A saturated race wakes on task completion, not an already due timer.
        return None

    def _watch_expiry(self):
        if self.expiry_timer is not None:
            self.expiry_timer.cancel()
            self.expiry_timer = None
        deadlines = []
        for path in self.paths:
            for branch in path:
                entry = source_entry(branch.local_endpoint, self.connection.connection_context)
                if isinstance(entry, dict) and entry.get("validUntil") is not None and ipv6_sources.usable(entry):
                    deadlines.append(entry["validUntil"])
        if deadlines:
            self.expiry_timer = self.loop.call_later(min(deadlines) - time.monotonic(), self._cancel_withdrawn)

    def _cancel_withdrawn(self):
        if self.connection.state is not ConnectionState.ESTABLISHING:
            return

        def stale(local):
            if not path_satisfies_constraints(local, self.connection.transport_properties,
                                              self.connection.connection_context):
                self.resolution_error = OSError("Candidate path no longer satisfies System Policy")
                return True
            return False

        for gate in self.gates:
            gate.queue[:] = [candidate for candidate in gate.queue if not stale(candidate.local_endpoint)]
        # A Happy Eyeballs gate can contain several sources on one link.
        for task, (_, _, _, source) in self.lookups.items():
            if stale(source):
                task.cancel()
        for task in self.attempts:
            if stale(task._pytaps_candidate.local_endpoint):
                task.cancel()
        self._watch_expiry()

    async def run(self, *, gather_only=False):
        conn = self.connection

        def changed(update):
            if update["trigger"] in ("system_policy_updated", "interface_policy_updated", "pvd_policy_updated"):
                self.loop.call_soon_threadsafe(self._cancel_withdrawn)

        scoped = has_path_constraints(conn.transport_properties) or any(
            branch.local_endpoint and (branch.local_endpoint.network_view or
                                       ":" in (branch.local_endpoint.address or ""))
            for path in self.paths for branch in path
        )
        if scoped:
            conn.connection_context.subscribe(changed)
        try:
            if scoped:
                self._watch_expiry()
            self._start()
            while conn.state is ConnectionState.ESTABLISHING:
                if not gather_only and conn._psk_claimed:
                    # The single PSK leaf owns this race. Do not start more
                    # handshakes or wait for DNS after it has finished.
                    if self.attempts:
                        await asyncio.wait(self.attempts)
                    break
                if not gather_only:
                    self._schedule_synthesis()
                self._advance_tiers(gather_only)
                self._dispatch_queries()
                deadline = None if gather_only else self._launch()
                for race in self.synthesis:
                    if not race.queue and race.last_start is not None:
                        due = race.last_start + LOCAL_SYNTHESIS_DELAY
                        deadline = due if deadline is None else min(deadline, due)
                timeout = None if deadline is None else max(0, deadline - self.loop.time())
                tasks = set(self.lookups) | set(self.attempts)
                if not tasks:
                    if timeout is None:
                        break
                    await asyncio.sleep(timeout)
                    continue
                done, _ = await asyncio.wait(tasks, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
                if conn.state is not ConnectionState.ESTABLISHING:
                    break
                for task in list(self.lookups):
                    if task in done:
                        self._resolve(task)
                for task in done.intersection(self.attempts):
                    race = self.attempts.pop(task)
                    if not task.cancelled() and task.exception() is not None:
                        self._failed(race)
            if gather_only:
                if self.resolution_error is not None:
                    conn.last_error = self.resolution_error
                return order_candidates_for_racing(conn, [c for gate in self.gates for c in gate.queue])
        finally:
            if scoped:
                conn.connection_context.unsubscribe(changed)
            if self.expiry_timer is not None:
                self.expiry_timer.cancel()
            self.waiting.clear()
            winner = conn.transports[0] if conn.state is ConnectionState.ESTABLISHED and conn.transports else None
            tasks = [*self.lookups, *self.attempts]
            for task in tasks:
                if winner is None or getattr(task, "_pytaps_transport", None) is not winner:
                    task.cancel()
            try:
                await asyncio.gather(*tasks, return_exceptions=True)
            finally:
                conn._resolution_tasks = []
                # Ready may precede the event loop's task-done callbacks.
                conn.pending[:] = [task for task in conn.pending if not task.done()]
                self.gates.clear()
        if conn.state is ConnectionState.ESTABLISHING and conn.last_error is None:
            conn.last_error = self.resolution_error
