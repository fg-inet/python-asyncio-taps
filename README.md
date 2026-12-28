# python-asyncio-taps

This repository contains an asyncio-based reference implementation of **TAPS (Transport Services)**. It originally tracked an Internet-Draft-era API and now targets the published specifications:

- [RFC 9621: Transport Services Architecture](https://www.rfc-editor.org/rfc/rfc9621.html)
- [RFC 9622: Transport Services API](https://www.rfc-editor.org/rfc/rfc9622.html)
- [RFC 9623: Implementing Interfaces to Transport Services](https://www.rfc-editor.org/rfc/rfc9623.html)

The [core alignment audit](docs/source/rfc-gap-analysis.rst) is closed for the advertised backends, not a claim of full RFC conformance. The next milestone is [deployment validation](docs/source/deployment-validation.rst). The full documentation can be found on [readthedocs.io](https://pytaps.readthedocs.io/en/latest/index.html).

A **transport system** is a novel way to offer transport layer services to the application layer.
It provides an interface on top of multiple different transport protocols, such as TCP, SCTP, UDP, or QUIC. Instead of having to choose a transport protocol itself, the application only provides abstract requirements (*Transport Properties*), e.g., *Reliable Data Transfer*. The transport system maps then maps these properties to specific transport protocols, possibly trying out multiple different protocols in parallel. Furthermore, it can select between multiple local interfaces and remote IP addresses.

TAPS was standardized in the [IETF TAPS Working Group](https://datatracker.ietf.org/wg/taps/about/):

- [RFC 9621: Architecture](https://www.rfc-editor.org/rfc/rfc9621.html)
- [RFC 9622: API](https://www.rfc-editor.org/rfc/rfc9622.html)
- [RFC 9623: Implementation considerations](https://www.rfc-editor.org/rfc/rfc9623.html)

People interested in participating in TAPS can [join the mailing list](https://www.ietf.org/mailman/listinfo/taps).

## Build Dependencies:

YANG support still relies on a shared library. Multicast support now uses the
optional Python package `mcrx-core-py`.

Requirements:

- cmake
- libpcre
- Python 3.10+

You should first create and activate a virtual environment:

~~~
python3 -m venv .venv
source .venv/bin/activate
~~~

Build & Install requirements on Linux(Debian):

~~~
sudo apt-get update
sudo apt-get install -y libpcre3-dev cmake
~~~

Build & Install requirements on MacOS:

~~~
brew install pcre cmake
~~~

At the time of this writing, `libyang` is not packaged everywhere and can be
installed independently or built with the included convenience script:

~~~
INSTALL_PATH=${HOME}/local_install \
  ./build_dependencies.sh
~~~

Build and install the pytaps package:

~~~
python -m pip install .
~~~

If you want to build the optional native YANG extension as part of installation:

~~~
PYTAPS_BUILD_EXTENSIONS=1 \
INSTALL_PATH=${HOME}/local_install \
  python -m pip install .
~~~

For multicast support, install the optional Python binding package:

~~~
python -m pip install -e '.[multicast]'
~~~

That multicast extra now includes both:

- `mcrx-core-py` for multicast receive support
- `mctx-core-py` for multicast sending

For QUIC support, install the optional QUIC extra:

~~~
python -m pip install -e '.[quic]'
~~~

The current QUIC integration follows the RFC direction of mapping a TAPS
`Connection` to a QUIC stream, with shared association state underneath.
Clones can mix bidirectional streams, unidirectional streams, and one
association-wide RFC 9221 QUIC DATAGRAM Connection. Policy-bound session
tickets are cached in the shared `ConnectionContext`, and replay-safe
`InitiateWithSend` Messages can use genuine QUIC 0-RTT over streams or
DATAGRAMs with transparent rejection fallback. Active QUIC associations can
also validate and hand over to a new local UDP path under
`multipathPolicy=Handover`; the resulting `PathChange` is shared across the
Connection Group and failed validation rolls back to the old socket.
With aioquic 1.10 and fragmentation protection, QUIC probes for a larger
packet size on each path. Streams and DATAGRAMs share one sending budget.
Older providers without discovery retain the 1,200-byte UDP payload budget.
Live QUIC RTT plus fresh-association latency and success history feed a bounded,
expiring `ConnectionContext` performance cache for future candidate ordering.
See [`examples/quic_example`](examples/quic_example/README.md) for a runnable
two-host demo.

PyTAPS also provides a pluggable dynamic System Policy extension.
`NativeSystemPolicyProvider` refreshes interfaces, addresses, default routes,
link state where the platform exposes it, and a route-scoped network identity
through `SystemPolicyMonitor`. Linux netlink and BSD/macOS routing-socket
notifications trigger immediate, coalesced refreshes, with periodic polling
as a safety net and fallback; `PortableInterfacePolicyProvider` remains the
address-only fallback. On macOS, the optional `system-policy` extra adds
Network.framework path status, interface type, expensive-path metering, and
Low Data Mode constraints. On NetworkManager-based Linux systems, `nmcli`
supplies configured or inferred metering state. Future Connections use those
paths and costs, interface-following
Listeners reconcile TCP, UDP, TLS/TCP, and QUIC bindings make-before-break
with bounded retries, and active Connections receive a non-destructive path
advisory if their selected path becomes invalid. Retired QUIC accept sockets
drain existing associations while refusing new ones. QUIC associations
configured with `multipath=Active` and `multipathPolicy=Handover`
automatically validate a suitable replacement path when the selected
interface, address, or route-scoped network identity changes, while honoring
the application's Local Endpoint constraints. Named-interface multicast
Listeners also rejoin make-before-break when their interface address or
network identity changes; explicit multicast interface addresses remain
fixed. Custom platform and administrative policy can enrich the same
`SystemPolicyProvider` contract and event-source interface.

For local development with tests:

~~~
python -m pip install -e '.[test,dev,quic,system-policy]'
~~~

### Use

You'll need the path to load the dependent YANG dynamic libraries set whenever pytaps is imported:

	export LD_LIBRARY_PATH=${HOME}/local_install/lib

To run a server with a yang model specified in `examples/yang_example/test-server2.json` run

	python examples/yang_example/yangServer.py -f examples/yang_example/test-server2.json

For a client with a model specified in `examples/yang_example/test-client2.json` run

	python examples/yang_example/yangClient.py -f examples/yang_example/test-client2.json

## Connection Group Send Scheduling

RFC 9622 orders `connPriority` over `msgPriority` (Section 9.2.6): a Message on a
higher-priority Connection is sent before a higher-priority Message on a
lower-priority Connection of the same group. `connScheduler` (Section 8.1.5)
selects which scheduler apportions capacity, using the set from Section 3 of
[RFC 8260](https://www.rfc-editor.org/rfc/rfc8260.html). All six are
implemented:

| Scheduler | Behaviour |
| --- | --- |
| `First-Come, First-Served` | Application delivery order; priorities ignored. |
| `Round-Robin` | Cycles Connections once per Message, regardless of length. |
| `Round-Robin per Packet` | Stays on one Connection until it has filled a packet, so a lost packet affects only that Connection. |
| `Priority-Based` | Strict: drains a higher-priority Connection before starting a lower-priority one. |
| `Fair Capacity` | Equal share of *bytes* per Connection, by virtual finish time. |
| `Weighted Fair Queueing` (default) | Share of bytes proportional to weight, derived from `connPriority`. |

The capacity-aware schedulers account for Message length, not Message count.
PyTAPS maps `connPriority` to a weight of `1 / (1 + connPriority)`, so priority
0 has twice the weight of priority 1. Weighted Fair Queueing therefore interleaves 2:1 where
Priority-Based would starve the lower-priority Connection — both still satisfy
the Section 9.2.6 first-send rule. A Message marked `final` is sorted last under
every scheduler (Section 9.1.3.5).

The usual abbreviations (`wfq`, `rr-p`, …) and the `SCTP_SS_*` spellings are
accepted and canonicalized. Per RFC 8260 Section 3, the scheduler is chosen at
the sender and is never signalled to the peer.

Batch Messages with the Section 9.2.4 calls and flush the whole group through
its scheduler:

~~~python
connection.start_batch()
await connection.send(request)
await connection.send(follow_up)
await connection.end_batch()          # flushes the group via connScheduler
~~~

`Connection.flush_group_messages()` flushes without batching, and
`Connection.flush_messages()` still flushes just one Connection.

For TCP and TLS/TCP, an asyncio write-buffer pause defers subsequent writes
on that Connection, not its siblings. A queued Message can expire before
the socket becomes writable. This is sender-side flow control, not a
guarantee of bandwidth shares on the network.

To measure **received payload bandwidth** rather than send order:

```sh
python -m pytest -q -rP --show-capture=stdout tests/test_group_bandwidth.py tests/test_quic_mixed_scheduler.py
```

The test uses a single rate-limited FIFO on IPv4 loopback, two senders with
different Message sizes, and an independent receiver. It compares equal
shares, 2:1 weights, and reversed weights while both members have outstanding
data, then verifies every byte after drain. It covers queued UDP group sends
and both queued and ordinary Sends on two streams of one QUIC association.
For Fair Capacity and WFQ, PyTAPS limits how many unacknowledged stream bytes
can enter aioquic from each competing writer. Idle and flow-control-blocked
siblings do not reserve a share.

On one established QUIC association, a cloned DATAGRAM channel competes
with streams for the same packet space. Fair Capacity shares payload bytes
equally. WFQ priorities 0 and 1 target 2:1, and changing them to 1 and 0
reverses that target without reconnecting. The mixed tests measure receiver
shares on 4 and 12 Mbit/s links with and without loss, including 10:1 and
1:10 priorities. Lost DATAGRAMs consume send capacity but are not delivered
bytes. These shares are not network reservations.

For TCP, Linux CI measures two independent sockets at one 8 Mbit/s bottleneck
with equal paths, added RTT on either member, and packet loss on either
member. See the [measured shares and reproduction command](docs/source/deployment-validation.rst#tcp-contention-controlled-results).

## Multicast Rendezvous

For any-source multicast (ASM), `rendezvous()` returns a send-only Connection
and a live Listener without waiting for a publisher. This IPv4 example uses
loopback and permits unchecked reception because some native IPv4 receivers
cannot enforce checksum coverage:

~~~python
group, port = "239.255.42.19", 5000
local = taps.LocalEndpoint().with_any_source_multicast_group_ip(group).with_port(port)
remote = taps.RemoteEndpoint().with_multicast_group_ip(group).with_port(port)
pre = taps.Preconnection(
    local_endpoint=local.with_address("127.0.0.1"),
    remote_endpoint=remote.with_hop_limit(0),
    transport_properties=taps.TransportProperties().unreliable_datagram().allow_unchecked_receive(),
    security_parameters=taps.SecurityParameters.disabled(),
)
sender, listener = await pre.rendezvous(timeout=3)
try:
    await sender.send(b"hello multicast")
    source = await listener.accept(timeout=3)
    try:
        print((await source.receive(timeout=3)).data)
    finally:
        await source.close_group()
finally:
    await listener.stop()
    await sender.close()
~~~

Each publisher address and port gets a separate receive-only Connection in
one group per Listener. Changes to `maxRecvRate` apply to all members, but
each has its own delivery budget. Closing the group does not stop the Listener
or close the sender. For source-specific multicast (SSM), use `listen()`;
an SSM Local Endpoint is invalid for `rendezvous()`.

Use `copy = await source.clone()` to receive future datagrams from the same
publisher on an independent queue. Clones reuse the membership and do not
replay the datagram that created the original Connection. Stopping the
Listener prevents new publishers; close the accepted group as well to
release the membership. Try `--clone` on the multicast receiver example.

Multicast senders support all six capacity profiles when the publication
exposes a Unix socket descriptor. Set `connCapacityProfile` for the default
or `msgCapacityProfile` on a Message Context for one send. Both preserve the
socket's ECN bits. Marking is advisory: if unavailable, `propertyEffects`
reports `unsupported` and sends still work.

On both ASM and SSM receivers, `message.get("ecn")` returns the incoming
datagram's two ECN bits when available. Check `is None` for missing metadata:
`0` is a reported Not-ECT codepoint.

With kernel timestamps and packet information, sustained multicast arrivals
also populate `maxRecvThroughputBps` in the Connection Context's performance
cache, separately by publisher address and port, group address and receiving
network. This measures received UDP payload, not available bandwidth.

For one unfragmented multicast datagram, set `noFragmentation` or
`noSegmentation` on its Message Context. Unlike a DSCP preference, a
missing fragmentation control results in a `SendError`. The multicast
`singularTransmissionMsgMaxLen` estimate uses the sending interface MTU
when known, includes framing bytes and is not a group-wide path guarantee.

## NAT Binding Discovery (STUN)

Section 7.3 of RFC 9622 uses the Resolve action to discover NAT bindings so a
Rendezvous can offer server-reflexive candidates to its peer. PyTAPS implements
the RFC 8489 Binding Request exchange for this, including short-term
credentials when the application supplies them:

~~~python
reflexive = taps.LocalEndpoint().with_stun_server("stun.example", 3478)

preconnection = taps.Preconnection(
    local_endpoint=reflexive,
    transport_properties=taps.TransportProperties().unreliable_datagram(),
    security_parameters=taps.SecurityParameters.disabled(),  # plain UDP
)
local_candidates, _ = await preconnection.resolve()
# Signal local_candidates to the peer, then add what it returns:
preconnection.add_remote_endpoint(peer_candidate)
connection = await preconnection.rendezvous(timeout=10)
~~~

`Resolve` returns concrete addresses — host candidates and discovered
server-reflexive ones. Signal the reflexive candidate's `address` and `port`,
not its diagnostic `reflexive_local_port`. The same Preconnection keeps the
original UDP socket for its next Rendezvous. If signaling is abandoned, call
`preconnection.release_resolved_bindings()`; resolving again replaces the
previous bindings. Clones do not own them. A Local Endpoint whose only identifier is a STUN server resolves to
its discovered binding rather than to an address-less placeholder, and a STUN
server that cannot be reached is skipped rather than failing `Resolve`.

The configured peer must send the first application datagram. Keeping a socket
open does not prevent NAT expiry or establish permissions for a different
destination. This is not ICE connectivity checking, TURN, or automatic hole
punching between two waiting peers. See the [two-host UDP check](examples/demo_suite/README.md#checking-a-stun-mapping).

## Interoperability

Section 3.4 of RFC 9621 requires that a peer need not use the same API or
implementation. `tests/test_rfc9621_interop.py` holds that line by talking to
peers built without PyTAPS: raw blocking sockets over TCP and UDP, the
`openssl s_server` and `s_client` tools, and a server written directly against
aioquic's own API.

For QUIC interoperability against a different engine, CI builds a pinned
quic-go peer and runs nine IPv4 loopback cases. Four cover resets in both
endpoint roles with peer datagram support on or off. Three keep the same
bidi stream, uni stream, and datagram channel alive across a PyTAPS-initiated
handover, a Go-initiated probe and switch, or a failed probe that leaves the
original path usable. The peers compare the actual UDP ports and the Go peer
checks there was only one TLS handshake. Two further cases resume TLS with
a valid ticket but reject 0-RTT: Go observes the early packet, decodes no
payload on the rejected association, and reads the replay-safe message
exactly once on the fresh 1-RTT connection, as stream data or as a DATAGRAM.
To run these locally with Go
1.26 or newer and the PyTAPS test and QUIC extras installed:

```sh
peer_dir=$(mktemp -d)
go -C tests/interop/quicgo build -mod=readonly -o "$peer_dir/quic-go-peer" .
PYTAPS_QUIC_GO_PEER="$peer_dir/quic-go-peer" python -m pytest -q tests/test_interop_quic_go.py
```

The build may download Go modules. Pytest itself never fetches or builds
the peer; if the variable is unset it skips these nine cases. Go is
not a PyTAPS runtime dependency.

`tests/test_interop_network_framework.py` goes further and talks to Apple's
Network.framework, which Appendix C of RFC 9623 lists as an existing Transport
Services implementation — so that pairing is two independent TAPS stacks rather
than a TAPS stack and a socket. The peer lives in `tests/interop/nwpeer.swift`
and is compiled on demand; the tests skip off Darwin or without a Swift
toolchain.

One of the four directions, our TLS client against an `NWListener`, is verified
by hand rather than in the suite. `SecPKCS12Import` puts the listener's private
key in the login keychain with an ACL bound to the code signature of the binary
that imported it, and a freshly compiled, ad-hoc signed test peer is a different
application to the keychain, so the handshake stalls waiting for an
authorization no non-interactive run can supply. The module docstring carries
the manual procedure.

## Darwin System Policy

On macOS, PyTAPS reads authoritative path policy from Network.framework via
`nw_path_monitor`, which supplies interface type, expensive/constrained/metered
flags, DNS availability, and default-path status.
`tests/test_darwin_network_framework.py` exercises that binding against the real
framework rather than a stub, so a renamed symbol or a changed constant is
caught. Install it with the `system-policy` extra:

~~~
python -m pip install -e '.[system-policy]'
~~~

## Configuration-Time Errors

Section 3.1 of RFC 9623 asks for a Property set that no available protocol can
satisfy to be reported during preestablishment, "as early as possible", and
Appendix A.2 of RFC 9622 sanctions raising it synchronously. `Initiate`,
`Listen`, and `Rendezvous` therefore raise
`UnsatisfiableTransportProperties` before allocating a Connection or Listener,
naming the constraint that could not be met:

~~~
No available protocol satisfies the Transport Properties for initiate:
no single available protocol satisfies prohibit congestionControl, require reliability
~~~

## Network views

One interface can carry several [network views](docs/source/api.rst#network-views).
Supply them explicitly or use [native provisioning domain discovery](docs/source/api.rst#discovering-network-views)
with NetworkManager, systemd-resolved or macOS SystemConfiguration.
The optional [Router Advertisement provider](docs/source/api.rst#router-advertisements)
also discovers explicit RFC 8801 PvDs on selected IPv6 links. It can
[associate DHCPv4 and DHCPv6 leases](docs/source/api.rst#dhcp-association)
from NetworkManager, macOS SystemConfiguration or a trusted lease feed.
Enable [PvD Additional Information](docs/source/api.rst#pvd-additional-information)
with `additional_information=True` to retrieve authenticated HTTPS metadata
on the advertising PvD. Discovery is off by default.
Use split DNS or require a particular provisioning domain for outbound TCP,
TLS/TCP and QUIC. [Interface and PvD types](docs/source/api.rst#interface-and-pvd-types)
let applications prefer Wi-Fi or require a VPN without naming a device.
Views keep separate DNS answers and session caches even
when their IP addresses overlap. Distinct forwarding paths require OS routing
policy; PyTAPS does not install routes.
[PvD-aware listeners](docs/source/api.rst#listening-on-network-views)
scope TCP, TLS/TCP, UDP and QUIC bindings and peer DNS filters to each
eligible view. Inspect `boundLocalEndpoints` for the actual per-view ports.

## Strict DNS over TLS and HTTPS

On Linux and macOS, an interface or provisioning domain can specify
`dnsServers` entries such as
`{"address": "10.8.0.53", "transport": "tls", "serverName": "resolver.office.example"}`.
For DNS over HTTPS use `"transport": "https"` instead. It defaults to
port 443 and `/dns-query`, with POST over HTTP/2 or HTTPS using HTTP/1.1.
PyTAPS authenticates the resolver before sending DNS messages and never retries
a strict query in plaintext. Require the VPN interface or provisioning domain
to exclude other paths. See the [DoT](docs/source/api.rst#strict-dns-over-tls)
and [DoH](docs/source/api.rst#strict-dns-over-https) examples for private CAs,
cache behavior and platform limits.

## Local DNS-SD

Use `RemoteEndpoint().with_dns_sd("_chat._tcp").with_interface("en0")`
to discover a local service on a specific link on macOS or Linux.
`pre.browse()` yields additions, updates and removals. `await pre.resolve()`
returns a snapshot; `await pre.initiate()` races the advertised endpoints.
Use your own interface name and specify the expected peer name separately
for TLS/TCP or QUIC. See [local service discovery](docs/source/api.rst#local-service-discovery)
for VPN scoping, lifetime and cancellation.

## Candidate Racing

Section 4.3.2 of RFC 9623 points at the Happy Eyeballs algorithm of
[RFC 8305](https://www.rfc-editor.org/rfc/rfc8305.html) for racing between IP
addresses. PyTAPS uses the following rules:

- **Incremental DNS** (RFC 8305 Section 3). On a dual-stack path, `Initiate`
  and `InitiateWithSend` request AAAA and A independently. IPv6 can go first
  immediately. IPv4 waits up to 50 ms for an outstanding AAAA answer, not the
  full DNS timeout. System Policy can reverse the preferred family.
- **Late arrivals** (RFC 8305 Sections 4 and 6). When both families have
  untried addresses, alternate between them. A late reply can take the next
  slot without restarting an active handshake or bypassing SRV, SVCB or
  HTTPS priority. `Resolve` still collects results from both families.
- **IPv6-only paths** (RFC 8305 Section 7). With scoped DNS, PyTAPS
  discovers Pref64 for IPv4 literals and can synthesize IPv6 destinations
  when AAAA answers are missing or unusable. TCP, TLS/TCP and QUIC try
  native IPv6 or DNS64 answers first. See [NAT64 and DNS64](docs/source/api.rst#nat64-and-dns64).
- **Stagger and failover** (RFC 8305 Section 5, RFC 9623 Section 4.3.2).
  The normal delay between address attempts defaults to 250 ms and varies
  with path history between 100 ms and 2 s. A failure can advance one waiting
  attempt, subject to a 10 ms minimum within an address race.
- **Bounded work** (RFC 9623 Section 12.2). Each race admits up to 256
  candidates with at most eight active lookups and four connection attempts.
  Stalled work times out and releases its slot. See the [limits and monitoring
  fields](docs/source/api.rst#candidate-limits) for what happens to large answers.

## QUIC Client Socket Binding

PyTAPS binds the QUIC client socket itself rather than delegating to `aioquic`,
which always binds the IPv6 wildcard as a dual-stack socket. A dual-stack
wildcard binding can share a port number with a socket bound to a specific IPv4
address, and the host then delivers datagrams to the more specific binding — so
a Listener on the same host could silently receive a Connection's packets and
that handshake would never complete. PyTAPS binds a socket of the Remote
Endpoint's own address family instead, which makes the conflict visible to the
host, and lets the Local Endpoint constraints of RFC 9622 Section 6.1.2 (address
and interface, not just port) apply to QUIC as they do to every other protocol.

## Connection Establishment Callbacks

RFC 9622 Section 6.3.8 security callbacks block establishment until the
application decides:

~~~python
security = taps.SecurityParameters()
security.set_trust_verification_callback(lambda chain: verify(chain))
security.set_identity_challenge_callback(lambda: passphrase)
~~~

The trust verification callback receives the peer certificate chain once the
peer presents it; returning a falsy value or raising rejects that candidate. It
runs for both TLS and QUIC. The identity challenge callback is invoked when a
private key operation is needed to unlock a protected local identity.

For an external key, supply a certificate-only PEM chain and a synchronous
signer instead of a passphrase:

~~~python
security.add_identity(taps.CertificateBundle("chain.pem", signer=device.sign_digest))
~~~

The signer receives a TLS signature scheme name and an already hashed digest.
It returns signature bytes, never the private key. TLS/TCP requires the
`external-signing` extra and GnuTLS 3.7+; QUIC uses the `quic` extra.
See the [API guide](docs/source/api.rst) for the formats and limitations.

## Live Video Example

`examples/video_example` streams live H.264 over QUIC with one TAPS Message per
encoded picture, and plays it with `ffplay`:

~~~
python examples/video_example/videoServer.py --port 4460
python examples/video_example/videoClient.py --port 4460
~~~

It puts the media-facing Transport Properties to work: the Low
Latency/Interactive capacity profile, `msgPriority` so keyframes never queue
behind their own delta frames, `connPriority` so a telemetry Connection in the
same group yields to video, `msgLifetime` so frames that would arrive late are
dropped and reported as Expired, and a Message Framer that restores picture
boundaries on the QUIC byte stream. See
[examples/video_example/README.md](examples/video_example/README.md).

## Running Tests

### Requirements:

- Python 3.10 or above
- `pip install -e .[test]`

### Running

By default, the core test suite runs without optional native extensions:

~~~
python -m pytest -q
~~~

Tests that depend on the optional `yang_glue` extension are skipped unless that
extension is built and importable. The legacy external HTTP check is also
skipped by default; enable it explicitly with:

~~~
python -m pytest -q --run-external
~~~

## Modernization Roadmap

The current codebase still reflects pre-RFC TAPS concepts and naming. A practical path to RFC alignment is:

1. Stabilize packaging and local development on modern Python.
2. Separate optional capabilities such as YANG validation and multicast from the core import path.
3. Audit the existing API against RFC 9622 and document gaps in object model, properties, events, and operations.
4. Introduce missing abstractions incrementally, starting with immutable preestablishment state, richer Transport Properties, and Connection Group support.
5. Rework candidate gathering and racing to follow RFC 9623 guidance on property ordering, path/protocol sorting, and cache usage.
6. Expand interoperability coverage with automated tests for TCP, UDP, TLS, framers, multicast, QUIC, and any other protocol stacks that become part of the maintained scope.
