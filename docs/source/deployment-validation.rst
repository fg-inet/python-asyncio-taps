Deployment validation
=====================

The :doc:`rfc-gap-analysis` closes the core alignment milestone for the
advertised backends. This milestone asks a different question: which behaviors
have we observed on independent hosts and real network paths? A loopback,
namespace or simulated-loss result is a control, not a field pass.

Open field checks
-----------------

.. list-table::
   :header-rows: 1
   :widths: 20 35 45

   * - Scenario
     - Existing control
     - Evidence needed to close
   * - IPv4 NAT binding continuity
     - STUN and Rendezvous tests include port rewriting. The mapping demo
       also exercises discovery and application roles in separate local
       processes without translation. On home Wi-Fi, the same-host control
       and distinct-host client-first exchange passed; the distinct-host
       peer-first attempt did not (details below).
     - On a translating client network, use distinct public discovery and
       application hosts. Record different bound and observed tuples, the
       first inbound application payload from the second host, and its
       verified reply from the advertised tuple.
   * - Contention on unequal paths
     - The Linux TCP matrix below measures both members with a shared bottleneck
       and per-flow delay or loss. Mixed QUIC stream/DATAGRAM progress has a
       separate single-link control.
     - Repeat on independent hosts with measured path characteristics;
       report simultaneous receiver goodput and payload integrity. Simulated
       delay or loss on loopback is not physical path diversity.
   * - Physical QUIC handover
     - Local path validation, group notifications and failure rollback.
     - Move between two physical interfaces during transfer. Record old and
       new peer-observed tuples, path validation, and stream data continuity
       on the same association. A reconnect is not a handover.
   * - Source-specific multicast
     - Optional send and receive bindings and listener demultiplexing tests.
     - Run sender and receiver on separate hosts on a multicast-capable
       network. Record family, group, source, port and interfaces. Check
       matching-source delivery and exclusion of an alternate sender.
   * - Network.framework TLS listener
     - Reverse-direction TLS interop is automated on macOS.
     - Use an authorized test identity with the actual Swift listener.
       Record server authentication and a PyTAPS client round trip. Don't
       weaken the keychain ACL or count a reverse-direction pass.

TLS/TCP session resumption: loopback control
--------------------------------------------

Run ``python -m pytest -q -W error tests/test_tls_sessions.py``. A PyTAPS
client connects twice to the same TLS listener on separate TCP sockets.
Both endpoints must report OpenSSL's ``session_reused`` flag as false then
true, for TLS 1.2 and TLS 1.3. The tests use both a stock asyncio server
and a PyTAPS listener; a fast handshake alone is not evidence of reuse.
Changing to another valid identity on the same certificate, replacing a CA
bundle at the same path or adding a matching pin requires a full handshake.
An untrusted certificate, wrong hostname, wrong pin or trust veto must fail
establishment. Restarting the server checks full-handshake fallback without
changing the address, port or certificate. These controls do not test 0-RTT.

TCP Fast Open
-------------

Run ``python -m pytest -q tests/test_tcp_fastopen.py`` for portable
handoff and replay-policy tests. Linux CI additionally runs
``tests/interop/linux_tcp_fastopen.sh`` in a fresh loopback network
namespace. The runner needs tcpdump, iproute2, setcap, sudo and a writable
runner temporary directory. Only the namespace enables TFO client and
server support. Pytest runs without root privileges.

The capture checks the Fast Open option on a cold SYN, the issued cookie
and its reuse, payload bytes and SYN-ACK sequence numbers on IPv4 and IPv6.
The receiver reads through FIN to check suffix ordering and detect duplicate
bytes. Controls include unsafe Messages, prohibited early data, two live
candidates (one handoff deliberately delayed), and a peer declining SYN data.
This tests local kernel behavior, not middlebox or WAN support.

Unicast UDP capacity profiles
-----------------------------

Run ``python -m pytest -q -rP --show-capture=stdout tests/test_udp_dscp.py``.
Set ``PYTAPS_REQUIRE_UDP_CAPTURE=1`` to require loopback packet capture,
as in Linux and macOS CI. The receiver checks also run without tcpdump.

The tests match IPv4 and IPv6 packets by ports and payload on an initiating
socket and two concurrent peers sharing a Listener. They check all six
profiles, live changes, one-Message overrides, resets, the four ECN values
and recovery after a kernel size error. A separate receiver check changes
the Connection profile while a Send is waiting for its rate budget.
These checks do not cover the optional multicast bindings.

TCP and TLS/TCP capacity profiles
---------------------------------

Run ``python -m pytest -q -rP --show-capture=stdout tests/test_tcp_dscp.py``.
Set ``PYTAPS_REQUIRE_TCP_CAPTURE=1`` to fail rather than skip if tcpdump
cannot capture loopback traffic. Linux and macOS CI require capture.

The tests compare received bytes and the DSCP bits of data-bearing IPv4
and IPv6 packets on each socket pair. They check all six profiles on the
initiator, its clone and two independently accepted Connections, including
live changes and restoring Default. Socket checks cover ECN preservation,
IPv4-mapped addresses and recovery when the option is unavailable. The
captures start after establishment: they do not establish SYN or TLS
handshake marking, nor do they measure forwarding priority beyond loopback.

TCP and TLS/TCP delivery timeouts
---------------------------------

Run ``python -m pytest -q -rP --show-capture=stdout tests/test_tcp_timeout.py``.
For IPv4 and IPv6, a silent peer reads a payload while its acknowledgments
are discarded. The sender must show both retransmission and unacknowledged
data. Separately, a non-reading peer must produce a zero advertised window
with unsent bytes in the kernel. A paused asyncio writer alone is not proof.
Tests exercise expiry, recovery, live shortening, extension and disabling,
outstanding Send and Receive results, and an unaffected cloned socket.

The full Linux run uses a temporary loopback-only network namespace and
verifies kernel drop counters on each test client's port. The runner needs
sudo for namespace setup and noninteractive sudo for ``tc`` during tests::

   sh tests/interop/linux_tcp_timeout.sh "$(command -v python)"

The macOS ACK-loss cases only run on a disposable GitHub-hosted
runner with a loopback dummynet rule targeting the client's ephemeral port.
Ordinary runs include the zero-window, idle and rate-wait cases.

TCP contention: controlled results
----------------------------------

On 2026-11-30, two runs on Linux 6.1.0-44-amd64 (CUBIC, Python 3.11)
used two independent TCP members of one PyTAPS group, WFQ priorities A=0
and B=1, and one shared 8 Mbit/s forward bottleneck. Only the named flow
was impaired. Delay added 40 ms on its return path; loss dropped every 97th
matching forward packet as seen by the kernel. Each trial used a fresh
loopback-only network namespace.

.. list-table::
   :header-rows: 1

   * - Condition
     - A's share during overlap, run 1 / run 2
     - Aggregate payload goodput, run 1 / run 2 (Mbit/s)
   * - Control
     - 31.8% / 31.5%
     - 7.63 / 7.63
   * - Delay A
     - 13.8% / 12.4%
     - 7.62 / 7.62
   * - Delay B
     - 83.8% / 84.0%
     - 7.63 / 7.63
   * - Loss A
     - 23.8% / 24.9%
     - 7.56 / 7.60
   * - Loss B
     - 68.6% / 71.6%
     - 7.59 / 7.60

Both receivers were reading before the group flush. Share counts application
bytes after the later first read and through the earlier final read; aggregate
goodput covers the whole transfer. In all ten trials both members made
progress in the overlap and each delivered its 2 MiB payload with the expected
digest. The loss filter counted 15 drops in each loss case. These are measured
shares, not CI thresholds or a TCP bandwidth reservation.

To reproduce from the checkout on Linux, with the test dependencies, sudo,
util-linux and iproute2 installed::

   sh tests/interop/tcp_contention.sh "$(command -v python)"

The runner uses no external host or port. It logs receiver rates, kernel TCP
statistics and traffic-control counters; pytest runs without root privileges.

TCP, UDP and QUIC throughput
----------------------------

On Linux, compare the cached send and receive estimates with the receiver's application
bytes divided by elapsed time on two separately shaped loopback paths::

   sh tests/interop/tcp_throughput.sh "$(command -v python)"

The runner uses a disposable network namespace and 4 and 12 Mbit/s queues.
The initial TCP and TLS/TCP tests leave ACKs unshaped, first with sparse
request/reply traffic (no estimate expected), then with a backlogged sender.
The bulk test requests a 512 KiB send buffer so TCP can retain unsent data
behind the shaper. CI reports the effective buffer size and the actual
sender polls: unsent bytes, the application-limited flag, and interval
deltas for ACKed bytes, busy time and receive-window-limited time.
An empty kernel queue breaks the measurement window, even while asyncio
has buffered writes. Polling can continue under backpressure; those writes
are not themselves evidence of delivery.
It checks the received payload, both queue counters, and the estimates on
each path. The send estimate counts acknowledged TCP bytes; the receive
estimate uses increases in Linux TCP_INFO's ``tcpi_bytes_received`` on that
socket. For TLS both kernel counts include record overhead, while the
independent application count is plaintext. Neither is a bandwidth reservation.

The runner also shapes traffic from an independent asyncio server to an
initiating Connection and its clone. Only the busy socket may publish a
receive sample, even though both sockets share path history. A finite
``maxRecvRate``, sparse arrivals and draining buffered data must not produce
a peak. Sampling is triggered by incoming data, not application Reads;
there is no idle timer. As for QUIC, two consecutive half-second windows
of sustained progress are required. The result is observed ingress, not
proof that the remote sender was backlogged. Missing Linux counters or
unsupported platforms leave it unknown.

The minimum-rate test uses both queues in opposite directions. TCP port
19775 has 4 Mbit/s upload and 12 Mbit/s download; port 19776 reverses them.
It checks cached peaks against delivered application bytes, then uses only
those peaks in a fresh Connection Context for each race, so earlier wins
cannot bias the next result. The listener receiving the test payload
identifies the winner. The 8/2 and 2/8 Mbit/s minimums must each promote
the second candidate in the supplied order. Missing or expired samples,
both paths qualifying, and neither qualifying must preserve the default
order. To repeat the socket races using fixed peaks without a shaper::

   python -m pytest -q -rP --show-capture=stdout tests/test_tcp_metrics.py::test_minimum_rate_selection_on_asymmetric_paths

On macOS, run the unprivileged 4/12 Mbit/s sender-paced TCP and TLS controls::

   python -m pytest -q -rP --show-capture=stdout tests/test_tcp_metrics.py::test_darwin_receive_estimate

The ``darwin-receive`` CI job instead uses a backlogged asyncio sender and
two kernel dummynet pipes on a disposable macOS VM. It checks initiating
clones and accepted sockets, the independent receiver's byte count, a
sparse sibling, a nonbinding receive cap, and draining a buffered burst.
No PF reconfiguration is needed for the unprivileged test.

Darwin's public ``TCP_CONNECTION_INFO.tcpi_rxbytes`` includes duplicate
segments (see the duplicate receive paths in
`XNU tcp_input.c <https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/tcp_input.c>`_).
Each interval counts at most both its kernel byte delta and the newly
delivered stream payload before PyTAPS buffering. For TLS the latter is
plaintext, so this is a conservative goodput estimate, not the TLS record
rate. Missing or truncated socket telemetry produces no estimate; Darwin
send throughput is not inferred from bytes written.

The same CI job measures TCP and TLS send goodput on both dummynet pipes.
It first runs a clear transfer, then repeats with all data dropped after
the handshake for longer than a sampling window. While delivery is blocked,
the kernel must report buffered bytes and retransmissions but no new ACKed
bytes or send samples. After restoring the link, the independent receiver
checks the entire payload and times its delivery. TCP's unique ACKed byte
count must match it exactly; TLS adds record overhead.

Darwin send sampling probes the private XNU ``TCP_INFO`` prefix. It measures
forward send-sequence progress minus the change in bytes in flight, checks it
against the transmit counter, and discards retransmission and recovery
intervals rather than guessing which transmissions were unique. Two
consecutive half-second windows must show continuous unsent kernel data;
the application merely refilling an empty queue is not enough. Missing or
inconsistent counters do not fall back to write or transmit counts. Run the
counter, estimator and sparse live-transfer controls without PF privileges::

   python -m pytest -q tests/test_darwin_send.py

Ordinary unicast UDP uses the same two queues, first without loss and then
with a deterministic drop every 97th packet. An independent sender numbers
each datagram; the test compares bytes observed at socket ingress with the
unique payloads delivered to the application, on both initiating Connections
and accepted Listener peers. A second, sparse peer on the same Listener
must not inherit the busy peer's peak. Kernel receive timestamps, not the
time of a callback or application read, define each window. A finite receive
cap, sparse arrivals, or slowly draining one buffered burst must not create
a peak. Bytes received by the socket still count if PyTAPS subsequently
drops them from a full application queue. Without a usable timestamp or a
specific local path the estimate remains unknown.

On wildcard IPv4 and IPv6 Listeners, packet info supplies the IP destination
and incoming interface for *that datagram*. The receiver keeps independent
measurement windows per peer and path, even if a single source socket sends
to multiple local addresses. Missing, truncated or ambiguous metadata does
not prevent delivery, start a sample, or refresh a previously measured peak.
It is not used to change peer admission or choose a source for replies.
Run the portable loopback checks with::

   python -m pytest -q -rP --show-capture=stdout tests/test_udp_wildcard_throughput.py

The Linux CI control adds two veth links between disposable network
namespaces. A second publisher shares the wildcard socket, and the bulk
publisher uses the same source tuple on both links. The test checks the exact
remote tuple, local destination, policy network identity, and independently
measured payload rate for every cache entry, for both address families::

   sh tests/interop/wildcard_udp.sh "$(command -v python)"

With the QUIC extra installed, the same runner directs UDP to those same
queues and checks that both shapers record additional overlimits. Two cloned
QUIC streams send distinguishable payloads to one aioquic peer. Compare
the sum of the receiver's stream bytes with the single shared cache entry
(``maxSendThroughputBps``), not with the rate of either stream alone.
Sparse and rate-capped traffic before the bulk transfer must yield no sample;
sparse traffic afterwards must not refresh it.

For mixed scheduling the same runner uses both rates before and after
enabling a drop every 97th forward packet. Run the portable equivalent
without Linux privileges with::

   python -m pytest -q -rP --show-capture=stdout tests/test_quic_mixed_scheduler.py

Each run keeps one stream and one cloned DATAGRAM channel on one association.
With stream credit withheld, DATAGRAMs must progress. After credit returns,
the independent peer measures stream payload shares in six consecutive phases:
Fair Capacity in both priority orders (50% each), then WFQ at 2:1, 1:2,
10:1 and 1:10 (about 67%, 33%, 91% and 9%). Priorities change without
draining either queue. Each phase discards in-flight traffic, then checks
both members make progress in three shorter windows. The peer checks the
stream digest and unique DATAGRAM IDs after drain. Lost frames count against
the send budget but not the measured receiver shares. This tests relative
priority within one congestion controller, not an end-to-end bandwidth floor.

The final control adds a forward drop every 97th UDP packet on each queue.
A reliable STREAM and a cloned RFC 9221 DATAGRAM channel send concurrently to
one peer on one association. The peer checks the stream hash, records unique
DATAGRAM sequence numbers, and independently measures payload bits per second
while both channels are active. Each shaper must show additional pressure and
each loss filter must report drops. To run just the portable equivalent
without Linux privileges, run::

   python -m pytest -q -rP tests/test_group_bandwidth.py::test_mixed_quic_delivery_estimate_under_loss

The association's ``datagramDelivery`` diagnostic distinguishes packetized,
ACKed and declared-lost 1-RTT frame counts and payload bytes. Unresolved
frames do not count as delivered. Only eligible ACKed bytes join unique
STREAM bytes in the shared throughput estimate. QUIC framing, retransmissions
and handshake overhead are not payload. An ACK means the peer transport
received the packet, not that the application read the message
(`RFC 9221, Section 5.2 <https://www.rfc-editor.org/rfc/rfc9221.html#section-5.2>`_).
The deterministic control checks exact agreement with this receiver; on a
reordering path, a packet declared lost may in fact arrive late.

The receive control reverses endpoint roles: a stock aioquic sender feeds two
streams and a DATAGRAM channel to a PyTAPS listener. It runs on both queues,
first without intentional loss, then with the same forward drops. The
application checks both stream hashes and numbered DATAGRAM payloads and
measures aggregate goodput while both kinds of traffic are arriving.
Run the portable matrix with::

   python -m pytest -q -rP tests/test_group_bandwidth.py::test_mixed_quic_receive_estimate

The cache exposes a separate ``maxRecvThroughputBps`` and
``recvThroughputSamples``. Unique STREAM offsets and decoded DATAGRAM payloads
are timed at UDP ingress to aioquic, not when a reader drains its buffer.
Association diagnostics expose cumulative ``receivedPayload`` byte counts
before application buffering, including traffic ineligible for rate samples.
The receive estimate requires two consecutive half-second windows of payload
on the validated path, with no gap over 100 ms. Any finite receive cap on a
member conservatively suppresses association sampling. Removing the cap,
starting handover or committing a new path starts a fresh window. Separate
controls throttle an actual reader, drain its backlog and change the peer's
port on a live association. This is observed transport payload goodput,
not the remote sender's backlog, physical link capacity or an application
read-rate guarantee. The shaped tests verify measurement; the separate
racing tests verify that receive-only Capacity-Seeking races use comparable,
unexpired receive peaks as a tie-breaker.

First run: IPv4 NAT
-------------------

Start with the commands in the demo suite README, under *Checking a STUN
mapping*. Run the single-host control, then repeat from the same client network
with all three ``--peer-*`` options. Both public addresses must belong to
different hosts; a second address on the same host is not sufficient. Use
only agreed ports on hosts you control. No firewall change is part of the test.

The checker prints the bound tuple, observed tuple, discovery and application
endpoints, and whether translation was observed. It prints PASS only after
verifying the payload in both directions. Only the distinct-host case with
``translation observed: yes`` meets the NAT criterion, and only for that
topology. If discovery succeeds but the first application datagram never
arrives, record that stage; the timeout alone cannot identify the filtering
device or its policy.

Record each field run with date, revision (including whether the checkout is
dirty), OS/provider versions, topology, command options, and observations
from both ends. Keep raw tuples private if necessary; use consistent aliases
in shared reports so differences survive redaction. Do not publish SSH
credentials, private keys or the one-use payload token. Leave a scenario open
if its prerequisite is unavailable; a skip is not deployment evidence.

Home Wi-Fi field result (2026-12-01)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Client: macOS 26.5.1, Python 3.14.5, working tree ``5400da6-dirty``,
ordinary IPv4 UDP via ``en0``. All three runs used the demo's explicit
``--allow-unchecked-udp`` receive policy and a fresh STUN binding.
The SSH-controlled peers used the one-shot demo peer as ``nobody`` on
pre-agreed ports. H denotes the Mac's private address, M the observed
public address, and P1, P2 and P3 distinct ephemeral ports.

- **Same-host control: passed.** The socket bound H:P1; discovery saw M:P1.
  The first tokenized application datagram arrived from that same discovery
  socket, Rendezvous retained H:P1, and the peer verified the reply from M:P1.
- **Distinct public hosts, peer first: did not pass.** The discovery host independently
  confirmed M:P2 for H:P2. Only then did the separate application host bind
  and send one datagram to M:P2, with no preceding client UDP packet to that
  host. Its send returned, but its connected receive reported
  ``EHOSTUNREACH`` (errno 113). Rendezvous on the Mac timed out after six
  seconds; no application payload or reply was verified. Both server ports
  were confirmed released. No firewall or service settings were changed.
- **Distinct public hosts, client first: passed.** Fresh STUN discovery on
  H:P3 returned M:P3, independently confirmed by the discovery host. The
  Mac took PyTAPS' retained STUN socket (no rebind) and sent one tokenized
  probe to the application host. That host reported M:P3 over SSH and sent
  one reply to the source it actually observed, not to an address supplied
  by signaling. The Mac verified the reply payload and application source
  tuple on H:P3. Both peers exited and both ports were confirmed free.

In the client-first run, the same public mapping worked for both tested
destinations. This was a retained-socket diagnostic, not a peer-first
Rendezvous pass. The contrasting results do not identify a filtering
device or establish a general NAT policy.
