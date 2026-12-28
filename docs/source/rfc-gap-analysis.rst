RFC Gap Analysis
================

Purpose
-------

This document records an evidence-based audit of the implementation against
the final TAPS RFC set:

- `RFC 9621: Architecture and Requirements for Transport Services
  <https://www.rfc-editor.org/rfc/rfc9621.html>`_
- `RFC 9622: An Abstract Application Programming Interface (API) for
  Transport Services <https://www.rfc-editor.org/rfc/rfc9622.html>`_
- `RFC 9623: Implementing Interfaces to Transport Services
  <https://www.rfc-editor.org/rfc/rfc9623.html>`_

RFC 9621 and RFC 9622 are Standards Track specifications. RFC 9623 is an
Informational implementation guide, so its transport mappings and design
suggestions are engineering targets rather than a strict conformance
checklist.

This audit was refreshed on 2026-11-30 against the working tree based on
``5400da6``, including uncommitted changes. It distinguishes reproduced
behavior, findings from source inspection, missing backend support, and
untested deployments. Status is by feature and backend, not a percentage
of RFC clauses implemented.

Status labels
-------------

The labels below deliberately distinguish an API name from working end-to-end
behavior:

- ``verified`` means meaningful runtime behavior exists and is covered by
  relevant automated or integration tests. It is not a formal conformance
  certification.
- ``partial`` means useful behavior exists, but important requirements,
  backend effects, or edge cases remain.
- ``surface-only`` means an API, property, or data structure exists but has
  little or no effect on transport behavior.
- ``missing`` means the feature is not meaningfully implemented.

Validation baseline
-------------------

At the time of this audit:

- Current full run: ``python -m pytest -q -W error`` on macOS with
  Python 3.14.5 and ``PYTAPS_QUIC_GO_PEER`` set to the compiled interop
  peer: **771 passed, 20 skipped** on 2026-12-04, including negotiated
  retained-socket UDP Rendezvous checks, native multicast send- and
  receive-rate enforcement with and without Framers on IPv4 loopback, framed TCP/TLS send and
  receive pacing, framed unicast UDP pacing on IPv4 and IPv6 loopback, and
  framed QUIC stream and DATAGRAM pacing and isolation on IPv4 loopback.
  This includes
  ``tests/test_cipher_policy.py``, ``tests/test_tcp_final.py``,
  ``tests/test_udp_checksums.py``, ``tests/test_udp_ecn.py``, ``tests/test_udp_fragmentation.py``,
  ``tests/test_quic_integration.py``, ``tests/test_udp_send_rate.py``,
  ``tests/test_udp_recv_rate.py``, ``tests/test_udp_throughput.py``,
  ``tests/test_framed_udp_rates.py``, ``tests/test_tcp_send_rate.py``,
  ``tests/test_group_bandwidth.py`` and the local controls in
  ``tests/test_udp_mapping_demo.py``.
- All nine quic-go cases ran. The skips were five optional ``yang_glue``
  cases, two opt-in external tests, one Linux-specific STUN checksum case,
  eleven Linux network-namespace RTT/throughput cases, and one Network.framework TLS
  listener case requiring a keychain identity.
- TCP and TLS/TCP RTT: active and accepted loopback sockets on macOS and
  Linux populated the cache from kernel measurements. In a Linux namespace
  with 40 ms of added return-path delay, TCP reported 40.44 ms versus
  0.41 ms on the control; TLS/TCP reported 40.66 ms versus 0.60 ms.
  These are kernel smoothed RTTs, not TLS handshake or echo times.
- Linux sender throughput versus receiver goodput on 4 and 12 Mbit/s shaped
  paths (Mbit/s, estimate versus received): TCP 3.84 vs 3.83 and 11.48 vs
  11.43; TLS/TCP 3.82 vs 3.82 and 11.48 vs 11.43. Two cloned QUIC streams
  on the same queues yielded 3.71 vs 3.67 and 11.07 vs 11.00, each with
  seven samples total for the association. Sparse sends on the same
  connections produced no estimate. Reproduce with
  ``tests/interop/tcp_throughput.sh``; these are loopback observations, not
  claims about Internet capacity.
- On the same Linux queues the TCP and TLS/TCP receive estimates were
  3.82-3.83 and 11.47-11.48 Mbit/s in both endpoint roles, versus
  3.82-3.83 and 11.46-11.48 Mbit/s at the application. For example, on
  the faster link an initiating TLS clone received 6,008,074 TCP bytes
  for 6,000,000 plaintext bytes; plain TCP received exactly 6,000,000.
  A trickling sibling did not publish a sample to their shared cache.
- Unicast UDP receive throughput passed all eight combinations of endpoint role,
  shaped rate (4/12 Mbit/s) and loss (none/every 97th packet) in the
  `Linux wire run <https://github.com/fg-inet/python-asyncio-taps/actions/runs/47341921721/job/145071692695>`_.
  The sampled payload byte count matched the application's numbered datagrams
  exactly. The busy Listener peer did not populate the sparse peer's cache.
  Sparse, capped and buffered-burst controls on each path produced no peak.
- On the portable 4 and 12 Mbit/s forward queues with one in 97 packets
  dropped, a STREAM and a DATAGRAM channel shared one estimate (3.66 vs
  3.65 and 10.36 vs 10.17 Mbit/s, estimated vs received). The receiver was
  missing 21 and 62 numbered DATAGRAMs respectively. Their exact byte totals
  were excluded from delivery, and both reliable streams arrived intact.
- With PyTAPS as receiver, two STREAMs and a DATAGRAM channel shared one
  receive estimate independent of send history. On Linux 4/12 Mbit/s
  queues the estimates vs application goodput were 3.74/3.73 and
  11.22/11.22 Mbit/s without intentional loss; with one in 97 forward packets
  dropped, 3.68/3.68 and 11.05/11.05. The missing 21/2000 and 62/6000 datagrams
  contributed no bytes. See :doc:`deployment-validation` for the kernel
  shapers, cap, buffered-read and validated-handover controls.
- Linux/Python 3.11 loopback: **43 passed**, one external case deselected,
  across the UDP checksum, UDP ECN and STUN suites. This includes the
  Linux-specific case skipped above; no public UDP service was used.
- The preceding audit observed an intermittent TLS trust-veto failure. The
  original test passed 100 consecutive runs before the teardown change.
  A separate reproducible defect (waiting on the rejected peer's graceful
  shutdown) was fixed and tested. Its connection to the original failure
  has not been established.
- Both multicast bindings (``mcrx-core-py`` and ``mctx-core-py``) are
  installed at 0.2.1. This audit did not exercise a remote multicast path.
- ``aioquic`` 1.3.0 is installed in the audit environment. Real loopback
  integration tests exercise TLS identity and pin verification, concurrent
  peers and mixed stream directions, stream-credit and flow-control
  backpressure, association-wide datagrams, member and association errors,
  deterministic shutdown, bidirectional half-close, session resumption, and
  accepted and rejected stream and DATAGRAM 0-RTT. Validated local QUIC
  handover, passive peer-path observation, group-wide PathChange, and failed
  validation rollback are also exercised. Policy-triggered QUIC handover for
  interface, address, and network-identity changes; native route snapshots;
  Linux netlink and BSD routing-socket event lifecycle and polling fallback;
  retryable make-before-break TCP, UDP, TLS/TCP, QUIC, and multicast Listener
  reconciliation; QUIC accept-socket draining; deterministic Listener
  resource shutdown; multicast source demultiplexing; live RTT and congestion
  state; establishment-latency caching; migration-aware observations; and
  route-scoped candidate ordering from performance history have focused
  coverage.

The suite now has section-mapped RFC 9622 coverage for Endpoints,
configuration snapshots, Security Parameters, Transport and Message
Properties, Send and Receive, Listener, Rendezvous, ConnectionGroup, Close,
Abort, and Message Framers. A green suite is useful evidence, but it is not a formal RFC
conformance certification.

Cross-RFC status
----------------

.. list-table::
   :header-rows: 1
   :widths: 14 14 72

   * - Specification
     - Status
     - Assessment
   * - RFC 9621
     - ``partial``
     - The event-driven, message-oriented object model is recognizably TAPS.
       Monitoring, shared context, candidate selection, cache isolation, and
       several real transports exist. Dynamic System Policy snapshots can
       discover and withdraw interface paths, incorporate native default-route
       and link-state data, update Listeners, and notify active Connections.
       The default race excludes cleartext and hard path requirements
       constrain source-address selection. Unsupported explicit security
       parameters fail before racing; UDP receive-checksum selection is
       constrained by address family and provider. Broader
       policy feeds and native multipath transports are separate engineering work.
   * - RFC 9622
     - ``partial``
     - The core object model and lifecycle now closely follow the final API:
       configuration snapshots, Initiate, Listen, unicast and ASM Rendezvous,
       Send and Receive completion, graceful Close, Abort, and group
       entanglement are section-tested. Framer stacks and lifecycle behavior
       are also implemented. Replay-safe QUIC early data is covered for
       streams and DATAGRAMs. Message reliability contradictions and
       duplicate Endpoint additions have regression tests. Unicast UDP receive
       ECN, per-datagram DSCP, and send and receive caps on unframed
       unicast UDP, multicast in its active direction, TCP/TLS, QUIC streams
       and QUIC DATAGRAMs have receiver-side tests.
       TCP and QUIC partial Final Sends and directional limits have regression
       tests. Some transport and advanced security property effects remain incomplete.
   * - RFC 9623
     - ``partial``
     - Candidate gathering and racing, TCP/UDP/TLS mappings, generic cached
       state, multicast, and a live QUIC association model with session
       tickets, validated handover, and measured performance state provide a
       useful implementation skeleton. Pluggable dynamic System Policy feeds
       future path gathering, live Listener bindings, active-Connection
       advisories, and automatic validated QUIC handover. Native Linux netlink
       and BSD routing-socket events drive policy refreshes. Policy-supplied
       DNS views support interface-bound plain DNS, strict DNS over TLS
       and strict DNS over HTTPS on Linux and macOS. Linux also discovers plain and named strict TLS
       resolvers from systemd-resolved and Darwin reads configd's
       interface-scoped unicast resolver table. Cross-Initiate QUIC stream
       reuse is an opt-in extension only. Reuse of entire socket pools, native multipath,
       broader throughput estimation, and several optional transport mappings remain
       absent or shallow.

Latest correctness fixes
------------------------

1. **Groups, ciphersuites and signature algorithms.** Candidates enforce the requested suites
   or are ineligible. TLS/TCP excludes TLS 1.3 if its provider cannot
   narrow the enabled suites sufficiently; QUIC sets aioquic's actual TLS
   allowlist. ``tests/test_cipher_policy.py`` checks negotiated suites and
   disjoint lists with local non-TAPS peers in both endpoint roles.
   Explicit groups and signatures use a per-context pyOpenSSL provider
   for TLS/TCP and per-association aioquic controls for QUIC. Providers
   without the required controls are excluded. ``tests/test_handshake_policy.py``
   checks IPv4 and IPv6 handshake messages for TLS 1.2, TLS 1.3 and QUIC,
   incompatible peers, filtering, session tickets and live association reuse.
   See `RFC 9622 Section 6.3.5 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.3.5>`__.
2. **Partial Final delivery.** A Final message can be continued using its
   MessageContext. Plain TCP and QUIC stream FIN follow the last part, not
   the first. A distinct subsequent Send fails. A TCP peer can still reply
   after receiving FIN. See ``tests/test_tcp_final.py`` and
   ``test_quic_bidirectional_half_close_allows_peer_reply``.
   ``tests/test_partial_stream_sends.py`` also interrupts the second Send
   of a multipart Message with a later Message queued. Plain and framed
   TCP, TLS/TCP and QUIC loopback tests compare callbacks with event
   history, verify provider byte counts and check recovery. QUIC tests
   distinguish 24 bytes accepted locally from 8 delivered to the peer.
3. **Directional read-only properties.** Sending or receiving a completed
   Final disables the corresponding direction. Read-only maximum Message
   sizes are zero in unavailable directions, including after Close. These
   API results are distinct from transport limits for already-queued Sends.
4. **Rate bounds in both directions.** Unframed TCP, TLS/TCP and QUIC streams enforce
   separate rolling application-byte budgets. Unframed unicast UDP and QUIC DATAGRAMs enforce
   a send cap on complete datagrams and a receive cap on payload delivered
   to the application. UDP tests cover explicit partial delivery, oversized
   complete Receives, cancellation, bounded per-peer queues and counted drops.
   Unframed multicast receivers also enforce the receive cap. A native
   any-source IPv4 loopback test uses two independent socket publishers to verify
   pacing, burst ordering, queue overflow, cancellation by timeout, and live
   changes to a shared cap with independent per-source budgets. A native multicast publisher
   enforces the send cap on whole payloads. An independent IPv4 loopback
   socket observes paced datagrams, recovery after an oversized Send, and
   no payload from expired or aborted Sends. Framed TCP and TLS/TCP enforce
   the send cap on whole application Sends without charging frame headers.
   Independent stream peers decode the data; shrinking frames, expiry before
   framing, control writes, live cap changes and an accepted TCP Connection
   have regression tests. On receive, framed TCP/TLS caps decoded bytes at
   application delivery. Independent TCP and TLS peers exercise coalesced
   frames, partial delivery, cancellation, live changes and graceful TLS
   shutdown. Listener backpressure and decoded queue bounds have loopback
   coverage. Framed unicast UDP counts application bytes on Send and decoded
   bytes on Receive. Independent IPv4 and IPv6 socket peers verify pacing;
   regressions cover encoded size changes, cancellation, bounded queues and
   isolation between Listener peers. Independent IPv4 multicast loopback
   sockets verify framed publisher pacing and recovery after wire-size
   rejection, and framed listener pacing and cancellation per source.
   A stalled decoder does not delay a second publisher. A simulated busy
   publication tests live cap changes and expiry before a real socket retry.
   Framed QUIC streams charge the original Send once at provider admission
   and count decoded bytes on delivery. A stock aioquic peer verifies the
   encoded bytes and pacing across clones; listener tests cover coalesced
   frames, partial Receives and cancellation. A suspended decoder or an
   overflowing decoded queue affects only its stream.
   Framed QUIC DATAGRAMs charge the original payload at packetization and
   decoded bytes at Receive. A stock aioquic peer verifies that expansion
   beyond the wire limit leaves the next Send's allowance intact and that
   a blocked DATAGRAM channel does not stall sibling streams. Loopback
   regressions cover provider stalls, cancelled Receives, bounded decoder
   queues, partial delivery, and capped session resumption.
   QUIC loopback tests exercise independent clone budgets, live changes,
   rate-blocked Send expiry and Abort, cancelled Receives, draining an
   outstanding Receive after peer FIN and graceful close, and session resumption.
   TCP/TLS Receive tests
   cover active and accepted sockets, cancellation, EOF, TLS close_notify,
   independent clone budgets and waking a blocked Receive after a change.
5. **Per-datagram capacity override.** IPv4 and IPv6 socket peers observe
   inherited, overridden, explicitly default and restored DSCP values. Tests
   exercise both socket roles and combine an override with a DF request.
   Listener peers report a per-packet policy, not an unsupported socket
   setting. Rate-limited Sends retain their original explicit or inherited
   profile when the initiating socket's baseline changes during the wait.
   Native multicast publications also preserve the Send's profile across
   a blocked retry, restoring the live default before yielding.
6. **External PSKs.** TLS/TCP supports an external key and identity on
   Python 3.13+ builds with PSK callbacks. ``tests/test_external_psk.py``
   exercises IPv4 and IPv6 with TLS 1.2 and TLS 1.3, both roles, rejection,
   rotation, ticket isolation, cancellation, redaction and one offer per
   race. No PSK support is claimed for QUIC. Missing identity, unsupported
   policies, generic algorithm lists and non-callable signer handles fail
   closed. See `RFC 9622 Section 6.3.7 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.3.7>`__
   and `RFC 9623 Section 5.3 <https://www.rfc-editor.org/rfc/rfc9623.html#section-5.3>`__.
7. **Certificate bundles and trust anchors.** TLS/TCP and QUIC select
   compatible RSA and ECDSA chains per handshake. QUIC loads all configured
   anchors, not just the first file. ``tests/test_certificate_bundles.py``
   inspects peer certificates over IPv4 and IPv6 with TLS 1.2, TLS 1.3 and
   QUIC. It tests concurrent selection, mutual authentication, client
   rejection, encrypted keys, rotation at unchanged paths, resumption and
   live association isolation. Multiple chains for the same key type on
   one transport are not supported. See
   `RFC 9622 Section 6.3.2 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.3.2>`__.
8. **External signing.** A certificate-only bundle can delegate RSA-PSS
   or ECDSA signatures to a synchronous provider. ``tests/test_external_signing.py``
   exercises TLS 1.2 and 1.3 via GnuTLS and QUIC via aioquic over IPv4 and
   IPv6. Tests cover mutual authentication, peer selection, signer refusal
   and cancellation, invalid signatures, rotation and session isolation.
   The signer is a software test device, not a physical HSM. See
   `RFC 9622 Section 6.3.8 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.3.8>`__.
9. **TLS/TCP Listener session management.** OpenSSL 3 ticket callbacks
   enforce explicit capacity and lifetime limits on the server. Native
   keys are isolated by binding and can be rotated together without
   interrupting accepted Connections. ``tests/test_tls_listener_sessions.py``
   checks IPv4 and IPv6 with TLS 1.2 and 1.3, both endpoints' resumption
   flags, concurrent clients, cross-view isolation, rollback, timer cleanup
   and a stock client's attempt to resume mutual authentication.
   See `RFC 9622 Section 6.3.6 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.3.6>`__.

Previously fixed findings
-------------------------

All five findings have regression coverage. The first three are covered by
``tests/test_security_and_path_selection.py``.

1. **Fixed: implicit plaintext fallback.** Required security is the default.
   Only explicit disabled or opportunistic mode admits cleartext. A loopback
   peer test checks the application bytes, not just the candidate names
   (`RFC 9621 Section 3.3 <https://www.rfc-editor.org/rfc/rfc9621.html#section-3.3>`__).
2. **Fixed: TLS version allowlist.** The template controls version bounds on
   TLS/TCP and eligibility of QUIC. Unknown versions fail rather than widening
   the range. Tests cover shared and isolated contexts and a real version
   mismatch (`RFC 9622 Section 6.3.1 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.3.1>`__).
3. **Fixed: hard path constraints admitting an unknown path.** Candidate
   selection and Listener bindings reject unproven interface/PvD constraints.
   Requiring a temporary source excludes IPv4 and unclassified IPv6 sources.
   An IPv6 policy provider has to supply per-address metadata for this
   selection (`RFC 9622 Section 6.2.13 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.2.13>`__).
4. **Fixed: inherited reliability on an unreliable transport.**
   Inherited and per-call ``msgReliable`` values are checked against the
   selected stack, not against application defaults. Loopback tests cover
   one ``SendError``, no invalid UDP datagram, and a successful subsequent
   Send. Resumed QUIC connections also check reliability before a 0-RTT
   write on either a stream or a DATAGRAM channel
   (`Section 9.1.3.7 <https://www.rfc-editor.org/rfc/rfc9622.html#section-9.1.3.7>`__).
5. **Fixed: duplicate Endpoint additions.** Both Connection add actions
   ignore matching identifiers within a call and across calls. Different
   ports or interface qualifiers remain distinct. New Endpoints are still
   cloned, and removal uses the same comparison as addition
   (`Section 7.5 <https://www.rfc-editor.org/rfc/rfc9622.html#section-7.5>`__).

RFC 9621 audit
--------------

.. list-table::
   :header-rows: 1
   :widths: 28 14 58

   * - Architecture area
     - Status
     - Evidence and remaining work
   * - Event-driven object model
     - ``verified``
     - ``Preconnection``, ``Connection``, ``Listener``, and
       ``ConnectionGroup`` expose asynchronous actions, callbacks, waiters,
       and ordered lifecycle events.
   * - Message-oriented transfer
     - ``partial``
     - Message contexts are snapshotted at Send, and batching, expiration,
       correlation, partial delivery, message boundaries, and receive
       metadata are covered. Several requested Message Properties cannot yet
       be enforced by all selected transport backends.
   * - Flexible protocol and path choice
     - ``partial``
     - TCP, UDP, TLS/TCP, optional QUIC, and multicast participate in
       selection. Explicit local endpoints participate in candidate bindings,
       dynamic policy providers can supply current interface addresses, and
       QUIC can validate and hand over a live association to a new local path.
       Hard interface/PvD constraints reject unproven paths, including
       hostname lookups without an eligible scoped resolver. Active unordered
       TCP, TLS/TCP, UDP and QUIC stream pools can use several interfaces concurrently.
   * - Property-driven stack selection
     - ``partial``
     - Candidate filtering and ordering use final RFC names, defaults, and
       profiles. Some properties are still storage-only, so a preference can
       describe behavior that a selected backend does not fully implement.
   * - Security requirements
     - ``partial``
     - Explicit confidentiality requirements exclude plain TCP and UDP. TLS/TCP and QUIC
       verify the requested peer identity, and certificate pins are checked
       separately from PKI trust in live local tests. Security modes and
       version, group, signature and ciphersuite restrictions constrain
       candidate eligibility. Both transports support multiple CA files
       and mutual certificate authentication. External PSKs require TLS/TCP with PSK
       callbacks. External certificate signing requires provider support.
   * - Peer independence from TAPS
     - ``verified``
     - TCP, UDP, TLS, QUIC, and multicast use ordinary wire protocols and do
       not require the peer to expose a TAPS API. Tests include plain socket
       peers, OpenSSL, Apple Network.framework TCP and TLS, a stock
       aioquic server, and quic-go acting as both client and server.
       The quic-go peer is independent of both PyTAPS and aioquic.
   * - Monitoring
     - ``partial``
     - Bounded Connection and Listener event history, lifetime event counts,
       health summaries, policy snapshots,
       path advisories, and monitoring subscriptions exist. Dynamic policy
       generations notify subscribers and selected-interface withdrawal gives
       active Connections a non-destructive SoftError and path advisory.
       Default-route and available link-state data are refreshed immediately
       from native Linux netlink and BSD routing-socket invalidations, with
       burst coalescing and polling fallback. Platform metering is available
       in some providers; battery and radio feeds are not integrated. There
       is no requirement here to retain every diagnostic event indefinitely.
   * - Cached state
     - ``partial``
     - ``ConnectionContext`` records protocol and path outcomes and influences
       future ordering. QUIC client and server session tickets use bounded,
       expiring, policy-bound, single-use caches. Authenticated TLS/TCP
       clients likewise cache sessions by endpoint, identity and trust policy.
       Bounded TLS/TCP Listeners share capacity, not ticket keys, across bindings.
       A bounded performance cache
       averages and separately expires per-network/path/endpoint/protocol RTT,
       establishment latency, and success history; live QUIC feeds all three
       and equivalent future candidates use the result. TCP and TLS/TCP
       contribute kernel RTT and variation on Linux and macOS, and measured
       send and receive throughput on both where the kernel counters are available.
       Unicast and multicast UDP contribute observed receive throughput
       separately for each peer with kernel timestamps. On wildcard and
       multicast listeners each datagram also needs kernel evidence of
       its destination and incoming interface. QUIC associations contribute observed
       aggregate STREAM and DATAGRAM throughput independently by direction.
       Scoped DNS answers honor record and alias TTLs. Linux manages TCP Fast
       Open cookies outside PyTAPS. Persistence and subnet aggregation are absent.
   * - Cache and session isolation
     - ``verified``
     - Independent Initiate calls with ``isolateSession`` receive separate
       PyTAPS-managed contexts, while clones and members of the same isolated
       group continue to share that group's context. TLS/TCP and QUIC sessions are not
       copied into a newly isolated context, and neither is performance
       history. Session isolation preserves System Policy and the
       Preconnection's security constraints.
   * - Multistreaming and multipath
     - ``partial``
     - QUIC clones support bidirectional and unidirectional streams plus
       association-wide datagrams in one group. QUIC ``Handover`` validates a
       new local path, rolls back failures, and propagates PathChange across
       the group. Concurrent path scheduling is available for unordered
       pools, including QUIC streams on independent associations, not for
       individual QUIC associations.

RFC 9622 audit
--------------

Endpoint and pre-establishment objects
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 27 14 59

   * - API area
     - Status
     - Evidence and remaining work
   * - Endpoint model
     - ``verified``
     - Each Endpoint stores at most one identifier of each type. Hostname, IP,
       port, service, interface, protocol qualifier, STUN server, and explicit
       multicast group/source/hop-limit methods are represented and
       validated. Repeated setters replace the identifier.
   * - Endpoint collections
     - ``verified``
     - ``Preconnection`` accepts arrays of Local and Remote Endpoints, and add
       operations append distinct cloned Endpoints. Empty Remote Endpoint
       arrays and wildcard Local Endpoints are supported where the action
       permits them. Section 7.5 additions to existing Connections ignore
       already-known Endpoints (finding 5). Live AddLocal, RemoveLocal,
       AddRemote and RemoveRemote affect pool scheduling and handover.
       ``tests/test_live_endpoints.py`` checks IPv4 and IPv6, inactive
       and last-usable withdrawals, clone isolation, VPN scope, in-flight
       Sends, cancellation and cleanup across TCP, TLS/TCP, UDP and QUIC.
       A transport unable to switch aborts on active withdrawal.
   * - Configuration snapshot
     - ``verified``
     - Constructor inputs use call-by-value semantics, and Initiate, Listen,
       and Rendezvous snapshot Endpoints, Transport Properties, Security
       Parameters, Message defaults, callbacks, and Framer configuration.
       Later Preconnection mutation does not alter created objects.
   * - ``Initiate``
     - ``partial``
     - Candidate selection, racing, pre-Ready Send queueing, completion, and
       establishment errors exist, and explicit Local IP/interface
       constraints reach socket bindings. Path/protocol/remote branches resolve
       and race independently, with winner-only state commitment and complete
       sibling cancellation. Explicit SRV, SVCB and HTTPS services derive
       targets, ports and addresses. RFC 9460 mappings select compatible
       TLS/TCP and QUIC candidates without changing the peer identity.
   * - ``InitiateWithSend``
     - ``verified``
     - The API rejects partial messages, snapshots the Message Context, and
       produces one completion event. QUIC stream and DATAGRAM candidates can
       transmit a ``safelyReplayable`` Message in genuine 0-RTT. Opt-in
       Linux TCP Fast Open tracks accepted bytes per candidate and sends
       only the winning stream's remaining suffix. Unsafe Messages wait
       for establishment. Rejected QUIC early data
       discards speculative association state and completes the queued Send
       once on a fresh authenticated association.
   * - ``Listen``
     - ``verified``
     - Listeners enforce optional Remote Endpoint constraints, decrement and
       reset the New Connection Limit, emit ``EstablishmentError`` only after
       all candidates fail, deliver established Connections without a
       duplicate Ready event, and stop without closing accepted Connections.
       Real optional-backend coverage is assessed separately below.
   * - ``Rendezvous``
     - ``partial``
     - Unicast Rendezvous returns and emits exactly one winning Connection, suppresses
       Ready and ConnectionReceived for that result, waits for the first
       Message on connectionless transports, and is tested between two live
       loopback peers. The implementation uses dual Listen/Initiate with
       deterministic collision resolution. Resolve can use a UDP STUN
       Binding response to return a server-reflexive address and port.
       The same Preconnection retains the discovery socket through signaling
       and uses it for the first peer Message and replies. With per-peer opt-in,
       it also sends authenticated STUN reachability checks from that socket
       while listening. A filtering fixture drops peer-first traffic until
       the retained socket sends to the application path, then verifies one
       winning Connection and first-Message delivery without control leakage.
       A separate translated-port fixture tests socket continuity without port preservation; a two-host
       IPv4 run also verified both directions on a directly routed path
       with shared and distinct remote UDP ports.
       There is no ICE negotiation, TURN relay, or same-port TCP simultaneous open.
   * - Multicast Rendezvous and receive groups (Sections 6.1.1 and 6.1.5)
     - ``verified``
     - One remote ASM group, optionally paired with a matching local group,
       returns a send-only Connection and a live Listener without waiting for
       the first packet. An SSM Local Endpoint reports EstablishmentError.
       Each publisher address and port gets its own receive-only Connection
       in the Listener's shared group. Native IPv4 and IPv6 macOS loopback
       tests in ``tests/test_multicast_rendezvous.py`` exercise concurrent
       publishers, live property propagation, close and rejoin, group shutdown,
       and socket cleanup and retry after interrupted publication setup.
       Controlled bindings cover early arrivals, peer limits, timeout and
       cancellation. This is not a cross-host multicast interoperability test.

Properties and groups
~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 27 14 59

   * - API area
     - Status
     - Evidence and remaining work
   * - Selection Property catalog
     - ``verified``
     - The complete Section 6.2 catalog, including
       ``perMsgReliability``, is represented with case-insensitive validated
       names and values. Unknown names and invalid values are rejected.
   * - Selection Property defaults
     - ``verified``
     - Section 6.2 defaults are tested property by property, including the
       action-specific ``useTemporaryLocalAddress`` and ``multipath`` defaults
       for Initiate, Listen, and Rendezvous.
   * - Interface and PvD instances or types
     - ``verified`` for outbound unicast selection
     - Sections 6.2.11 and 6.2.12: named and type selectors share the same
       eligibility and ranking rules. ``tests/test_path_types.py`` covers
       conflicts, absent metadata, metering, IPv4/IPv6 DNS isolation, live
       policy changes and competing TCP, TLS/TCP and QUIC paths. Linux
       routing marks verify the selected view. Classification depends on
       OS or administrator metadata; it does not install forwarding rules.
   * - Temporary IPv6 sources
     - ``verified`` for outbound TCP, TLS/TCP and QUIC
     - `RFC 9622 Section 6.2.13 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.2.13>`__:
       ``tests/test_temporary_ipv6.py`` checks all four levels, unknown
       metadata, rotation, expiry, scoped DNS and racing. Loopback peers
       observe actual native stable and temporary sources on Linux and
       macOS. ``tests/interop/linux_temporary_ipv6.sh`` also exercises
       kernel deprecation and removal on a disposable link. macOS rotation
       and expiry use controlled policy updates and deadlines. Hosts without
       an address pair skip the live pair tests. PyTAPS does not generate
       privacy addresses or guarantee a different source per Connection.
   * - Transport Property profiles
     - ``verified``
     - All Appendix B.2 profiles use the exact RFC values. The unreliable
       datagram profile also supplies its ``safelyReplayable`` Message
       default.
   * - Selection Property immutability
     - ``verified``
     - Established Connections expose selected results as read-only values and
       reject attempts to mutate Selection Properties.
   * - Connection Property catalog
     - ``partial``
     - The complete Sections 8.1 and 8.2 tables, defaults, types, and enum
       values are represented and tested. TCP keepalive and reliable-delivery
       timeout requests are applied to OS socket options where available, and
       capacity profiles map to DSCP on TCP, TLS/TCP, unicast and multicast
       UDP senders and QUIC associations. For Section 8.1.6, ``tests/test_tcp_dscp.py``
       checks all six profile codepoints on IPv4 and IPv6 TCP and TLS/TCP
       payload packets. Live changes and resets propagate between initiating
       clones, while accepted sockets retain independent settings. Socket
       verification and packet capture are distinct from router treatment.
       Unframed TCP, TLS/TCP and QUIC streams enforce maximum send and
       receive rates on application bytes in rolling one-second intervals.
       The receive measurement is admission into an outstanding Receive, not
       IP ingress or the size of an indivisible callback. Controlled clock
       and live tests cover backlog, cancellation and independent clone
       budgets. Unframed unicast UDP and QUIC DATAGRAMs enforce maximum send rate on whole
       datagrams and maximum receive rate at application delivery, with
       independent budgets and bounded queues per Connection.
       Unframed multicast receivers enforce the same delivery cap per source
       address and port; unframed multicast publishers enforce the send cap
       at successful publication, including after a would-block retry.
       Framed TCP and TLS/TCP bound the original byte payload at write time,
       not its encoded size; each application Send must fit in one window.
       On receive the cap counts decoded bytes; oversized frames can be read
       incrementally without discarding the head. Framed unicast UDP enforces
       the same payload accounting on complete datagrams, validates encoded
       size separately and bounds decoder queues per peer. Framed multicast
       publishers charge original payload only on successful publication;
       framed receivers pace decoded bytes independently per source.
       Framed QUIC streams enforce both caps per stream, including when
       the encoded frame spans multiple provider writes. Framed QUIC
       DATAGRAM channels enforce both caps independently of sibling
       streams, while checking the encoded datagram against the negotiated
       QUIC payload limit.
       TCP and TLS/TCP apply ``connTimeout`` (Section 8.1.3) independently
       per socket. ``tests/test_tcp_timeout.py`` covers IPv4 and IPv6 ACK
       loss, a peer advertising a zero window, recovery, live changes and
       clone isolation. Linux uses TCP_USER_TIMEOUT. Darwin uses a
       whole-second retransmission timeout and monitors blocked sends
       where XNU exposes the required counters. Kernel timer granularity
       applies. This does not advertise an RFC 5482 timeout to the peer.
       QUIC streams enforce ``connTimeout`` (Section 8.1.3) independently
       using contiguous acknowledgment progress and a group-wide duration.
       Live loopback tests in ``tests/test_quic_integration.py`` cover lost
       ACKs, recovery after packet loss, partial progress, live changes,
       a flow-blocked Send and Close, and isolation from idle time, local
       rate waits, sibling streams and DATAGRAM loss.
       Keep-alive (Sections 6.2.10 and 8.1.4) uses kernel probes on TCP
       and TLS/TCP and one idle PING timer per QUIC association. Live
       changes to either timeout suppress probes when the keep-alive
       interval exceeds the delivery timeout. Loopback captures in
       ``tests/test_tcp_metrics.py`` check zero-payload probes at the
       prior sequence number. Peer-decoded QUIC PINGs cover short idle
       lifetimes, activity across clones and DATAGRAMs, and stalled
       stream delivery despite acknowledged PINGs. Tests also check
       timer ownership across handover and teardown.
       Unsupported requests for RFC 5482 TCP User Timeout advertisement
       and concurrent policies outside supported active pools are rejected
       explicitly without closing an established Connection. UDP receive
       checksum minima are enforced or the candidate is excluded;
       Section 8.1.8 minimum rates guide candidate selection across all
       profiles but do not reserve bandwidth. Some platform-specific
       effects remain advisory.
   * - Read-only properties
     - ``partial``
     - State, send/receive capability, endpoints, protocol, Message defaults,
       sequence values, and useful limits are exposed. The selected
       mode-specific capability set, per-property support classification,
       applied OS effects, and actual bound socket Endpoint are also exposed.
       Sections 8.1.11.4-6 distinguish the unfragmented-send estimate from
       the two directional limits. ``tests/test_message_limits.py`` covers
       asymmetric QUIC DATAGRAM advertisements, zero and absent support,
       lengthless frames, handover, Final and Close, and full-size IPv4
       and IPv6 UDP datagrams on initiating and accepted Connections.
       QUIC and TCP stream FIN tests verify independent half-close.
       QUIC DATAGRAM send limits follow the association's discovered UDP
       payload budget. The receive ceiling does not
       measure the peer's path MTU or predict arbitrary Framer expansion.
   * - ``ConnectionGroup``
     - ``partial``
     - Every Connection Property except ``connPriority`` is entangled;
       Message Properties remain per Connection. Peer-created member limits,
       shared isolated context, group Close, and group Abort are tested.
       Property mutation validates every member before applying an entangled
       change and rolls the whole group back if a backend rejects it.
       Six sender-side schedulers order queued group Messages at group
       flush or EndBatch (see ``tests/test_rfc9622_group_scheduler.py``).
       Real TCP tests exercise active and accepted Connections: while one
       socket is paused, its sibling makes progress; the paused member
       expires stale sends and resumes in order or aborts. Ordinary
       unbatched Sends dispatch directly. Independent receiver measurements
       over a shared, rate-limited loopback FIFO verify equal and proportional
       payload bandwidth (including reversed weights) for queued UDP and for
       queued and ordinary Sends on cloned QUIC streams. Stream admission
       shares the association's congestion window under contention. On one
       established QUIC association, Fair Capacity and WFQ also schedule
       new STREAM and DATAGRAM bytes at packet construction (RFC 9622
       Sections 8.1.2 and 8.1.5; RFC 9221 Section 5.1). The mixed matrix in
       ``tests/test_quic_mixed_scheduler.py`` measures equal, 2:1 and 10:1
       shares and live reversals, with loss, blocked credit and idle members.
       Other policies order queued Messages only. The two-socket
       TCP test records receiver goodput during overlap; the Linux namespace
       matrix independently delays or drops packets for either member on a
       shared 8 Mbit/s bottleneck. These are not end-to-end share guarantees.
   * - ``Clone``
     - ``verified``
     - Clones preserve group entanglement and isolated context.
       TCP and TLS/TCP clones actively open a new socket to the selected
       peer, including from accepted Connections. IPv4 and IPv6 loopback
       tests check source-port selection, reverse opens, refusal, failed
       TLS handshakes, rollback of live group settings, Framer cancellation
       and shutdown of pending and established members. Failed handshakes
       do not create Listener groups. See ``tests/test_tcp_clone.py``.
       Initiated and accepted unicast UDP clones use separate sockets to
       the selected peer. IPv4 and IPv6 tests cover ephemeral and fixed
       ports, independent delivery, shared rate settings, group shutdown
       and cleanup after bind, Framer or property failures. See
       ``tests/test_udp_clone.py``.
       Live QUIC tests mix bidirectional streams, unidirectional streams, and one raw
       datagram Connection on one association, clone a stream from the
       datagram member, and cover duplicate-datagram Clone failure. Concrete
       QUIC stream and DATAGRAM selection uses the RFC-compliant
       implementation namespace ``_pytaps`` because no IETF-stream RFC defines
       standard properties for those choices.
       IPv4 and IPv6 multicast receiver clones share the subscription and
       publisher's ingress measurement, not delivery queues or Framer state.
       Local clones emit Ready without consuming a Listener or peer slot.
       See ``tests/test_multicast_clone.py``.
       Multicast sender clones open independent publications. IPv4 and
       IPv6 tests check the source port of each received payload, fixed
       port conflicts, shared property rollback, cancellation during
       setup and paced Sends, and port release on individual and group
       shutdown. See ``tests/test_multicast_sender_clone.py``.

Data transfer and lifecycle
~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 27 14 59

   * - API area
     - Status
     - Evidence and remaining work
   * - Message Property catalog
     - ``partial``
     - All ten Section 9.1.3 send Properties have exact defaults,
       case-insensitive validated names, types, and enumeration values. Useful
       receive metadata and per-property backend support classifications are
       also represented. Explicit values override inherited defaults even when
       equal to the RFC default. Candidate filtering and Send enforce UDP
       replay safety, ordered-delivery contradictions, and QUIC 0-RTT replay
       safety. Checksum, capacity, fragmentation, and segmentation effects
       depend on the backend. Unicast and multicast UDP expose per-packet ECN
       for IPv4 and IPv6; Not-ECT (zero) is distinct from missing metadata.
       QUIC reports received ``isEarlyData`` metadata.
   * - ``Send``
     - ``verified``
     - Send snapshots its Message Context, queues while Establishing,
       preserves action ordering, checks expiry, and emits exactly one of Sent,
       Expired, or SendError even when a backend raises or reports a duplicate
       result.
   * - Partial ``Send``
     - ``verified``
     - Continuations retain Message identity and context, and invalid
       context-free partial sends are rejected. Partial Final delivery is
       tested on TCP and QUIC streams. UDP and QUIC DATAGRAM assemble parts
       into one datagram with bounded buffering and one outcome per Send.
       Loopback peers verify the boundary and recovery after exceeding the
       combined size limit. Tests cover expiry before the last part, expiry
       while waiting for QUIC send capacity, Close, and Abort. Stream tests
       exercise backpressure, peer reset, local cancellation and Abort,
       QUIC delivery timeout, graceful drain, same-stream recovery before
       commitment and isolation after a prefix. A partial failure reports
       local payload or encoded bytes per Send, not a peer delivery offset.
       These counts extend the outcomes in RFC 9622 Sections 9.2.2-9.2.3.
   * - ``Receive``
     - ``verified``
     - Awaitable and callback-driven receives, length validation, serialized
       reads, partial stream delivery, EOF completion, UDP ``maxLength``
       splitting, Message Context continuity, and receive metadata are
       section-tested.
   * - Event model
     - ``verified``
     - Ready, RendezvousDone, ConnectionReceived, EstablishmentError, Sent,
       Expired, SendError, Received, ReceivedPartial, ReceiveError, Closed, and
       ConnectionError have section-tested lifecycle ordering for the core
       actions.
   * - ``Close`` and ``Abort``
     - ``verified``
     - Graceful Close drains accepted Sends before transport shutdown. Abort
       fails pending Sends before ConnectionError, and both operations are
       idempotent and available for Connection groups. On a reliable QUIC
       stream, local Send completion alone is not delivery: Close keeps the
       stream registered until its bytes and FIN are acknowledged. A stock
       aioquic peer receives all 128 KiB and FIN on immediate last-stream
       Close, including with packet loss. Closing a flow-control-blocked
       stream does not block a sibling. Premature association shutdown or
       STOP_SENDING with unacknowledged bytes reports ConnectionError, even
       when the peer supplies error code zero. This confirms transport
       delivery, not a read by the remote application or DATAGRAM delivery.
   * - Framers
     - ``verified``
     - Per-candidate Framer stacks implement the RFC ordering in both
       directions. Start and Stop can send control data and defer Ready or
       Closed; Framer metadata is namespaced in Message Contexts; prepend,
       passthrough, receive-cursor delivery, and fatal candidate-local failure
       are section-tested. A live TCP client/server demo exercises the same
       path with metadata carried in a framing header.

Security and transport-specific behavior
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 27 14 59

   * - API area
     - Status
     - Evidence and remaining work
   * - TLS security
     - ``partial``
     - CA and identity loading, TLS versions, SNI, ALPN,
       and hostname identity verification are connected to real TLS contexts.
       A live local TLS test verifies matching and mismatching names.
       Explicit version allowlists survive session isolation. TLS/TCP and
       QUIC honor supported group, signature and ciphersuite restrictions
       without plaintext fallback or reuse across different policies.
   * - Local certificate bundles and trust anchors
     - ``verified``
     - PEM chains with inline or separate keys can be scoped to either
       transport. Peer signature offers select between RSA and ECDSA on
       both clients and listeners. Changing a secondary CA or rotating
       a listener chain prevents reuse under the old policy.
   * - Certificate pinning
     - ``verified``
     - Certificate pins are checked as exact leaf-certificate matches,
       independently of normal trust and hostname validation. Live TLS tests
       cover matching and mismatching pins. A live QUIC test covers matching
       and mismatching pins after normal CA and hostname validation.
   * - Security callbacks and advanced parameters
     - ``partial``
     - A synchronous trust callback receives peer certificate data and can
       veto establishment on clients and mutually authenticated listeners
       for TLS and QUIC. The identity callback
       can unlock an encrypted local key. A separate, synchronous
       signing callback delegates digest signing without loading a PEM
       private key. Opaque handles and untyped algorithm lists are rejected.
       Async signers and interruption during a device call are unsupported.
       Session-cache capacity and lifetime constrain TLS/TCP clients,
       managed TLS/TCP Listeners and QUIC ticket caches.
   * - Multicast
     - ``partial``
     - Optional mcrx/mctx bindings provide real sender and receiver paths.
       Group, source, hop limit, and interface are represented through the
       final Endpoint API. Cross-platform behavior depends on optional native
       bindings.
   * - QUIC association services
     - ``verified``
     - A TAPS Connection maps to a QUIC stream, mixed bidirectional and
       unidirectional clones share their peer association, and inbound streams
       create grouped Connections with the correct local direction. The group
       survives an idle association between streams without retaining
       closed Connections or consuming peer admission slots. Live tests
       in ``tests/test_quic_lifecycle.py`` cover failed allocation, Framer
       rejection, cancellation at stream credit and startup, and group
       shutdown. The initiating side releases its association after the
       last member and pending open are gone, not simply the last stream.
       One raw RFC 9221
       datagram Connection can coexist on that association with negotiated
       limits and unreliable, unordered Message metadata. Concurrent Clone
       allocation, peer stream limits, bounded flow-control buffering,
       DATAGRAM size and queue bounds, member-local FIN/Abort/RESET_STREAM/
       STOP_SENDING, association-error fan-out, and resource cleanup are
       covered by live tests. Policy-bound session resumption, replay-safe
       ``InitiateWithSend`` 0-RTT for streams and DATAGRAMs, received
       ``isEarlyData`` metadata, and clean rejection fallback are also covered.
       Peer-created streams on an association opened only through active
       ``Initiate`` are rejected by this implementation; the standard
       ``ConnectionReceived`` event is delivered on a Listener.

RFC 9623 audit
--------------

RFC 9623 is implementation guidance. A ``missing`` item below can be an
intentional scope choice rather than an RFC 9621 or RFC 9622 violation.

.. list-table::
   :header-rows: 1
   :widths: 28 14 58

   * - Implementation area
     - Status
     - Evidence and remaining work
   * - Candidate tree
     - ``partial``
     - Explicit path, protocol, and unresolved Remote Endpoint branches resolve
       concurrently and feed independently staggered leaf attempts. A winner
       atomically commits its transport and cancels/reaps sibling attempts,
       resolver tasks, QUIC associations, and Framer stacks. Known unsatisfiable
       protocol-property sets fail before allocation (Section 3.1);
       not all path or security constraints are checked. For DNS SRV
       (Section 4.1.1.1), branches in the same view race weighted peers
       within one priority before considering backups. SVCB and HTTPS
       share this priority boundary across address families and transports,
       with a random order rather than SRV weights.
   * - Bounded gathering and racing (Section 12.2)
     - ``verified``
     - Per-Connection limits admit 32 initial branches, 16 targets per
       discovery, 16 addresses per family lookup and 256 total leaves.
       Eight lookup jobs and four attempts can run at once. Queued work
       holds its priority tier open. Per-job deadlines, fair scheduling
       and counters are covered by ``tests/test_racing_limits.py``.
       Tests use large DNS replies, simulated interface policies and
       loopback TCP setup, TLS ClientHello and QUIC Initial stalls.
       The two-interface wire check requires the Linux namespace fixture.
       Resolve enumerates in batches, not under the race's leaf cap.
   * - Endpoint gathering
     - ``partial``
     - Hostname resolution, interface addresses, multicast, and alternate
       remote hints exist. Resolve returns UDP STUN-derived server-reflexive
       local Endpoints and carries their bound sockets into UDP Rendezvous
       (see ``tests/test_rfc9622_stun.py``). Discovery alone does not
       establish reachability through endpoint-dependent filtering.
       Resolve and Initiate support local DNS-SD, SRV, the HTTPS service and explicitly
       mapped SVCB schemes using port-prefix naming. Other IANA service
       names use the local service database. Relays and proxies remain absent.
   * - Multiple views on one interface (Section 4.1.1.2)
     - ``verified`` for explicitly configured unicast views
     - ``tests/test_network_views.py`` covers split DNS, required PvDs,
       overlapping IPv4 and IPv6 destinations, independent DNS and session
       caches, selective withdrawal, cancellation and competing TCP, TLS/TCP
       and QUIC candidates. An isolated Linux test filters marked packets
       to check both DNS and data routing. Passive registration is covered
       separately below.
   * - Native provisioning domain discovery
     - ``partial``
     - An opt-in System Policy provider discovers OS-backed views from
       NetworkManager and macOS network services. A merged systemd-resolved
       link alone supplies only one view. ``tests/test_pvd.py`` checks
       overlapping IPv4 and IPv6 addresses, split DNS, isolation during
       withdrawal and network changes. Managed per-app VPNs and route
       installation are not implemented. Multicast discovery on a named
       view requires explicit policy permission.
   * - RFC 8801 Router Advertisements
     - ``partial``
     - A passive System Policy provider handles explicit and implicit
       PvDs, inner headers, PIO, RIO, RDNSS and DNSSL lifetimes, scoped
       address selection and DNS. ``tests/test_router_advertisement.py``
       covers multiple domains per link, malformed input, renewals,
       expiry, withdrawal and late DNS replies. Linux wire tests check
       query source addresses including a link-local resolver. OS next-hop
       configuration is outside this provider.
   * - RFC 8801 HTTPS Additional Information
     - ``partial``
     - Opt-in Section 4 discovery uses the advertising PvD's DNS and
       source addresses, validates certificate identities, JSON and PIO
       coverage, and handles sequence changes, expiry and backoff.
       ``tests/test_pvd_https.py`` checks isolation, failure limits,
       cancellation and refresh. Optional fields are advisory only.
       Source-specific next-hop enforcement still depends on OS routing;
       PyTAPS does not provision temporary addresses or verify the router.
   * - RFC 8801 DHCP association
     - ``partial``
     - Sections 3.4.1 and 3.4.2: accepted DHCPv4 and DHCPv6 leases from
       NetworkManager, SystemConfiguration or an explicit feed support
       per-link L-flag conflict handling, managed prefix matching, scoped
       resolvers and independent lifetimes. ``tests/test_dhcp.py`` covers
       renewal, expiry, withdrawal and DNS isolation. Native records without
       timestamps depend on OS refresh. PyTAPS does not negotiate leases,
       install routes or handle delegated prefixes.
   * - Local DNS-SD over multicast DNS
     - ``partial``
     - RFC 9623 Section 4.1.1.1: explicitly scoped local PTR, SRV, TXT,
       A and AAAA discovery supplies independent service targets to the
       bounded racer. Browse tracks changes, TTL expiry and goodbyes on
       each network attachment. ``tests/test_dns_sd.py`` covers IPv4 and
       IPv6 multicast with TCP, TLS/TCP and QUIC peers, policy and VPN
       isolation, cancellation and candidate limits. The two-link wire
       test requires the private Linux namespace fixture. Named views pin
       queries, results and candidates to the same attachment. Discovery
       skips ambiguous shared links rather than copying replies between
       view caches. This is a local
       client, not service publication, wide-area unicast DNS-SD, a proxy
       or a general-purpose mDNS responder.
   * - Per-path DNS and Happy Eyeballs
     - ``partial``
     - Initiate and InitiateWithSend race incremental A and AAAA results
       per path, protocol and target. The preferred family gets a 50 ms
       resolution window, separate from the adaptive connection stagger.
       Late answers interleave with queued addresses without interrupting
       active attempts. A refusal advances one slot, with a 10 ms floor
       between addresses of a target. Resolve still enumerates all results.
       ``tests/test_happy_eyeballs.py`` covers withheld, negative and late
       DNS answers, live TCP, TLS/TCP and QUIC failover, SRV/SVCB/HTTPS
       priority, VPN changes, cancellation and losing Framer cleanup.
       DNS push updates are not implemented.
       Linux and macOS use
       interface-bound DNS when policy supplies nameservers. Positive DNS
       TTLs apply per record family and attachment; an attachment change
       discards stale results. A hard DNS path constraint has no system
       fallback. System address lookups expose no TTL to PyTAPS.
       SRV and target address lifetimes are independent.
       ``tests/test_dns_srv.py`` covers dual-stack priority boundaries,
       weighted draws on cached answers, refusal and missing addresses,
       network changes, VPN isolation, TLS/TCP and QUIC peer identity,
       and cancellation of losing DNS queries and sockets.
       ``tests/test_dns_bindings.py`` exercises HTTPS and SVCB AliasMode
       and ServiceMode, independent TTLs, mandatory parameters, scoped
       address hints, ALPN and port selection, live protocol failover,
       authenticated fallback and cancellation. The mapping is limited to
       authenticated TLS/TCP and QUIC. ECH and speculative connections
       before a binding response are not implemented.
       For a required Linux path without an explicit view, systemd-resolved's
       per-link servers, domains and effective security policy are checked
       before use. Darwin checks the interface-scoped resolver table on
       discovery and revalidation, without borrowing the system default.
       Managed and per-app VPN resolver discovery, automatic DoH discovery and
       DNSSEC validation remain open.
   * - NAT64 and DNS64 (RFC 8305 Section 7)
     - ``verified`` for scoped IPv6-only paths
     - IPv4 literals and local fallback use attachment-scoped RFC 7050
       prefix discovery and RFC 6052 synthesis. Native or DNS64 AAAA
       answers precede last-resort A queries. ``tests/test_nat64.py``
       covers all six prefix layouts, positive and zero TTL, VPN isolation,
       changed networks, bounded racing and cancellation. The Linux TAYGA
       fixture verifies TCP, TLS/TCP and QUIC delivery to IPv4-only peers
       through a /96 translator. The DNS64 replies are controlled test
       answers. Cross-view synthesis and router-advertised prefixes are
       outside this scope.
   * - Strict DNS over TLS
     - ``verified``
     - Explicit resolver policy uses a numeric address, a separate DNS
       authentication name and system or private CA trust. Mixed plaintext
       and TLS server lists are rejected. ``tests/test_dns_tls.py`` covers
       IPv4 and IPv6 loopback TLS, interface binding, refusal, wrong names,
       untrusted certificates, no plaintext fallback, cache and network
       changes, cancellation, service discovery and incremental TCP,
       TLS/TCP and QUIC racing. Each query owns its TLS connection.
       Linux link-policy parsing is covered by ``tests/test_resolved.py``;
       native two-interface validation requires the private systemd-resolved
       CI fixture. Darwin DoT requires explicit policy.
   * - Strict DNS over HTTPS
     - ``verified``
     - Explicit interface and PvD policy supports RFC 8484 POST over
       HTTP/2 and HTTP/1.1 using an authenticated, bound TLS connection
       per lookup. There is no bootstrap lookup, proxy, redirect or
       fallback to a different DNS transport. ``tests/test_dns_tls.py``
       shares IPv4/IPv6 identity, isolation, TTL, network change, cancellation,
       service and Happy Eyeballs checks between DoT and both DoH versions.
       ``tests/test_dns_https.py`` covers HTTP age and cache controls,
       invalid replies, full DNS queues and late IPv4 failover under a
       one-attempt limit on TCP, TLS/TCP and QUIC. Two-interface validation
       needs the Linux namespace fixture. HTTP/3 and pooling are out of scope.
   * - Protocol gathering and filtering
     - ``partial``
     - Selection Properties filter mode-specific capability descriptions and
       rank only runtime-available backends. Value-sensitive constraints also
       prevent a send-capable profile from selecting UDP unless all Messages
       default to replay safe. Protocol-specific Properties configure a
       selected protocol but do not force its selection. Read-only
       support/effect maps distinguish enforced, advisory, platform-dependent,
       unsupported, no-op, and inapplicable properties. Eligibility also
       depends on the Preconnection's security mode and TLS versions.
   * - Listener implementation
     - ``partial``
     - TCP, UDP, TLS/TCP, optional QUIC, and multicast listener paths exist.
       UDP maps peers to separate Connections, and QUIC maps streams by peer
       association. Wildcard sockets follow operating-system changes, while
       interface-only TCP, UDP, TLS/TCP, and QUIC bindings reconcile address
       additions and removals from dynamic System Policy make-before-break
       with bounded retries. Named-interface multicast memberships likewise
       rejoin on address or network-identity changes without dropping the old
       membership before replacement succeeds. Retired QUIC sockets drain
       accepted associations before closing. Explicit addresses correctly
       remain constraints.
   * - Named PvD listeners (Section 4.7; RFC 9622 Section 7.2)
     - ``verified`` for TCP, TLS/TCP, unicast UDP and QUIC
     - ``tests/test_listener_views.py`` checks IPv4 and IPv6, per-view local
       and peer resolution, cancellation, same-address network changes,
       live rebinding and continued transfer by accepted peers on Linux and
       macOS. ``tests/interop/linux_listener_views.sh`` checks identical
       addresses and the same listener port on two isolated links. On one
       device, overlapping views use distinct ephemeral ports or reject
       ambiguous fixed ports. Routing marks alone cannot identify ingress.
   * - Named PvD multicast (Section 10.5)
     - ``verified`` for distinguishable memberships on Linux and macOS
     - ``tests/test_multicast_views.py`` checks IPv4 and IPv6 ASM and
       SSM, independent receiver groups, clone migration, publication
       binding, failed replacement, withdrawal and scoped publisher DNS.
       ``tests/interop/wildcard_udp.sh`` with ``--multicast-views``
       repeats the same publisher tuple on two isolated Linux links and
       moves the subscription. macOS tests replace the attachment on
       loopback. This does not verify physical VPN handover, automatic
       sender migration, or isolation of identical packets on one device.
   * - Message Framers
     - ``verified``
     - Framer events and actions are serialized per candidate. The
       implementation supports setup and teardown gates, pre-Ready and
       pre-Closed control writes, outbound and inbound stacks, cursor parsing,
       earmarked delivery, dynamic prepend, passthrough, and failure-driven
       candidate rejection.
   * - Dynamic system policy
     - ``partial``
     - Manual and provider-backed protocol, interface, PvD, and address-family
       snapshots are atomically applied and observable. A cancellable monitor
       discovers interface addresses, default routes, and available link
       state; derives route-scoped network identity; withdraws disappeared
       interfaces; changes future candidate and Listener paths; and advises
       affected active Connections without closing them. Linux netlink and BSD
       routing-socket invalidations trigger coalesced refreshes, while polling
       remains a safety net and failure fallback. Apple Network.framework adds
       push-driven path status, interface type, expensive-path metering, and
       Low Data Mode constraints; NetworkManager adds configured or inferred
       metering on Linux. Battery, radio-technology, broader operating-system,
       and administrative policy integrations remain platform work.
   * - Protocol and performance caches
     - ``partial``
     - Generic success and failure histories influence ordering, and DNS
       results are scoped by path, protocol, and address family. TLS/TCP
       client sessions and QUIC tickets respect ConnectionContext isolation and security
       policy. A bounded, expiring performance cache averages RTT,
       establishment latency, and establishment success per network, local
       address, Remote Endpoint, and protocol. Live QUIC acknowledgement and
       establishment state feeds the cache, as do TCP and TLS/TCP kernel
       estimates. Candidate path/endpoint ordering and racing delays consume
       matching history without overriding required path constraints.
       Both low-latency profiles use fresh smoothed RTT to break ties;
       the non-interactive profile also prefers lower known variation at
       equal RTT. Unknown variation is kept distinct from measured zero in
       both cache summaries and ranking.
       Capacity-Seeking races use recent send peaks for send-only and
       bidirectional traffic. Receive-only races break ties between otherwise
       equivalent paths or resolved addresses using receive peaks, leaving
       their order unchanged if any tied option lacks a fresh receive peak.
       Per Section 4.1.3, directional minimums break ties before
       profile-specific metrics across all profiles, not just Constant-Rate
       Streaming. Tests cover local paths, configured peers and resolved
       addresses, group updates, ambiguous measurements, required interfaces
       and secure protocol eligibility. The Linux throughput runner measures
       asymmetric 4/12 and 12/4 Mbit/s TCP paths and checks the receiving
       listener for each race, including missing and expired evidence and
       fallback when neither path meets both minimums.
       Rates expire independently on a monotonic clock (five minutes by
       default, at most 64 per direction per cache entry). Subnet aggregation
       and persistent state are not integrated.
       Isolated Connections do not opt into the kernel's TFO cookie cache.
   * - Connection pooling (Sections 7.1 and 7.2)
     - ``partial``
     - An explicit ``pool_size`` distributes unordered, complete Messages
       over private TCP, TLS/TCP or UDP sockets or bidirectional QUIC streams
       on one or more associations. The application sees one Connection. Stream
       members require a Framer. ``tests/test_pool.py`` checks IPv4 and IPv6,
       reversed replies, PvD and peer authentication isolation, surviving
       member failover without replay, cancellation and cleanup. Automatic
       replacement clones a surviving member with bounded backoff. Tests
       cover authentication failure, loss of a required PvD during repair,
       stalled opens, aggregate rolling send and delivery limits, buffered
       replies and live cap changes. With ``multipath=Active`` and
       ``Handover``, a policy withdrawal triggers same-scope socket
       replacement or validated migration of the existing QUIC association.
       ``tests/test_pool_handover.py`` checks pending work, recovery, VPN
       withdrawal, rate budgets and cleanup. The Linux namespace fixture
       ``tests/interop/linux_quic_handover.sh`` drops and restores a virtual
       link and checks the peer-observed IPv4 and IPv6 sources.
       ``Aggregate`` and ``Interactive`` schedule complete Messages over
       independent TCP, TLS/TCP or UDP sockets or QUIC associations.
       ``tests/test_pool_multipath.py``
       checks live switches, byte weighting, path cost, isolation, property
       rollback, cancellation and shared budgets. ``tests/test_pool_links.py``
       measures delivery over 4 and 12 Mbit/s links with unequal delays and
       optional loss. UDP throughput and delay inputs in this test are
       application observations, not inferred transport feedback.
       ``tests/test_pool_clone.py`` checks RFC 9622 Section 7.4 across
       IPv4 and IPv6. Public clones own independent queues and private
       sockets or QUIC streams but share rate windows, policy and the
       public Connection Group. Tests cover partial setup, rollback,
       cancellation, recovery and last-owner cleanup. The Linux fixture
       checks both pools across link loss and a shared QUIC migration.
       It also checks peer-observed source changes on explicit Local
       Endpoint withdrawal with both links still available. Active socket
       pools can replace a withdrawn or failed peer with a compatible numeric
       Endpoint. ``tests/test_pool_remotes.py`` checks automatic failover,
       refusal and recovery, concurrent remote scheduling on one interface,
       promotion, cloned pools, VPN isolation, interrupted Sends, rate
       windows and teardown. The Linux relay fixture checks two distinct
       destination addresses on the same port for each family. UDP socket
       loss is signaled locally, not inferred from missing replies.
       QUIC can migrate a live association locally. A backup peer needs its
       own authenticated association, the same service identity and ALPN,
       and an authorized network path. Clones share a matching association
       per path, not streams or reply queues. Loss during migration can
       recover on a separately authorized path, never via a withdrawn VPN.
       Section 4.5 limits multiplexing to one Connection Group. Independent
       Initiates normally create separate associations even when TLS resumes.
       Only the nonstandard ``_pytaps.quicReuseAssociation`` extension permits
       two opted-in Initiates to share a live association across groups.
       ``tests/test_quic_reuse.py`` counts peer handshakes
       over IPv4 and IPv6 and checks policy and VPN separation, isolation,
       reservation failure, racing, cancellation and last-stream cleanup.
       Active migration, DATAGRAMs and incompatible packet settings require
       separate associations. Concurrent cold handshakes are not merged.
       ``tests/test_quic_pool_recovery.py`` verifies authenticated replacement
       after association loss, including shared recovery among cloned pools,
       same-interface network changes, VPN withdrawal, cancellation, rate
       budget preservation and no replay after an acknowledged wire prefix.
       This is a new association, not redirection of an existing stream
       or a promise to recover arbitrary application protocol state.
       Pools are bounded to 16 members each and cannot detect silent UDP loss.
   * - Path changes and migration
     - ``partial``
     - Advisories, path snapshots, and re-establishment suggestions exist.
       Dynamic interface withdrawal, selected-address withdrawal, and
       route-scoped network-identity changes produce a SoftError and path
       advisory without aggressively disconnecting a stateful transport.
       QUIC supports active local UDP rebinding with connection-ID rotation,
       PATH_CHALLENGE/PATH_RESPONSE validation, rollback, passive peer-path
       observation, group-wide PathChange, and automatic handover to a
       policy-ranked, constraint-compatible path when active multipath is
       requested. Named views retain their PvD, network identity, DNS
       routing and Endpoint constraints. The Linux private-link test
       observes IPv4 and IPv6 source replacement and interface changes
       with a stream and DATAGRAMs on one association. On Linux and macOS
       a UDP relay exercises validated port-only rebinding with an unchanged
       connection ID. This is a hint, not proof of NAT. A deliberate client
       migration rotating the ID is classified separately. Migration remains
       disabled when the Selection Property says so. Other migration-capable
       transport mappings and native multipath scheduling remain absent.
   * - TCP
     - ``partial``
     - Establishment, listening, transfer, partial delivery, EOF, and
       termination are real and locally integration-tested. Keepalive and
       local reliable-delivery timeout socket options and capacity-profile
       DSCP markings are applied where supported. On TCP and TLS/TCP,
       ``noFragmentation`` enables persistent, checked Linux path MTU
       discovery on demand. Unsupported sockets (including Darwin) and
       ``noSegmentation`` requests fail before framing, without disabling
       later Sends. ``tests/test_tcp_fragmentation.py`` checks both roles,
       framed and unframed data, IPv4 DF, IPv6 without Fragment headers,
       and packet lengths at Linux loopback MTUs 1500 and 1280.
       Active and accepted sockets
       sample Linux ``TCP_INFO`` or Darwin ``TCP_CONNECTION_INFO`` on establishment
       and subsequent I/O (at most once per second). Absent kernel measurements
       stay unknown; establishment latency is cached separately. Linux also
       measures acknowledged TCP payload bits per second across two consecutive
       busy, backlogged intervals. Application-limited, capped and materially
       receiver-window-limited intervals do not count. The cache exposes
       ``maxSendThroughputBps`` (unknown if absent) and ``sendThroughputSamples``.
       Linux also samples per-socket received TCP bytes before application
       reads. Two sustained ingress windows can populate ``maxRecvThroughputBps``;
       receive caps, sparse traffic and buffered drains do not qualify. TLS
       counts TCP payload including record overhead, not just plaintext.
       Darwin receive peaks use the public TCP byte counter bounded by newly
       delivered stream bytes, so duplicate payload cannot increase the
       estimate above delivered goodput. Darwin send peaks use unique TCP
       bytes acknowledged under sustained kernel backlog; they stay unknown
       without usable extended XNU counters. Neither measures general link
       capacity. For Section 5.3, ``tests/test_tcp_fastopen.py`` covers
       opt-in plain TCP on Linux, cookie acquisition and reuse, replay
       safety, fallback, partial early writes and racing. Other platforms,
       Framers and rate-capped sends use ordinary TCP. RFC 5482 User Timeout
       advertisement is absent. Keep-alive idle periods have kernel granularity;
       probe retry intervals and counts remain OS policy.
   * - UDP
     - ``partial``
     - Datagram establishment, listening, per-peer Connections, transfer,
       partial delivery, multicast variants, replay-safety enforcement, and
       capacity-profile DSCP markings exist. For Sections 8.1.6 and 9.1.3.8
       of RFC 9622, ``tests/test_udp_dscp.py`` checks all six profiles on
       IPv4 and IPv6 loopback packets, including live changes, concurrent
       Listener peers, ECN preservation and recovery after a failed send.
       On macOS, ``tests/test_multicast_dscp.py`` checks the same six profiles
       and all four ECN values on native IPv4 and IPv6 multicast publications.
       Receiver metadata and packet captures verify live changes, per-Message
       overrides and restoration. Marking is advisory and needs access to
       the publication socket; a binding without it still sends.
       Ordinary UDP enforces both
       no-fragmentation and no-segmentation per Message where the OS supports
       them. IPv4 loopback captures verify DF on initiating and shared Listener
       sockets, restoration for ordinary sends, and separate tests verify
       message-local size errors followed by successful delivery.
       Native multicast publishers also enforce both flags when the
       publication socket exposes the required control.
       ``tests/test_multicast_fragmentation.py`` verifies IPv4 DF and IPv6
       without Fragment headers, with and without Framer overhead, at Linux
       loopback MTUs 1280 and 1500 and macOS MTU 16384. One byte over the
       local interface limit produces a SendError without affecting the next
       datagram. This does not establish a path MTU for every receiver.
       Unicast and multicast UDP
       report per-datagram ECN when available (RFC 9622 Section 9.3.3.1).
       IPv4 and IPv6 loopback tests cover all four codepoints on initiators
       and Listener peers, absent metadata on the same socket, and delivery
       when ECN reporting is unsupported. ``tests/test_multicast_ecn.py``
       compares received Message metadata to captured IPv4 and IPv6 headers
       for both ASM and SSM on Linux and macOS. The native subscription owns
       membership; PyTAPS needs a readable UDP socket and packet information
       to expose ECN. On ordinary Linux IPv4 sockets a pre-bind filter
       rejects missing checksums; unsupported strict IPv4 candidates are
       excluded on macOS and for the native multicast receiver. Native IPv6
       sockets disallow mapped IPv4. See the checksum evidence below.
       On Linux and Darwin, sustained kernel-timestamped arrivals can publish
       a per-peer receive peak. Wildcard IPv4 and IPv6 sockets attribute
       arrivals to the packet's destination and incoming network attachment,
       not to the bind address or the last identifiable path. ASM and SSM
       use the validated group address, receiving network and publisher
       address and port. Sparse or capped traffic, buffered drains and
       unidentified paths do not qualify. This measures received UDP
       payload, not offered link capacity.
   * - TLS over TCP
     - ``partial``
     - Real TLS handshakes, hostname identity, and exact certificate pinning
       are tested. TLS 1.2 and 1.3 client trust vetoes abort the rejected
       candidate without waiting for peer shutdown. Tests cover one
       EstablishmentError, no Ready, and no queued data received by the peer.
       The stdlib TLS callback gates TAPS establishment, not OpenSSL's
       internal handshake. TLS key unlock is implemented.
       For TLS 1.2 and 1.3, both peers report a resumed second handshake.
       Changing the verified name, trust anchors or pins prevents cross-policy
       reuse. Dynamic trust callbacks and client certificates require full
       handshakes. External PSKs authenticate independently of cached
       tickets. GnuTLS external signing excludes explicit ciphersuite lists
       and mixed local/external TLS identities. Listener ticket keys can
       rotate live, but cannot be imported, exported or shared between
       processes. TLS/TCP early data remains unsupported.
   * - QUIC
     - ``partial``
     - The live ``aioquic`` backend implements stream-per-TAPS-Connection
       mapping, mixed stream directions, per-peer grouping, RFC 9221
       datagrams, TLS identity verification, certificate pinning, multiple
       trust anchors, initial-handshake client authentication, and
       deterministic member and association lifecycle. Stream-credit waits,
       bounded write buffering, DATAGRAM bounds, concurrent peer isolation,
       reset/error ordering, bidirectional half-close, session resumption, and
       accepted and rejected replay-safe 0-RTT over streams and DATAGRAMs are
       integration-tested. Validated ``Handover`` migration and failure
       rollback are integration-tested across mixed stream and DATAGRAM
       groups. IPv4 and IPv6 loopback relays read the received traffic class
       of encrypted QUIC packets in both directions. Tests cover handshake
       markings, live changes and reset across cloned streams and DATAGRAMs,
       ECN preservation, independent peers on one Listener, handover,
       rollback and delivery without OS marking support.
       QUIC requests IPv4 DF or IPv6 source-fragmentation prevention on
       initial, Listener and migration sockets. ``tests/test_quic_fragmentation.py``
       checks both directions on mixed groups before and after handover.
       Linux CI captures headers at loopback MTUs 1500 and 1280, checking
       IPv4 DF and offset, absence of IPv6 Fragment headers and UDP payload
       size. With protected sockets and a capable provider, native QUIC
       DPLPMTUD raises the shared packet budget on probe acknowledgment.
       ``tests/test_quic_path_mtu.py`` covers migration in both directions
       between MTUs, lost probes, smaller successful probes, dynamic
       DATAGRAM limits, shared stream packetization and rollback. This
       tests routed loopback paths, not physical interface changes.
       Tests also cover Message-local failure, recovery, unavailable socket
       controls and rejection of an unprotected replacement path.
       Live RTT and congestion state are exposed, and migration-aware
       RTT plus fresh-association latency and success feed future candidate
       selection without counting cloned streams as new handshakes.
       Two consecutive intervals with ACK progress and sustained uncapped
       send demand contribute one association-wide rate from unique STREAM
       bytes and ACKed 1-RTT DATAGRAM payload. Overlapping writer waits and
       retransmitted bytes do not count twice; queued, declared-lost and
       unacknowledged datagrams are not delivery evidence. A delayed ACK can
       correct a recent loss once, without crediting a previous path's bytes
       to the current rate. A loopback relay tests this reordering. Short
       transfers that never exhaust the write budget may yield no estimate.
       Independent quic-go loopback tests cover both endpoint roles, mixed
       bidi/uni streams and datagrams on one handshake, stream-local resets,
       and datagram-clone failure without disrupting streams when the peer
       disables RFC 9221. On IPv4 loopback the same three members survive
       client-initiated handover in either endpoint role, without a second
       handshake. A probe alone does not publish PathChange; dropping traffic
       from the new port preserves the original path and group. This is not
       evidence of migration between physical interfaces or through a NAT.
       With a valid ticket, quic-go independently resumes TLS but refuses
       0-RTT. Its receiver observes an early packet and no decoded payload on
       that association; it reads exactly one replay-safe Message on the
       fresh 1-RTT fallback for both streams and DATAGRAMs. This tests the
       rejection/retry path, not general exactly-once DATAGRAM delivery.
       Receive history uses unique inbound STREAM offsets and received
       DATAGRAM bytes on the validated path, independent of application
       reads. It is not a measurement of spare bandwidth.
       Unordered stream pools support concurrent scheduling across
       associations. Native Multipath QUIC and pooled DATAGRAMs are not implemented.
   * - Multicast receive and send
     - ``partial``
     - Optional native bindings provide useful runtime support through final
       Endpoint modeling. Named-interface Listener memberships track dynamic
       System Policy make-before-break, and received flows are separated by
       source address and port. Linux and macOS loopback checks cover a
       shared receive cap and independent publisher estimates. On Linux,
       ``tests/interop/multicast_throughput.sh`` verifies concurrent 4 and
       12 Mbit/s publishers across IPv4 and IPv6, ASM and SSM, with and
       without loss. Each publisher also has a deliberately backlogged
       clone. Only one copy of each arriving payload counts. Section 10.5
       receiver clones remain usable after the original closes; stopping
       admission retains the membership for accepted receivers until the
       last closes. Lost payload is excluded. Without timestamped packet
       information the estimate stays unknown. This does not establish
       cross-host multicast portability or sender-side delivery rates.
   * - MPTCP
     - ``missing``
     - No MPTCP transport mapping is implemented.
   * - UDP-Lite
     - ``missing``
     - No UDP-Lite transport mapping is implemented.
   * - SCTP
     - ``missing``
     - No SCTP transport mapping is implemented.

The absence of MPTCP, UDP-Lite, or SCTP does not by itself make the abstract
TAPS API nonconformant. Protocol selection must instead advertise and select
only capabilities that the available transport implementations can actually
provide.

Audit disposition
-----------------

**Milestone decision (2026-11-30): close core alignment for the current
backend scope.** All three cross-RFC assessments remain ``partial``. Keep
the unsupported features below visible; reopen a core item if an advertised
behavior fails its contract. The next milestone is :doc:`deployment-validation`.

The assessment is complete **for the advertised backends and evidence
identified above**, not a claim that the implementation is complete. RFC
9621 Sections 2-4 are assessed as architecture, RFC 9622 Sections 6-11 as
observable API behavior, and RFC 9623 Sections 2-10 as implementation
guidance. The security and privacy considerations also apply across these
areas: adding a candidate, gathering an address, or retrying early data has
observable side effects. Passing isolation and replay tests does not establish
DNS privacy, absence of provider-side caches, or exactly-once delivery.

**IPv4 UDP receive checksum finding: resolved for the advertised providers.**
Linux loopback tests toggle the peer's outgoing checksum on the same socket:
unchecked input cannot create a Listener Connection or satisfy a strict Receive,
and the next checked datagram is delivered. A positive minimum is satisfied
by full coverage. Tests also cover explicit unchecked delivery, STUN socket
handoff with queued input, group admission, and mapped IPv4 addresses. On
macOS the strict IPv4 candidate is excluded; opting in permits unchecked
input. This is delivery evidence, not a packet capture or a UDP-Lite claim.
See `RFC 9622 Section 6.2.8 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.2.8>`__
and `Section 8.1.1 <https://www.rfc-editor.org/rfc/rfc9622.html#section-8.1.1>`__.

**Remaining implementation priorities:**

1. **Unsupported transfer features (explicit limitations).** Maximum send
   and receive rates are enforced with and without Framers on TCP, TLS/TCP,
   unicast UDP, QUIC streams and QUIC DATAGRAMs. Multicast supports the cap
   in its active direction. These are maximum rates, not bandwidth
   reservations. Stream transports cannot promise
   a single IP packet per Message; TCP, TLS/TCP and QUIC streams
   explicitly reject ``noSegmentation``. QUIC DATAGRAMs enforce a single-frame limit and
   check fragmentation protection for both flags. The 1,200-byte UDP
   payload budget is the starting size and the fallback for providers
   without discovery; probing does not guarantee an exact MTU.
   Per-Message DSCP is verified for unicast and multicast UDP. TCP and TLS/TCP
   keep a socket-wide marking rather than switching DSCP between Messages
   (RFC 9623 Section 5.1.1). QUIC uses
   one outgoing profile per association, not per multiplexed Message
   (see `RFC 9622 Section 8.1.6 <https://www.rfc-editor.org/rfc/rfc9622.html#section-8.1.6>`__).
   Neither marking nor a capacity profile guarantees priority at a router.
2. **Advanced security and implementation breadth.** QUIC external PSKs
   need provider-backed handshake tests before enabling them. Managed DNS views,
   cross-Initiate socket pooling and
   native concurrent multipath are separate projects. Missing MPTCP,
   UDP-Lite and SCTP are not by themselves abstract-API defects.

**Evidence still needed before deployment claims:**

- **NAT:** on home Wi-Fi the discovery and application hosts saw the same
  public tuple when the client sent first from its retained STUN socket;
  the application reply was verified on that socket. The same-host control
  also passed. The unprimed, distinct-host Rendezvous remains open: no
  first inbound payload was verified in that run. The new negotiated checks
  have loopback coverage, not a separate public-host field pass.
  See :doc:`deployment-validation`.
- **Contention:** the symmetric, unequal-delay and unequal-loss TCP controls
  were run twice on Linux; see :doc:`deployment-validation` for both sets
  of receiver shares and the CI command. They verify progress and payload
  integrity, not WFQ proportions across independent congestion controllers.
  Contention across actual network paths and physical-interface handover
  remain field checks. The mixed QUIC matrix uses 4 and 12 Mbit/s links
  with and without loss, not independently delayed paths per member.
- **Portability:** verify a hardware-backed signing provider, exercise
  the optional multicast bindings between real
  hosts and the Network.framework TLS listener with an authorized identity.
  Do not promote those combinations to verified based on a mocked binding
  or a different backend's successful handshake.

YANG scope
----------

The final RFC 9622 does not define YANG as part of the abstract TAPS API.
Existing YANG examples and ``yang_glue`` support may remain useful project
features, but their completeness and optional-test skips are not RFC 9622
conformance gaps.
