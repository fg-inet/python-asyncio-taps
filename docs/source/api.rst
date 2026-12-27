API Usage
=========

Using the PyTAPS API, an application can do the following:

* Create a Preconnection with endpoints, TransportProperties, and SecurityParameters
* Perform one of the following actions on the Preconnection:
	* Initiate: Connect to another endpoint or join a multicast session
	* Listen: Listen for incoming Connections
	* Rendezvous: Simultaneously Listen and Initiate
* To send data, call Send()
* To receive data, call Receive()
* Close the Connection

Creating a Preconnection
------------------------

Before an application can create a Connection, first it has to create a *Preconnection*.
A Preconnection consists of the local and remote endpoints as well as the Transport properties and security security parameters::

	import pytaps as taps

	remote_endpoint = taps.RemoteEndpoint()
	remote_endpoint.with_hostname("example.org")
	remote_endpoint.with_port(80)

	local_endpoint = taps.LocalEndpoint()
	local_endpoint.with_port(6666)

Transport Properties specify which behavior and properties an application expects a new connection to have. This has also an impact on which transport protocol gets chosen by the TAPS system.

The default Transport Properties describe a reliable, ordered connection. The
implementation selects and races compatible transports rather than promising a
specific protocol::

	properties = taps.TransportProperties()

PyTAPS also exposes RFC 9622-style convenience profiles for common transport
intents::

	properties = taps.TransportProperties().reliable_inorder_stream()
	message_properties = taps.TransportProperties().reliable_message()
	datagram_properties = taps.TransportProperties().unreliable_datagram()

Omitting ``security_parameters`` is equivalent to ``taps.SecurityParameters()``:
only secure stacks may establish, and the client verifies the peer with
the system trust store by default. Secure listeners need a local identity.
Use ``SecurityParameters.disabled()`` for plain TCP/UDP, or explicitly choose
``SecurityParameters.opportunistic()`` to prefer encryption without requiring
peer authentication and allow plaintext. A transport profile or port number
does not implicitly authorize a downgrade.

``security.set_allowed_security_protocols(["TLS1.2"])`` pins TLS/TCP to
TLS 1.2 and excludes QUIC. The supported allowlist entries are TLS 1.2
and TLS 1.3; an unsupported entry is an error, not a fallback. An empty
list keeps the platform's secure defaults. This policy belongs to the
Preconnection, not to its shared session cache.

Use ``security.set_cipher_suites(["TLS_AES_128_GCM_SHA256"])`` to require
that exact suite. ``SecurityParameters.supported_cipher_suites()`` lists
recognized names; not every transport can enforce every list. For example,
if Python's TLS provider cannot narrow its TLS 1.3 suites to this one,
TLS/TCP is ineligible, but QUIC can still negotiate it. An explicit list
never permits a plaintext fallback. Pass ``None`` to restore the defaults.
An explicit TLS version list, required peer authentication, a certificate
pin or a trust veto likewise excludes opportunistic plaintext. Generic
algorithm lists, external PSKs and external signing handles can be represented
but cannot currently be used to establish or listen. PyTAPS reports a
configuration error rather than using a different credential.

To specify a Certificate Authority to trust or to set a certificate as the local identity, set SecurityParameters as follows::

	security = taps.SecurityParameters()
	security.add_trust_ca(args.trust_ca)
	security.add_identity(args.local_identity)

For plain UDP, opt out of transport security and use the datagram profile::

	properties = taps.TransportProperties().unreliable_datagram()
	security = taps.SecurityParameters.disabled()

To **join a multicast group**, configure your Preconnection :ref:`as described here<Joining a multicast group>`.

After all the prerequisite and optional objects have been configured, the preconnection itself can finally be created::

	preconnection = taps.Preconnection(
		remote_endpoints=[remote_endpoint],
		local_endpoints=[local_endpoint],
		transport_properties=properties,
		security_parameters=security,
	)

Hard interface and provisioning-domain (PvD) requirements constrain the
local source addresses used for establishment. A wildcard is expanded to
known, eligible addresses rather than bound as an unrestricted socket.
PvD membership comes from interface policy. A temporary IPv6 address must
be marked on the individual address (for example,
``{"address": "2001:db8::2", "temporary": True}`` in a policy snapshot).
An interface's ability to support temporary addresses is not proof that a
particular address is temporary. Unknown IPv6 address status cannot satisfy
a hard temporary/stable request.

Initiating a Connection
-----------------------

To actively initiate a Connection, an application first has to create a Preconnection.

Then the application needs to set a callback on the Preconnection, which will be called once the Connection is ready::

	async def handle_ready():
		print("Connection has been successfully established")

	preconnection.on_ready(handle_ready)

Note that the callback function has to be defined as an *async* function, i.e., a Python asyncio *coroutine*. See `Design decisions <design.rst>`_ for more information on coroutines and for our reasoning why PyTAPS functions and callbacks are coroutines.
There are several other callbacks that can be set on the preconnection, see the full `API reference <reference.rst>`_

After setting the callback, the application can call Initiate. Note that Initiate is a *coroutine* and not a regular function, so it cannot be called directly.

To run a coroutine, an application can create a task from this coroutine and then run the task in an event loop::

	loop = asyncio.get_event_loop()
	loop.create_task(preconnection.initiate())
	loop.run_forever()

The above example runs the event loop until all queued tasks have completed, i.e., the Connections has been established and the on_ready callback has been called.

Alternatively, a coroutine can be called using *await* from within another coroutine::

	async def initiate_connection(preconnection):
		connection = await preconnection.initiate()
		# Returns immediately

	loop = asyncio.get_event_loop()
	loop.create_task(initiate_connection(preconnection))
	loop.run_forever()

Listening for a Connection
--------------------------

Passively listening for new connections is done in a similar way.

First, the application will have to create a Preconnection.

Once this is done, the application will have to set a callback on the Preconnection that gets called once a new connection has been received::

	async def handle_connection_received(connection):
		print("A new connection has been received.")
	
	preconnection.on_connection_received(handle_connection_received)

Similar to an active initiate, the callback is a Python *coroutine* and not a regular function. 
Now the application can get the event loop, call the listen the coroutine and then start to run the event loop::

	loop = asyncio.get_event_loop()
	loop.create_task(preconnection.listen())
	loop.run_forever()

The Listener can cap future ``ConnectionReceived`` deliveries. The value is
decremented after each delivery and can be reset to ``"Infinite"``::

	listener = await preconnection.listen()
	listener.set_new_connection_limit(100)

Applications can also await the next peer with ``await listener.accept()``.
Calling ``accept()`` returns a cancellable asyncio Future. Accepted UDP peers
share the bound socket. Each peer can be closed independently, and a stopped
Listener releases the socket when the last delivered peer closes.

Rendezvous
----------

To listen and initiate simultaneously from the same Preconnection, call
``rendezvous()``. It completes with the single winning Connection; the
internal Listener and losing candidates are not exposed::

	connection = await preconnection.rendezvous(timeout=5)

The same Connection is delivered to the ``RendezvousDone`` callback. A
connectionless candidate does not complete until its first Message arrives::

	async def handle_rendezvous_done(connection):
		await connection.send(data)

	preconnection.on_rendezvous_done(handle_rendezvous_done)

For plain UDP with a STUN Local Endpoint, call ``resolve()``, signal the
returned public address and port, then add the signaled peer on the **same**
Preconnection. Its next Rendezvous uses the original bound socket; a
Connection is delivered only after an application datagram from a configured
peer, not after a STUN response. By default PyTAPS sends no UDP check: the
peer must send first. Successful discovery does not guarantee reachability.
Call ``release_resolved_bindings()`` if signaling is abandoned. Resolving
again invalidates the previous reservation; cloning does not copy it.

If both peers agree to STUN connectivity checks through their signaling
channel, opt in **for that Remote Endpoint only** before calling Rendezvous::

    peer = (RemoteEndpoint().with_address(peer_ip).with_port(peer_port)
            .with_protocol("udp").with_rendezvous_check(username, shared_secret))
    preconnection.add_remote_endpoint(peer)
    connection = await preconnection.rendezvous(timeout=5)
    first = await connection.receive()

Use fresh short-term peer credentials exchanged over trusted signaling (for
example, a random secret from ``secrets.token_urlsafe(32)``). Do not reuse the
discovery server password. This PyTAPS extension agrees on full-length
STUN MESSAGE-INTEGRITY-SHA256. The retained socket sends a Binding request
to each opted-in, family-compatible unicast address and port while listening,
with at most two retries. An authenticated success from the matching tuple
and transaction stops retries; an application datagram need not wait for it.
A UDP Listener configured with the reciprocal Remote Endpoint and credentials
can answer checks without initiating any. For an opted-in tuple, STUN-shaped
packets are reserved for control, including late or invalid replies.

Checks are not application Messages or application-data authentication.
The peer still needs to send the first application Message: two applications
that both wait for UDP Rendezvous to finish before sending data will not be
unblocked by control traffic alone. There is no ICE nomination or TURN relay.

QUIC streams and datagrams
--------------------------

Install the optional ``aioquic`` backend to use QUIC::

	python -m pip install -e '.[quic]'

PyTAPS maps each stream to a TAPS ``Connection`` while keeping the QUIC
association underneath the ``ConnectionGroup``. ``Clone`` can therefore open
different stream directions on the same association. An actively created
unidirectional stream is send-only locally and receive-only at the peer::

	properties = taps.TransportProperties()
	properties.require("multistreaming")
	properties.set_property("_pytaps.quicStreamType", "Bidirectional")

	bidi = await taps.Preconnection(
		remote_endpoint=remote,
		transport_properties=properties,
		security_parameters=security,
	).initiate()

	uni = await bidi.clone(
		connection_properties={
			"_pytaps.quicStreamType": "Unidirectional",
		}
	)

The supported ``_pytaps.quicStreamType`` values are ``Auto`` (the default),
``Bidirectional``, and ``Unidirectional``. A newly allocated QUIC stream is
not visible to the peer until data or a FIN is transmitted.

RFC 9221 DATAGRAM frames can be used alongside those streams by cloning an
association-wide datagram Connection::

	datagrams = await bidi.clone(
		connection_properties={
			"_pytaps.quicTransportMode": "Datagram",
		}
	)
	await datagrams.send(b"status")

``_pytaps.quicTransportMode`` accepts ``Stream`` (the default) or ``Datagram``.
The datagram Connection reports unreliable, unordered, message-preserving
capabilities and separate send and receive limits through read-only
properties. Since a raw QUIC DATAGRAM frame has no stream or application-flow
identifier, only one raw datagram Connection is exposed per association.
Applications needing several logical datagram flows must carry an appropriate
context identifier in their own protocol.

The peer's ``max_datagram_frame_size`` limits our Sends, not our Receives.
PyTAPS deducts the frame type and encoded length and caps the result by
the current outgoing packet budget. The receive ceiling instead uses our
own frame advertisement and the largest possible incoming UDP payload,
allowing for a short QUIC header, authentication tag and a final DATAGRAM
with no length field. It is an upper bound, not a promise that a particular
peer or path will carry that many bytes.

A peer that advertises zero or omits the parameter cannot receive
DATAGRAMs. An outgoing datagram Clone then fails without disturbing the
streams. A DATAGRAM received by a Listener can still create a receive-only
channel, and an explicitly receive-only Initiate needs only local support.

To initiate with a datagram Connection rather than cloning one, combine the
protocol-specific mode with the unreliable datagram profile::

	datagram_properties = taps.TransportProperties().unreliable_datagram()
	datagram_properties.require("multistreaming")
	datagram_properties.set_property(
		"_pytaps.quicTransportMode",
		"Datagram",
	)

These names deliberately use the RFC 9622 implementation-specific
``_pytaps`` namespace. No IETF-stream RFC currently defines standard
``quic`` Transport Properties for choosing the concrete stream type or the
association-wide DATAGRAM service.

An explicit contradictory requirement, such as required reliability, leaves
no compatible candidate.

Validated QUIC handover
~~~~~~~~~~~~~~~~~~~~~~~

The QUIC backend implements validated single-path handover. Request active
multipath before establishment and retain the default ``Handover`` Connection
Property, then call the PyTAPS ``migrate_path`` extension with a new local
Endpoint::

	properties = taps.TransportProperties()
	properties.require("multistreaming")
	properties.set_property("multipath", "Active")
	properties.set_property("multipathPolicy", "Handover")

	connection = await taps.Preconnection(
		remote_endpoint=remote,
		transport_properties=properties,
		security_parameters=security,
	).initiate()

	new_local = (
		taps.LocalEndpoint()
		.with_address("192.0.2.20")
		.with_port(0)
	)
	current_path = await connection.migrate_path(
		new_local,
		timeout=5,
	)

The old UDP socket remains usable until aioquic validates the candidate path
with QUIC ``PATH_CHALLENGE`` and ``PATH_RESPONSE``. A validation or bind
failure restores the old path and raises the failure. Success updates the
Endpoints and emits ``PathChange`` on every live stream and DATAGRAM
Connection in the group. A passive peer using the Listener default
``multipath=Passive`` observes the same validated handover.

``migrate_path`` is an implementation extension rather than a standard RFC
9622 action. ``multipath=Disabled`` rejects active migration, as required by
RFC 9623. The backend supports ``multipathPolicy=Handover`` only; it does not
claim concurrent ``Interactive`` or ``Aggregate`` multipath.

The ``quicAssociation`` read-only snapshot includes ``currentPath``,
``previousPath``, ``networkPaths``, ``migrationInProgress``,
``pathValidationSuccesses``, and ``pathValidationFailures``. Connection Group
properties expose their shared current and previous path and path-change
count.

``quicAssociation["pathMtuDiscovery"]`` indicates whether native discovery
is enabled. ``quicAssociation["maxUdpPayloadSize"]`` is the current outgoing
UDP payload budget in bytes, **including** QUIC overhead. It is shared by
all streams and the DATAGRAM channel on that association. To size an
application datagram, query ``sendMsgMaxLen`` on the DATAGRAM Connection
instead. The peer's sending budget is independent.

Measured performance state
~~~~~~~~~~~~~~~~~~~~~~~~~~

The QUIC association snapshot also exposes a ``performance`` mapping with
``latestRtt``, ``smoothedRtt``, ``minimumRtt``, ``rttVariation``,
``congestionWindow``, and ``bytesInFlight``. RTT values are seconds; the
window and in-flight values are bytes. These are read-only observations from
the selected ``aioquic`` protocol instance.

RFC 9623 performance history is kept in the shared ``ConnectionContext``.
Fresh protocol establishments contribute latency and success-rate samples,
while live QUIC acknowledgements contribute RTT samples. Opening another
stream on an existing QUIC association does not count as another QUIC
handshake. Validated handover immediately attributes a fresh observation to
the committed path.

The cache is bounded to 128 path/endpoint/protocol entries. RTT expires after
five minutes by default, establishment latency after one hour, and success
history after 24 hours. Samples are exponentially averaged. Eligible
candidates with otherwise equivalent application and system-policy ranking
use this state to order network paths and resolved endpoints and to tune
staggered-racing delays. Hard requirements and unavailable-path policy always
take precedence.

For **every capacity profile**, including the default, PyTAPS first breaks
remaining ties in favor of paths whose recent peaks meet all applicable
minimums (``minSendRate``, ``minRecvRate``, in bits per second). Only active
directions count. For example, with 4/12 and 12/4 Mbit/s paths (send/receive),
minimums of 2/8 favor the first path, 8/2 favor the second, and 8/8 leave
both as fallbacks. An ``Unlimited`` minimum or a maximum rate is not a target.
PyTAPS does not combine upload and download measurements from different
paths. Missing, expired or conflicting evidence in a tie skips this
comparison. The usual profile rules below still apply within each tie.

Minimums guide subsequent races, including those of group members after
a property change. They do not exclude paths, reserve bandwidth or force
an established Connection to migrate.

For ``Low Latency/Interactive`` and ``Low Latency/Non-Interactive``, lower
fresh smoothed RTT breaks remaining ties between otherwise equivalent paths
or resolved addresses. Only the non-interactive profile breaks an equal-RTT
tie using lower RTT variation. It does so only when all candidates in that
tie have variation data. A first RTT without a provider variation reports
``rttVariation=None``, not zero. A later RTT can provide an estimate from
its deviation from the previous smoothed RTT. A measured zero is valid;
``rttVariationSamples`` counts the observations used for variation separately
from the RTT observations. Both expire together.

For ``connCapacityProfile="Capacity-Seeking"``, recent throughput can break
a remaining tie. A ``Unidirectional Receive`` race compares receive peaks
only if every candidate in the tied set has a fresh receive measurement.
Otherwise it keeps their existing order. Send-only and bidirectional races
continue to use send peaks.

For ``Constant-Rate Streaming``, ``Default`` and ``Scavenger``, exceeding a
minimum by more does not improve the rank. Equal candidates keep their order.

Applications and system integrations can inspect or add observations through
the PyTAPS ``ConnectionContext`` extension::

	context = connection.get_connection_context()
	context.record_performance_observation(
		("192.0.2.20", 51000),
		("198.51.100.10", 443),
		"quic",
		network_id="wifi",
		rtt=0.028,
	)
	metrics = context.get_performance_metrics(
		remote_path=("198.51.100.10", 443),
		protocol="quic",
		network_id="wifi",
	)

``get_snapshot()`` exposes the current entries as ``performanceCache``.
Creating an isolated context does not copy performance state. The cache is
in-memory and process-local. The native System Policy provider scopes automatic
network-attachment identity to an interface and its current default gateways;
an explicit interface identifier and then ``default`` are the fallbacks.

Dynamic System Policy
~~~~~~~~~~~~~~~~~~~~~

RFC 9621 defines System Policy as implementation input rather than an
application-facing RFC 9622 API. PyTAPS exposes implementation-extension hooks
for injecting or monitoring that policy. The default native provider
subscribes to Linux netlink or BSD/macOS routing-socket invalidations and
refreshes local interfaces, usable addresses, routes, and link state where
available. Event bursts are coalesced, and periodic polling remains a safety
net and the automatic fallback when native events are unsupported or fail.
With the optional ``system-policy`` extra on macOS, Network.framework also
supplies path status, interface type, expensive-path metering, Low Data Mode
constraints, and push notifications. On Linux, NetworkManager's authoritative
configured or inferred metering state is used when ``nmcli`` is available;
periodic refresh catches metering-only changes while netlink remains the push
source. Neither backend guesses battery or radio-technology state. Install the
macOS binding with::

	python -m pip install -e '.[system-policy]'

The provider falls back cleanly to route and address discovery when an
optional platform integration is unavailable::

	context = taps.ConnectionContext()
	monitor = taps.SystemPolicyMonitor(
		context,
		interval=2,
		debounce_interval=0.05,
	)

	await monitor.refresh()
	monitor.start()
	try:
		connection = await taps.Preconnection(
			remote_endpoint=remote,
			connection_context=context,
		).initiate()
	finally:
		await monitor.stop()

``event_driven`` and ``event_source_name`` report whether a native or custom
push source is active. ``last_trigger``, ``last_event``,
``last_event_source_error``, and ``refresh_count`` expose monitor diagnostics.
An event-source setup or read failure emits
``system_policy_event_source_error`` to ConnectionContext subscribers before
the monitor continues with route notifications when available or polling
otherwise. ``NativeSystemPolicyProvider.last_platform_policy_error`` and
``last_platform_event_source_error`` retain failures from the optional
enrichment layer separately.

Pass ``platform_policy_resolver=False`` to disable automatic platform
enrichment, or supply an ``InterfacePolicyResolver`` implementation whose
synchronous ``snapshot()`` returns policies keyed by interface name. A custom
``cost_resolver`` remains the final override and can apply administrative
policy after native policy has been merged.

When no Local Endpoints were supplied by the application, subsequent
candidate gathering uses the available interface addresses in the current
snapshot. Explicit Local Endpoints remain explicit constraints. A complete
new interface snapshot marks interfaces omitted from it unavailable. Each
supplied policy section is a complete view; sections set to ``None`` are left
unchanged.

Policy updates are atomic and appear under ``systemPolicy`` in the
``ConnectionContext`` monitoring snapshot with their source, generation, and
last-update time. Reapplying an unchanged snapshot does not emit another
update. If an established Connection's selected interface becomes
unavailable, its selected address is withdrawn, or the interface's
route-scoped network identity changes, PyTAPS records
``system_policy_changed`` and ``soft_error``, degrades the cached path, and
refreshes re-establishment guidance without forcibly closing the Connection.
An initiating QUIC association that already uses ``multipath=Active`` and
``multipathPolicy=Handover`` also attempts a validated handover to the
highest-ranked available same-family local path that satisfies every
application-provided Local Endpoint constraint. A network identity change may
validate a fresh socket on the same local address. Fixed local ports are
retained and are never silently replaced by ephemeral ports. Validation
failure records ``path_adaptation_failed``, leaves the old association usable,
and allows configured automatic re-establishment to use the refreshed System
Policy paths. ``multipath=Disabled`` remains advisory only and never triggers
migration.

Wildcard TCP and UDP Listener sockets naturally follow operating-system
interface changes. A Listener configured with an interface but no fixed local
address maintains one TCP, UDP, TLS/TCP, or QUIC binding per usable address
from System Policy, using one port for every address of a protocol. Address
additions are established before obsolete bindings are removed. A transient
bind failure leaves the prior bindings active and schedules a bounded
exponential retry. Explicit address constraints remain explicit.

QUIC associations share their Listener's UDP socket. An obsolete QUIC binding
therefore stops accepting new associations but keeps its socket in a draining
state until existing Connections close; this also lets accepted QUIC
Connections outlive ``Listener.Stop``. ``boundLocalEndpoints`` and
``drainingLocalEndpoints`` distinguish active accept sockets from these
retired sockets. ``systemPolicyPaths``, ``listener_paths_updated``,
``pathReconciliationRetryScheduled``, and ``pathReconciliationError`` expose
the desired path set and reconciliation state.

A multicast Listener constrained by a named interface also follows dynamic
System Policy. IPv4 memberships use the interface's current local address,
while IPv6 uses the stable interface index when available. Address or
route-scoped network-identity changes join the replacement membership before
leaving the old one, and transient join failures use the same bounded retry
state as unicast Listener bindings. ``multicastSubscriptions`` reports the
active group, source, port, and backend interface selector. An explicit
``multicast_interface_address`` remains a fixed application constraint;
an unconstrained multicast Listener leaves route-based path selection to the
backend.

Platform integrations can subclass ``SystemPolicyProvider`` or directly
apply a ``SystemPolicySnapshot`` containing interface, protocol, PvD, and
address-family policy. ``NativeSystemPolicyProvider`` also accepts link-state
and cost resolver hooks. Custom providers can return a
``SystemPolicyEventSource`` from ``create_event_source()`` to trigger the same
coalesced refresh path. Authoritative metering and radio state and automatic
transport-independent migration are not yet supplied.

DNS resolver views
~~~~~~~~~~~~~~~~~~

System Policy can supply recursive DNS servers for an interface or a
provisioning domain (PvD). For example, to keep a service name inside a VPN::

    context.apply_system_policy(taps.SystemPolicySnapshot(
        interfaces={"tun0": {"networkId": "office-vpn", "pvdId": "office",
                             "addresses": ["10.8.0.2"]}},
        pvds={"office": {"dnsServers": ["10.8.0.53"]}},
    ))
    properties.add_pvd_preference("office", taps.PreferenceLevel.REQUIRE)

Use the actual interface, attachment identity and addresses from your policy
provider. A server may also be specified as ``{"address": "10.8.0.53", "port": 53}``.
Interface settings override the PvD's list. An empty list disables lookup on
that view. Only numeric servers are accepted; a resolver never needs public
DNS to bootstrap itself. On Linux, if a path is required and neither level
sets ``dnsServers``, PyTAPS reads that link's DNS servers and routing domains
from systemd-resolved using ``busctl`` on the system bus. It never substitutes
global or fallback servers. Discovery supports plain unicast DNS for qualified
names; unavailable settings, DNS-over-TLS, or DNSSEC validation requirements
are not silently downgraded. On macOS, PyTAPS reads the interface-scoped
section of ``scutil --dns``, requiring both interface name and index to match.
Only ordinary numeric unicast DNS endpoints qualify. The longest matching
routing domain wins; search domains do not grant routing scope. Default,
service-specific, ambiguous and unsupported entries are not substitutes.
This is not a provider for managed encrypted DNS or per-app VPN policy.

On Linux and macOS, both UDP queries and TCP retries for truncated replies
are bound to the selected interface. Without a usable scoped resolver, a
required or prohibited interface/PvD constraint (or explicitly named local
interface) fails closed for hostnames. A numeric destination needs no DNS.
Without such a constraint or configured view, the OS resolver is used as
before, including its hosts-file and search policy. Its TTL is unknown, so
PyTAPS does not add a second cache in front of it.

Positive A and AAAA answers are cached separately by view, hostname,
protocol and family, using the shortest DNS TTL in the answer's alias
chain. TTL zero applies only to the current lookup. Negative replies and
timeouts are not cached by PyTAPS. Changing the attachment or resolver
policy invalidates that view, including work still waiting to race.

Session resumption and 0-RTT
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

On Linux, plain TCP can use TCP Fast Open (TFO) for the first Message.
Opt in with ``zeroRttMsg`` on the initiating Preconnection and, for a
PyTAPS server, on the listening Preconnection. For example, on an existing
plain TCP Preconnection::

    preconnection.set_property("zeroRttMsg", "prefer")
    connection = await preconnection.initiate_with_send(
        b"idempotent request", taps.MessageContext(safely_replayable=True),
    )

With the usual cookie-based policy, the first SYN requests a cookie.
Linux may use a cached cookie on later SYNs to send up to 512 initial
bytes. The successful candidate writes any remaining bytes before later
Messages. If the peer declines SYN data, the kernel handles retransmission.
``Prefer`` permits ordinary TCP when TFO is unavailable. ``Require``
selects a capable stack, not a guarantee of SYN data on a given attempt.
PyTAPS does not change host policy. The kernel manages cookies outside
``ConnectionContext``, so PyTAPS does not request TFO with ``isolateSession``.

Only mark a Message replayable if repeated delivery is safe. Multiple
racing candidates can transmit the same prefix; one local Sent event
does not imply exactly-once peer delivery. The TCP fast path is limited
to complete, nonempty byte strings (including encoded text) without a
Framer, finite lifetime, fragmentation controls or a send rate cap.
Ordinary Send and TLS/TCP never use this path.

TLS/TCP clients can resume a TLS 1.2 or TLS 1.3 session when two
Connections share a ``ConnectionContext``, authenticated peer identity,
destination and security policy. No application data is sent before Ready.
A changed trust bundle (even at the same path), pin set or verification
name requires a fresh handshake. A veto callback or local client identity
also requires fresh authentication. Set the session cache capacity or
lifetime to zero to disable reuse. The server may decline a ticket;
the Connection then establishes with a full handshake under the same policy.

QUIC session tickets are stored in the shared ``ConnectionContext``. Reusing
the same Preconnection, or otherwise sharing its ConnectionContext, therefore
allows a later association to resume the authenticated session. The cache is
bounded, expires tickets, consumes each ticket at most once, and keys client
tickets by peer and security policy. ``isolateSession`` creates a context that
does not inherit those tickets.

A client with a trust verification callback performs a fresh QUIC handshake
for each association. The callback receives the peer's DER certificate chain
and must return its decision synchronously. These associations use 1-RTT data.

When a ticket is available, ``InitiateWithSend`` can send its Message in
genuine QUIC 0-RTT if the Message Context marks it as safely replayable::

	first = await preconnection.initiate()
	await first.send(b"prime the association")

	# Wait for a ticket before closing in production code. The runnable
	# example demonstrates the asynchronous ticket check.
	await first.close()

	early_context = taps.MessageContext(
		safely_replayable=True,
		final=True,
	)
	resumed = await preconnection.initiate_with_send(
		b"idempotent request",
		early_context,
	)

An unsafe Message is held until handshake completion, even if the session
resumes. On early-data rejection, PyTAPS discards the speculative association
and retries without 0-RTT before completing the queued Send. This avoids
reusing stream or DATAGRAM state from the rejected attempt.

Received Messages expose ``isEarlyData`` in their Message Context. The
``quicAssociation`` read-only property reports ``handshakeComplete``,
``sessionResumed``, ``sessionTicketAvailable``, ``earlyDataAttempted``,
``earlyDataAccepted``, and ``earlyDataRejected``. Applications must still
treat replay-safe early data as potentially replayed by the network.

``SecurityParameters.set_session_cache_capacity()`` and
``set_session_cache_lifetime()`` override the default ticket-cache bounds.
Setting either value to zero disables storage.

See ``examples/quic_example`` for a two-host client/server demo with
certificate verification, both stream directions, datagrams, validated path
handover, session resumption, and 0-RTT.

Sending data
------------

An application can send Messages through an established Connection as follows::

	await connection.send(data)

Message properties can be configured on a ``MessageContext`` and inherited from
the ``Preconnection`` or ``Connection`` when set there as defaults::

	preconnection.set_property("msgPriority", 10)
	connection.set_property("msgCapacityProfile", "Low Latency/Interactive")
	context = connection.new_message_context(msgLifetime=1.5)
	await connection.send(data, context)

Property contracts
~~~~~~~~~~~~~~~~~~

PyTAPS validates properties both while gathering candidates and when an
application changes an established Connection. In particular, UDP does not
protect against duplicate delivery, so a send-capable Preconnection can select
UDP only when every Message is declared replay safe. The unreliable-datagram
profile supplies this default automatically::

	properties = taps.TransportProperties().unreliable_datagram()
	preconnection = taps.Preconnection(
		remote_endpoint=remote,
		transport_properties=properties,
		security_parameters=taps.SecurityParameters.disabled(),
	)

For a broader profile that should retain UDP as a candidate, set the Message
default explicitly before Initiate::

	preconnection.set_property("safelyReplayable", True)

Trying to send a Message with ``safelyReplayable=False`` on a selected UDP
Connection produces ``SendError``. Explicit values in a ``MessageContext``
override inherited defaults even when the explicit value equals the RFC
default.

On a plain TCP or QUIC stream, send a partial Final Message using the
same MessageContext for every part::

	last = taps.MessageContext(final=True)
	await connection.send(b"good", last, end_of_message=False)
	await connection.send(b"bye", last, end_of_message=True)

The stream FIN follows the last part. A Send using a different context
cannot start another Message after the Final has begun. On a bidirectional
stream, the peer can still reply; only the sending direction is finished.

Each accepted Send has its own completion (Sent, Expired or SendError),
even when several calls share a MessageContext. Sent means that the local
provider accepted the data, not that the peer received or acknowledged it.

On TCP, TLS/TCP and QUIC streams, if a write fails after the provider has
accepted a nonempty prefix, the SendError callback receives a
``pytaps.PartialSendError``. Its ``bytes_sent`` and ``total_bytes`` refer to
**that call only**. The ``byte_domain`` is ``"payload"`` without a Framer and
``"encoded"`` for the Framer's output, including any frame headers but not
TLS or QUIC overhead. The event history uses ``bytesSent``, ``totalBytes``
and ``byteDomain``. The original error is available as ``__cause__``.
These diagnostics are a PyTAPS extension, **not a safe retry offset**.

A local rejection or cancellation before writing any bytes does not
damage the stream. Once a prefix has been written, PyTAPS fails the
affected Connection rather than appending another Message to that prefix.
Queued Sends fail without inheriting the prefix count. Use a fresh stream
and application-level confirmation to decide what to retry. A stream-local
QUIC reset leaves sibling streams and the DATAGRAM channel available.
Graceful Close instead waits for accepted Sends to finish. Once the
Connection has reported Closed or ConnectionError, attempting another
Send raises ``RuntimeError`` instead of returning an ID with no completion.

Check ``sendMsgMaxLen`` and ``recvMsgMaxLen`` independently. Zero means
the corresponding direction is unavailable. For example, after a Final
Send the receive limit remains available until the receive direction
also ends. ``singularTransmissionMsgMaxLen`` is a send-side estimate for
one unfragmented transmission; zero can also mean no estimate is available.

Ordinary UDP payload ceilings are 65,507 bytes for IPv4 (including
IPv4-mapped addresses) and 65,527 bytes for native IPv6 without jumbograms.
These limits apply to the assembled, encoded datagram, not each part
separately. Socket buffers, IP options and the path can impose lower limits.

On ordinary UDP, either ``noFragmentation=True`` or ``noSegmentation=True``
requests a single datagram without source fragmentation. UDP itself does not
segment Messages. PyTAPS sets IPv4 DF (or IPv6's do-not-fragment option) for
that send only, including on a Listener's shared socket. Exceeding a known
size limit, a local kernel rejection, or an unavailable control produces
``SendError`` for that Message; the Connection remains usable. A successful
local write does not guarantee downstream delivery. The native multicast publisher does not expose
this control. Connected UDP sockets on Linux report a payload limit derived
from the kernel path MTU; without an estimate, ordinary UDP reports
``singularTransmissionMsgMaxLen=0`` and the kernel checks the actual write.

On TCP and TLS/TCP, ``noFragmentation=True`` allows TCP to split the
stream into segments, but asks the IP layer not to fragment them. On
Linux, PyTAPS enables strict path MTU discovery on the first such Send
and checks the socket setting before each protected Send. This sets IPv4
DF or prevents IPv6 source fragmentation. The policy stays on that socket
for subsequent writes and retransmissions: TCP and TLS can buffer or
combine data beyond the lifetime of a single Send. A Connection that
never requests this protection keeps its original socket policy.

On macOS, the datagram controls do not establish this guarantee for TCP.
If protection is unavailable or cannot be verified, the Send produces
``SendError`` rather than silently accepting the request. Check
``propertySupport["message"]["noFragmentation"]`` for the status and
``propertyEffects["noFragmentation"]`` for the result after a request.
Both TCP and TLS/TCP reject ``noSegmentation=True`` even for small Messages:
one application write need not produce one TCP segment. Rejection happens
before framing or writing, and the next ordinary Send is still allowed,
even if the rejected Message was Final.

On QUIC, IP fragmentation protection is a socket policy, not a per-Message
toggle. PyTAPS requests IPv4 DF or IPv6 source-fragmentation prevention
before the handshake and on replacement paths. A protected association
will not migrate to a socket without the protection.

On protected sockets with native aioquic discovery (tested with 1.10),
the association starts with a 1,200-byte UDP payload budget. After
handshake confirmation, aioquic probes larger sizes with padded PINGs.
Only acknowledged probes raise the budget. The provider may retry or
try smaller probes after loss, or fall back to the base size if a path
stops carrying large packets. This is a safe sending size, not necessarily
the largest possible MTU. Without discovery or fragmentation protection
the budget stays at 1,200 bytes.

Local handover resets the budget before sending on the new socket.
Failed validation restores the previous validated budget. Peer address
changes use aioquic's native path reset. The DATAGRAM send limits follow
the current size without changing ``recvMsgMaxLen``; an application should
recheck the limit after a path change or size error.

* Streams support ``noFragmentation`` by allowing QUIC to divide a large
  Message across protected packets. They reject ``noSegmentation`` with
  ``SendError``, even for small Messages, because a stream cannot guarantee
  that a write will stay in one packet.
* Use a QUIC DATAGRAM channel for a single-packet Message. Both flags
  require protection. Check ``singularTransmissionMsgMaxLen`` for the
  current conservative payload limit after protocol overhead and peer
  limits. Framed output must fit after encoding. An oversized Send fails
  without closing the channel or affecting sibling streams.
* If the socket control is unavailable, ``propertySupport["message"]``
  reports the limitation. Explicit protection requests fail rather than
  silently sending unprotected data. Ordinary Sends remain available.

On ordinary unicast UDP Connections, ``message.get("ecn")`` on a received
Message returns the ECN codepoint from that datagram's IPv4 or IPv6 header:
``0`` (Not-ECT), ``1`` (ECT(1)), ``2`` (ECT(0)), or ``3`` (CE). If the
platform or backend does not supply per-packet metadata, the value is
``None``. Test with ``is None`` rather than a truthiness check: zero is a
reported value. This also applies to the first datagram accepted by a
Listener. The native multicast receiver does not expose ECN.

UDP receive checksums are required by default, including for the first
datagram that creates a Listener Connection. Native IPv6 UDP meets this
requirement. On Linux, ordinary IPv4 UDP sockets filter out packets that
omit the checksum before bind; the kernel validates packets that include
one. Ordinary macOS IPv4 UDP and the native IPv4 multicast receiver cannot
guarantee this, so PyTAPS excludes these candidates instead. Send-only IPv4
Connections do not need a receive filter.

If the application can safely consume unchecked datagrams, opt in before
establishment with
``TransportProperties().unreliable_datagram().allow_unchecked_receive()``.
This sets ``fullChecksumRecv`` to No Preference and ``recvChecksumLen`` to
zero; it does not switch off outgoing checksums. A positive minimum can be
satisfied by full coverage, but never by an absent checksum. A socket that
may already contain unchecked input cannot be upgraded in place.

On ordinary UDP, ``msgCapacityProfile`` overrides the connection's DSCP
for that datagram only. An established Connection snapshots the explicit
or inherited profile at Send, even when a rate limit delays transmission
past a profile change. In ``propertyEffects["connCapacityProfile"]``,
``applied:IP_TOS:DSCP=10`` describes a dedicated IPv4 socket, whereas
``per-packet:IP_TOS:DSCP=10`` describes one peer's outgoing policy on a
shared Listener socket. IPv6 uses ``IPV6_TCLASS``. Per-datagram controls
preserve ECN and restore the previous traffic class even on send failure.
These settings do not guarantee that the network preserves the marking.

On TCP and TLS/TCP, ``connCapacityProfile`` configures outgoing traffic on
the established socket. Set it before Initiate or Listen for the first
application write, or update it on an existing Connection. A Clone inherits
the current setting; changing or resetting it on either member updates both
sockets. Separate Connections accepted by a Listener start with its profile
but can change independently. For example::

    sibling = await connection.clone()
    await sibling.wait_ready()
    sibling.set_property("connCapacityProfile", "Capacity-Seeking")
    connection.default_property("connCapacityProfile")  # Reset both to Default.

The socket setting is not a boundary between Messages. TCP may coalesce
or retransmit data, so ``msgCapacityProfile`` remains advisory and does not
toggle DSCP between writes (RFC 9623 Section 5.1.1). PyTAPS preserves the
socket's ECN bits when updating DSCP; TCP controls ECN on the wire.
``propertyEffects["connCapacityProfile"]`` reports a verified socket setting
or ``unsupported``. Failure to mark does not prevent delivery.

On QUIC, set ``connCapacityProfile`` before establishment to mark the handshake,
or change it on any stream or DATAGRAM channel to mark subsequent packets
on the entire association. For example::

    stream.set_property("connCapacityProfile", "Low Latency/Interactive")
    clone = await stream.clone()
    clone.default_property("connCapacityProfile")  # Restore Default for both.

The shared DSCP mapping is Default (0), Scavenger (1), Capacity-Seeking (10),
Low Latency/Non-Interactive (18), Constant-Rate Streaming (26), and
Low Latency/Interactive (34). PyTAPS preserves the ECN bits. Each peer on
a shared Listener has its own outbound profile. A QUIC packet may contain
frames from several Connections, so ``msgCapacityProfile`` is advisory and
does not override that packet's marking. Check
``connection.get_property("propertyEffects")["connCapacityProfile"]``
for the socket or per-packet setting, or ``unsupported``. If marking is
unavailable, delivery can still proceed. A marking does not guarantee
priority at a router.

TCP, TLS/TCP and QUIC streams without custom Framers enforce ``maxSendRate`` before
handing payload to the transport. For example,
``connection.set_property("maxSendRate", 8192)`` admits at most 1024
application bytes in any rolling second, including batched Sends. This is
an upper bound, not a smooth pacing or delivery-time guarantee. Protocol headers,
encryption overhead, and retransmissions are not application bytes. Clones share
the setting, but each Connection has its own allowance. Changing the cap
affects pending writes; ``Unlimited`` removes the rate wait, not socket
backpressure. A positive cap below 8 bit/s cannot admit even one byte
until the cap changes. A Message waiting to start can expire; once a prefix
is written, the stream finishes it in order rather than silently truncating it.
On QUIC, this limit is per stream, not per association. Removing a cap does
not override QUIC flow control or group scheduling. A capped
``InitiateWithSend`` can resume a session but defers payload until after the
handshake so replay cannot bypass the stream's budget.

With a custom Framer on TCP, TLS/TCP or a QUIC stream, ``maxSendRate`` counts the original
application bytes, not the length of the encoded frame. At 8000 bit/s,
two 500-byte Sends fit in one rolling second even if each gets a four-byte
length prefix. PyTAPS admits each Send as a whole; it cannot safely split
an arbitrary Framer's input. A Send larger than one second's budget gets
SendError without calling the Framer. Use smaller Sends if the application
protocol supports them, or raise the cap. A finite cap requires a byte
payload (strings are UTF-8 encoded).

Waiting for allowance does not write a header. After framing, PyTAPS checks
expiry, backpressure and the live rate again before writing the frame and
charging the original size. Out-of-band Framer control writes, such as a
handshake preface, obey transport backpressure but do not spend the application
budget. The cap does not guarantee receiver timing if a Framer buffers
several partial Sends before emitting a frame.

On TCP, TLS/TCP and QUIC the charge is made once, when the provider accepts
the first bytes of the encoded Send (or accepts an empty encoding). The
rest of the frame still obeys socket backpressure or QUIC stream and
association write limits. A later cap change or
Message expiry cannot truncate an already started frame. This measures
admission to the provider, not packet timing or peer arrival.

On framed TCP, TLS/TCP and QUIC streams, ``maxRecvRate`` counts decoded bytes when
``Receive`` delivers them. Frame headers and control traffic consumed by the
Framer cost no allowance. A whole frame that fits in one second's budget
waits until that much allowance is available. If it can never fit,
the Receive raises ``ValueError`` and **leaves the frame queued**. Use
``await connection.receive(min_incomplete_length=1, max_length=512)``
to read it in parts, or raise the cap. Parts retain their MessageContext;
only the last part of a complete frame has ``end_of_message`` set.
Cancelling a waiting Receive does not dequeue data or spend its allowance.
A non-byte decoded object cannot be measured under a finite cap; remove
the cap to receive it.

While capped, PyTAPS pauses TCP input or the individual QUIC stream reader
when decoded data is waiting for the application. QUIC siblings keep
their own readers and allowances; aioquic may still buffer incoming bytes.
An incomplete frame can continue reading until
it produces output. A single Framer callback can deliver multiple items:
adding more than 1 MiB of unread decoded bytes or 1024 queued items fails
the Connection rather than silently dropping reliable data. These are
limits on the delivery queue, not on memory a custom decoder allocates
while constructing a frame.

On framed **UDP**, ``maxSendRate`` counts application bytes before
encoding, but the UDP size limit applies to the encoded datagram. The
unicast no-fragmentation limit also applies after encoding; multicast
publishers do not support that option. At 8000 bit/s, two 500-byte payloads fit in a fresh window even
if each has a four-byte frame header. An expired Send or a frame too large
to transmit does not spend the allowance. A multicast publisher charges a
payload only once the native publication accepts it. A busy publication
rechecks the live cap and expiry on each retry without re-encoding.

On framed **QUIC DATAGRAM** channels, the negotiated DATAGRAM size limit
also applies after encoding. A Framer may compress a larger application
payload into a valid datagram, but the original bytes must still fit the
send allowance. Conversely, an encoded datagram over the wire limit raises
SendError without spending any allowance. PyTAPS admits at most one unsent
capped frame to aioquic and charges its application bytes at packetization.
An out-of-band Framer control datagram spends no application allowance but
still obeys the wire size and provider queue limits. Sibling streams share
the configured rate, not the channel's allowance.

On both framed datagram transports, ``maxRecvRate`` counts decoded bytes at delivery. As with framed TCP,
cancellation leaves the data and allowance intact. A whole frame too large
for one window raises ``ValueError`` and stays queued for a partial Receive
or a higher cap. Each UDP peer or QUIC DATAGRAM channel has its own decoder;
a waiting decoder does not pause a shared Listener socket or sibling streams.
Encoded input, retained Framer cursor
data, and queued decoded output are each bounded at 1 MiB and 1024 items
per peer or channel. ``udpReceiveQueueDrops`` and ``quicDatagramReceiveQueueDrops``
count incoming datagrams and newly
decoded items dropped at these bounds, not network loss. If a callback
itself leaves too much cursor data, only that Connection fails. The bounds
do not cover private storage allocated by application Framers.

Unframed UDP (including multicast publishers) and QUIC DATAGRAM channels enforce ``maxSendRate``
on whole datagrams. At 8000 bit/s, two 600-byte payloads cannot
be sent in the same rolling second. A 1001-byte Message cannot fit at all:
it produces SendError without sending any part or spending the budget.
These rules apply after assembling partial Sends. If a waiting Message
expires, each outstanding Send gets Expired; no prefix is transmitted. A
smaller independent datagram may use the remaining budget in the meantime.
On UDP the cap measures application payload at socket handoff. A multicast
publisher charges only successful writes. If its socket is busy, the next
attempt checks the current cap and Message lifetime again. On QUIC the
channel admits at most one unsent capped frame to aioquic and starts its
window when that frame is packetized, so a provider stall cannot accumulate
a burst. Neither cap guarantees downstream arrival times. A QUIC stream
and DATAGRAM channel in the same group share the setting, not the allowance.
A finite DATAGRAM send cap also defers replay-safe ``InitiateWithSend``
payload until after the handshake; session resumption is still available.

Without a Framer, on UDP (including multicast receivers) and QUIC DATAGRAMs,
``connection.set_property("maxRecvRate", 8000)``
allows Receive to deliver up to 1000 payload bytes per rolling second.
It does not slow the sender or limit arrival at the socket. Two 600-byte
datagrams can already be queued while the second complete Receive waits.
If a complete datagram (or the minimum requested portion) cannot fit even
in a fresh window, PyTAPS discards that datagram's remaining bytes, reports
ReceiveError and raises ``ValueError`` for that call. The next Receive can
read the next datagram. To read a larger Message in parts, use, for example,
``await connection.receive(min_incomplete_length=1, max_length=512)``
and check ``end_of_message``. Parts retain the same MessageContext.
A timed-out or cancelled wait does not consume data or spend the allowance.

Set ``maxRecvRate`` on a multicast Listener's Transport Properties to give
each accepted source address and port its own delivery allowance. With a
Framer, each source also has its own decoder and bounded queues. Changing
one accepted Connection's limit or waiting in its decoder does not delay a
different source.

Each unframed UDP receiver or unframed QUIC DATAGRAM channel, including
those accepted by a Listener, queues at most 1 MiB of unread payload and 1024 datagrams. These
bounds also apply at ``Unlimited``. When either bound would be exceeded,
the new datagram is dropped and older datagrams keep their order. The
read-only ``udpReceiveQueueDrops`` and ``quicDatagramReceiveQueueDrops``
properties count drops at their respective Connection queues only, not
network loss, pre-channel drops, or ReceiveErrors.

On unframed TCP, TLS/TCP and QUIC streams, ``maxRecvRate`` bounds plaintext bytes
admitted to outstanding Receive actions per rolling second. Unadmitted
input pauses the TCP socket reader or the individual QUIC stream reader,
not the entire QUIC association. The underlying provider may still buffer
data: this is not a cap on packets arriving at the socket. Use
``receive(min_incomplete_length=1)`` to observe incremental delivery. A
Receive that requests a larger minimum or the entire Message can return
more than one second's allowance at once, after assembling it across
windows. Timing out or cancelling a Receive does not discard or double-charge its prefix.
Clones share the configured rate, not a common byte allowance.

On an established UDP or QUIC DATAGRAM Connection, use the same MessageContext
for each part of a datagram. The receiver of this example gets one datagram
containing ``hello``, not two::

    ctx = connection.new_message_context(safelyReplayable=True)
    await connection.send(b"hel", ctx, end_of_message=False)
    await connection.send(b"lo", ctx)

No prefix goes on the wire. Each Send still gets its own completion; do not
wait for a Sent event before submitting the next part. The negotiated or
protocol size limit applies to the whole datagram. In addition, while assembling
datagrams on a Connection, PyTAPS buffers at most 1 MiB and 1024 parts across
all incomplete Messages. Exceeding a limit fails the affected Message, not the
Connection. Expiry applies to all outstanding parts; Close and Abort discard
unfinished datagrams. After a failure, finish the series or use a new context
for the next Message. InitiateWithSend still requires a complete Message.

Changing an unsupported property on an established Connection raises
``ValueError`` or ``NotImplementedError`` without closing the Connection or
partially changing an entangled Connection Group. This includes
a receive cap on a multicast publisher,
a send cap on a multicast receiver, RFC 5482 TCP User
Timeout advertisement, and concurrent
multipath policies. Handover is the currently supported active multipath
policy.

Group scheduling orders queued Messages at a group flush. For competing
QUIC stream Sends, Fair Capacity and Weighted Fair Queueing also divide
the available send window; WFQ uses weights of ``1 / (1 + connPriority)``.
When the same established QUIC association also has a backlogged DATAGRAM
channel, these two schedulers share packet space among eligible group members.
Fair Capacity counts payload bytes equally. WFQ uses the same weights as for
streams. Live priority changes apply to queued data not yet packetized.
Idle or flow-blocked members earn no credit. Retransmitted stream bytes
are not charged twice, and an indivisible DATAGRAM can wait for the next
packet. This is sender scheduling, not an end-to-end minimum-rate guarantee.
Other schedulers still order queued Messages at group flush only.

On QUIC, ``connection.set_property("connTimeout", 5)`` allows five seconds
without reliable delivery progress. The duration is shared by the Connection
Group, but each stream has its own timer. It starts when aioquic accepts
stream bytes or a FIN and stops when they are acknowledged. Only advances
in the contiguous acknowledged byte offset restart the timer. More writes,
retransmissions and traffic on other streams do not. Idle streams, waits
solely for a local rate limit and QUIC DATAGRAMs do not arm it.

Changing the duration during a stall counts from the last progress, not the
property change. ``Disabled`` (the default) cancels the timer; enabling it
with outstanding data starts a fresh interval. Expiry aborts only that
stream, including during graceful Close, and reports a ConnectionError
with a Python ``TimeoutError`` as its reason. It does not configure QUIC's
association idle timeout.

Keep-alive is off by default. Request it with ``properties.require("keepAlive")``
or ``properties.prefer("keepAlive")`` before establishment, or set a positive
idle interval in seconds with ``connection.set_property("keepAliveTimeout", 5)``.
An explicit ``"Disabled"`` switches probes off, even after a selection request.
``connection.default_property("keepAliveTimeout")`` restores the selection
behavior. Prohibiting ``keepAlive`` prevents probes. A numeric interval
greater than a numeric ``connTimeout`` suppresses probes; equality is allowed.
Changes to either timeout apply to the whole Connection Group.

TCP and TLS/TCP use the kernel's idle period unless overridden. The socket
options are platform-dependent and use integral seconds (rounded down,
minimum one second). On QUIC the default is 15 seconds or half the peer's
advertised nonzero idle timeout, whichever is shorter. One timer covers all
streams and the DATAGRAM channel on an association. Outgoing packets defer
the next PING. PING acknowledgments do not advance stream delivery. An
explicit interval does not change the negotiated QUIC idle timeout; choose
an interval short enough to precede it. Ordinary UDP does not send probes.

For TCP and TLS/TCP, ``connTimeout`` is a local reliable-delivery timeout,
not an application read deadline or the RFC 5482 option advertised to the
peer. The duration is shared across the group, but each socket can fail
independently. Linux uses ``TCP_USER_TIMEOUT`` in milliseconds. Darwin uses
``TCP_RXT_CONNDROPTIME`` in whole seconds for retransmissions (both round
up). Where XNU exposes the send queue, PyTAPS also watches blocked sends
including a zero receive window. Changes apply to active sockets; a kernel
can evaluate its deadline at the next retransmission or probe, not exactly
at the requested instant. Disabling restores normal TCP retry behavior.
Idle time and local rate waits alone are not delivery stalls. A previous
``Sent`` event means local acceptance and is not revoked on later timeout.

Capacity profiles map to DSCP classes on ordinary
TCP, TLS/TCP and UDP sockets and on QUIC associations. Minimum rates are
advisory preferences during candidate selection. Priority, sender
checksum length, fragmentation, and segmentation requests remain advisory where
the selected backend cannot enforce them. The read-only ``propertySupport``
and ``propertyEffects`` values distinguish enforced, advisory,
platform-dependent, unsupported, and inapplicable behavior.

Optionally, the application can specify a callback function to be called once the message has been sent, i.e., once PyTAPS has handed the data to the underlying implementation of the used transport protocol::

	async def handle_sent(messageRef):
		print("Message has been sent")

	connection.on_sent(handle_sent)

Using Message Framers
---------------------

A Message Framer can preserve Message boundaries over a byte stream and add
Framer-specific metadata. Framers must be added before ``Initiate``,
``Listen``, or ``Rendezvous`` creates a Connection. If several Framers are
added, the last one added runs first for outbound Messages and last for
inbound data.

The following abbreviated Framer adds a four-byte payload length::

	class LengthPrefixFramer(taps.Framer):
		async def new_sent_message(
			self, connection, data, context, end_of_message
		):
			return len(data).to_bytes(4, "big") + data

		async def handle_received_data(self, connection):
			header, context, _ = self.parse(
				connection,
				minimum_incomplete_length=4,
				maximum_length=4,
			)
			if header is None:
				return
			length = int.from_bytes(header, "big")
			self.advance_receive_cursor(connection, 4)
			context.add(self, "payloadLength", length)
			self.deliver_and_advance_receive_cursor(
				connection, context, length, True
			)

	framer = LengthPrefixFramer(namespace="example.length-prefix")
	preconnection.add_framer(framer)

Framer metadata is namespaced by Framer, so different protocol layers can use
the same key without collisions::

	context = taps.MessageContext()
	context.add(framer, "messageType", "request")
	value = context.get(framer, "messageType")

Framers can delay Connection readiness or closure for a handshake, send
control data during ``start`` or ``stop``, fail an unsuitable candidate,
prepend another Framer before readiness, and enter passthrough mode. See the
``examples/framer_example`` client/server pair for a complete runnable
example.

Receiving data
--------------

PyTAPS is a message-oriented API, and by default, applications receive entire messages.
This works well with a transport protocol that supports message boundaries, such as SCTP, or when using a Framer. However, a stream-oriented transport protocol such as TCP does not preserve message boundaries.

In this case, the application should receive partial messages. For this, the application can either await ``receive()`` directly or set a callback to be called when it receives data, and then call receive::

	async def handle_received_partial(self, data, context, end_of_message):
		print("Received data: " + str(data))

	connection.on_received_partial(handle_received_partial)
	await connection.receive(min_incomplete_length=1)

In case the application has provided a Framer or the underlying transport protocol supports the preservation of message boundaries, an application can receive full messages instead::

	async def handle_received(self, data, context):
		print("Received data: " + str(data))

	connection.on_received(handle_received)
	await connection.receive()

.. warning::

   Without a Framer, a TCP Message is only complete upon receiving a FIN,
   i.e., once the peer has terminated its sending side of the Connection.


Closing a connection
--------------------

An application can set a callback to be executed after the Connection has been closed, and then close the Connection::

	async def handle_closed():
		print("Connection has been closed")

	connection.on_closed(handle_closed)
	connection.close()

Using YANG to configure Preconnections and Endpoints
------------------------------------------------------

PyTAPS allows developers to load configurations from a JSON file that specifies them according to the TAPS YANG model.
To do so, the application calls the from_yangfile function on the preconnection and passes a YANG/JSON file containing the configuration::

	preconnection = taps.Preconnection.from_yangfile(fname)

This will configure the preconnection and endpoints according to the provided YANG file. The application can now continue as usual by setting callbacks and calling initiate/listen.

To achieve a preconnection that is configured the same as the one created in the earlier example, the yang configuration file would have to look like this::

	{
		"ietf-taps-api:preconnection":{
			"remote-endpoints":[
			{
				"id":"1",
				"remote-host":"example.org",
				"remote-port":"80"
			}
			],    "local-endpoints":[
			{
				"id":"1",
				"local-port":"6666"
			}
			]
		}
	}

Joining a multicast group
-------------------------

PyTAPS supports source-specific and any-source multicast through the optional
``mcrx-core-py`` Python bindings. For any-source subscriptions, use
``with_any_source_multicast_group_ip(group)`` instead of specifying a source.

Use the explicit RFC 9622 multicast Endpoint identifiers rather than
overloading ordinary IP-address fields::

	local_endpoint = (
		taps.LocalEndpoint()
		.with_port(5001)
		.with_single_source_multicast_group_ip(
			"ff3e::8000:1234",
			"2001:db8::1",
		)
		.with_interface("en0")
	)
	properties = taps.TransportProperties().unreliable_datagram()
	properties.set_property("direction", "Unidirectional Receive")
	preconnection = taps.Preconnection(
		local_endpoints=[local_endpoint],
		transport_properties=properties,
		security_parameters=taps.SecurityParameters.disabled(),
	)
	listener = await preconnection.listen()
	await listener.wait_listening()

With a dynamic ``SystemPolicyMonitor``, the named interface above follows
address and network-attachment changes make-before-break. Applications that
instead set ``preconnection.multicast_interface_address`` select one fixed
local address. Received multicast flows are keyed by source address and source
port, so distinct senders create distinct Connections even when they use the
same port.

To test against a live multicast source, start the multicast receiver example
with the desired group, source, port, and interface-address values, then send
traffic with the multicast sender example or another multicast-capable sender.
Add ``--max-recv-rate 8000`` to the receiver command to limit delivery to
1000 payload bytes per second per source without slowing down the sender.
To pace the publisher instead, add ``--max-send-rate 8000`` to the sender command.
