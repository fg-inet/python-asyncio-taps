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
algorithm lists and opaque, non-callable signing handles are rejected.

To restrict key exchange and handshake signatures independently, use the
named lists from `RFC 9622 Section 6.3.5 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.3.5>`__::

    security = taps.SecurityParameters()
    security.set_supported_groups(["x25519", "secp256r1"])
    security.set_signature_algorithms(["rsa_pss_rsae_sha256", "ecdsa_secp256r1_sha256"])

``supported_group_names()`` and ``supported_signature_algorithms()`` list
recognized names. These are allowlists, not a guarantee of peer support or
selection order. Names are case-insensitive. Empty lists, unknown names and
OpenSSL directives are errors. Pass ``None`` to restore automatic selection
for either list. The configuration exposes ``supportedGroup`` and
``signatureAlgorithm``. These settings do not replace certificate validation.

Install ``python -m pip install -e '.[tls-policy,quic]'`` for both providers.
For local PEM keys, explicit TLS/TCP lists use the optional pyOpenSSL memory-BIO provider;
without either list the standard Python TLS backend is unchanged. QUIC uses
aioquic's TLS 1.3 handshake, including the listener's choice of signing scheme.
If a provider lacks the required controls or no compatible choice remains
after version and suite filtering, that candidate is ineligible. For example,
``rsa_pkcs1_sha256`` alone excludes TLS 1.3 and QUIC. There is no plaintext
fallback. Changing either list partitions TLS/TCP sessions, QUIC tickets
and opt-in live QUIC association reuse.

For external PSK authentication on **TLS/TCP**, provision both endpoints
out of band with the same random key and identity. Use a separate key per
peer pair, role assignment and TLS version. For example, with an application
that supplies ``key_bytes`` and ``identity``::

    security = taps.SecurityParameters()
    security.set_pre_shared_key(key_bytes, identity)
    pre = taps.Preconnection(remote_endpoint=remote, security_parameters=security)
    connection = await pre.initiate(timeout=5)

The listener uses the same configuration with a local endpoint and
``listen()`` instead of a certificate. The key must be 16 to 256 random
bytes, not a password. The identity is a nonempty string without NUL
(at most 256 UTF-8 bytes). The identity is visible to the peer and may
be visible on the wire. Neither value appears in configuration snapshots.
See `RFC 9622 Section 6.3.7 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.3.7>`__
and `RFC 9257 <https://www.rfc-editor.org/rfc/rfc9257.html>`__.

This requires Python 3.13 or later with ``ssl.HAS_PSK`` and both PSK
callbacks. The default is TLS 1.3 with a SHA-256 suite. For TLS 1.2 set
``security.set_allowed_security_protocols(["TLS1.2"])`` explicitly;
the provider must support ``ECDHE-PSK-CHACHA20-POLY1305``. Selecting both
versions with one key is rejected. Missing provider support, incompatible
suite restrictions, certificate credentials or verification policies,
explicit group or signature lists, and a key without an identity do not
permit fallback to other authentication methods, QUIC or plaintext.

Within one race, TCP connections compete before one candidate offers the
PSK. If its authentication fails, start a new Initiate rather than offering
the identity to another candidate automatically. PSK connections do not
use TLS tickets or 0-RTT application data. To rotate credentials, call
``pre.security_parameters.set_pre_shared_key(new_key, new_identity)``
before the next Initiate or Listen. Existing Connections and Listeners
retain their original configuration; restart the Listener to change what
it accepts. ``set_pre_shared_key(None)`` explicitly clears the requirement.

For **certificate authentication**, supply a PEM chain (leaf first, then
intermediates) and its key. A combined PEM path also works. This Listener
can present either an RSA or an ECDSA identity and requires the client to
authenticate under either configured CA::

    security = taps.SecurityParameters()
    security.add_identity(taps.CertificateBundle("rsa-chain.pem", "rsa.key"))
    security.add_identity("ecdsa-chain-and-key.pem")
    security.add_trust_ca("client-ca-a.pem")
    security.add_trust_ca("client-ca-b.pem")

On a client, use ``add_trust_ca()`` for the server's issuers and supply
local identities only when needed. On an authenticated Listener, omit the
CA files for server-only authentication. TLS/TCP and QUIC use all supplied
CA files. A synchronous trust callback can veto an otherwise valid peer.

``add_identity()`` appends one bundle or a list. Install the ``tls-policy``
extra for multiple TLS/TCP identities and ``quic`` for QUIC. The handshake
selects a compatible key type using the peer's signature algorithms and
local policy. Supply at most one chain per key type per transport. This is
not hostname-based routing. To use different identities by transport::

    security.set_identities([
        taps.CertificateBundle("tcp.pem", protocols=("tls-tcp",)),
        taps.CertificateBundle("quic.pem", protocols=("quic",)),
    ])

For rotation, replace the bundles on ``pre.security_parameters`` before
the next Initiate or Listen. Restart an existing Listener to load new
files. Established Connections retain their authenticated identities.
Changing trust anchors or Listener certificates prevents reuse of previous
sessions. Client identities require fresh handshakes, not resumed sessions
or cross-Initiate QUIC association reuse. QUIC client authentication takes
place in the initial handshake, without 0-RTT.

For **external signing**, PyTAPS needs the public PEM certificate chain
and a callable, not a local private key. Use one callable per identity.
For example, with an application-supplied device adapter::

    security = taps.SecurityParameters()
    security.add_identity(taps.CertificateBundle("rsa.crt", signer=rsa_device.sign_digest))
    security.add_identity(taps.CertificateBundle("ec.crt", signer=ec_device.sign_digest))

Alternatively, bind ``security.add_private_key_callback_handle(callback)``
to a single certificate-only identity. The password callback for encrypted
PEM files is separate. Neither an inline key nor a separate key path is
accepted for an external identity.

The synchronous callback ``callback(scheme, digest)`` returns ``bytes``.
The input is already hashed: do not hash it a second time. For
``rsa_pss_rsae_sha256``, for example, use RSA-PSS with SHA-256, MGF1
with SHA-256 and a 32-byte salt. RSA requires at least 2048 bits.
For ``ecdsa_secp256r1_sha256``, return a DER-encoded ECDSA signature,
not two concatenated integers. PyTAPS checks the signature against the
certificate before returning it to the handshake. Exceptions, cancelled
signing, invalid signatures and coroutine results fail that handshake.
The callback runs on the event-loop thread: use a fast, bounded operation.
Cancelling Initiate interrupts a pending handshake but cannot preempt a
synchronous device call in progress.

TLS/TCP external signing requires ``python -m pip install -e '.[external-signing]'``
and the GnuTLS 3.7+ shared library (e.g. ``brew install gnutls`` on macOS).
This provider requires all TLS/TCP bundles to use external signers.
Explicit ciphersuite lists and unsupported group or signature policies
exclude this TLS/TCP candidate. QUIC uses the ``quic`` extra without GnuTLS.
External signing does not authorize cleartext fallback. Listeners using
external signers do not issue or accept session tickets. Replace the
bundle and restart the Listener to rotate a device key; do not mutate a
signer shared by existing Preconnections.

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

Interface and PvD types
~~~~~~~~~~~~~~~~~~~~~~~

Choose a category without knowing an OS interface name or PvD identifier
(`RFC 9622 Sections 6.2.11 and 6.2.12 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.2.11>`_)::

    properties = taps.TransportProperties()
    properties.add_interface_type_preference("wifi", taps.PreferenceLevel.PREFER)
    properties.add_interface_type_preference("cellular", taps.PreferenceLevel.PROHIBIT)
    properties.add_pvd_type_preference("vpn", taps.PreferenceLevel.REQUIRE)

Pass these properties and a ConnectionContext with System Policy to a
Preconnection. For example, a policy snapshot for a named interface and
one of its network views could include::

    context = taps.ConnectionContext()
    context.apply_system_policy({"interfaces": {"en0": {
        "interfaceType": "wifi", "metered": False, "addresses": ["192.0.2.10"],
        "views": {"work": {"pvdId": "office", "pvdTypes": ["vpn", "corporate"],
                           "dnsServers": ["192.0.2.53"], "dnsDomains": ["internal.example"]}},
    }}})

The existing ``add_interface_preference`` and ``add_pvd_preference``
methods still treat strings as literal identifiers. With ``set_property``
use a tagged value, e.g. ``("require", taps.InterfaceType("Wi-Fi"))``
in the ``interface`` set or ``("require", taps.PvDType("vpn"))`` in
the ``pvd`` set. Type names are case-insensitive.

* Required identifiers, interface types, PvD types and metering constraints
  must all be satisfied. Multiple required values within one category are
  alternatives. A prohibition overrides a match. To require a particular
  VPN, require its trusted PvD ID as well as the VPN type.
* Missing or unknown classification cannot satisfy Require or Prohibit.
  Prefer and Avoid only influence ranking, not eligibility. Both allow
  fallback and parallel DNS; do not rely on a soft preference for isolation.
* ``interfaceType`` comes from Network.framework on macOS and NetworkManager
  on Linux when available. ``ethernet`` and ``wired`` match; ``gsm`` and
  ``cdma`` match ``cellular``. Explicit ``metered`` and ``unmetered``
  PvD selectors use the policy's Boolean ``metered`` flag, not the radio type.
* Set ``pvdType`` or ``pvdTypes`` on an individual view, an interface
  without views, or a ``pvds`` policy entry. A local classification takes
  precedence over the shared PvD entry. Children inherit link attributes
  but not a parent PvD's categories. Native discovery uses NetworkManager's
  VPN field or the macOS service's Interface type when present. A type is
  a routing constraint, not proof of the peer's identity.

Policy changes invalidate affected lookups and pending attempts. New races
use the updated ranking. RA-only DNS still requires a specific view, a
required PvD ID or configured split-DNS routes; a type alone does not grant
permission to query an advertised resolver.

Temporary IPv6 sources
~~~~~~~~~~~~~~~~~~~~~~

Use ``useTemporaryLocalAddress`` to select an existing source, not to
create a new address. For example, to require a temporary IPv6 source::

    properties = taps.TransportProperties()
    properties.require("useTemporaryLocalAddress")

``Require`` excludes IPv4, stable and unclassified addresses. ``Prohibit``
excludes temporary and unclassified IPv6 addresses. ``Prefer`` (the default
for Initiate) and ``Avoid`` (the default for Listen and Rendezvous) rank
sources without removing fallbacks. An explicit local address is still a
constraint. These preferences do not imply that different Connections
receive distinct addresses.

``NativeSystemPolicyProvider`` reads per-address IPv6 flags from Linux
``ip`` (or ``/proc/net/if_inet6`` if absent) and macOS ``ifconfig``.
An explicit preference can also use a one-time native inventory when no
policy is installed. With a custom policy, mark each address in its own
interface or PvD view. ``preferredUntil`` and ``validUntil`` are optional
absolute ``time.monotonic()`` deadlines in seconds. Deprecated addresses
rank behind preferred ones; tentative, failed and expired addresses are
ineligible. A source withdrawn or expired during establishment cannot win
the race. New attempts use the refreshed inventory. An established
Connection reports the source chosen at establishment or the last path
change, even after the address rotates out of the inventory.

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

Pooling unordered Messages
--------------------------

Use ``pool_size`` on ``initiate`` or ``initiate_with_send`` when your
application can handle replies in any order. The default is 1 (no pool).
With 2 to 16 members, the application sees one Connection, not a group of
public Clones. For a bidirectional stream service, use the same Message
Framer at both ends. For example, with a configured client Preconnection
and the repository's length-prefixed echo service:

.. code-block:: python

    from examples.framer_example.lengthPrefixFramer import LengthPrefixFramer

    preconnection.transport_properties.ignore("preserveOrder")
    preconnection.add_framer(LengthPrefixFramer())
    conn = await preconnection.initiate(pool_size=2, timeout=5)
    try:
        await conn.send(b"request:1")
        await conn.send(b"request:2")
        for _ in range(2):
            reply = await conn.receive(timeout=5)
            print(reply.data)  # Match by payload, not request order.
    finally:
        await conn.close()

The winning candidate determines the peer, protocol, security and network
view. TCP and TLS/TCP use separate sockets; QUIC uses bidirectional streams
on one association by default, or one association per scheduled path.
Explicit unicast UDP endpoints need no Framer. The
listener accepts each member separately. Each Initiate owns its pool, even
when QUIC streams use the same authenticated association.
Ready and any initial Send wait for every member; failed or cancelled setup
tears down the whole pool.

By default, complete Sends rotate across live members. Receive returns available Messages
without waiting for slower members. A partial Receive continues the same
Message. If a member fails, later Sends use survivors; an interrupted Send
is never automatically replayed. ``get_property("poolSize")`` reports the
live count, excluding replacements still opening. PyTAPS clones one survivor
at a time until the requested size is restored. Each attempt has a ten-second
timeout. Retries back off from 100 ms to five seconds. A replacement must
use an authorized destination, protocol, security configuration and network view.
With ``isolateSession``, withdrawing the originating view still stops use
of that view. Losing the last member normally fails the Connection. Loss
of a QUIC association is handled separately, as described below.
Close and Abort cancel pending repairs.

``maxSendRate`` and ``maxRecvRate`` each apply to the entire pool, in
application bits per rolling second. For example, at 8000 bit/s the pool
can send two 500-byte Messages per second in total, regardless of how many
members are live. Frame headers do not count. Receive charges only bytes
delivered to the application, not buffered replies. Replacing a member or
changing a finite cap preserves recent charges. To remove a cap use
``conn.default_property("maxSendRate")`` or its receive counterpart.

This mode does not support ordered Messages, partial Sends, multicast,
Rendezvous or QUIC DATAGRAMs.

Cloning a pool
~~~~~~~~~~~~~~

``Clone`` creates a second public Connection with the same target pool
size. Only the public Connections appear in ``grouped_connections()``.
They have separate Message queues, so a Receive on one cannot consume
a reply belonging to the other.

.. code-block:: python

    parent = await preconnection.initiate(pool_size=2, timeout=5)
    try:
        child = await parent.clone(connection_properties={"connPriority": 10})
        await child.wait_ready(timeout=5)
        await parent.send(b"request:1")
        await child.send(b"request:2")
        print((await child.receive(timeout=5)).data)
        print((await parent.receive(timeout=5)).data)
    finally:
        await parent.close_group()

TCP, TLS/TCP and UDP open fresh sockets to the selected peer. QUIC opens
additional bidirectional streams on matching associations, not another
handshake per clone. A QUIC migration is validated once per association. The
optional ``framer`` argument replaces the cloned pool's Framer stack.

Message defaults and ``connPriority`` are copied but can then change
independently. Other Connection Properties, including ``multipathPolicy``,
are entangled. Clone overrides apply only after all private members open
successfully. Unlike non-pooled clones, cloned pools share one rolling
allowance per direction across the group. Cloning, replacing a member or
closing the parent does not grant another second's worth of bytes.

Close or Abort on one pool leaves its siblings running. Use ``close_group()``
or ``abort_group()`` to stop them all, including pending opens.

Automatic pool handover
~~~~~~~~~~~~~~~~~~~~~~~

To allow automatic handover, configure the initiating Preconnection before
opening the pool. To discover additional local interfaces, supply live
interface policy with usable addresses. For example, with the framed client above:

.. code-block:: python

    preconnection.set_property("multipath", "Active")
    preconnection.set_property("multipathPolicy", "Handover")
    conn = await preconnection.initiate(pool_size=2, timeout=5)

If policy withdraws the active path or every member fails, the same public
Connection can move to another eligible address or interface. Pools
try other local paths to the current peer, then compatible numeric
Remote Endpoints supplied by the application. An explicit ``remove_remote``
skips the withdrawn peer. A successful open becomes the primary and the pool
replenishes around it. QUIC can validate a local path on a live association
and keep its streams. A different peer requires a different association.
A healthy path is not preempted when an old interface returns.
Neither ``Disabled`` (the Initiate default) nor ``Passive`` starts handover.

The protocol, address family, security settings and configured
Endpoint constraints remain fixed. A named view must retain its name, PvD,
network identity and DNS routing permissions. There is no public fallback
for a withdrawn VPN. Peers that require new DNS-SD discovery or NAT64
translation need a new Initiate.

There is a five-second recovery window, with at most two seconds per path
attempt. New Sends wait during the switch and can expire. Data already
assigned to failed sockets is not replayed. Pending Receives and rolling
rate budgets survive a successful switch. Observe ``on_path_change`` or
``get_property("systemPolicyAdaptationInProgress")``. If recovery fails,
the Connection reports a connection error. This is handover, not concurrent
use of several paths or detection of silent UDP packet loss.

QUIC pool recovery
~~~~~~~~~~~~~~~~~~

When an established QUIC pool loses an association, surviving paths
take over subsequent Sends. If none survive, an authenticated pool with
``multipath=Active`` tries authorized alternative paths and explicit
backup peers. It can also reconnect to the original peer on the original
path if still permitted, even without active multipath.
The replacement may resume TLS but sends no queued application data in
0-RTT. It must negotiate the original ALPN and pass the original security
and network constraints. A withdrawn VPN, rejected authentication, or an
Endpoint needing fresh DNS-SD or NAT64 discovery prevents recovery.

The public Connection stays established while the first stream is replaced,
with a ten-second timeout. Observe ``pool_recovery_started`` and
``pool_recovered`` in the event history. Cloned pools coordinate a single
replacement association and replenish their remaining streams normally.
Pending Receives and rolling rate charges survive. New Sends can wait or
expire during recovery. **A Send already assigned to a failed stream is
never replayed**, even if marked safely replayable. A Sent event does not
guarantee peer delivery. Applications needing confirmation should use
their own acknowledgments.

Failure to restore a first stream terminates the affected pool. Closing or
aborting cancels recovery. Association loss during a pending migration
requires an independently authorized alternative. Without one the pool
fails closed rather than sending on an unvalidated path.
A reset of one stream is ordinary member loss;
resetting every stream does not request another handshake. Non-pooled QUIC
Connections are not transparently replaced.

Live Endpoint changes
~~~~~~~~~~~~~~~~~~~~~

On an established Connection, ``add_local``, ``remove_local``,
``add_remote`` and ``remove_remote`` take a sequence of Endpoints and
return the remaining known Endpoints on that side. Additions are copied;
duplicates do not open sockets or signal a path change. For example, on an
active Handover pool, with both interfaces available in the same VPN:

.. code-block:: python

    from pytaps import LocalEndpoint

    backup = (LocalEndpoint().with_interface("beta")
              .with_network_view("work").with_address("198.51.100.2"))
    conn.add_local([backup])
    conn.remove_local([conn.local_endpoint])

Removal stops assignment to the withdrawn path immediately. The selected
Endpoints describe the last committed path, not an unvalidated replacement.
Use ``on_path_change`` to observe a successful switch. An explicit withdrawal
persists across pool repairs and interface refreshes until the path is added
again. Removing the active local source of a pool withdraws the path, not
just one private socket's ephemeral port. Aggregate and Interactive pools
can also recruit an added interface without losing the primary.

Register a second address of the same service as a backup without forcing
a switch. For example, with an IPv4 primary and the Handover policy above:

.. code-block:: python

    backup = conn.remote_endpoint.clone().with_address("192.0.2.42")
    conn.add_remote([backup])

Supply a unicast IP and port in the same address family,
with the same protocol and hostname. TLS keeps the original authentication
identity. The original interface, VPN, routing and security requirements
still apply. No new DNS lookup is performed to find a replacement. For UDP,
opening the socket does not prove that the peer is reachable. Silence alone
does not trigger failover. If the application detects a silent outage, it
can withdraw the failed Endpoint explicitly.

Cloned pools inherit the choices at Clone. Each pool can then change
its Remote Endpoints independently. QUIC never redirects existing streams
to another server. A new peer must authenticate under the original identity
and negotiate the same ALPN. Changing IP addresses requires a stable hostname
or an explicit server name for TLS/TCP and QUIC. An ordinary
connected TCP, TLS/TCP or UDP socket cannot switch peers. If an active
Endpoint is withdrawn without a usable alternative or permission to move,
the affected Connection aborts. Await ``wait_closed()`` for pool cleanup.
As with automatic handover, a pool holds new Sends but does not replay
Messages already assigned to failed sockets.

Concurrent pool paths
~~~~~~~~~~~~~~~~~~~~~

Unordered TCP, TLS/TCP, unicast UDP and QUIC stream pools support the two concurrent
policies in RFC 9622 Section 8.1.7. Supply eligible interfaces through System
Policy and enable active multipath before Initiate. For example, using the
framed Preconnection above:

.. code-block:: python

    preconnection.set_property("multipath", "Active")
    preconnection.set_property("multipathPolicy", "Aggregate")
    conn = await preconnection.initiate(pool_size=2, timeout=5)
    try:
        print(conn.get_property("poolPaths"))
        await conn.send(b"bulk")
        conn.set_property("multipathPolicy", "Interactive")
        await conn.send(b"query")
        conn.default_property("multipathPolicy")  # Handover
    finally:
        await conn.close()

* ``Aggregate`` distributes whole Messages by byte count, weighted by
  recent send throughput. A backlogged TCP or QUIC writer can yield to
  a less busy path. Without throughput evidence, paths start equally weighted.
* ``Interactive`` estimates completion time from smoothed RTT, queued
  bytes, Message size and throughput. It adds a local penalty for expensive
  or metered interfaces. Unknown RTT is not treated as faster than a measured
  path. UDP has no native RTT or delivery feedback; applications can supply
  scoped observations with ``ConnectionContext.record_performance_observation``.
  Scheduling estimates are not written back as measurements.

The pool prefers distinct local/remote paths within the same network scope,
up to ``pool_size``. Two destinations on one interface can receive traffic
concurrently. Multiple sockets for the same path do not multiply its
scheduling weight. New paths must open successfully before replacing a
redundant idle socket. A lost member does not force healthy paths to close.
When the primary fails, the pool can promote an already open secondary.
Switching to ``Handover``
routes new Sends to the primary while already assigned Sends finish. The
shared rate windows and the public Connection survive live policy changes.
``currentPath`` describes the primary; ``poolPaths`` lists each live socket's
``interface``, local ``address`` and ``port``, ``remoteAddress`` and ``remotePort``.

These are local scheduling choices, not bandwidth guarantees. The peer
must tolerate separate transport connections and unordered Messages.
Only supply destinations that can handle the same application's Messages.
PyTAPS does not stripe an individual Message or combine different VPNs,
authenticated identities or address families. QUIC uses separate authenticated
associations with independent congestion control. Streams within a path
share the association's queue and measurements. This is not native Multipath
QUIC: a single association still supports only ``Handover``. QUIC DATAGRAMs
and unidirectional streams are not pool members.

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

TCP and TLS/TCP clones
----------------------

A clone opens a new connection to the selected peer, using the same
protocol. TLS/TCP performs a separate TLS handshake using the inherited
security policy. Check the outcome with ``wait_ready()``::

    sibling = await connection.clone(connection_properties={"connPriority": 10})
    try:
        await sibling.wait_ready(timeout=3)
        await sibling.send(b"hello from a new stream")
    finally:
        await sibling.close()

Leave the local port unspecified or set it to zero for a fresh source
port. An explicit nonzero port remains a bind constraint. If the port
is busy, ``wait_ready()`` raises ``OSError`` rather than choosing another.

Cloning an **accepted** Connection also makes an active open. The peer
must listen on the source address and port it used to connect, which
ordinary clients rarely do. For TLS/TCP the peer must also be able to
act as a TLS server. A refused connection or failed handshake leaves
the original stream usable.

Connection Properties other than ``connPriority`` are shared. Overrides
passed to ``clone()`` take effect for the group only after successful
setup, including Framer startup. Cancelling a ``wait_ready()`` call stops
only that wait. To abandon setup, call ``sibling.abort()`` and await
``sibling.wait_closed()``. Both ``close_group()`` and ``abort_group()``
include pending clones.

Unicast UDP clones
------------------

Cloning an initiated or accepted unicast UDP Connection opens a separate
socket to the same peer. Wait for the new socket to be ready before use::

    sibling = await connection.clone()
    try:
        await sibling.wait_ready(timeout=3)
        await sibling.send(b"hello from the clone")
    finally:
        await sibling.close()

Leave the local port unspecified or set it to zero to let the OS choose
a fresh source port for each clone. The peer must reply to the source
port of the datagram it received. An explicitly configured nonzero port
remains a constraint: if it is in use, ``wait_ready()`` raises ``OSError``
instead of silently changing ports or sharing the original socket.

Clones share the Connection Group and its rate settings, but each socket
has its own rate allowance and receive queue. Changing ``connPriority``
or Message defaults affects only that Connection. A local clone does not
produce another Listener accept event. Closing one member leaves the others
usable. Failed setup releases the clone's resources without applying its
requested group settings to the surviving members.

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
	).initiate(timeout=5)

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

QUIC member lifetimes
~~~~~~~~~~~~~~~~~~~~~

Closing or aborting one Connection removes it from the group without
closing its siblings. The last stream is not necessarily the last member:
a DATAGRAM Connection can keep the association usable by itself::

	await uni.close()
	await bidi.close()
	await datagrams.send(b"still here")
	stream = await datagrams.clone(
		connection_properties={"_pytaps.quicTransportMode": "Stream"}
	)
	await stream.close_group()

An outgoing association closes when it has no streams, DATAGRAM channel
or pending clones. Closing a DATAGRAM channel does not signal a stream
FIN to its peer. On the Listener side, an idle association can accept
another stream or DATAGRAM using the same group settings and Connection
Context, without keeping the old members or their admission slots.
Stopping the Listener releases idle associations.

QUIC ``clone()`` waits for stream credit and Framer startup. Cancelling
it releases the pending member. Group Close and Abort also cancel pending
opens. A failed clone does not commit its requested shared settings.
In contrast, once ``close()`` has been requested, cancelling the wait
does not interrupt shutdown. Use ``await connection.wait_closed()`` to
wait again.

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
RFC 9623. A single association supports ``multipathPolicy=Handover`` only;
the concurrent policies require a pool of independent associations.

The ``quicAssociation`` read-only snapshot includes ``currentPath``,
``previousPath``, ``networkPaths``, ``migrationInProgress``,
``pathValidationSuccesses``, and ``pathValidationFailures``. Connection Group
properties expose their shared current and previous path and path-change
count.

``lastPathChangeReason`` is initially ``None``. After validation it reports
``local_migration``, ``peer_migration``, or ``possible_nat_rebinding``.
The last is a hint: the peer port changed, but neither IP address, the
local port nor the observed QUIC connection ID changed. It is not proof
that a NAT is present and does not relax validation or policy.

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
history after 24 hours. Unlike the exponentially averaged latency samples,
throughput peaks use separate, five-minute sample lifetimes. Eligible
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
application-provided Local Endpoint constraint. On unscoped paths a network
identity change may validate a fresh socket on the same local address. Fixed local ports are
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
Interface settings override the PvD's list, but cannot change a PvD's
required encrypted DNS transport. An empty list disables lookup on
that view. Only numeric addresses are accepted; a resolver never needs public
DNS to bootstrap itself. On Linux, if a path is required and neither level
sets ``dnsServers``, PyTAPS reads that link's DNS servers and routing domains
from systemd-resolved using ``busctl`` on the system bus. It never substitutes
global or fallback servers. Discovery supports plain unicast DNS and strict
DNS over TLS for qualified names. Opportunistic TLS, unavailable settings
and DNSSEC validation requirements fail closed. On macOS, PyTAPS reads the interface-scoped
section of ``scutil --dns``, requiring both interface name and index to match.
Only ordinary numeric unicast DNS endpoints qualify. The longest matching
routing domain wins; search domains do not grant routing scope. Default,
service-specific, ambiguous and unsupported entries are not substitutes.
This is not a provider for managed encrypted DNS or per-app VPN policy.

On Linux and macOS, UDP queries, TCP retries for truncated replies and
TLS connections are bound to the selected interface. Without a usable scoped resolver, a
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

Network views
~~~~~~~~~~~~~

Use ``views`` when several logical networks share one interface. For
example, a VPN and an Internet route can have the same source address
but different DNS servers and Linux routing marks::

    context = taps.ConnectionContext()
    context.apply_system_policy({
        "interfaces": {"eth0": {
            "addresses": ["10.0.0.2"],
            "views": {
                "outside": {"networkId": "home", "pvdId": "isp",
                            "dnsDomains": ["."], "dnsServers": ["10.0.0.1"],
                            "routingMark": 42},
                "work": {"networkId": "office-1", "pvdId": "vpn",
                         "dnsDomains": ["internal.example"], "dnsServers": ["10.8.0.53"],
                         "routingMark": 77},
            },
        }},
    })
    properties = taps.TransportProperties()
    properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
    remote = taps.RemoteEndpoint().with_hostname("chat.internal.example").with_port(443)
    pre = taps.Preconnection(remote_endpoint=remote, connection_context=context,
                             transport_properties=properties)
    connection = await pre.initiate(timeout=10)

Each view inherits the interface addresses unless it supplies its own.
The view name defaults both ``networkId`` and ``pvdId``. Supply numeric
``dnsServers`` on the view or its PvD. Neither the parent interface's
resolver nor the system default is a fallback. The longest matching DNS
suffix wins on label boundaries; ``.`` matches every name. Keep the
private entry with ``available: False`` during an outage to reserve its
suffix. Removing the entry also removes its suffix policy. Views without
suffixes handle unmatched names and can race one another.

Use ``taps.LocalEndpoint().with_interface("eth0").with_network_view("work")``
to select a particular view rather than a PvD. Resolve returns separate
remote Endpoints pinned to their originating views even for identical
addresses. Inspect ``connection.local_endpoint.network_view`` for the
winner. Changing a view's ``networkId`` invalidates its cached answers
and pending candidates, not its siblings. Re-resolve after an identity change.

An active QUIC association can replace its source address or switch interfaces
when the view name, ``pvdId`` and ``networkId`` all stay the same. Pass a fresh
Endpoint from ``get_system_local_endpoints()`` to ``migrate_path``, or specify
the view, interface and new address explicitly. Original Endpoint pins,
required source properties, DNS suffix ownership and advertised routes still
apply. A stale attachment or a policy change during validation rejects the
candidate without publishing a path change. A scoped association never
migrates to an unscoped socket. Discovery tied to a particular link (DNS-SD
or NAT64) requires a new lookup when the attachment changes.

Use the actual interface, addresses and routing rules for the host.
PyTAPS binds DNS, unicast and scoped multicast sockets to the interface
on Linux and macOS. Optional ``routingMark`` applies Linux SO_MARK and
requires appropriate privileges. If a requested mark cannot be set the
attempt fails. PyTAPS does not create VPNs or configure forwarding.
Without separate OS routing, views alone do not separate packets with
identical addresses. This does not provide independent multicast DNS
memberships on one link. Outbound TCP Fast Open is not used for named views.

Listening on network views
~~~~~~~~~~~~~~~~~~~~~~~~~~

TCP, TLS/TCP, UDP and QUIC Listeners can register on a particular view
or on all eligible named views. For example, with the context above and a
server identity, accept TLS/TCP connections from a named peer on ``work``::

    local = taps.LocalEndpoint().with_network_view("work").with_port(8443)
    local.with_protocol("tls-tcp")
    peer = taps.RemoteEndpoint().with_hostname("peer.internal.example")
    security = taps.SecurityParameters()
    security.add_identity("server.pem")
    pre = taps.Preconnection(local_endpoint=local, remote_endpoint=peer,
                             connection_context=context, security_parameters=security)
    listener = await pre.listen(timeout=5)
    try:
        for endpoint in listener.get_property("boundLocalEndpoints"):
            print(endpoint.network_view, endpoint.address, endpoint.port)
        connection = await listener.accept()
    finally:
        await listener.stop()

Use the host's actual interface and addresses and omit Linux routing
marks on macOS. Omit ``with_network_view`` to listen across eligible
views. A local hostname must resolve to an address assigned in that view.
Remote hostname constraints are resolved on each view independently, not
combined into a single list. A failed lookup does not authorize an arbitrary
peer or query the default resolver. DNS filtering is not authentication.

The Listener tries to share a port across paths. If two views share the
same interface and local IP, a reply mark cannot distinguish their incoming
traffic. With port zero, PyTAPS assigns distinct ports in this case.
For a fixed port, select one view or configure distinct ports; ambiguous
bindings are rejected. Inspect ``boundLocalEndpoints`` for the assigned
ports, rather than assuming that ``localEndpoint`` describes every binding.

System Policy changes refresh admission even when the IP did not change.
Accepted Connections retain their original attachment. Retired UDP and QUIC
sockets can continue serving existing peers until their last Connection
closes. The OS must still provide reachability. An existing UDP peer tuple
on a shared socket still identifies the same Connection. A retained STUN
socket is not reassigned to a named view. Multicast receivers instead
follow their subscription as described in :ref:`Joining a multicast group`.

Discovering network views
~~~~~~~~~~~~~~~~~~~~~~~~~

Use the asynchronous ``ProvisioningDomainPolicyProvider`` with a dedicated
ConnectionContext to populate views from the OS instead of supplying them
manually. On macOS install the ``system-policy`` extra. On Linux the provider
uses ``busctl`` on the system bus. For example, inside a coroutine::

    context = taps.ConnectionContext()
    provider = taps.ProvisioningDomainPolicyProvider()
    monitor = taps.SystemPolicyMonitor(context, provider, interval=2)
    await monitor.refresh()
    if provider.last_discovery_error:
        raise provider.last_discovery_error
    for path in context.get_system_local_endpoints():
        print(path.interface, path.network_view, path.address)
    monitor.start()
    try:
        pre = taps.Preconnection(remote_endpoint=remote, connection_context=context)
        connection = await pre.initiate(timeout=10)
    finally:
        await monitor.stop()

Keep the monitor running for as long as updates are needed. It reacts to
native path events and polls for DNS-only changes. For one snapshot use
``await provider.snapshot()``. View names are also PvD identifiers:
select a known, trusted ID with ``add_pvd_preference(id, taps.PreferenceLevel.REQUIRE)``.
Do not treat a name containing ``vpn`` as proof of a trusted tunnel.

* Linux uses NetworkManager DNS rows, role, priority and, where uniquely
  associated, active profile UUID and activation path. With systemd-resolved
  it checks link routing domains, ports and DNS transport. Without
  NetworkManager a resolved link is one view, not one per nameserver.
* macOS matches service IDs, IP addresses, network signatures and DNS
  configuration in the SystemConfiguration store. Supplemental match
  domains route names; search lists alone do not. This does not discover
  managed encrypted DNS or service-specific application VPN entitlements.

The longest matching route wins. Equal best priorities are ambiguous and
do not authorize a lookup. Qualified names only are sent to discovered
resolvers. The provider remembers non-root suffixes for its lifetime:
when a service goes away, a more general resolver cannot inherit them.
Keep the provider across refreshes. Use a required PvD for protection
even before a VPN has first been observed. A failed discovery withdraws
views rather than switching to system DNS. Inspect ``last_discovery_error``
on the provider. The default System Policy provider is unchanged.

These are OS-derived implicit domains. Discovery does not install routes,
infer Linux routing marks or guarantee separation of identical IP flows
without OS routing support.

Router Advertisements
~~~~~~~~~~~~~~~~~~~~~

``RouterAdvertisementPolicyProvider`` is a separate, opt-in provider for
RFC 8801. Use a dedicated ConnectionContext. It does
not merge advertised DNS servers with OS resolvers or send solicitations.
For example, to select an advertised domain by its DNS name::

    context = taps.ConnectionContext()
    provider = taps.RouterAdvertisementPolicyProvider(["eth0"])
    monitor = taps.SystemPolicyMonitor(context, provider)
    await monitor.refresh()  # Start with no eligible views.
    monitor.start()
    try:
        async with asyncio.timeout(90):
            while not any(ep.network_view == "work.example"
                          for ep in context.get_system_local_endpoints()):
                if monitor.last_event_source_error:
                    raise monitor.last_event_source_error
                await asyncio.sleep(0.1)
        properties = taps.TransportProperties()
        properties.add_pvd_preference("work.example", taps.PreferenceLevel.REQUIRE)
        remote = taps.RemoteEndpoint().with_hostname("chat.internal.example").with_port(443)
        pre = taps.Preconnection(remote_endpoint=remote, connection_context=context,
                                 transport_properties=properties)
        connection = await pre.initiate(timeout=10)
    finally:
        await monitor.stop()

Use the actual interface name, for example ``en0`` on macOS. Keep the
monitor running while new advertisements and expiry events are needed.
Live reception needs permission to open an IPv6 raw ICMP socket. A
privileged launcher can instead pass a dedicated, pre-opened socket via
``receive_socket``; the monitor closes its duplicate, not the original.
With ``listen=False``, feed a trusted receiver's ICMPv6 payloads using
``provider.process_advertisement(packet, interface=..., source=...,
destination=..., hop_limit=...)``. Supply the actual IPv6 metadata.
Invalid packets return ``False`` without changing the table. Without a
monitor, refresh the snapshot after input and at expiry.

The first PvD option identifies the whole advertisement. Explicit
identifiers use lowercase DNS names without a final dot. Without a PvD
option the identifier is ``implicit:<interface>:<router-address>``. The
provider matches autonomous /64 prefixes to IPv6 addresses already
assigned by the host. A later advertisement can move a prefix to another
PvD. Default routes, more-specific routes, on-link prefixes, DNS servers
and search domains expire independently. Zero lifetime withdraws the
corresponding item, not the rest of the advertisement. The ``ra`` field
in each view exposes routers, flags, advertised routes and prefixes,
search domains and the next monotonic expiry.

By default select a local view or require one PvD for DNS. To authorize
split DNS instead, pass ``dns_routes={"work.example": ["internal.example"],
"isp.example": ["."]}`` to the provider. This keeps private suffixes
reserved even before the first matching RA and after withdrawal. DNSSL
is a search list, not routing authority. DNS queries use an address
associated with the selected PvD. A missing resolver never triggers
system DNS. An advertised name alone is not proof of network identity.

PyTAPS does not configure addresses or kernel forwarding or authenticate
routers. OS routing must enforce the intended next hop. By default the HTTP
flag, sequence number and delay are exposed as metadata only.

DHCP association
~~~~~~~~~~~~~~~~

The OS remains the DHCP client. To associate accepted leases with advertised
PvDs, use ``RouterAdvertisementPolicyProvider("eth0", native_dhcp=True)``.
This reads the device's DHCP objects from NetworkManager on Linux or the
service's DHCP and DHCPv6 options from SystemConfiguration on macOS
(``system-policy`` extra). It does not import a merged OS DNS list.
The monitor reads these records on refresh, including its periodic poll.
If the OS exposes no absolute expiry, keep polling: the live service record
and installed addresses determine validity. A failed discovery withdraws
views rather than switching to system DNS.

Alternatively, leave ``native_dhcp`` off and pass snapshots from a trusted
lease manager on the monitor's event loop. Each update replaces one family's
state on one interface. Lifetimes are remaining seconds, not timestamps::

    provider = taps.RouterAdvertisementPolicyProvider("eth0")
    provider.update_dhcpv4("eth0", address="192.0.2.10/24", lifetime=3600,
                           routers=["192.0.2.1"], dns_servers=["192.0.2.53"])
    provider.update_dhcpv6("eth0", addresses={"2001:db8:1::10": 1800},
                           dns_servers=["2001:db8:1::53"], search_domains=["office.example"],
                           information_lifetime=900)
    # On release of just the IPv4 lease:
    provider.clear_dhcp("eth0", 4)

Refresh on renewal with the new remaining lifetimes. Zero means expired;
``0xffffffff`` means infinite. A monitor wakes on updates and known
deadlines. Without one, reapply ``await provider.snapshot()`` after changes.
An expired view cannot be used for a new lookup even before that refresh.

Under `RFC 8801 Sections 3.4.1 and 3.4.2 <https://www.rfc-editor.org/rfc/rfc8801.html#section-3.4.1>`_:

* One distinct explicit PvD setting L receives the IPv4 address, subnet,
  default routers and DNS configuration. With zero or multiple claimants
  only implicit PvDs on that link receive it. Without an eligible PvD the
  lease is not used.
* DHCPv6 addresses require M and a matching prefix in the same advertisement.
  PyTAPS does not guess an implicit owner for unmatched assignments.
  Stateless DNS and search options go to every PvD advertising O on the
  interface, independently of the address lifetimes.

Only installed source addresses are usable. The ``ra.dhcp`` entry in a view
shows associated assignments and IPv6 information. ``dnsServers`` lists only
usable resolvers. Each DNS socket uses a source of the server's IP family
in the selected view, even when the application path uses the other family.
DHCP search lists, like DNSSL, do not authorize DNS routing.

PvD Additional Information
~~~~~~~~~~~~~~~~~~~~~~~~~~

Enable `RFC 8801 Section 4 <https://www.rfc-editor.org/rfc/rfc8801.html#section-4>`_
discovery explicitly. Unlike passive RA processing, this sends DNS and
HTTPS requests triggered by advertisements. On a network where the OS
routes each source through its intended router, use the monitor above with::

    provider = taps.RouterAdvertisementPolicyProvider(
        "eth0", additional_information=True,
    )
    # Once the monitor has received and processed an advertisement:
    info = provider.get_additional_information("eth0", "work.example")
    if info is not None:
        print(info["expires"], info["prefixes"], info.get("noInternet"))

Only explicit PvDs advertising H are eligible. DNS queries use only the
PvD's own resolvers. HTTPS uses an installed source address in that view
and an eligible route. Neither step uses a system DNS fallback or an HTTP
proxy. PyTAPS requests ``https://<PvD-ID>/.well-known/pvd``, validates the
certificate chain and hostname, and requires an exact DNS subject
alternative name for the original PvD. HTTPS redirects are bounded and
checked again. System trust is the default; set
``additional_information_ca_file`` to a PEM CA file for a private trust
store. There is no option to disable authentication.

The monitor fetches in the background. Standalone ``await provider.snapshot()``
waits for due requests; call it again to refresh. An authenticated object
appears under ``view["ra"]["additionalInformation"]`` in the resulting
snapshot. Snapshots are historical: use ``get_additional_information`` for
a fresh validity check. It returns a copy or ``None``. Only the mandatory
fields and the optional ``dnsZones`` and ``noInternet`` hints are exposed.
They never change DNS routing, authorize a network or disable a connection.

The cache is per interface, attachment and PvD. The provider checks the
identifier, expiry and coverage of all advertised IPv6 prefixes, including
non-autonomous ones. A sequence change invalidates the object immediately
and schedules a randomized update using the new Delay field. A monitor
refreshes between halfway through the lifetime and expiry. Fetches are
limited to one per PvD and five per attachment per ten seconds. A bad
certificate, HTTP response or document suppresses further retrieval for
that ID on the attachment; ten such failures suspend all retrieval there.
Ordinary RA-derived paths remain available.

Strict DNS over TLS
~~~~~~~~~~~~~~~~~~~

Set ``transport`` to ``"tls"`` on every server in a DNS view to require
authenticated DNS over TLS (DoT). For example, to restrict a lookup to an
office VPN with its own resolver::

    context = taps.ConnectionContext()
    context.apply_system_policy({
        "interfaces": {"tun0": {"networkId": "office-vpn", "pvdId": "office",
                                "addresses": ["10.8.0.2"]}},
        "pvds": {"office": {"dnsServers": [{
            "address": "10.8.0.53",
            "transport": "tls",
            "serverName": "resolver.office.example",
            "caFile": "/etc/office/resolver-ca.pem",
        }]}},
    })
    properties = taps.TransportProperties()
    properties.add_pvd_preference("office", taps.PreferenceLevel.REQUIRE)
    remote = taps.RemoteEndpoint().with_hostname("service.office.example").with_port(443)
    pre = taps.Preconnection(remote_endpoint=remote, connection_context=context,
                             transport_properties=properties)
    connection = await pre.initiate(timeout=10)

``address`` is the resolver's IPv4 or IPv6 address. ``serverName`` is its
required DNS authentication name, used for SNI and certificate verification,
not another name to resolve. Omit ``caFile`` to use the system trust store.
Supplying a PEM file selects those trust anchors for this resolver only.
Neither setting changes how PyTAPS authenticates the application peer.
DoT defaults to TCP port 853. Use ``port`` for a mutually configured alternative;
port 53 is not allowed for TLS and port 853 is not allowed for plain DNS.

PyTAPS sends no query before authentication. Another configured DoT server
in the same view can be tried, but not plaintext DNS or a system fallback.
Use a required interface or PvD as above to exclude other candidate paths.
DoT applies to A, AAAA, SRV, SVCB and HTTPS, including aliases and targets.
Queries use independent TLS connections; one family can win while the other
is waiting. The answer cache includes resolver identity and trust settings.

For native Linux discovery, ``DNSOverTLS=yes`` requires an authentication
name for each link server in ``DNSEx``. On macOS configure DoT explicitly;
the native scoped resolver reader discovers only plain DNS. This implements
the strict privacy profile of `RFC 8310 <https://www.rfc-editor.org/rfc/rfc8310.html#section-5>`__
with DNS-name authentication, not DNSSEC validation.

Strict DNS over HTTPS
~~~~~~~~~~~~~~~~~~~~~

For DNS over HTTPS (DoH), set ``transport`` to ``"https"`` on every
resolver in the selected interface or PvD. For example, use the following
policy with the required ``office`` PvD in the previous example::

    context.apply_system_policy({
        "pvds": {"office": {"dnsServers": [{
            "address": "2001:db8::53",
            "transport": "https",
            "serverName": "resolver.office.example",
            "path": "/dns-query",
            "caFile": "/etc/office/resolver-ca.pem",
        }]}},
    })

Replace the example address with the resolver's IPv4 or IPv6 address.
PyTAPS connects directly to that address on the selected interface.
The DNS name in ``serverName`` supplies the TLS identity, SNI and HTTP
authority; it is never resolved to bootstrap the connection. Omit
``caFile`` for system trust. The default ``port`` is 443 (53 and 853
are rejected). The optional ``path`` is an absolute request path, not
a full URL; it defaults to ``/dns-query``.

Each query uses a separate authenticated TLS connection and an
``application/dns-message`` POST per
`RFC 8484 <https://www.rfc-editor.org/rfc/rfc8484.html>`__.
PyTAPS offers HTTP/2 and HTTP/1.1 via ALPN. Both use HTTPS. It ignores
proxy environment settings and does not follow redirects. Failover is
limited to other DoH servers in the same view. Require the interface or
PvD to exclude other paths from the connection race.

Only a matching DNS message in an HTTP 200 response is accepted. The
HTTP ``Age`` is deducted from the DNS lifetime, including aliases.
``max-age`` can shorten but not extend that lifetime. ``no-store``,
``no-cache`` and zero remaining TTL prevent local reuse. The cache
distinguishes resolver paths, trust settings and network attachments.
Service discovery and address racing use the same bounded lookup slots
as plain DNS and DoT. DoH requires explicit policy on Linux and macOS;
automatic DoH discovery and HTTP/3 are not implemented.

Local service discovery
~~~~~~~~~~~~~~~~~~~~~~~

Use a DNS-SD service type to look for instances on a particular link.
This is opt-in: ordinary hostnames and ``with_service()`` do not start an
mDNS browser. Replace ``en0`` with the name of the intended interface::

    from contextlib import aclosing
    import pytaps as taps

    remote = taps.RemoteEndpoint().with_dns_sd("_chat._tcp").with_interface("en0")
    pre = taps.Preconnection(remote_endpoint=remote)
    async with aclosing(pre.browse()) as events:
        async for event in events:
            s = event.service
            print(event.kind, s.interface, s.instance, s.target, s.port, s.addresses, s.txt)

Browse one type at a time. ``instance="Kitchen"`` selects a specific
instance label, not a fully qualified name. The optional domain is
``.local.`` only. A service appears when its PTR, SRV and at least one
usable A or AAAA record are available. TXT attributes are raw byte strings.
Events are ``added``, ``updated`` and ``removed``. A name advertised on
two interfaces identifies two independent services. The browser ages
records independently, allows one second for goodbye rescue and withdraws
old instances when the Connection Context reports a different network.
Use ``aclosing`` when exiting the loop early; cancelling a pending read
also releases the memberships.

For a bounded snapshot or an actual connection, use the same remote
identifier. Supply the expected authentication name yourself::

    remote.with_protocol("tls-tcp").with_hostname("chat.example.org")
    pre = taps.Preconnection(remote_endpoint=remote, security_parameters=taps.SecurityParameters())
    locals_, instances = await pre.resolve()
    for endpoint in instances:
        print(endpoint.discovered_service.instance, endpoint.socket_address(), endpoint.port)
    connection = await pre.initiate(timeout=5)

Do not set a fixed port or address on a discovery request. ``_tcp`` allows
TCP or TLS/TCP, ``_udp`` allows UDP or QUIC, subject to transport selection.
TLS/TCP and QUIC require an application hostname or configured security
server name. Multicast advertisements are not authenticated and cannot
choose that identity. Initiate discovers afresh and races instances as
independent targets. A snapshot waits up to 1.5 seconds, collecting siblings
for up to 200 ms after the first usable answer. A resolved endpoint retains
its interface, network and expiry; it is not a permanent address or a live
subscription. Discovery does not close an established connection on removal.

Select an interface on a Local or Remote Endpoint, require an interface
or provisioning domain, or explicitly enable ``"mdns": True`` in interface
or PvD policy. A preference alone does not restrict queries to a VPN.
``"mdns": False`` at either level forbids multicast. A policy specifying
encrypted DNS or an empty resolver list needs separate explicit mDNS
permission at that level. Discovery never falls back to system or unicast
DNS. Each browse or snapshot supports up to eight interface/family
memberships and retains at most 64 instances and 512 records per attachment.
Narrow the selected interfaces if that membership limit is exceeded.

On a named network view, enable ``"mdns": True`` in the view or its PvD.
Enabling mDNS on the parent interface alone is not consent for its views.
If several eligible views share a device, explicitly select one using
``with_network_view(name)`` or a required PvD. Otherwise discovery skips
that device: a multicast reply carries no view identifier. Queries remain
visible on the link. Browse results expose ``service.network_view`` and
``service.network_id``. A change of attachment invalidates cached answers
and removes the old instances before reporting new ones.

Incremental address racing
~~~~~~~~~~~~~~~~~~~~~~~~~~

For a dual-stack hostname, ``initiate()`` and ``initiate_with_send()`` start
separate IPv6 and IPv4 lookups. The preferred answer (IPv6 by default) can
start a connection without waiting for the other family. If IPv4 arrives
first, it waits up to 50 ms for IPv6. An empty or failed IPv6 lookup ends
that wait immediately. A higher IPv4 System Policy preference reverses
these roles. A fixed local address restricts the lookup to its family.

The DNS delay is separate from the connection-attempt stagger. A late answer
joins the untried addresses for that path, transport and service target.
PyTAPS alternates families when both are available, without interrupting
earlier handshakes. Within an SRV, SVCB or HTTPS priority tier, outstanding
queries, queued addresses and active handshakes all count as unfinished work.
The next tier is eligible only when all three are exhausted.

``wait_ready()`` waits for cleanup of losing attempts and pending resolver
tasks. Cancelling an initiation with a timeout or calling ``abort()`` also
stops the race. Cancellation cannot stop a system resolver call already
running in an OS worker, but its result cannot launch another attempt.
``resolve()`` remains an enumeration operation and waits for all requested
families rather than returning a partial list.

NAT64 and DNS64
~~~~~~~~~~~~~~~

PyTAPS uses the interface inventory, not just the address selected for
one socket, to identify IPv6-only paths. The selected source must be in
the inventory and the interface must have no routable IPv4 address.
Loopback and link-local addresses do not establish routability. Use a
scoped DNS resolver and keep the attachment's ``networkId`` current.
For example, on a VPN that supplies an IPv6 DNS server::

    remote = taps.RemoteEndpoint().with_address("198.51.100.2").with_port(443)
    remote.with_protocol("tls-tcp").with_hostname("service.example")
    pre = taps.Preconnection(remote_endpoint=remote, security_parameters=taps.SecurityParameters())
    pre.connection_context.apply_system_policy({
        "interfaces": {"tun0": {
            "addresses": ["2001:db8:1::10"], "networkId": "office", "pvdId": "vpn",
            "dnsServers": ["2001:db8:1::53"],
        }},
    })
    pre.transport_properties.add_pvd_preference("vpn", taps.PreferenceLevel.REQUIRE)
    connection = await pre.initiate(timeout=10)

Replace the example interface, addresses and authentication name with the
actual values. An IPv4 literal triggers an AAAA query for ``ipv4only.arpa.``
on that attachment. The resulting RFC 7050 prefixes follow the resolver's
order and TTL, including zero TTL. PyTAPS uses the six RFC 6052 layouts
and does not use the well-known prefix for non-global IPv4 destinations.
It does not assume a default prefix or borrow one from another DNS view.
Setting ``"nat64": False`` in the interface policy disables local synthesis.

For a hostname, AAAA answers (including DNS64 answers) are used first.
An empty successful AAAA response permits immediate A lookup and synthesis.
For TCP, TLS/TCP and QUIC, if all native attempts fail or the final one
has not succeeded after two seconds, Initiate can also try local synthesis
within the remaining candidate budget. The delay does not consume a lookup
slot. Resolve does not probe reachability. TLS and QUIC authenticate the
original name or explicitly configured identity, not the synthesized IP.
The resolver for the target and prefix must be in the same scoped view;
cross-view VPN synthesis and router-advertised PREF64 are not implemented.

Candidate limits
~~~~~~~~~~~~~~~~

PyTAPS limits how much work one establishment can create from network
answers (RFC 9623 Section 12.2). These are implementation limits, not
new TAPS Selection Properties:

* Up to 32 initial local path, protocol and remote endpoint combinations.
  When oversubscribed, the first endpoint on each path and protocol is
  considered before further endpoints on the same pair.
* Up to 16 service targets per discovery, including fallback targets.
  PyTAPS reserves a place for each priority in preference order while
  space permits, then gives the remaining places to preferred tiers.
  SRV selection draws from the entire tier using the advertised weights.
* Up to 16 addresses per target, source and address-family lookup, and
  256 candidates in total. Each initial branch gets an equal share of
  the total, subdivided among its service targets and family lookups.
  A large first reply cannot consume the share of a later reply. Unused
  shares are not redistributed. An address outside these limits may
  never be attempted, even if all admitted candidates fail.
* Up to eight concurrent lookup jobs and four live connection attempts.
  A free slot goes to the least served eligible path, then transport,
  then endpoint on that path. Service priority, the stagger and the
  preferred-family wait still determine eligibility.
* A lookup job gets five seconds and a connection attempt gets ten
  seconds from launch, including pre-Ready Framer setup. A timeout
  cancels that job and waits for cleanup before reusing its slot.
  The caller's initiation timeout still bounds the overall race.

``resolve()`` does not apply the candidate count limits: it enumerates
service targets in bounded batches. DNS answers with more than 64 records
are used for the current operation without caching a partial record set.
These limits apply per operation, not across unrelated Connections.

Inspect ``connection.get_monitoring_snapshot()["candidateRace"]`` for
``peakLookups``, ``peakAttempts``, ``candidates``, ``lookupTimeouts``,
``attemptTimeouts``, ``branchesDiscarded``, ``targetsDiscarded`` and
``addressesDiscarded``. Cancelling losing attempts does not count as a
timeout. Connections that have not raced have an empty snapshot entry.

DNS SRV service discovery
~~~~~~~~~~~~~~~~~~~~~~~~~

For a service that advertises DNS SRV records, specify the service and
transport labels instead of a fixed port. For example, to discover
``_chat._tcp.example.org.`` and connect over TLS/TCP::

    remote = (taps.RemoteEndpoint()
              .with_hostname("example.org")
              .with_service("_chat._tcp")
              .with_protocol("tls-tcp"))
    pre = taps.Preconnection(remote_endpoint=remote)
    locals_, remotes = await pre.resolve()  # Optional: inspect concrete endpoints.
    connection = await pre.initiate(timeout=10)

Use ``_tcp`` for TCP and TLS/TCP, and ``_udp`` for UDP and QUIC.
``with_service("_chat._tcp.example.org.")`` also works without a separate
hostname. An explicit port takes precedence over SRV. Ordinary names
such as ``with_service("imap")`` use the local service database. The
``https`` service has its own DNS mapping, described below.

``resolve()`` enumerates target addresses and ports. To race them with
their SRV priorities intact, initiate on the original Preconnection.
Within a DNS view, the lowest numeric priority runs first. Equally ranked
targets race in weighted order, with fresh draws even on a cache hit.
Backups wait until all preferred lookups and connection attempts fail.
Missing SRV records and the unavailable target ``.`` do not trigger a
direct connection to the original hostname.

The SRV record and each target address have independent TTLs. On a
required network, both stages use scoped DNS or fail. Without a scoped
view, dnspython queries the configured default nameservers for SRV and
the OS resolves target addresses. A discovered target changes the socket
destination, not the TLS or QUIC reference name: the application hostname
is used unless the application explicitly sets a server name.

SVCB and HTTPS discovery
~~~~~~~~~~~~~~~~~~~~~~~~

Use ``with_service("https")`` on a Remote Endpoint with a hostname to
request HTTPS records. List only application protocols your application
can speak. PyTAPS establishes a transport; it does not encode HTTP::

    remote = taps.RemoteEndpoint().with_hostname("example.org").with_service("https")
    security = taps.SecurityParameters()
    security.set_alpn_protocols(["h3", "h2", "http/1.1"])
    pre = taps.Preconnection(remote_endpoint=remote, security_parameters=security)
    connection = await pre.initiate(timeout=10)

The HTTPS query name is ``example.org.`` for port 443. Adding
``.with_port(8443)`` changes the authority port and query name to
``_8443._https.example.org.``. A binding can advertise a different
connection port. A bare hostname and port without a service do not
trigger binding discovery. A fixed IP address bypasses discovery.

The HTTPS mapping uses QUIC for ``h3`` and TLS/TCP for ``h2`` and
``http/1.1``. Without an application ALPN list it assumes HTTP/1.1.
DNS selects eligible transports, not the contents of the ClientHello.
For example, a match on HTTP/1.1 can still negotiate HTTP/2 if the
application supports both. A TLS peer that does not negotiate ALPN is
usable only for HTTPS when HTTP/1.1 was offered.

Other schemes need an explicit mapping. For example, for a hypothetical
chat service using RFC 9460 port-prefix naming::

    remote = taps.RemoteEndpoint().with_hostname("example.org").with_svcb(
        "chat", default_port=7443,
        alpn_transports={"chat": "tls-tcp", "chat3": "quic"},
        default_alpns=["chat"],
    )
    security = taps.SecurityParameters()
    security.set_alpn_protocols(["chat3", "chat"])
    pre = taps.Preconnection(remote_endpoint=remote, security_parameters=security)
    locals_, remotes = await pre.resolve()

This queries ``_chat.example.org.`` for SVCB. The mapping declares which
ALPN IDs use which transports and which IDs are implicit in a record
without ``no-default-alpn``. Both mappings require peer authentication
for the original hostname. An alias, target, port or address hint cannot
replace that identity. They never enable cleartext fallback.

Initiate races compatible records at the lowest numeric priority before
trying backups. Equal-priority records are shuffled. The resolver follows
up to eight aliases, using the same record type. When a binding is absent
or incompatible, or all advertised attempts fail, PyTAPS tries the last
alias (if any), then the original host, at the authority port. Alias loops
fall back to the original host. A refused or timed-out binding lookup
fails that path. Resolve returns concrete advertised endpoints, or fallback
addresses if no advertised target resolves. Initiate on the original
Preconnection to retain the priority and failover policy.

Alias, binding and address records expire independently. All lookups
respect the selected DNS view. Scoped queries prefer A and AAAA answers
over same-family hints. A hint is usable on an empty address answer,
not on a resolver error. Unsupported mandatory parameters (including
mandatory ECH) exclude a binding. PyTAPS does not implement ECH.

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

**TLS/TCP Listener sessions.** With no explicit limits, ordinary PEM
listeners use the TLS provider's default ticket policy. For bounded
resumption install ``python -m pip install -e '.[tls-sessions]'`` and
the OpenSSL 3 shared library (on macOS, ``brew install openssl@3``).
Configure the limits before Listen::

    security = taps.SecurityParameters()
    security.add_identity("server.pem")
    security.set_session_cache_capacity(16)
    security.set_session_cache_lifetime(3600)
    pre = taps.Preconnection(local_endpoint=local, security_parameters=security)
    listener = await pre.listen(timeout=5)
    count = listener.get_property("tlsSessionCacheSize")
    generation = listener.rotate_tls_ticket_keys()

These settings correspond to ``maxCachedSessions`` and
``cachedSessionLifetimeSeconds`` in
`RFC 9622 Section 6.3.6 <https://www.rfc-editor.org/rfc/rfc9622.html#section-6.3.6>`__.
Setting either limit enables managed tickets. The other limit defaults to
32 sessions or 86,400 seconds. Zero disables resumption. A positive lifetime
may include fractional seconds. Provider limits may shorten it further.
When the provider is unavailable, the managed TLS/TCP candidate is excluded.

The Listener shares one least-recently-used budget across its bindings,
but each binding has independent ticket keys. OpenSSL protects the tickets;
PyTAPS stores opaque IDs and monotonic deadlines, not session secrets.
TLS 1.3 tickets are single-use. The ``tlsSessionCacheSize`` property reports
the managed entry count, or ``None`` for a provider-managed cache. Mutual
authentication, external signers and external PSKs require fresh handshakes.

``rotate_tls_ticket_keys()`` is a synchronous PyTAPS extension. Call it on
the Listener's event loop. It prepares new TLS contexts for all bindings
before switching any of them, increments ``tlsTicketGeneration`` and
returns the new generation number. There is no overlap period. A failed
rotation leaves all previous contexts in place. Old tickets no longer
resume after a successful rotation, restart or replacement of their
binding. Established Connections remain usable. Rotation does not change
the Listener's security policy or affect QUIC.

By default, independent QUIC Initiates use separate associations, even in
one ``ConnectionContext``. A resumed handshake still creates a new association.
Use ``Clone`` to multiplex streams within a Connection Group
(`RFC 9623 Section 4.5 <https://www.rfc-editor.org/rfc/rfc9623.html#section-4.5>`__).
Private streams on the same path within a pool also share their association.

As a **nonstandard PyTAPS extension**, both Initiates can opt into sharing
a compatible live association without another handshake. Enable this on
each Preconnection before initiating::

    preconnection.set_property("_pytaps.quicReuseAssociation", True)

This applies to both ordinary and pooled Initiates in the same
``ConnectionContext``. PyTAPS first resolves and validates the
candidate as usual. The destination, peer identity, ALPN offer, trust
policy, local binding and network view must match. Sharing is local to
one event loop. Parallel cold starts do not wait for each other's handshakes.

Unlike Clone, each Initiate retains its own Connection Group, Framer
instances, rate allowances and shutdown. A listener still sees streams
on the same peer association, not the client's group boundaries. Closing
the last client stream releases the association. Exhausted stream credit
or a failed reservation permits a fresh handshake before Framer Start;
losing the association fails its active streams, without replaying Sends.

Set ``preconnection.set_property("isolateSession", True)`` **before**
Initiate to override the extension and also isolate session tickets.
Clones still share the group's association and session state.
DATAGRAM and active-migration Initiates do not share associations across
groups. Incompatible packet policies select separate associations at open;
conflicting changes or DATAGRAM clones on a shared association raise
``ValueError`` rather than changing another group's wire behavior.

QUIC session tickets are stored in the shared ``ConnectionContext``. Reusing
the same Preconnection, or otherwise sharing its ConnectionContext, therefore
allows a later association to resume the authenticated session. The cache is
bounded, expires tickets, consumes each ticket at most once, and keys client
tickets by peer, network and security policy. ``isolateSession`` creates a context that
does not inherit those tickets.

A client with a local identity, disabled session cache or trust verification
callback does not reuse live associations or tickets across Initiates.
The callback receives the peer's DER certificate chain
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

On unicast and multicast UDP, either ``noFragmentation=True`` or ``noSegmentation=True``
requests a single datagram without source fragmentation. UDP itself does not
segment Messages. PyTAPS sets IPv4 DF (or IPv6's do-not-fragment option) for
that send only, including on a Listener's shared socket. Exceeding a known
size limit, a local kernel rejection, or an unavailable control produces
``SendError`` for that Message; the Connection remains usable. A successful
local write does not guarantee downstream delivery. Connected unicast UDP
sockets on Linux report a payload limit derived from the kernel path MTU.
Without an estimate, UDP reports
``singularTransmissionMsgMaxLen=0`` and the kernel checks the actual write.

On Linux and macOS, when PyTAPS can identify the multicast publication's
outgoing interface, it uses that interface's current MTU minus IP and UDP
headers. This is a local estimate, not the smallest MTU across the group.
The limit includes Framer output and is rechecked on a blocked retry.
For example, to request one unfragmented datagram with a DSCP override::

    context = sender.new_message_context(noSegmentation=True, msgCapacityProfile="Scavenger")
    await sender.send(b"one packet", context)

The native binding must expose the publication socket for these flags.
If the control is unavailable, the protected Send fails rather than falling
back to an ordinary datagram. Both the fragmentation policy and the traffic
class are restored before the next Send.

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

On unicast and multicast UDP Connections, ``message.get("ecn")`` on a received
Message returns the ECN codepoint from that datagram's IPv4 or IPv6 header:
``0`` (Not-ECT), ``1`` (ECT(1)), ``2`` (ECT(0)), or ``3`` (CE). If the
platform or backend does not supply per-packet metadata, the value is
``None``. Test with ``is None`` rather than a truthiness check: zero is a
reported value. This also applies to the first datagram accepted by a
Listener. For example::

    ecn = message.get("ecn")
    print("unavailable" if ecn is None else ("Not-ECT", "ECT(1)", "ECT(0)", "CE")[ecn])

For ASM and SSM, the native subscription still manages group membership.
On supported sockets PyTAPS reads the payload, destination, interface,
timestamp and traffic class together. It checks the destination group and
any source and interface-index constraints before admitting a datagram.
Timestamp and ECN reporting are independent. If PyTAPS cannot read packet
information from the socket, the binding's reader delivers the payload
without either measurement.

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

On unicast and multicast UDP, ``msgCapacityProfile`` overrides the connection's DSCP
for that datagram only. An established Connection snapshots the explicit
or inherited profile at Send, even when a rate limit delays transmission
past a profile change. In ``propertyEffects["connCapacityProfile"]``,
``applied:IP_TOS:DSCP=10`` describes a dedicated IPv4 socket, whereas
``per-packet:IP_TOS:DSCP=10`` describes one peer's outgoing policy on a
shared Listener socket. IPv6 uses ``IPV6_TCLASS``. Per-datagram controls
preserve ECN and restore the previous traffic class even on send failure.
These settings do not guarantee that the network preserves the marking.

For a multicast sender, set the profile before Initiate or Rendezvous, or
change it while publishing. An explicit ``Default`` clears the DSCP bits for
one datagram without clearing ECN::

    sender.set_property("connCapacityProfile", "Scavenger")
    context = sender.new_message_context(msgCapacityProfile="Default")
    await sender.send(b"ordinary", context)  # DSCP 0
    await sender.send(b"background")         # DSCP 1

The native publisher must expose a Unix socket descriptor for marking.
Otherwise, ``propertyEffects["connCapacityProfile"]`` reports ``unsupported``
and publication continues without a marking change. Preserving outgoing ECN
bits does not imply that the multicast receiver reports ECN.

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
encryption overhead, and retransmissions are not application bytes. Non-pooled clones share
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
encoding, but the UDP size and no-fragmentation limits apply to the encoded
datagram for both unicast and multicast. At 8000 bit/s, two 500-byte payloads fit in a fresh window even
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
each accepted Connection and each clone its own delivery allowance. The
limit is shared across the Connection Group, but spending one allowance
or waiting in one Framer does not delay another receiver.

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
Non-pooled clones share the configured rate, not a common byte allowance.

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
Timeout advertisement, and concurrent multipath policies outside active
unordered TCP, TLS/TCP, QUIC stream and unicast UDP pools.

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

Capacity profiles map to DSCP classes on TCP, TLS/TCP, unicast and multicast
UDP sockets and on QUIC associations. Minimum rates are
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

For a named network view, use ``.with_network_view("office")`` in place
of ``.with_interface("en0")`` above. Specify both to pin the device as
well. Each eligible device joins once per group, port, view and source
filter, even when the device has several addresses. A remote publisher
hostname is resolved within that view and its addresses select SSM joins.
Inspect ``listener.get_property("multicastSubscriptions")`` for the
``device``, ``networkView`` and ``pvdId`` of each scoped join.

The same publisher on separate memberships produces independent Connection
Groups. On a single device, use distinct groups, ports or disjoint SSM
sources. A Listener rejects ambiguous subscriptions, including an ASM
subscription overlapping an SSM source on the same group and port. The
receiver requires native ingress metadata; routing marks alone are not
proof that a packet arrived on the selected link.

If the same view and PvD move to one unambiguous replacement link, existing
receivers and their clones continue on the replacement membership. Already
queued Messages remain available. Withdrawn or superseded sockets cannot
supply new Messages. If replacement fails, the Listener retries without
falling back to another view. Stopping the Listener allows each membership
to drain until its own last receiver closes. Publications do not migrate:
after a view change initiate a new sender.

For ASM and SSM, clone an accepted Connection to consume future datagrams
from the **same publisher** independently. The first datagram and any
backlog already queued on the original are not replayed. For example,
with a publisher that continues sending::

    source = await listener.accept()
    try:
        first = await source.receive()
        clone = await source.clone()
        original, duplicate = await asyncio.gather(source.receive(), clone.receive())
    finally:
        await listener.stop()
        await source.close_group()

Cloning does not join again or emit another ``ConnectionReceived``. The
clone is receive-only and has its own bounded queue, Message Contexts and
Framer stack. Use ``clone(framer=...)`` to replace the inherited Framer.
Connection Properties except ``connPriority`` are shared; a local clone
does not consume a peer admission slot. Throughput counts each datagram
once, even when several receivers consume it or one queue overflows.

Closing or aborting one receiver leaves its siblings active. Group Close
and Abort affect all publishers and clones in that group, not the Listener.
A running Listener can accept a publisher again after its last receiver
closes. Stopping the Listener prevents new admissions but leaves accepted
receivers operational until the last closes and releases the subscription.

On Linux and macOS, look up a publisher's observed UDP payload rate using
the group address, publisher tuple and ingress network, for example::

    metrics = context.get_performance_metrics(
        local_path="239.255.42.17",
        remote_path=("192.0.2.2", 19771),
        protocol="udp",
        network_id=context.get_network_id("rx1"),
    )
    peak = (metrics or {}).get("maxRecvThroughputBps")

The estimate needs two consecutive half-second windows of kernel-timestamped
arrivals with no gap over 100 ms. It counts UDP payload before framing and
application delivery, not bytes offered by the publisher. A finite
``maxRecvRate``, missing or stale timestamps, or an unidentified ingress
interface cannot start or refresh a peak. Reading queued Messages slowly
does not create new samples. An unknown rate is ``None``, not zero. Group
measurements do not influence unicast candidate ranking.

To test against a live multicast source, start the multicast receiver example
with the desired group, source, port, and interface-address values, then send
traffic with the multicast sender example or another multicast-capable sender.
Add ``--clone`` to print both the original and the clone's live traffic.
Add ``--max-recv-rate 8000`` to the receiver command to limit delivery to
1000 payload bytes per second per source without slowing down the sender.
To pace the publisher instead, add ``--max-send-rate 8000`` to the sender command.

Cloning a multicast sender
--------------------------

Cloning an established multicast sender opens a separate publication to
the same group and destination port, with the same interface and hop limit.
Omit the source port or specify zero to let the OS choose a new port for
each publication. An explicit nonzero source port remains a constraint:
if it is busy, ``wait_ready()`` raises ``OSError`` rather than silently
choosing another port. The original sender stays usable::

    sibling = await sender.clone()
    try:
        await sibling.wait_ready(timeout=3)
        await sibling.send(b"from the second publication")
    finally:
        await sibling.close()

The group shares ``maxSendRate`` and ``connCapacityProfile``, but each
publication has its own rate allowance, priority and Message defaults.
Failed or cancelled setup leaves the group's settings unchanged.
Cancelling a ``wait_ready()`` call only cancels that wait. To abandon the
publication, call ``sibling.abort()`` and await ``sibling.wait_closed()``.
Use ``await sender.close_group()`` to drain pending Sends or
``await sender.abort_group()`` to cancel them and release all publications.
