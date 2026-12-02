# UDP Generic Segmentation Offload

## Decision

Netstack implements the Linux `UDP_SEGMENT` socket ABI for IPv4 and IPv6 UDP sockets. A segmented write becomes one aggregate packet
through transport and IP output. The NIC splits it after output filtering, route
selection, and neighbor resolution. Local delivery segments at the UDP receive boundary.

This placement gives filters and NAT one logical packet, uses the selected route for MTU
decisions, and makes neighbor queues hold whole writes. Packet references preserve
one send-buffer charge. Hostinet and plugin sockets reject the feature rather than
sending an aggregate as one datagram.

## Goals and non-goals

The goals are Linux-compatible option and control-message behavior, independent datagrams with correct headers and checksums,
bounded queues, and consistent backpressure and checkpoint ownership.

The design does not implement UDP receive offload, change TCP segmentation, pass
UDP aggregates to host or link GSO, emulate the feature on hostinet or plugin
backends, or provide general ICMP-based path MTU discovery.

## Architecture

The UDP endpoint allocates one aggregate `PacketBuffer` with one UDP header and
GSO metadata. IP output filters and translates the aggregate. The NIC resolves
the next hop, creates standalone datagrams, and applies permitted IP fragmentation.

```mermaid
flowchart LR
    app[Application] --> socket[Sentry UDP socket]
    socket --> udp[UDP endpoint aggregate]
    udp --> ip[IP output and NAT]
    ip --> nic[NIC and neighbor resolution]
    nic --> segment[UDP segmentation]
    segment --> fragment[Per-datagram IP fragmentation]
    fragment --> link[Queueing discipline and link]
    ip --> local[Local IP delivery]
    local --> receive[UDP receive segmentation]
```

## Socket ABI

`SOL_UDP` and `SOL_UDPLITE` expose `UDP_SEGMENT` as an integer option on netstack UDP sockets. Values from 0 through 65535 select each datagram's
payload size; zero is the default and disables segmentation. Ordinary writes use
the socket value. `UDP_NO_CHECK6_TX` independently controls IPv6 checksum suppression.

A `sendmsg` control message at `SOL_UDP` with type `UDP_SEGMENT` contains exactly one native 16-bit value and overrides the socket value
for that write, including zero to disable segmentation. Non-UDP sockets ignore UDP
control messages. UDP sockets reject malformed lengths and unknown control types with `EINVAL`.

A write is limited to one maximum-sized IP packet and at most 128 datagrams. An empty segmented write produces one empty datagram.
Hostinet and plugin sockets return `ENOPROTOOPT` for the option and `EINVAL` for
its per-write control message; they do not forward that message to their external backend.

## Send path

The transport validates segment size, checksum mode, payload limit, and MTU before
sending the aggregate. GSO metadata carries fragmentation policy, route-MTU
choice, IPv4 identifier base, and write ownership state. Segmentation rewrites
lengths, recomputes checksums, and advances IPv4 identifiers from that base.

```mermaid
sequenceDiagram
    App->>UDP: payload and effective segment size
    UDP->>UDP: allocate and charge one aggregate
    UDP->>IP: aggregate with GSO metadata
    IP->>IP: filter, NAT, and record egress MTU
    IP->>NIC: submit aggregate through selected route
    NIC->>NIC: resolve neighbor and create datagrams
    loop Each standalone datagram
        NIC->>Link: write with permitted IP fragmentation
    end
    NIC-->>UDP: submission result
    UDP-->>App: original payload length on success
```

Loopback receive queues use independent buffers without sender completion state.
An ICMP error for an aggregate uses its original payload before receive
segmentation, so the socket error queue reports one error for the write.

## MTU, fragmentation, and checksums

Route MTUs exclude the base IP header; netlink supplies configured MTU and lock state. Connected sockets refresh cached routes when the route-table generation changes.
Validation uses the smaller of payload size and requested segment size and includes
UDP and experiment option or extension headers.

`IP_PMTUDISC_PROBE`, `INTERFACE`, and `OMIT` select the device MTU; other strategies
select the route MTU. Postrouting records the final egress MTU, which the NIC checks
before retaining an unresolved aggregate. IPv4 `WANT` permits local fragmentation
and clears DF on segments when the aggregate exceeds the route MTU. IPv6 `WANT`,
`DONT`, and `OMIT` permit source fragmentation.

`SO_NO_CHECK` affects ordinary IPv4 writes, while `UDP_NO_CHECK6_TX` affects ordinary
IPv6 writes. Segmented writes reject applicable suppression with `EINVAL`. Each GSO
datagram receives its checksum after output NAT.

For `UDP_NO_CHECK6_TX`, clones, forwarding copies, virtual links, and fragments
preserve deliberate suppression. NAT does not recalculate a suppressed IPv6 checksum,
and receive offload cannot mark it validated. IPv6 receivers therefore apply normal
UDP validation to a zero checksum.

## Ownership and accounting

The aggregate owns one charge for its reserved headers and full payload. Segments, fragments, forwarding copies, and pending clones retain it.
The charge is released and writable waiters wake with its final dependent packet.
Receive queues and packet capture use independent storage where shared backing
would violate ownership.

`UDPWriteResult` retains the originating endpoint, statistics, and original send-buffer charge. Successful aggregate IP submission increments the endpoint and stack UDP datagram counters once. Writes whose network submission fails do not count as sent datagrams, including when socket-level `ENOBUFS` is suppressed. Packets dropped by output filters after successful IP submission retain the submission count. No completion state is saved for link writes or local delivery. Successful writes return the original payload length.

IPv4 rejects an oversized aggregate during unresolved-neighbor processing and releases it immediately. IPv6 retains a fitting tail after returning `EMSGSIZE` so neighbor resolution can emit it, while an all-oversized aggregate is rejected before queueing. Every standalone datagram is attempted after transmission errors, and the first error is returned.

## Neighbor resolution and failures

Each neighbor queue holds at most 256 aggregates and bounds retained memory to 256 full-MTU packet buffers.
Eviction removes whole oldest aggregates while retaining the newest, even if it
exceeds the byte bound. At most 64 resolutions have queues; another resolution
aborts and drains the oldest queue.

```mermaid
sequenceDiagram
    UDP->>NIC: aggregate with final route and MTU
    NIC->>NIC: validate segment MTU before retention
    alt IPv4 validation fails
        NIC-->>UDP: EMSGSIZE and release aggregate
    else IPv6 has no fitting segment
        NIC-->>UDP: EMSGSIZE and release aggregate
    else IPv6 fitting tail or valid aggregate
        NIC->>Resolver: start or join resolution
        NIC->>NIC: enqueue within bounds
        alt Resolution succeeds
            Resolver->>NIC: remote link address
            NIC->>Link: segmented standalone datagrams
        else Resolution fails
            Resolver->>NIC: failure notification
            NIC->>NIC: handle failure and release aggregate
        end
    end
```

An oversized write returns `EMSGSIZE`. With extended errors enabled, its local
error reports the largest usable packet size and route-resolved destination. For
an IPv6 error, `msg_name` is a `sockaddr_in6` and retains the destination port.
For an IPv4 error, it is a `sockaddr_in` with the connected peer port, or zero
when unconnected. IPv4 writes larger than 65,535 bytes return `EMSGSIZE` without
queueing an error.

## Checkpoint and restore

A pending aggregate saves its source endpoint identity, statistics, and original
send-buffer charge. Checkpoint rejects a pending write whose owner or statistics
are absent. Restore recreates one charge per write across all saved pending
packets and reattaches release ownership before resolution.

```mermaid
sequenceDiagram
    Stack->>Queue: capture pending aggregates and routes
    Stack->>Stack: validate ownership
    Stack->>Queue: serialize pending aggregates
    Stack->>Endpoint: resolve saved owner and recreate charge
    Stack->>Queue: attach shared release ownership
    Stack->>Resolver: restart pending resolution
    Resolver-->>Queue: resolution or failure
    Queue->>Endpoint: release charge with final packet
```

## Alternatives considered

-   Segmenting in the UDP endpoint would repeat output processing and neighbor
    resolution, expose segments to filters, and complicate aggregate errors.
-   Link or host GSO would depend on offload capabilities and would not cover
    every queue or local path; rejecting unsupported backends avoids one-datagram fallback.
-   Per-segment charges would weaken backpressure. Demux lookup during restore
    would be unreliable for unregistered or closed endpoints, so writes retain explicit ownership.

## Limits

Segmentation is bounded software work in netstack. A successful send does not
wait for asynchronous queue draining or remote reception. Path MTU behavior
uses route and device selection, socket options, and local fragmentation policy,
without ICMP-based transport path MTU feedback.
