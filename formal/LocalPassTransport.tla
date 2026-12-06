---- MODULE LocalPassTransport ----
EXTENDS Naturals, FiniteSets

\* Byte-level framing/wire encoding, AEAD/Noise crypto, and arbitrary MTU/byte-vector
\* fuzzing are abstracted here and covered by Rust test vectors & proptest
\* (prop_ble_chunk_roundtrip_any_mtu, prop_ble_chunk_rejects_corrupted_seq_without_panic,
\*  tcp_frame_transport_roundtrip_and_demux).

CONSTANTS
    Endpoints,  \* {"lan_local", "lan_routable", "ble"}
    DemuxKinds, \* {"pairing", "session", "save"}
    MaxSeq      \* Bounded BLE chunk sequence index (e.g. 2)

VARIABLES
    discoveredEndpoints,    \* Subset of Endpoints discovered via mDNS/BLE
    selectedEndpoint,       \* "none" | "lan_local" | "ble"
    connState,              \* "disconnected" | "connected" | "demuxed"
    sessionKind,            \* "none" | "pairing" | "session" | "save"
    admittedFrames,         \* Count of admitted LAN frames on active stream (0..2)
    bleInProgress,          \* BOOLEAN: BLE frame reassembly in progress
    bleExpectedSeq,         \* Next expected BLE chunk sequence number (0..MaxSeq)
    bleBufferLen,           \* Number of buffered BLE chunks in current frame (0..MaxSeq)
    bleCompletedFrames,     \* Count of completed BLE frames (0..2)
    lastTransportEvent      \* Diagnostic event label for last transition

vars == <<discoveredEndpoints, selectedEndpoint, connState, sessionKind, admittedFrames,
          bleInProgress, bleExpectedSeq, bleBufferLen, bleCompletedFrames, lastTransportEvent>>

LocalEndpoints == {"lan_local", "ble"}

TypeOK ==
    /\ discoveredEndpoints \subseteq Endpoints
    /\ selectedEndpoint \in (LocalEndpoints \cup {"none"})
    /\ connState \in {"disconnected", "connected", "demuxed"}
    /\ sessionKind \in (DemuxKinds \cup {"none"})
    /\ admittedFrames \in 0..2
    /\ bleInProgress \in BOOLEAN
    /\ bleExpectedSeq \in 0..MaxSeq
    /\ bleBufferLen \in 0..MaxSeq
    /\ bleCompletedFrames \in 0..2
    /\ lastTransportEvent \in {
           "none", "mdns_discovered", "endpoint_selected", "endpoint_rejected",
           "demux_ok", "demux_rejected", "frame_admitted", "frame_rejected",
           "ble_chunk_ok", "ble_frame_complete", "ble_reset", "disconnected"}

Init ==
    /\ discoveredEndpoints = {}
    /\ selectedEndpoint = "none"
    /\ connState = "disconnected"
    /\ sessionKind = "none"
    /\ admittedFrames = 0
    /\ bleInProgress = FALSE
    /\ bleExpectedSeq = 0
    /\ bleBufferLen = 0
    /\ bleCompletedFrames = 0
    /\ lastTransportEvent = "none"

\* mDNS or BLE discovery surfaces a candidate endpoint
MdnsDiscover(ep) ==
    /\ ep \in Endpoints
    /\ ep \notin discoveredEndpoints
    /\ discoveredEndpoints' = discoveredEndpoints \cup {ep}
    /\ lastTransportEvent' = "mdns_discovered"
    /\ UNCHANGED <<selectedEndpoint, connState, sessionKind, admittedFrames,
                   bleInProgress, bleExpectedSeq, bleBufferLen, bleCompletedFrames>>

\* Select a discovered endpoint; non-local/routable endpoints are rejected (is_local_endpoint)
SelectEndpoint(ep) ==
    /\ connState = "disconnected"
    /\ ep \in discoveredEndpoints
    /\ IF ep \in LocalEndpoints
       THEN /\ selectedEndpoint' = ep
            /\ connState' = "connected"
            /\ lastTransportEvent' = "endpoint_selected"
       ELSE /\ lastTransportEvent' = "endpoint_rejected"
            /\ UNCHANGED <<selectedEndpoint, connState>>
    /\ UNCHANGED <<discoveredEndpoints, sessionKind, admittedFrames,
                   bleInProgress, bleExpectedSeq, bleBufferLen, bleCompletedFrames>>

\* Initial 1-byte stream demux; invalid demux or Save-over-BLE closes and cleans up
SendDemux(kind) ==
    /\ connState = "connected"
    /\ kind \in (DemuxKinds \cup {"invalid_demux"})
    /\ IF kind = "invalid_demux" \/ (selectedEndpoint = "ble" /\ kind = "save")
       THEN /\ connState' = "disconnected"
            /\ selectedEndpoint' = "none"
            /\ sessionKind' = "none"
            /\ admittedFrames' = 0
            /\ bleInProgress' = FALSE
            /\ bleExpectedSeq' = 0
            /\ bleBufferLen' = 0
            /\ lastTransportEvent' = "demux_rejected"
       ELSE /\ connState' = "demuxed"
            /\ sessionKind' = kind
            /\ lastTransportEvent' = "demux_ok"
            /\ UNCHANGED <<selectedEndpoint, admittedFrames,
                           bleInProgress, bleExpectedSeq, bleBufferLen>>
    /\ UNCHANGED <<discoveredEndpoints, bleCompletedFrames>>

\* LAN frame admission (1..=MAX_FRAME_BYTES); invalid length shuts down stream
AdmitFrame(validLen) ==
    /\ validLen \in BOOLEAN
    /\ connState = "demuxed"
    /\ selectedEndpoint = "lan_local"
    /\ admittedFrames < 2
    /\ IF validLen
       THEN /\ admittedFrames' = admittedFrames + 1
            /\ lastTransportEvent' = "frame_admitted"
            /\ UNCHANGED <<selectedEndpoint, connState, sessionKind,
                           bleInProgress, bleExpectedSeq, bleBufferLen>>
       ELSE /\ connState' = "disconnected"
            /\ selectedEndpoint' = "none"
            /\ sessionKind' = "none"
            /\ admittedFrames' = 0
            /\ bleInProgress' = FALSE
            /\ bleExpectedSeq' = 0
            /\ bleBufferLen' = 0
            /\ lastTransportEvent' = "frame_rejected"
    /\ UNCHANGED <<discoveredEndpoints, bleCompletedFrames>>

\* BLE chunk reassembly (BleChunkCodec::push_chunk); resets on corruption or out-of-order seq
BlePushChunk(isStart, isEnd, seq, validHeader) ==
    /\ isStart \in BOOLEAN
    /\ isEnd \in BOOLEAN
    /\ seq \in 0..MaxSeq
    /\ validHeader \in BOOLEAN
    /\ connState \in {"connected", "demuxed"}
    /\ selectedEndpoint = "ble"
    /\ bleCompletedFrames < 2
    /\ IF ~validHeader
       THEN \* Corrupted flags, MTU violation, or bad frame length header -> reset
            /\ bleInProgress' = FALSE
            /\ bleExpectedSeq' = 0
            /\ bleBufferLen' = 0
            /\ lastTransportEvent' = "ble_reset"
            /\ UNCHANGED bleCompletedFrames
       ELSE IF isStart
       THEN IF seq /= 0
            THEN \* START chunk with seq /= 0 -> reset
                 /\ bleInProgress' = FALSE
                 /\ bleExpectedSeq' = 0
                 /\ bleBufferLen' = 0
                 /\ lastTransportEvent' = "ble_reset"
                 /\ UNCHANGED bleCompletedFrames
            ELSE IF isEnd
            THEN \* Single-chunk complete frame
                 /\ bleInProgress' = FALSE
                 /\ bleExpectedSeq' = 0
                 /\ bleBufferLen' = 0
                 /\ bleCompletedFrames' = bleCompletedFrames + 1
                 /\ lastTransportEvent' = "ble_frame_complete"
            ELSE /\ bleInProgress' = TRUE
                 /\ bleExpectedSeq' = 1
                 /\ bleBufferLen' = 1
                 /\ lastTransportEvent' = "ble_chunk_ok"
                 /\ UNCHANGED bleCompletedFrames
       ELSE \* Continuation or END chunk
            IF ~bleInProgress \/ seq /= bleExpectedSeq
            THEN \* Missing START or out-of-order seq -> reset
                 /\ bleInProgress' = FALSE
                 /\ bleExpectedSeq' = 0
                 /\ bleBufferLen' = 0
                 /\ lastTransportEvent' = "ble_reset"
                 /\ UNCHANGED bleCompletedFrames
            ELSE IF isEnd
            THEN /\ bleInProgress' = FALSE
                 /\ bleExpectedSeq' = 0
                 /\ bleBufferLen' = 0
                 /\ bleCompletedFrames' = bleCompletedFrames + 1
                 /\ lastTransportEvent' = "ble_frame_complete"
            ELSE IF bleExpectedSeq < MaxSeq
            THEN /\ bleInProgress' = TRUE
                 /\ bleExpectedSeq' = bleExpectedSeq + 1
                 /\ bleBufferLen' = bleBufferLen + 1
                 /\ lastTransportEvent' = "ble_chunk_ok"
                 /\ UNCHANGED bleCompletedFrames
            ELSE \* Exceeded bounded MaxSeq without END -> reset
                 /\ bleInProgress' = FALSE
                 /\ bleExpectedSeq' = 0
                 /\ bleBufferLen' = 0
                 /\ lastTransportEvent' = "ble_reset"
                 /\ UNCHANGED bleCompletedFrames
    /\ UNCHANGED <<discoveredEndpoints, selectedEndpoint, connState, sessionKind, admittedFrames>>

\* Disconnect cleans up active session, frame counters, and partial BLE reassembly buffers
Disconnect ==
    /\ connState /= "disconnected"
    /\ connState' = "disconnected"
    /\ selectedEndpoint' = "none"
    /\ sessionKind' = "none"
    /\ admittedFrames' = 0
    /\ bleInProgress' = FALSE
    /\ bleExpectedSeq' = 0
    /\ bleBufferLen' = 0
    /\ lastTransportEvent' = "disconnected"
    /\ UNCHANGED <<discoveredEndpoints, bleCompletedFrames>>

\* Quiescent stuttering step
Idle ==
    /\ connState = "disconnected"
    /\ ~bleInProgress
    /\ UNCHANGED vars

Next ==
    \/ \E ep \in Endpoints : MdnsDiscover(ep) \/ SelectEndpoint(ep)
    \/ \E k \in (DemuxKinds \cup {"invalid_demux"}) : SendDemux(k)
    \/ \E v \in BOOLEAN : AdmitFrame(v)
    \/ \E s \in BOOLEAN, e \in BOOLEAN, q \in 0..MaxSeq, h \in BOOLEAN : BlePushChunk(s, e, q, h)
    \/ Disconnect
    \/ Idle

Fairness ==
    /\ WF_vars(Disconnect)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---------------------------------------------------------------------------
\* Safety Invariants
\* ---------------------------------------------------------------------------

NeverSelectRoutableEndpoint ==
    selectedEndpoint \in (LocalEndpoints \cup {"none"})

SaveNeverUsesBle ==
    (connState = "demuxed" /\ sessionKind = "save") => selectedEndpoint = "lan_local"

DisconnectedMeansCleanState ==
    connState = "disconnected" =>
        /\ selectedEndpoint = "none"
        /\ sessionKind = "none"
        /\ admittedFrames = 0
        /\ ~bleInProgress
        /\ bleExpectedSeq = 0
        /\ bleBufferLen = 0

BleBufferConsistentWithInProgress ==
    /\ bleInProgress => (selectedEndpoint = "ble" /\ connState /= "disconnected" /\ bleBufferLen > 0 /\ bleExpectedSeq = bleBufferLen)
    /\ ~bleInProgress => (bleExpectedSeq = 0 /\ bleBufferLen = 0)

\* ---------------------------------------------------------------------------
\* Liveness / Termination Properties (under explicit WF_vars)
\* ---------------------------------------------------------------------------

ConnectionTerminates ==
    (connState /= "disconnected") ~> (connState = "disconnected")

BleReassemblyTerminates ==
    bleInProgress ~> ~bleInProgress

====
