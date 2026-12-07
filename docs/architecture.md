# Architecture

The package separates target handling, protocol probes, evidence models,
reporting, and delivery. The CLI is a thin adapter over the same public library
functions used by integrations and tests.

## Component view

```mermaid
flowchart TB
    subgraph Delivery[Delivery and automation]
        CLI[pqc-scanner / pqcscan / pqcdump]
        Script[live_tls_smoke.py]
        Library[Python API]
    end

    subgraph Orchestration[Scan orchestration]
        Targets[Target parsing and DNS resolution]
        Concurrent[endpoint_scan.py<br/>bounded target workers]
        Scanner[scanner.py]
    end

    subgraph Protocols[Protocol adapters]
        TLS[tls.py<br/>raw TLS group probe]
        TLSAudit[tls_audit.py<br/>versions, ciphers, certificates]
        SSH[ssh.py<br/>banner and KEXINIT]
        Other[QUIC, mail TLS, SSH handshake,<br/>DNSSEC, and IKEv2 adapters]
        Capture[capture.py<br/>PCAP and stream reassembly]
    end

    subgraph Evidence[Evidence and policy]
        Models[Typed models]
        Registry[Algorithm registry]
        Scoring[1-5 readiness assessment]
        Guidance[data/protocol_guidance.json]
    end

    subgraph Reporting[Serialization and reports]
        JSON[Structured JSON]
        HTML[Executive HTML]
        CSV[CSV]
        XML[XML]
    end

    CLI --> Scanner
    Script --> Scanner
    Library --> Scanner
    Scanner --> Targets
    Targets --> Concurrent
    Concurrent --> TLS
    Concurrent --> TLSAudit
    Concurrent --> SSH
    Concurrent --> Other
    Concurrent --> Capture
    TLS --> Models
    TLSAudit --> Models
    SSH --> Models
    Other --> Models
    Capture --> Models
    Registry --> TLS
    Registry --> SSH
    Models --> Scoring
    Scoring --> HTML
    Guidance --> HTML
    Models --> JSON
    Models --> HTML
    Models --> CSV
    Models --> XML
```

## Active scan lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant Caller as CLI or library
    participant Orchestrator as Scan orchestrator
    participant Resolver as DNS resolver
    participant Worker as Protocol worker
    participant Peer as Remote endpoint

    Caller->>Orchestrator: targets, timeout, workers, options
    Orchestrator->>Orchestrator: parse, validate, deduplicate
    Orchestrator->>Resolver: resolve host to IPv4/IPv6
    Resolver-->>Orchestrator: ordered address candidates

    loop bounded concurrency
        Orchestrator->>Worker: target, address, probe plan
        Worker->>Peer: protocol-specific probe
        Peer-->>Worker: advertisement, handshake, alert, or timeout
        Worker->>Worker: parse and classify evidence
        Worker-->>Orchestrator: one result per address, or first successful by default
    end

    Note over Resolver,Worker: DNSSEC queries operate on zone names
    Orchestrator->>Orchestrator: sort, timestamp, retain errors
    Orchestrator-->>Caller: Scan
```

## Evidence pipeline

```mermaid
flowchart LR
    Raw[Raw wire or handshake data] --> Parsed[Validated parsed data]
    Parsed --> Typed[Typed evidence models]
    Typed --> Registry[Known / unknown classification]
    Registry --> Result[ScanResult or CaptureSession]
    Result --> Assessment[Optional readiness assessment]
    Assessment --> Report[Version-controlled guidance and report]

    Raw -. malformed .-> Error[Explicit error]
    Error --> Result
```

Unknown identifiers are retained. Network failure, alert, timeout, truncated
input, unsupported local capability, and confirmed lack of support are not
collapsed into the same state.

## Data model

```mermaid
classDiagram
    class Scan {
      +ScanType scan_type
      +list~ScanResult~ results
      +datetime started_at
      +datetime ended_at
      +to_dict()
    }
    class ScanResult {
      +str target
      +str resolved_address
      +bool pqc
      +list~Algorithm~ algorithms
      +str error
      +dict inventory
    }
    class Algorithm {
      +str name
      +bool? pqc
      +bool hybrid
      +int? codepoint
      +tuple components
    }
    class TLSInventory {
      +tuple~TLSObservation~ observations
      +tuple~TLSCertificate~ certificates
      +tuple warnings
    }
    class CaptureReport {
      +str source
      +list~CaptureSession~ sessions
      +int packets
      +list warnings
    }

    Scan "1" *-- "many" ScanResult
    ScanResult "1" o-- "many" Algorithm
    ScanResult "0..1" o-- TLSInventory
    CaptureReport "1" *-- "many" CaptureSession
```

