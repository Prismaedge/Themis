# Themis architecture

## Design goal

Themis uses one deep inspection module rather than exposing separate scanner, attribution, session, redaction, and evidence steps to every caller. Callers submit a mediated flow and receive one final decision.

```text
Browser / installed AI application / MCP client
                    |
             configured mediation
                    |
        +-----------v------------+
        | Themis Engine.Inspect   |
        |                        |
        | validate + attribute   |
        | Pipelock URL/DLP/rules |
        | MCP + WebSocket state  |
        | Guardrail + Presidio   |
        | redact + final verdict |
        +-----------+------------+
                    |
        metadata-only evidence by default
                    |
       +------------+-------------+
       |                          |
 AI Firewall                 Themis Management
                               + Dashboard and Shadow AI
                               + Incidents and policies
                               + Endpoints and conversations
```

## Public inspection boundary

```go
engine, err := themis.NewEngine(themis.Options{
    Mode: "balanced",
    RulesDir: `C:\ProgramData\Themis\rules\published`,
    Analyzers: []themis.Analyzer{presidio, guardrail},
    Sinks: []themis.EvidenceSink{firewall, management},
    FailClosed: true,
})
if err != nil { /* handle startup failure */ }
defer engine.Close()

decision, err := engine.Inspect(ctx, themis.Flow{
    SessionID: "optional-stable-session",
    Transport: themis.TransportHTTP,
    Direction: themis.DirectionOutbound,
    URL: "https://api.deepseek.com/v1/chat/completions",
    Text: submittedText,
    Peer: themis.LocalPeer{ProcessID: pid},
})
```

`Inspect` owns input validation, random flow/session identifiers, attribution, detection ordering, cross-frame WebSocket context, analyzer timeouts, redaction offsets, deduplication, final verdict, and evidence export. External detectors implement `Analyzer`; evidence destinations implement `EvidenceSink`.

## Protocol and provider coverage

- **HTTP:** destination, outbound DLP/secrets, inbound/outbound prompt-injection scanning.
- **MCP:** tool-list poisoning and MCP response-injection inspection.
- **WebSocket:** bounded per-session, per-direction context detects patterns split across text frames. Binary framing and proxy-level handling remain Pipelock responsibilities.
- **Attribution:** signed provider catalog entries match destination hosts and optional process name/PID evidence. Combined process and destination evidence has higher confidence than either signal alone. Unknown destinations are `Unclassified`, not silently assigned to a provider.

Supporting an AI application means recognizing and inspecting its **mediated** destinations, not reading its private application storage or claiming coverage when it bypasses mediation.

## Privacy model

- Raw flow text is used inside the inspection boundary and sent only to explicitly configured analyzers.
- Blocked decisions clear `RedactedText`.
- Exported `Event.Decision.RedactedText` is always empty.
- `Event.RedactedText` is empty unless `--include-redacted-content` is explicitly enabled.
- Findings contain rule metadata and descriptions, not matched values.
- Evidence delivery errors are reported without embedding response bodies or source content.

## Management model

The local Node.js API derives metrics, incidents, and conversation views from endpoint events. Policies and incident resolution are persisted in a JSON file. Conversation content is shown only when the agent explicitly exported redacted content; otherwise the console displays a metadata-only marker.

The current management tier is a local foundation. Production deployment still requires authentication and authorization, tenant isolation, a concurrency-safe database, endpoint enrollment, signed policy distribution, retention controls, audit logging, and TLS.

## Known integration boundary

`themis-agent serve` exposes the unified inspection boundary. `themis-agent run` and `themis-agent mcp` expose Pipelock mediation. A future connector should forward each mediated protocol flow into `Engine.Inspect` and enforce the returned verdict without duplicating session or scanner logic. Until that connector is complete, do not describe the standalone proxy commands as exporting Themis-attributed evidence or applying Presidio/Guardrail decisions.
