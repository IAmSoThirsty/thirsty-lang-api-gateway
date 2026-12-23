# Loopback gateway contract

## Requests

The gateway listens only on numerical IPv4 loopback. Exactly two distinct port
numbers, owned and configured by the launching operator, identify the only
upstream services. They are not discovered from input. Services are reachable
only through fixed route mappings; inbound auth and unrelated request headers
are not forwarded.

| Public route | Method | Authority | Approved upstream |
| --- | --- | --- | --- |
| /v1/catalog or /v2/catalog | GET | public | /fixture/catalog on round-robin pool |
| /v1/catalog/status or /v2/catalog/status | GET | public | /fixture/status on primary |
| /v1/catalog/ITEM or /v2/catalog/ITEM | GET | public | /fixture/items/ITEM on pool |
| /v1/report | POST | local editor | /fixture/report on primary |

The exact status route wins over the item route. Path segments allow ASCII
letters, digits, hyphen and underscore and start with a letter or digit. The
reference does not accept query strings, an absolute URI, percent-encoded paths
or alternate separators. A POST is a single bounded JSON object containing
only `report` (1–64 ASCII alphanumeric label with spaces, period, underscore or
hyphen after its first character) and `qty` (an integer from 1 to 1000).
A declared length is required for POST; streaming transfer encodings and
duplicate length/authorization fields are out of scope and refused.
The native decision emits the effective fixed capability and translates the
report fields to `label` and `units` for the approved upstream.

The optional operator token file is a private regular file and contains only
named reader/editor tokens, unique and 16–128 characters. Do not deploy the
example tokens. These are opaque local demonstration grants, not production
Auth Provider JWTs or OAuth. Unsupported or malformed auth never calls the
upstream. The host parses JSON and checks framing before the native guest.
The native guest decides semantics, authority and route using TARL permissions
restricted to JSON import and standard input/output.

## Responses

The gateway returns bounded JSON with a request ID. Upstream replies must be
status 200, exactly JSON, and carry a bounded content length. Remaining headers,
redirects, invalid bodies and error responses are never reflected to callers.
The v1 and v2 response projections are intentionally different. For reads,
`X-Cache` is `miss`, `hit` or `stale`. Report results and auth input are not
cached. Rate limit 429 includes Retry-After; unavailable upstream, open circuit
with no usable cache, guest failure, and admission saturation yield a bounded
503 result. Write failures after dispatch are unknown, and the gateway never
retries the POST. Reconcile such results at the designated upstream.

`tl-gateway registration` emits HAP-1 capability metadata. The host model
retains the most recent 128 decision/effect receipts in memory, accessible via
its local Python object. These are not a durable audit log and contain no
Bearer tokens, raw request bodies, backend targets, or upstream diagnostics.

## Limits and failures

The listener admits a fixed maximum of concurrent HTTP workers before spawning
a request thread. Requests and backends have socket timeouts plus size bounds;
the local guest subprocess has a 40-second wall time bound. These limits are
not a guarantee of low latency or an endorsement for Internet exposure.
The fixed window rate limit keys on client address, role and authorized route.
The store keeps at most 64 limiter buckets and 32 public read cache entries.
Reads alternate between primary and secondary where the selected route allows
it; failures may fall through to a second allowed backend. Closed circuits
open after the configured failure threshold. After cooldown, one ordinary
authorized request may test the circuit; no probe is sent without demand.
Open circuits do not contact their service. A fresh cache hit does not call
upstream; an expired-but-still-stale entry can be used only on read failure.
Defaults: eight HTTP workers, 60 requests per fixed 60-second window, 2-second
fresh cache, 15-second stale window, two failures to open, 2-second cooldown,
and 1-second upstream socket timeout. Remote authentication, external targets,
TLS termination, real cross-process cache, and cross-instance token buckets
are outside this reference.
