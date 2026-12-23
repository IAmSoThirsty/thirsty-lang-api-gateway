# Thirsty-Lang API Gateway

A local API gateway with Thirsty-Lang 0.9.25 deciding routes, API versions,
report permissions, and the report input transformation. The Python host
handles HTTP, admission, backend connections, bounded caching and circuit
state. Only two explicitly configured upstream ports on `127.0.0.1` are
available. Path data cannot choose a host or port, and redirects are never
followed.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
```

Run these in three terminals with the environment activated:

```sh
tl-gateway-fixture --name primary --port 18081
tl-gateway-fixture --name secondary --port 18082
tl-gateway serve --primary-port 18081 --secondary-port 18082 --listen-port 18080
```

`curl http://127.0.0.1:18080/v1/catalog` returns the v1 list envelope, while
`/v2/catalog` returns the v2 envelope. `/v1/catalog/status` takes precedence
over the item route. To try the protected report with **local fixture tokens**:

```sh
install -m 600 fixtures/local-grants.sample.json local-grants.json
# Restart the gateway with --token-file local-grants.json, then:
curl -H 'Authorization: Bearer local-fixture-editor-only' \
     -H 'Content-Type: application/json' \
     --data @fixtures/report.json http://127.0.0.1:18080/v1/report
```

Reads use round-robin across the two fixture backends where permitted, with
read-only failover and bounded stale fallback. Report POSTs go only to the
primary and are not retried. A report timeout or unverified upstream reply
returns an unknown outcome, which prevents accidentally duplicating effects.
Guest refusals, rate limits and invalid inputs do not send a request upstream.

See [the contract](contracts/gateway.md), [feature ledger](feature-ledger.json)
and [evidence](evidence/) for runtime behavior and limitations. This is a
single-host reference, not an Internet edge proxy. Live Auth Provider tokens,
shared Caching Layer, Observability, connection reuse, and multi-instance rate
limits have separate open acceptance gates. MIT.
