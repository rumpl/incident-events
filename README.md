# incident-events

An [incident.io](https://incident.io) events server for MCP clients, modelled on
[gh-events](https://github.com/rumpl/gh-events). It watches alerts and incidents,
pushes compact change events over the MCP events extension (`io.modelcontextprotocol/events`),
and offers a few tools so an agent can act on what it sees.

The core is a plain Go package (`incidentio`) with no MCP dependency, so it can be
embedded directly. `mcpserver` is a thin layer over it; `main.go` is the CLI.

## Setup

1. Create an API key in incident.io under **Settings → API keys**. Read-only access is
   enough to watch. The write tools need permission to edit incidents, share updates
   and manage alerts; private incidents need their own permission.
2. Run it:

```sh
export INCIDENTIO_API_KEY=...
go run . -addr 127.0.0.1:8090            # MCP over Streamable HTTP at /mcp
go run . -stdio                          # MCP over stdio
```

| Flag                                    | Env                                                                   | Default                              |
| --------------------------------------- | --------------------------------------------------------------------- | ------------------------------------ |
|                                         | `INCIDENTIO_API_KEY`                                                  | required for poll mode and tools     |
|                                         | `INCIDENTIO_WEBHOOK_SECRET`                                           | required for webhook mode            |
| `-mode`                                 | `INCIDENTIO_MODE`                                                     | `poll` (`webhook`, `both`)           |
| `-poll-interval`                        | `INCIDENTIO_POLL_INTERVAL`                                            | `30s`                                |
| `-webhook-addr`                         | `INCIDENTIO_WEBHOOK_ADDR`                                             | `127.0.0.1:8091` (serves `/webhook`) |
| `-addr`                                 | `INCIDENTIO_ADDR`                                                     | `127.0.0.1:8090`                     |
| `-stdio`                                | `INCIDENTIO_STDIO`                                                    | `false`                              |
| `-state`                                | `INCIDENTIO_STATE`                                                    | none: memory only                    |
| `-services`, `-teams`, `-alert-sources` | `INCIDENTIO_SERVICES`, `INCIDENTIO_TEAMS`, `INCIDENTIO_ALERT_SOURCES` | comma-separated names or IDs         |
| `-min-severity`                         | `INCIDENTIO_MIN_SEVERITY`                                             | severity name or rank                |
| `-base-url`                             | `INCIDENTIO_BASE_URL`                                                 | `https://api.incident.io`            |
| `-log-level`                            | `INCIDENTIO_LOG_LEVEL`                                                | `info`                               |

Use `-state` so a restart does not report the same changes again.

## Modes

**Poll** (default). Every interval it lists open incidents and firing alerts. Anything
that was open last time but is missing from the list is fetched by ID to see how it
ended. Pages are followed with the `after` cursor; `429` and `5xx` responses are retried
with backoff, honouring `Retry-After`. Team, service, alert source and severity names
are reloaded every 10 minutes.

An alert that fires and resolves between two polls is not seen. Use webhooks if that
matters.

Embedders can poll alerts from somewhere other than the REST API by setting
`Config.Alerts` to an `AlertSource`: `FiringAlerts` returns the firing alerts as `Item`s,
and `Alert` returns one alert's current state (an error wrapping `ErrNotFound` when it is
gone). This lets an embedder read alerts through incident.io's MCP server with a user's
OAuth sign-in, for example. Without an API key, polling then watches alerts only.

**Webhook.** Add an endpoint in **Settings → Webhooks** pointing at
`https://<public host>/webhook`, subscribe it to the alert created/resolved and
incident created/updated/status-updated events, and copy its signing secret into
`INCIDENTIO_WEBHOOK_SECRET`. Requests are verified with the Svix scheme incident.io uses
(`webhook-id`, `webhook-timestamp`, `webhook-signature`; 5 minute tolerance) and
rejected with `401` otherwise.

incident.io must reach the endpoint over the internet. **When running locally, expose
it with a tunnel**, for example `cloudflared tunnel --url http://127.0.0.1:8091` or
`ngrok http 8091`. The API key is still used in this mode to resolve names and to fetch
private incidents, whose webhooks only carry an ID.

**Both.** Polling and webhooks feed one change detector, keyed by alert or incident ID.
A change is reported once, by whichever mode sees it first. Late or out-of-order webhooks
older than the last observation are ignored.

## Events

| Event                                | Fires when                                                      |
| ------------------------------------ | --------------------------------------------------------------- |
| `incidentio.alert.firing`            | an alert is firing for the first time, or again after resolving |
| `incidentio.alert.resolved`          | a firing alert resolves                                         |
| `incidentio.incident.created`        | an open incident (including triage) is seen for the first time  |
| `incidentio.incident.updated`        | title, summary or severity changes                              |
| `incidentio.incident.status_changed` | the status changes                                              |
| `incidentio.incident.resolved`       | the status moves into the post-incident or closed category      |

When a watcher starts with no saved state, open incidents and firing alerts are reported
once as created/firing. Already-finished ones are recorded silently.

Every payload has the same compact shape:

| Field                                     | Notes                                                        |
| ----------------------------------------- | ------------------------------------------------------------ |
| `kind`                                    | `alert` or `incident`                                        |
| `id`, `reference`                         | incident.io ID; `INC-123` for incidents                      |
| `title`, `summary`                        | alert description is used as its summary                     |
| `severity`                                | `{id, name, rank}`; incidents only                           |
| `status`, `status_category`               | alert `firing`/`resolved`; incident status name and category |
| `services`, `teams`                       | `[{id, name}]`                                               |
| `alert_source`                            | `{id, name}`; alerts only                                    |
| `priority`                                | `{id, name}`; alerts, when the alert source provides it      |
| `url`, `source_url`                       | incident.io link; upstream link for alerts                   |
| `created_at`, `updated_at`, `resolved_at` |                                                              |
| `previous_status`                         | on status_changed, resolved                                  |
| `changes`                                 | on updated: `{field: {from, to}}`                            |
| `origin`, `detected_at`                   | `poll` or `webhook`, and when it was detected                |

Subscription arguments (all optional): `services`, `teams`, `alert_sources` (lists of
names or IDs, case-insensitive) and `min_severity` (name or rank, higher rank is more
severe). Lists are ANDed together; values within a list are ORed. Alerts have no
severity, so `min_severity` does not filter them; incidents without a severity are
dropped when it is set. The CLI flags apply the same filter to every subscription.

Services come from the catalog type named `Service` (see `Config.ServiceCatalogType`):
on incidents, catalog custom field values that are service entries; on alerts,
attributes of that catalog type. Teams come from an incident's `team_ids`, and for
alerts from the alert source's owning teams plus team-type attributes.

## Tools

| Tool                              | What it does                                                              |
| --------------------------------- | ------------------------------------------------------------------------- |
| `incidentio_incident_list`        | open incidents, or those in the given status categories                   |
| `incidentio_incident_show`        | one incident                                                              |
| `incidentio_alert_list`           | firing (or resolved) alerts, optionally for one alert source              |
| `incidentio_alert_show`           | one alert                                                                 |
| `incidentio_alert_resolve`        | resolve an alert                                                          |
| `incidentio_incident_update`      | change status, severity or summary; optionally announce it in the channel |
| `incidentio_incident_post_update` | share an update message, optionally with a new status or severity         |

Status and severity accept names or IDs. Results use the same compact shape as events.

These were picked from incident.io's official MCP server, which has many more tools.
Not implemented: alert acknowledgement (alerts have no acknowledged state; acknowledging
is done on escalations), `escalation_*`, `incident_create`, `incident_merge`,
`follow_up_*`/`action_*`, alert notes/tags/attachments, schedules and on-call, timeline,
post-mortems, status pages, workflows, insights, investigations, catalog browsing and the
raw API passthrough.

## Embedding

```go
w, err := incidentio.New(ctx, incidentio.Config{
	APIKey:        key,
	Mode:          incidentio.ModeBoth,
	WebhookSecret: secret, // mount w.WebhookHandler() yourself, or set WebhookAddr
	Filter:        incidentio.Filter{Teams: []string{"Payments"}},
	State:         myState, // implements incidentio.State
	Logger:        logger,
})
if err != nil {
	return err
}
if err := w.Start(ctx); err != nil {
	return err
}
defer w.Close()

events, unsubscribe := w.Subscribe(incidentio.Filter{MinSeverity: "Major"}, 64)
defer unsubscribe()
for ev := range events {
	fmt.Println(ev.Name, ev.Reference, ev.Title, ev.Status)
}
```

Package API:

```go
func New(ctx context.Context, cfg Config) (*Watcher, error)
func (w *Watcher) Start(ctx context.Context) error
func (w *Watcher) Close() error
func (w *Watcher) Subscribe(f Filter, buffer int) (<-chan Event, func())
func (w *Watcher) WebhookHandler() http.Handler
func (w *Watcher) PollOnce(ctx context.Context) error
func (w *Watcher) Client() *Client

type State interface {
	Load(ctx context.Context) (map[string]Record, error)
	Save(ctx context.Context, records map[string]Record) error
}
```

`MemoryState` and `FileState` are provided. `Save` receives every record after each
change; records of finished items are dropped after 7 days.

To serve MCP from your own process, use `mcpserver.Listen(addr, w)` (then `Start`) or
`mcpserver.ServeStdio(ctx, w, r, wr)`. The watcher's lifecycle stays with the caller.

## API details: verified vs assumed

Checked against the official OpenAPI spec (`https://api.incident.io/v1/openapiV3.json`)
and the webhook docs.

**Verified:** `GET /v2/incidents` (filters, `after` paging, max 250),
`GET /v2/incidents/{id}`, `POST /v2/incidents/{id}/actions/edit`,
`POST /v2/incident_updates`, `GET /v2/alerts` (filters, max 50),
`GET /v2/alerts/{id}`, `POST /v2/alerts/{id}/actions/resolve`, `GET /v2/alert_sources`,
`GET /v3/teams`, `GET /v3/catalog_types`, `GET /v3/catalog_entries`,
`GET /v1/severities`, `GET /v1/incident_statuses`, Bearer auth, `429` + `Retry-After`,
Svix signatures and the webhook payload envelopes.

**Assumed:** ETag/conditional requests (not documented; used only if the server sends an
`ETag`); the alert link `https://app.incident.io/alerts/{id}` (alerts have no permalink
field); incident `team_ids` matching team or team catalog entry IDs; services living in a
catalog type named `Service`. Nothing has been run against the live API.

## Development

```sh
task fmt lint test
```

Tests use fake HTTP servers only. `task lint` also checks package layering against
[architecture.yaml](architecture.yaml): the CLI may use the MCP server and the core
package, the MCP server only the core, and the core neither.

## License

[MIT](LICENSE)
