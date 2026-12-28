# Nullnet HTTP routes (TOML)

Use `[[route]]` to forward requests by hostname and path or redirect clients to a new URL.
Add these blocks to the same stack TOML file as your [services](SERVICES.md).
In **Config**, export the stack before editing. Importing replaces all services and routes
in the selected stack.

## How requests match

By default, each proxy-reachable HTTP service handles `/` at its own name.
Adding **any explicit route for that host in any stack** removes the automatic
fallback. Add an explicit `/` route to keep serving other paths. The longest literal
prefix wins, so `/api` also matches `/apix`. Each host and path pair must be unique
across all stacks.

## Route fields

Each `[[route]]` needs a `host` and exactly one target. A stack containing
only redirects needs no service declarations.

| Field | Requirement or default | Purpose |
| --- | --- | --- |
| `host` | Required | Request hostname to match. |
| `path` | Optional, `"/"` | Request path prefix. |
| `service` | Required for forwarding | Name of an HTTP service in this stack with a `timeout`. |
| `strip_prefix` | Forwarding only, `false` | Remove the matched prefix before forwarding. |
| `redirect_to` | Required for redirects | Destination URL or path. |
| `redirect_status` | Redirect only, `301` | HTTP status code, one of `301`, `302`, `307` or `308`. |
| `preserve_path` | Redirect only, `false` | Append the part of the path after the matched prefix. |
| `preserve_query` | Redirect only, `false` | Append the original query string. |

## Example with forwarding and a redirect

Here `/api/users` reaches the application as `/users`. The proxy redirects
`/old/users?page=2` to `/api/users?page=2` and forwards other paths unchanged.

```toml
[[services]]
name = "ops.example.com"
docker_container = "my-app_ops"
port = 8080
timeout = 60

[[route]]
host = "ops.example.com"
path = "/api"
service = "ops.example.com"
strip_prefix = true

[[route]]
host = "ops.example.com"
path = "/old"
redirect_to = "/api"
redirect_status = 308
preserve_path = true
preserve_query = true

[[route]]
host = "ops.example.com"
service = "ops.example.com"
```
