# clientkit

What the hy2scale clients (desktop and mobile) share above `core/`: the
configuration and its control API (`daemon`, `api`), the client itself
(`client`, `engine`, `capture`), its network stack and helpers (`netstack`,
`dnssrv`, `loopproxy`, `discovery`, `geostore`), member networks (`overlay`)
and the interface a system's implementation fills (`platform`).

- It knows nothing of the program that uses it: no product name, version,
  update or user interface, and no system's implementation. Those belong to
  the client.
- The node (`internal/`, `cmd/`) and `core/` do not import it.
- It is a module of its own. A client requires `clientkit` and `core` of one
  and the same commit, and repeats the replacement of
  `github.com/apernet/hysteria/core/v2` in its own `go.mod`.
