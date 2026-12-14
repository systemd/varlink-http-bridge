# varlink-httpd

This is an HTTP bridge to make local varlink services available
remotely. The main use case is systemd, so only the subset of varlink
that systemd needs is supported right now.

It takes a directory with varlink sockets (or symlinks to varlink
sockets) like `/run/varlink/registry` as the argument and will serve
whatever it finds in there. Sockets can be added or removed dynamically
in the dir as needed.

See [README.relayd.md](README.relayd.md) for the plan to reach a
`varlink-httpd` behind NAT or a firewall through a relay.

## URL Schema

```
POST /call/{method}                    → invoke method (c.f. varlink call, supports ?service=)
POST /call/{service}/{method}          → invoke method on an explicitly given service
GET  /services                         → list available services (c.f. valinkctl list-registry)
GET  /services/{service}               → service info (c.f. varlinkctl info)
GET  /services/{service}/{interface}   → documented method, type and error names (c.f. varlinkctl list-methods)
GET  /idl/{service}/{interface}        → the varlink IDL itself (c.f. varlinkctl introspect)
GET  /openapi/{service}/{interface}    → OpenAPI 3.1 description generated from varlink IDL
                                         (bridge-specific extension, not part of the spec)

GET  /health                           → health check
```

For `/call/{method}`, the service is derived from the method name by
stripping the last `.Component` (e.g. `io.systemd.Hostname.Describe`
connects to service `io.systemd.Hostname`). The `?service=` query
parameter overrides this for cross-interface calls, e.g. to call
`io.systemd.service.SetLogLevel` on the `io.systemd.Hostname` service.
The `/call/{service}/{method}` form makes the service explicit instead;
this is the form the generated OpenAPI descriptions use.

A service may have several providers, see below. One of them is selected
with the `?provider=` query parameter, wherever a service is named.

For `/call` the parameters are POSTed as regular JSON; an empty body is
accepted as `{}`.

Streaming methods (the varlink `more` flag) are selected with the
`?more=true` query parameter and reply with an RFC 7464 JSON text
sequence, content type `application/json-seq`.
`more` changes what the call does, so it is a call parameter rather than
content negotiation: the `Accept` header is not consulted.

### Services with several providers

A service usually is a socket (or a symlink to one) that is named after
its interface. For things that exist more than once there is a directory
with that name instead, with one socket for each provider of the
interface. An example is the storage providers of systemd:

```
/run/varlink/registry/io.systemd.Hostname
/run/varlink/registry/io.systemd.StorageProvider/block
/run/varlink/registry/io.systemd.StorageProvider/fs
```

`GET /services` lists such a service with its providers:

```console
$ curl -s http://localhost:1031/services | jq
{
  "services": [
    {
      "name": "io.systemd.Hostname"
    },
    {
      "name": "io.systemd.StorageProvider",
      "providers": [
        "block",
        "fs"
      ]
    }
  ]
}
```

Everything else needs to know which provider is meant:

```
POST /call/io.systemd.StorageProvider.Acquire?provider=fs
GET  /services/io.systemd.StorageProvider?provider=fs
GET  /idl/io.systemd.StorageProvider/io.systemd.StorageProvider?provider=fs
GET  /ws/services/io.systemd.StorageProvider?provider=fs
```

A request without `?provider=` for such a service is a `400`, and so is
one with `?provider=` for a service that has none. A provider that the
service does not have is a `404`.

A provider name starts with a letter, a digit or `_` and has letters,
digits, `.`, `_` and `-` after that.

Any directory in the served directory that is named like an interface is
taken as such a service, and it may be a symlink to a directory. All
sockets in it with a valid provider name can then be reached.

Whoever can write to the directory of a service can link any socket into
it, and the bridge connects to it with its own privileges. So it needs
the same protection as the served directory itself.

### Websocket support

```
GET  /ws/services/{service}            → transparent varlink-over-websocket bridge
```

The websocket endpoint is a transparent proxy that forwards raw bytes
between the websocket and the varlink unix socket in both directions.
Clients are expected to speak raw varlink wire protocol.

An empty binary message is the client's end of input: the bridge shuts
down its write side to the service and keeps forwarding what the
service still sends. A WebSocket cannot close one direction only, and a
close frame ends the connection both ways.

This holds at any point of the connection, before and after a varlink
protocol upgrade. The client must not send any data after its end of
input, the bridge ends the connection if it does.

This makes the bridge compatible with libvarlink `varlink --bridge`
via `websocat --binary`, enabling full varlink features (including
`--more`) over the network.

## Default port

The default port is **1031** (NCC-1031, USS Discovery) - because every
bridge needs a ship, and this one discovers your varlink services.

## Examples (curl)

Using `curl` for direct calls is usually more convenient/ergonomic than
using the websocket endpoint. The examples use `--json`, which needs
curl 7.82 or newer; older versions take
`-X POST -H "Content-Type: application/json" -d ...` instead.

For demo purposes, let's first start the service *without authentication*.
This mode is NOT SECURE! See below how to set up authentication.
`--insecure` also turns TLS off, hence the plain `http://` below. It
listens on `127.0.0.1:1031` only. Use `--bind=` if more is needed.

```console
$ systemd-run --user ./target/debug/varlink-httpd --insecure

$ curl -s http://localhost:1031/services | jq
{
  "services": [
    {
      "name": "io.systemd.AskPassword"
    },
    {
      "name": "io.systemd.BootControl"
    },
    {
      "name": "io.systemd.Credentials"
    },
...

$ curl -s http://localhost:1031/services/io.systemd.Hostname | jq
{
  "interfaces": [
    "io.systemd",
    "io.systemd.Hostname",
    "io.systemd.service",
    "org.varlink.service"
  ],
  "product": "systemd (systemd-hostnamed)",
  "url": "https://systemd.io/",
  "vendor": "The systemd Project",
  "version": "259 (259-1)"
}

$ curl -s http://localhost:1031/services/io.systemd.Hostname/io.systemd.Hostname | jq
{
  "methods": [
    {
      "name": "Describe",
      "description": "Returns hostname, kernel, OS, hardware, firmware and other machine metadata in one call."
    }
  ],
  "types": [],
  "errors": [],
  "idl": "/idl/io.systemd.Hostname/io.systemd.Hostname",
  "openapi": "/openapi/io.systemd.Hostname/io.systemd.Hostname"
}

$ curl -s http://localhost:1031/call/io.systemd.Hostname.Describe --json '{}' | jq .StaticHostname
"myhost"

$ curl -s 'http://localhost:1031/call/org.varlink.service.GetInfo?service=io.systemd.Hostname' --json '{}' | jq
{
  "interfaces": [
    "io.systemd",
    "io.systemd.Hostname",
    "io.systemd.service",
    "org.varlink.service"
  ],
  "product": "systemd (systemd-hostnamed)",
  "url": "https://systemd.io/",
  "vendor": "The systemd Project",
  "version": "259 (259-1)"
}

# '?oneway=true' sets the varlink 'oneway' flag for fire-and-forget calls.
# The bridge answers '204 No Content' once the call is written to the
# service; only a failure to reach the service is still reported (as 502)
$ curl -s -o /dev/null -w '%{http_code}\n' \
    'http://localhost:1031/call/io.systemd.Journal.Synchronize?oneway=true' --json '{}'
204

# streaming methods (varlink "more" flag) are requested with ?more=true;
# the replies come back as a json-seq (RFC 7464).
$ curl -s 'http://localhost:1031/call/io.systemd.UserDatabase.GetUserRecord?more=true' \
    -H 'Accept: application/json-seq' \
    --json '{"service":"io.systemd.Multiplexer"}' | jq --seq
{
  "incomplete": true,
  "record": {
    "gid": 0,
    "homeDirectory": "/root",
    "realName": "Super User",
    "shell": "/bin/bash",
    ...
    "uid": 0,
    "userName": "root"
  }
}
...
```

## Examples (varlinkctl transparent bridge mode)

Systemd version v260+ supports pluggable protocols for varlink,
which allows the bridge to be used transparently.

Copy `varlinkctl-http` to `/usr/lib/systemd/varlink-bridges/http`
and link it as `/usr/lib/systemd/varlink-bridges/{https,ws,wss,vsock,vsock+tls}`.
This can be done automatically by `just install_client`.
Alternatively, `$SYSTEMD_VARLINK_BRIDGES_DIR` can be set if permanent installation is not desired.

```console
$ varlinkctl introspect http://localhost:1031/ws/services/io.systemd.Hostname
interface io.systemd
...

$ varlinkctl call http://localhost:1031/ws/services/io.systemd.Hostname io.systemd.Hostname.Describe {}
{
        "Hostname" : "myhost",
...
```

## Using the client as a library

Everything `varlinkctl-http` does to reach a bridge (TCP or vsock,
TLS with the trust rules above, the WebSocket upgrade and the auth
methods) is also available as the `varlink-http-client` crate in
`crates/`. It has none of the server dependencies, so another
program can dial a varlink-httpd with `Client::from_env()?.connect(url)`,
or with a `Client` built from its own settings, and gets the raw varlink
back as a byte stream. What
the client and the daemons share, the WebSocket byte stream, the
TLS channel binding and the sshauth token format, sits underneath
in `varlink-http-core`.

## Examples (websocket)

The examples use websocat because curl for websockets support is relatively new and
still a bit cumbersome to use.

```console
$ cargo install websocat
...

# call via websocat: note that this is the raw procotol so the result is wrapped in "parameters"
# note that the reply also contains the raw \0 so we filter them
$ printf '{"method":"io.systemd.Hostname.Describe","parameters":{}}\0' | \
    websocat ws://localhost:1031/ws/services/io.systemd.Hostname | tr -d '\0' | jq
{
  "parameters": {
    "Hostname": "myhost",
...

# io.systemd.Unit.List streams the output
$ printf '{"method":"io.systemd.Unit.List","parameters":{}, "more": true}\0' | \
    websocat  --no-close  ws://localhost:1031/ws/services/io.systemd.Manager | tr -d '\0' | jq
{
  "parameters": {
    "context": {
      "Type": "device",
...

# and user records come via "continues": true
$ printf '{"method":"io.systemd.UserDatabase.GetUserRecord", "parameters": {"service":"io.systemd.Multiplexer"}, "more": true}\0' | \
    websocat --no-close ws://localhost:1031/ws/services/io.systemd.UserDatabase | tr '\0' '\n' | jq
{
  "parameters": {
    "record": {
      "userName": "root",
      "uid": 0,
      "gid": 0,
...

# varlinkctl is supported via our varlinkctl-http
$ VARLINK_BRIDGE_URL=http://localhost:1031/ws/services/io.systemd.UserDatabase \
    varlinkctl call --more /usr/libexec/varlinkctl-http \
	io.systemd.UserDatabase.GetUserRecord '{"service":"io.systemd.Multiplexer"}'

# libvarlink bridge mode gives full varlink CLI support over the network
$ varlink --bridge "websocat --binary ws://localhost:1031/ws/services/io.systemd.Hostname" info
Vendor: The systemd Project
Product: systemd (systemd-hostnamed)
...

$ varlink --bridge "websocat --binary ws://localhost:1031/ws/services/io.systemd.Hostname" \
    call io.systemd.Hostname.Describe
{
  "Hostname": "myhost",
  "StaticHostname": "myhost",
  ...
}
```


## Systemd services

Two socket units are shipped, both backed by the same
`varlink-httpd.service`:

- `varlink-httpd.socket` listens on TCP `0.0.0.0:1031`.
- `varlink-httpd-vsock.socket` listens on `vsock::1031` and has
  `ConditionVirtualization=vm`, so it only activates inside a VM. On
  bare metal or the host it is silently skipped, which makes it safe
  to enable unconditionally.

Both sockets can be enabled at the same time.
If both are enabled, systemd passes two fds to the service on activation.
The daemon starts on demand when the first connection arrives
and listens on boths sockets, regardless of which connection came first.

The daemon binary and unit files can be installed with `just install_server`.

After installation, enable with:
```console
# systemctl enable --now varlink-httpd.socket varlink-httpd-vsock.socket
```

## Authentication

Since `varlink-httpd` runs as root, allows connections over the
network, exposes privileged information and allows arbitrary commands
to be invoked, authentication MUST be used.

Authentication has two orthogonal layers that compose:

```
--auth=MECHANISMS   per-request authentication to enable (required)
```

`--auth=ssh` authenticates every request by an SSH key signature.
`--auth=none` selects no per-request mechanism, leaving mTLS to
authenticate the client. Without mTLS the bridge refuses to start
unless a single socket to serve is given on the commandline by its
absolute path, never a directory and with no symlink anywhere in the
path (if a single socket becomes too limiting we may allow multiple
via positional args in the future). This makes one service
reachable without auth while everything else is served by a second
bridge with auth:

```console
$ varlink-httpd --auth=none --bind=0.0.0.0:1032 /run/varlink/registry/com.example.Ping
```

Every method on that socket can then be called by anyone, as root,
so only use this for sockets that are designed for it. Whoever can
write to the socket's directory decides what is reached without auth,
so that directory must only be writable by root.

mTLS is enabled separately (see below) and applies on top of whatever
`--auth=` selects, so `--auth=ssh` together with mTLS requires both to
pass. `--insecure` is the one way to serve with no authentication at
all, and implies `--auth=none`. Because nothing authenticates the
client, it defaults to listening on `127.0.0.1:1031` instead of the
usual `0.0.0.0:1031`. Use `--bind=` if more is needed.

### TLS / mTLS

TLS flag names follow the systemd convention.

```
--cert=PATH    path to TLS certificate PEM file (repeatable, see below)
--key=PATH     path to TLS private key PEM file, one per --cert=
--trust=PATH   path to CA certificate PEM for client verification (mTLS)
--require-mtls require a verified client certificate
--insecure     run over plain HTTP without any authentication (DANGEROUS,
               listens on localhost only unless --bind= says otherwise)
```

`--require-mtls` makes every client present a certificate signed by the
configured CA. `--trust=` implies it, since a CA is only ever used to
verify clients.

Pass `--require-mtls` on its own when the CA arrives as a credential
rather than a file, which systemd may only provide on a later
`systemctl reload`. Until a CA is available every client is rejected.
A `trust` credential without `--require-mtls` won't enable mTLS.

Listeners always speak TLS unless `--insecure` is given. Without
`--cert=`/`--key=` the bridge generates self-signed certificates on
first start and persists them under `$STATE_DIRECTORY`
(`/var/lib/varlink-httpd` for the shipped unit): one with a post-quantum
ML-DSA-87 key, and one with a P-384 key for clients that cannot verify
ML-DSA.

At startup the bridge prints the key to pin for each certificate:

```
TLS: using self-signed ML-DSA-87 certificate, pin clients to sha256//O5w1GY3P9hy/+flJTlToMSlz6yaibaywOt/XCBveCAE=
TLS: using self-signed P-384 certificate, pin clients to sha256//C2UVZGOL8bA6jAFhKg1BxvzU2FIfnGGA/GRZh+Wtn0M=
```

`varlinkctl-http` records one pin per server in `known-hosts`, that of
the certificate it is shown on first contact. When ML-DSA support changes
on either side, in the client's TLS library or in the OpenSSL the bridge
is built against, the client is shown the other certificate and refuses
the server until that line is replaced or deleted.

`--cert=` and `--key=` replace the generated certificates with the
named ones. Both can be given several times: the first `--key=` belongs
to the first `--cert=`, the second to the second, and so on. The bridge
serves all of them and shows each client the certificate its signature
algorithms allow. Give two to serve a post-quantum ML-DSA-87 certificate
to clients that can verify it and a classical one, such as ECDSA P-384,
to all others:

```console
$ varlink-httpd --auth=ssh \
    --cert=server-mldsa87.pem --key=server-mldsa87-key.pem \
    --cert=server-p384.pem --key=server-p384-key.pem
```

#### systemd credentials

When running as a systemd service, the bridge discovers TLS material
from `$CREDENTIALS_DIRECTORY` (see `systemd.exec(5)`). The shipped unit
file (`varlink-httpd.service`) imports it from the credstore with
`ImportCredential=`. Each certificate `varlink-httpd.tls.certificate.<name>`
goes with the key `varlink-httpd.tls.key.<name>`, and
`varlink-httpd.tls.trust` is the CA for client certificates. For an
ML-DSA-87 certificate next to an ECDSA P-384 one:

```console
# cp server-mldsa87.pem /etc/credstore/varlink-httpd.tls.certificate.mldsa87
# systemd-creds encrypt server-mldsa87-key.pem /etc/credstore.encrypted/varlink-httpd.tls.key.mldsa87
# cp server-p384.pem    /etc/credstore/varlink-httpd.tls.certificate.p384
# systemd-creds encrypt server-p384-key.pem /etc/credstore.encrypted/varlink-httpd.tls.key.p384
# cp ca.pem             /etc/credstore/varlink-httpd.tls.trust
```

The bridge serves every pair and refuses to start on a certificate
without its key or a key without its certificate. The keys have to be of
different types.

The `trust` credential only takes effect together with `--require-mtls`,
so add it to the unit with a drop-in:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/varlink-httpd --auth=ssh --require-mtls
```

Explicit CLI flags take priority over credentials: certificates given
with `--cert=`/`--key=` replace all certificate credentials.

The CA is re-read when it changes (checked on each handshake), so a
rotated CA, or one that only appears on a later `systemctl reload`,
takes effect without a restart. Removing it rejects every client again
rather than falling back to accepting them. As with SSH keys, systemd
refreshes credentials on reload only with systemd >= 260
(`RefreshOnReload=`); on older versions a restart is needed.

The server's own certificates and keys are read once at start, so
replacing or adding those does still require a restart.

#### Client (varlinkctl-http)

The `varlinkctl-http` binary acts as a bridge between `varlinkctl`
and `varlink-httpd`, supporting TLS and mTLS. It looks for
client TLS material in the first existing directory:

* `$XDG_CONFIG_HOME/varlinkctl-http/`
* `~/.config/varlinkctl-http/`
* `/etc/varlinkctl-http/`

| File                   | Purpose                                   |
|------------------------|-------------------------------------------|
| `client-cert-file`     | Client certificate PEM (for mTLS)         |
| `client-key-file`      | Client private key PEM (for mTLS)         |
| `server-ca-file`       | CA certificate PEM (for private/self-signed server CAs) |
| `known-hosts`          | pinned server public keys, one line per peer |
| `api-key`              | API key, for `--auth=api-key` servers; refused if world-readable |

Without a `server-ca-file` the system CAs are used. If present, it
is the exclusive trust anchor and system CAs are no longer consulted.

A certificate that validates against the configured CA is accepted as-is;
a self-signed one is pinned in `known-hosts` instead, learned on first
contact and refused if it later changes. The peer is `host:port`, or
`vsock:CID:PORT` for vsock. For mTLS, drop the client cert
and key into the config directory:

```console
$ mkdir -p ~/.config/varlinkctl-http
$ cp client-cert.pem ~/.config/varlinkctl-http/client-cert-file
$ cp client-key.pem  ~/.config/varlinkctl-http/client-key-file
$ cp ca.pem          ~/.config/varlinkctl-http/server-ca-file

$ VARLINK_BRIDGE_URL=https://myhost:1031/ws/services/io.systemd.Hostname \
    varlinkctl call exec:/usr/libexec/varlinkctl-http \
    io.systemd.Hostname.Describe '{}'
```

#### OpenSSL configuration

TLS settings the bridge and `varlinkctl-http` do not set themselves,
such as key exchange groups and signature algorithms, can be tuned with
an OpenSSL configuration file (see `config(5)` and `SSL_CONF_cmd(3)`)
named in `$OPENSSL_CONF`. For example, to refuse peers without
post-quantum key exchange:

```ini
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = tls_defaults

[tls_defaults]
Groups = X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM1024
```

OpenSSL silently ignores a setting it cannot parse, so check the result.

### SSH key authentication

The bridge can authenticate requests using SSH public keys. If you
have an SSH agent running clients authenticate automatically with zero
extra configuration. Note that RSA keys are *not* supported, just
Ed25519 and ECDSA keys.

#### Server setup

The bridge discovers authorized keys automatically from these
locations:

1. `--authorized-keys PATH` — explicit CLI flag; when given it is the only
   source used
2. `/etc/varlink-httpd/authorized_keys` — config file
3. `$CREDENTIALS_DIRECTORY/ssh.authorized_keys.root` and
   `ssh.ephemeral-authorized_keys-all` — systemd credentials (see
   `systemd.exec(5)`)
4. `$CREDENTIALS_DIRECTORY/varlink-httpd.ssh.authorized-keys.*` — additional
   credentials, imported by the unit using a glob. Each provider (a
   generated node config, a local admin, a confext) ships its own
   `/etc/credstore/varlink-httpd.ssh.authorized-keys.<provider>` rather than
   overwriting a shared file, which neither the credstore nor overlaid
   confexts can merge.

Keys from 2, 3 and 4 are merged and deduplicated.

All sources are re-read when they change (checked lazily on each
request), so key updates need no restart. Note that systemd imports
credentials only at service start: updating credential-sourced keys
requires a `systemctl reload varlink-httpd` to refresh the imported
credentials, which needs systemd >= 260 (`RefreshOnReload=`). On older
systemd the setting is ignored and a full restart is needed instead.

The simplest setup is to pass the path explicitly:

```console
$ varlink-httpd --auth=ssh --authorized-keys ~/.ssh/authorized_keys
```

To fetch keys from GitHub (or any HTTPS URL) and save them locally,
use the `import-ssh` subcommand:

```console
$ run0 varlink-httpd import-ssh gh:myuser
Wrote 3 key(s) to /etc/varlink-httpd/authorized_keys, run with:
  varlink-httpd --auth=ssh
```

The source can be `gh:<user>` (shorthand for
`https://github.com/<user>.keys`) or any `https://` URL.  The output
path is auto-detected but can be overridden with a second positional
argument.  Once written to `/etc/varlink-httpd/authorized_keys`,
the bridge picks up the file automatically (discovery path 2) so the
`--authorized-keys` flag is no longer needed; `--auth=ssh` still is.

When running as a systemd service, the bridge discovers keys from
credentials automatically (discovery paths 3 and 4):

```ini
[Service]
LoadCredential=ssh.authorized_keys.root:/root/.ssh/authorized_keys
```

#### Client setup (key selection)

The varlinkctl-http uses two methods for signing, checked in order:

1. **`VARLINK_SSH_KEY`** — If the private key is passed it will read
   the private key file directly. If the public key is passed it will
   look for the corresponding private key in the ssh agent.

   ```console
   $ export VARLINK_SSH_KEY=~/.ssh/id_ed25519
   ```

   The private key can also be an unencrypted PEM-encoded PKCS#8 key, as
   `ssh-keygen -m PKCS8` and `systemd-vmspawn` write it, if it is an
   Ed25519 or ECDSA P-256 key. An encrypted OpenSSH private key can only
   sign through the SSH agent: add it with `ssh-add`.

2. **`SSH_AUTH_SOCK`** — fall back to the SSH agent, using the first
   Ed25519 or ECDSA key it finds. No setup required when the agent is
   running.

Using `VARLINK_SSH_KEY` is useful in environments without an SSH agent
(e.g. systemd services, containers, CI):

```ini
[Service]
Environment=VARLINK_SSH_KEY=/my/private/bridge_key
```

#### Combining with TLS

SSH key auth and TLS/mTLS are independent and should be combined. For
example, use regular TLS (not mTLS) for transport encryption and SSH
keys for user authentication:

```console
$ varlink-httpd --auth=ssh \
    --cert=server.pem \
    --key=server-key.pem \
    --authorized-keys ~/.ssh/authorized_keys
```

This is recommended because for websocket requests only the initial
"upgrade" request is signed with the ssh key, after the upgrade it is
a plain WebSocket which relies on the underlying TLS for security.

The signed token covers the HTTP method, the path including the query
string, the `Accept` header, a per-request nonce and the TLS channel
binding. The request body is not signed, its integrity
relies on TLS.


## Running unprivileged

By default the service runs as root, which allows it to access all
varlink sockets and call almost all methods. It can instead run as a
`DynamicUser=` with a polkit rule granting the privileges it needs:

```ini
# /etc/systemd/system/varlink-httpd.service.d/10-dynamic-user.conf
[Service]
DynamicUser=yes
# io.systemd.JournalAccess is 0660 root:systemd-journal, the other
# registry sockets are 0666
SupplementaryGroups=systemd-journal
```

```js
// /etc/polkit-1/rules.d/10-varlink-httpd.rules
const VARLINK_HTTPD_ALLOWED = [
    "org.freedesktop.hostname1.set-static-hostname",
    "org.freedesktop.login1.reboot",
];

polkit.addRule(function (action, subject) {
    if (subject.system_unit === "varlink-httpd.service" &&
        VARLINK_HTTPD_ALLOWED.indexOf(action.id) !== -1) {
        return polkit.Result.YES;
    }
    return polkit.Result.NOT_HANDLED;
});
```

When writing rules they should be written as an allow-list as
new systemd and varlink interfaces are added all the time so
a deny-list is (usually) not very useful. Note also that many
varlink cals from systemd give root access, especially anything
like `org.freedesktop.systemd1.manage-units` as it allows to
just start root processes.

Note that there is a propsal for polkit to allow finer-grained
rules based on the way the authentication to the bridge has happend,
see https://github.com/polkit-org/polkit/issues/711

### What stops working

Two kinds of call: anything whose socket is mode 0600 root:root, which
the bridge can no longer connect to at all, and anything whose service
checks for `uid == 0` on the peer, which is refused after connecting.
`io.systemd.Journal.Rotate` is a prominent example of the latter. The
exact set shrinks over time: the fix is for those services to grow
polkit support, and the bridge cannot work around them meanwhile.

Everything on a 0666 socket that checks polkit, including the unit
methods on `io.systemd.Manager`, works with a rule.

Authorization decisions also need a working D-Bus, since that is the
only way to reach polkit. So an unprivileged bridge cannot serve
privileged calls in early boot before dbus is up, and stops serving
them if dbus goes away. That is somewhat ironic for a bridge whose
protocol needs neither. The bridge running as `root` has no such
dependency.

### Requirements

polkit >= 124, for the `system_unit` and `no_new_privileges` subject
attributes.

Any authentication material on disk has to be readable by the service
user.

## vsock transport

The bridge supports `AF_VSOCK` as an alternative to TCP, allowing
host-to-guest communication without a network. vsock traffic cannot
be sniffed on the network, but any process on the host can connect
to a guest's vsock port, so authentication is still recommended
(mTLS, SSH key auth, or both).

### SSH key auth over vsock

vsock needs no CA: the guest serves its generated self-signed
certificates and the host pins the one it is shown on first contact, so
SSH keys are the only material to provision. Plain `vsock://` speaks no
TLS and reaches only an `--insecure` server.

```console
# Server (inside the guest):
$ varlink-httpd --auth=ssh --bind=vsock::1031 --authorized-keys ~/.ssh/authorized_keys

# Client (on the host):
$ varlinkctl call vsock+tls://3/ws/services/io.systemd.Hostname \
    io.systemd.Hostname.Describe '{}'
```

(If this fails with a "Protocol not supported" error, the `vsock`
helper is not installed properly in `/usr/lib/systemd/varlink-bridges/`.
See the installation instructions above.)

### mTLS over vsock

Server (inside the guest):

```console
$ varlink-httpd --auth=none --bind=vsock::1031 \
    --cert=server.pem --key=server-key.pem --trust=ca.pem
```

Client (on the host), using `vsock+tls://`:

```console
$ varlinkctl call vsock+tls://3/ws/services/io.systemd.Hostname \
    io.systemd.Hostname.Describe '{}'
```

The client looks for its certificate and key in the same config
directories as for TCP (see [Client (varlinkctl-http)](#client-varlinkctl-http)
below). CID 3+ are guests; CID 2 is the host.

## API key authentication

For plain `curl` (shell scripts, cron jobs, CI) the bridge supports
static API keys presented as `Authorization: Bearer <key>`. The
server only stores the SHA-256 hash of each key. Enable it with
`--auth=api-key`; it can be combined with SSH key auth as
`--auth=api-key,ssh`, mechanisms are tried in the given order and the
first one that accepts wins.

> **Keys must be random secrets, not passwords.** The stored hash is
> an unsalted SHA-256, which only protects a key with enough entropy;
> a hashed password is cracked in seconds. Use `gen-api-key` or a
> random generator such as `openssl rand -hex 32`. The bridge refuses
> keys shorter than 32 characters.

> **TLS is required in production.** An API key has no
> proof-of-possession: anyone who captures it can replay it. Only
> transport TLS (or a non-sniffable transport like vsock) protects it
> in flight. For stronger per-request authentication use SSH key auth.

### Server setup

Generate a key with the `gen-api-key` subcommand; it prints the key
to stdout exactly once and appends its hash to the API keys file:

```console
$ run0 varlink-httpd gen-api-key --name=deploy-script
vhb_9f8e7d6c5b4a...
Appended hash of API key 'deploy-script' to /etc/varlink-httpd/api-keys, run with:
  varlink-httpd --auth=api-key
```

With `--auth=api-key` the bridge reads API key hashes from these
locations:

1. `--api-keys=PATH` - explicit CLI flag; when given, it is the only
   file used
2. `varlink-httpd/api-keys` in the config hierarchy - `/etc` over `/run`
   over `/usr/lib`, and only the highest-precedence one is read, so a
   file in `/etc` shadows a vendor default in `/usr/lib`
3. the `varlink-httpd.api-keys` credential and every
   `varlink-httpd.api-keys.*` one - the shipped unit imports both from
   the credstore (see `systemd.exec(5)`), so each provider can drop its
   own file instead of editing a shared one

Keys from 2 and 3 are merged, so a credential adds to the config file
rather than replacing it. Credentials are re-enumerated on `systemctl
reload`, which is when `RefreshOnReload=credentials` swaps in a fresh
credentials tree.

The API keys file has one key per line, `sha256:<hex> [name]`, with
`#` comments allowed. The name identifies the key in logs; revoke a
key by deleting its line (the file is hot-reloaded, no restart
needed). To add a key generated elsewhere by hand, it must be at
least 32 random characters:

```console
$ API_KEY=$(openssl rand -hex 32)
$ echo "sha256:$(printf %s "${API_KEY:?}" | sha256sum | cut -d' ' -f1) ci-runner" \
    >> /etc/varlink-httpd/api-keys
```

### Using it with curl

`gen-api-key` registers the hash on the machine it runs on, so run it
on the server; only the printed key is copied to the client:

```console
myhost$ run0 varlink-httpd gen-api-key --name=laptop-cli
vhb_2048f47eb397b0eed671280444b6f89692170d9ae33a94713681d1a22ea0dc55
Appended hash of API key 'laptop-cli' to /etc/varlink-httpd/api-keys, run with:
  varlink-httpd --auth=api-key
```

Then, from anywhere that can reach the bridge. The bridge serves TLS
with generated self-signed certificates unless `--cert=`/`--key=` are
given, so the client has to pin the keys the server printed at startup,
both separated by `;` (see [TLS / mTLS](#tls--mtls)). curl checks
`--pinnedpubkey` independently of the certificate chain, so `-k` is
still needed to accept the self-signed certificate; the pin is what
actually authenticates the server. With a certificate from a real CA
drop `-k` and `--pinnedpubkey` (or replace the latter with `--cacert`):

```console
$ export API_KEY=vhb_2048f47eb397b0ee...   # the value printed above
$ export PIN='sha256//O5w1GY3P9hy/+flJTlToMSlz6yaibaywOt/XCBveCAE=;sha256//C2UVZGOL8bA6jAFhKg1BxvzU2FIfnGGA/GRZh+Wtn0M='   # printed by the server

$ curl -sk --pinnedpubkey "$PIN" -H "Authorization: Bearer $API_KEY" \
    https://myhost:1031/services | jq
{
  "services": [
    {
      "name": "io.systemd.Hostname"
    },
...

$ curl -sk --pinnedpubkey "$PIN" -H "Authorization: Bearer $API_KEY" \
    -H "Content-Type: application/json" \
    -X POST https://myhost:1031/call/io.systemd.Hostname.Describe -d '{}' \
    | jq .StaticHostname
"top"
```

### Client (varlinkctl-http)

The `varlinkctl-http` bridge helper takes the key from `VARLINK_API_KEY`,
or from an `api-key` file in its config directory
(`~/.config/varlinkctl-http/` and friends, as for the client TLS
material); the environment wins, so a one-off key can override the
configured one. Either way API key auth takes priority over SSH key
auth:

```console
$ VARLINK_API_KEY="$API_KEY" \
  VARLINK_BRIDGE_URL=https://myhost:1031/ws/services/io.systemd.Hostname \
    varlinkctl call exec:/usr/libexec/varlinkctl-http \
    io.systemd.Hostname.Describe '{}'
```

### Provisioning via systemd credentials

Instead of a file in `/etc`, ship the hashes through the credstore;
the shipped unit imports `varlink-httpd.api-keys` automatically and
warns when it is present but `--auth=api-key` is not enabled (add it
to `ExecStart=` with a drop-in).
Because the file only contains hashes it can also be generated on one
machine and copied to the nodes as part of provisioning:

```console
$ varlink-httpd gen-api-key --name=deploy-script api-keys
vhb_9f8e7d6c5b4a...
$ scp api-keys myhost:/etc/credstore/varlink-httpd.api-keys
```

## Relay (experimental)

`varlink-relayd` makes a `varlink-httpd` reachable when it runs behind
NAT or a firewall that only lets outgoing connections through. The
node dials out to the relay and keeps the connection open, callers
then reach the node via `CONNECT <node-id>` to the relay. The relay
only copies bytes, the TLS session is between the caller and the
node's bridge.

This component is experimental and subject to change without advance
notice. It will be stabilized and given a backward-compatibility
guarantee in a future release, but may also possibly be removed.

```console
$ varlink-relayd --insecure --cert relay.pem --key relay-key.pem
```

There is no node authentication yet, so `--insecure` is required and
any node can claim any id.

A `varlink-httpd` dials out to the relay with `--relay=`. Its node id
is derived from `/etc/machine-id` and shown at startup. TLS and auth
work as usual, the caller's TLS session goes through the relay
end-to-end. `--relay` is refused together with `--insecure` because
the plain HTTP would be readable by the relay (and anyone claiming the
node id).

```console
$ varlink-httpd --relay=wss://relay.example:2062 --auth=ssh
Forwarding HTTPS relay wss://relay.example:2062 as node 8ee4ca1065ae4821b1038fe7b5fb2a9c -> Varlink: /run/varlink/registry
```

A second bridge on the same machine needs its own node id via
`--instance=`, e.g. to make a single socket reachable without auth
(see `--auth=none` above). `--bind=none` makes it reachable only via
the relay:

```console
$ varlink-httpd --relay=wss://relay.example:2062 --instance=ping --bind=none \
    --auth=none /run/varlink/registry/com.example.Ping
Forwarding HTTPS relay wss://relay.example:2062 as node 5c0e2f7a9b1d4e638a2f6c4d9e0b7a13 -> Varlink: /run/varlink/registry/com.example.Ping
```

Callers use the relay as an HTTP proxy with `CONNECT`, so curl works
with `-p -x`. The bridge's certificates are self-signed, so pin them
with the `sha256//...` values the bridge prints at startup, separated by
`;` (`-k` skips the CA check, the pin is still enforced):

```console
$ curl -k --pinnedpubkey 'sha256//...;sha256//...' -p -x http://relay.example:2063 -X POST \
    https://5c0e2f7a9b1d4e638a2f6c4d9e0b7a13/call/com.example.Ping.Ping -d '{}'
```
