# varlink-http-bridge news

Release notes for operators and users of the clients, newest first.

## Changes with 0.2.0

### Incompatible changes

* The self-signed certificate of `varlink-httpd` now has a P-384 key
  instead of a P-256 one. Clients that pinned the old key, `varlinkctl-http`
  in its `known-hosts` file, need the new pin that the server prints at
  startup. On the server, the old `server-cert.pem` and `server-key.pem`
  in the state directory (`/var/lib/varlink-httpd`) can be deleted.

* `varlink-httpd` built against OpenSSL 3.5 or newer also generates an
  ML-DSA-87 certificate. Clients that support ML-DSA are shown it and need
  its pin. When ML-DSA support changes on the server or the client, the
  client is shown the other certificate and needs that one's pin.

* `--cert=` and `--key=` of `varlink-httpd` now have to be given together
  and replace all certificate credentials.

* A repeated `--cert` or `--key` of `varlink-httpd` and `varlink-relayd`
  now adds a certificate instead of replacing the earlier one.

* `varlink-httpd` no longer reads the `varlink-httpd.tls.certificate` and
  `varlink-httpd.tls.key` credentials. Rename them to
  `varlink-httpd.tls.certificate.<name>` and `varlink-httpd.tls.key.<name>`.
  A credentials directory that cannot be listed now stops startup.

* `--bind=` of `varlink-httpd` takes a vsock address only as
  `vsock::PORT` or `vsock:CID:PORT`, like `ListenStream=` in systemd. The
  short forms `vsock`, `vsock:` and `vsock:PORT` are gone, write
  `--bind=vsock::1031` instead of `--bind=vsock`.

* `POST /call/{service}/{method}` of `varlink-httpd` now answers with a
  `400` when `?socket=` is given, as it does for `?service=`. The
  parameter was silently ignored there before.

* `GET /services` of `varlink-httpd` now lists each service as an object
  with its `name`, like `{"services": [{"name": "io.systemd.Hostname"}]}`.
  An entry was a plain string before. Clients that read the list need to
  take the `name` of each entry.

### Other changes

* `varlink-httpd` and `varlink-relayd` accept several `--cert`/`--key`
  pairs and show each client the certificate it can verify. Only one
  certificate per key type is allowed, and all ECDSA curves are one type.

* `varlink-httpd` serves each `varlink-httpd.tls.certificate.<name>`
  credential with the `varlink-httpd.tls.key.<name>` of the same name.
  The shipped unit imports them.

* `varlink-httpd` ends a WebSocket connection when the client sends a
  message larger than 4 MiB. The limit was 64 MiB before.

* `varlink-httpd` serves services that have several providers. Such a
  service is a directory named after the interface, with one socket for
  each provider. `GET /services` lists the providers of a service and
  the new `?provider=` query parameter selects one, like
  `/call/io.systemd.StorageProvider.Acquire?provider=fs`.
