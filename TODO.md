# TODOs

## `varlink-httpd`

* `--trust=` currently accepts any valid cert in the handshake. Evaluate support for
  subject allowlist, CRL, OCSP etc.

* The server certificate and key are read once at start, while the client CA is
  re-read when it changes, so rotating the certificate credentials still needs a restart.
  A reload has to swap both or neither: the pair is validated together and the two
  credential files can be caught mid-refresh. Rotating also invalidates every
  client pin of a generated certificate.

* No way to select the auth mechanism via credential; `--auth=` is a flag only,
  so a deployment configured entirely through the credstore still needs a unit
  drop-in. Think about adding a way to configure this via credential, too.

* Drop support for building against OpenSSL < 3.5: remove the `ossl350`
  cfg and `build.rs`, and the `ubuntu-24.04` CI jobs. Below 3.5 as of
  2026-12: Ubuntu 22.04 and 24.04, Debian 12, Fedora <= 42, Leap 15.6,
  Alpine <= 3.21, AlmaLinux and Rocky 8. CentOS Stream 9, AlmaLinux 9
  and Rocky 9 are on 3.5.

* Stop generating the P-384 certificate and generate only the ML-DSA-87
  one, once clients that cannot verify ML-DSA no longer matter. Operators
  who still need a classical certificate can supply one with
  `--cert`/`--key`. Only after `ossl350` drop.

* Nothing bounds the number of connections. Every accepted connection is
  spawned into its own task before anything authenticates it, and while the
  TLS handshake and the request headers are timed out now, an unauthenticated
  client can still pin an unbounded number of tasks for that long. Wants a
  concurrency limit.

* Go back to `axum::serve` with axum 0.9 and drop our own accept loop.
  From 0.9 on `axum::serve` sets the timer that makes hyper time out the
  request headers. The timeout is fixed at hyper's default of 30s there,
  so the tests that run with a short timeout need another approach or a
  setter in axum.

* `--auth=ssh` has no post-quantum signatures: `sshauth` only knows
  Ed25519, ECDSA P-256 and their FIDO variants. Add
  `ssh-mldsa44-ed25519`, which `ssh-key` 0.6 cannot parse and which needs
  an ML-DSA implementation. Upstream to oxidecomputer/sshauth.
  Then follow up here: `ssh-key-import` (Ed25519 and P-256 only), and the
  messages and README sections that recommend "Ed25519 or ECDSA". Until
  then, mTLS with an ML-DSA CA next to `--auth=ssh` gives post-quantum
  client authentication.

* SSH keys that `--auth=ssh` cannot use are handled silently. An
  `ssh-mldsa44-ed25519` line in `authorized_keys` is dropped without a
  warning, a P-384 key is counted as authorized but can never verify, and
  one ML-DSA key probably fails a whole `import-ssh` listing and may break
  the agent key listing in `varlinkctl-http` (both from the code, not
  tried).

## `varlinkctl-http`

* `server-ca-file` and `client-cert-file`/`client-key-file` are on-per-client
  rather than one-per-host, so a client talking to several servers can only
  ever present one identity and trust one CA.

* `known-hosts` holds one pin per peer and only the first matching line is
  read. A server now has two certificates, and which one a client is shown
  depends on ML-DSA support on both sides, so a pin breaks when either side
  gains it. Allow more than one pin per peer.

* `known-hosts` TOFU is currently enabled by default, should it be opt-in?

## `varlink-relayd`

* `README.relayd.md` says the generated certificate carries the node id as
  a SAN, which is not implemented, and it assumes one key per node while
  `varlink-httpd` now generates two certificates.
