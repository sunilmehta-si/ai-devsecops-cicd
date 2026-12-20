# Changelog

## [Unreleased]

### Fixed
- A release tag's image was left unsigned when its GitHub release already existed: the SBOM step tried to attach
  files to the release, which the job may not write, and failed before signing. It no longer writes to the release;
  the SBOM is still attached to the image as a signed attestation.
- A release tag rebuilt the image and moved main's commit tag to it, so a failed tag build left that tag on an
  unsigned image. A release tag now pushes only `X.Y.Z`, and the scan and the SBOM read the pushed image by digest.
- The registry policy admitted any image under `ghcr.io/sunilmehta-si/`, but the signature policy verifies only this
  repository's image, so an image from any other repository of the account ran unsigned. Only
  `ghcr.io/sunilmehta-si/ai-devsecops-cicd` is admitted now, in the policy and in the offline check.
- The signature policy verified only the main containers' images. With `required: true` Kyverno refuses any matched
  image no check looked at, so a pod with an init container of this image never started, signed or not. Init and
  ephemeral container images are verified too, and the kind test admits a signed init container and refuses an
  unsigned one.
- The signature policy did not see debug containers: `kubectl debug` adds them through the
  `pods/ephemeralcontainers` subresource, which it did not list, so a debug container could run an unsigned image of
  this repository. The kind test adds one, signed and unsigned, to the running gateway.
- A message of only hidden characters (Unicode tags, zero-width or bidirectional) passed the non-empty check and
  reached the model empty once they were stripped. Emptiness is checked after stripping now (INJ-016).
- Gateway: a role sent as a list or an object raised a TypeError in the handler, and the client got no response at
  all. It is a 400 "unsupported role" now.
- Gateway: on Python 3.10 to 3.13, which the README supports, a body of deeply nested brackets raised RecursionError
  in the JSON decoder and dropped the connection. It is a 400 now.
- Gateway: a 401 did not carry `WWW-Authenticate: Bearer`, which RFC 9110 requires, so clients could not tell which
  scheme to send.
- Gateway: a private key in model output lost only its `BEGIN` line; the key itself, the base64 below it, went out.
  The whole block is redacted now, for any key kind (`ENCRYPTED`, `DSA` and PGP were not matched at all), and a
  block cut off before `END` to the end of the text (LEAK-008). The corpus runner now fails a leak if any line of
  the secret survives.
- Agent policy: only `id_rsa` was protected among SSH keys, so `.ssh/id_ed25519`, today's default key type, could be
  read (INJ-017). The whole `.ssh` directory, every SSH key type, `.gnupg`, `.netrc`, `.docker` (registry logins),
  `.npmrc` and `.pypirc` are protected now.
- Agent policy: Windows drops trailing dots and spaces from a name and reads `name::$DATA` as the file itself, so
  `id_rsa.`, `.git./config` and `id_rsa::$DATA` reached protected files. Names are compared as Windows reads them
  now.
- Agent dispatcher: a tool call that was not a JSON object (a list, a string, null) raised AttributeError instead of
  being refused as malformed.
- Secret scanner: in the staged and history modes an added line that itself began with `++` shows as `+++` in the
  diff and was taken for a file header, so it was never scanned. Hunks are read by their line counts now.
- Secret scanner: an `ENCRYPTED PRIVATE KEY` block (PKCS#8, what `openssl genpkey` writes with a passphrase) was
  not detected, nor were `id_ecdsa` and `id_dsa` key files.
- Argo CD: the AppProject set no `namespaceResourceWhitelist`, which Argo CD reads as every namespaced kind, so a
  commit to `deploy/base` could add a RoleBinding, a Secret or a Job. It allows only the kinds `deploy/base` holds
  now, and a test keeps the two equal.
- Gateway: a chunked body, sent without `Content-Length`, was answered 413 "invalid body size". It is a 411
  "Content-Length required" now, which says what to change.

### Added
- The AI security corpus has 27 cases, up from 24.

## [0.3.0] - 2026-12-18

The admission policies work again, on Kyverno 1.20, and a kind cluster in CI now shows it. The gateway and the
agent tool policy close gaps that the AI security corpus now covers.

### Fixed
- **The Kyverno policies did nothing on Kyverno 1.20**, which refuses `kyverno.io/v1` ClusterPolicies and no longer
  runs them. They are now a ValidatingPolicy for pod hardening, one for registry, tags and resources, and an
  ImageValidatingPolicy for signatures.
- The policies matched every pod in the cluster, Kyverno's and kube-system's included. They now apply only in
  `ai-gateway`.
- Init and ephemeral containers were not checked, so an init container could run privileged or from any registry.
- An image without a tag (which pulls `:latest`) was admitted.
- A signature from any branch's run of `build-sign.yml` was accepted; now only `main` and release tags.
- `deploy/base` ran image tag `0.1.0`, which was never published. Release tags now publish `X.Y.Z`, and a test holds the
  manifest to the version.
- Gateway: a non-numeric `Content-Length` or a body that is not UTF-8 dropped the connection instead of a 400; the
  bare key was accepted without `Bearer`; a client that stopped sending held a thread forever (now 10 seconds).
- Agent policy: `.ENV`, `Id_Rsa` and `docs\..\.env` got past the protected-file check, and any port on an allowlisted
  host was allowed (now 443 only).

### Added
- Prompts are cleaned of Unicode tag characters, bidirectional overrides and zero-width spaces, which hide
  instructions from a reader (ASCII smuggling).
- Model output is redacted of GitHub fine-grained, Slack, Google, Hugging Face and Stripe live keys too.
- The AI security corpus has 24 cases, up from 14.
- `policies/tests`: a compliant pod and one breaking each rule, run through the Kyverno CLI v1.20.0 in CI, and held
  to the offline check in `scripts/validate_manifests.py`.
- `e2e/kind.sh` in CI: Kyverno 1.20 on kind refuses every pod and Deployment it should, admits the image signed on
  `main` and pins it to the registry's digest, refuses one it cannot verify; `deploy/base` starts under restricted Pod
  Security and its network policy admits only labelled namespaces.
- A PodDisruptionBudget for the gateway, and the tests on Python 3.10 as well as 3.15.

Earlier releases: [v0.2.0](https://github.com/sunilmehta-si/ai-devsecops-cicd/releases/tag/v0.2.0),
[v0.1.0](https://github.com/sunilmehta-si/ai-devsecops-cicd/releases/tag/v0.1.0).
