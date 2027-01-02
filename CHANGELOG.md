# Changelog

## [Unreleased]

### Fixed
- Kyverno and the offline check admitted a container that drops ALL capabilities and adds one back (`SYS_ADMIN`, say),
  and one that sets `runAsNonRoot: false` over the pod's `true`. Both are refused now, in init and debug containers
  too. The offline check also reads CronJobs and ReplicaSets, which it skipped.
- The kind test took the newest pushed image for the newest signed one. The build pushes before it scans and signs, and
  runs at the same time on main, so the test could pick an image still unsigned, or one the scan had refused.
- Secret scanner: it missed a credential after a placeholder on the same line or after a form feed or carriage return,
  everything when git had `diff.external` set, files git takes for binary, UTF-16 files, and in `--all` files that are
  not UTF-8. File names outside ASCII or with spaces were skipped or mislabelled.
- Agent policy: `.ſsh/id_rsa`, with a long s, opens `.ssh/id_rsa` on a Mac and was allowed. A tool call with a path or
  URL that is missing, null or a list is malformed now, and `https://[::1` is refused where it raised an error.
- Gateway: a key next to Chinese, Japanese or accented text was not redacted; a client could write terminal escape
  sequences into the log; the 10 s limit applied to each read, so a slow client could hold a thread; a number of 5000
  digits dropped the connection. White space around `GATEWAY_API_KEY`, which refused every request, is trimmed.
- AI-BOM: `pkl`, `pth` and upper-case names of unsafe formats passed, a source that only starts with `first-party` was
  trusted, and a path outside the repository was hashed. Model manifest: files behind a linked directory, and any file
  named `MANIFEST.json` below the top, were not covered.
- YAML lint refuses `permissions: write-all` and a checkout without `persist-credentials: false`, as the threat model
  says. A lock override with a comment after it was skipped, which left the vulnerable version in place.
- `.env.example` names the variables the gateway reads.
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
- Secret scanner: a long line of letters and digits (base64, a minified bundle) is scanned in a moment; 40 KB on one
  line took 20 seconds. A credential under a name in quotes (`"password": "..."`), or assigned with `:=`, `=>` or a
  declared type, is found, and so is a Google API key that ends in a hyphen. A tokenizer's name is not a token. A
  forbidden file name is forbidden in any case (`Server.PEM`, `.ENV`).
- Gateway: a refusal reaches a client that sent a long body; a wrong key with a 60 KB prompt got a connection reset
  in place of its 401. Control characters U+0080 to U+009F are stripped from prompts, and a key right after a `\n`
  or `\t` written as an escape in model output is redacted.
- AI-BOM: a version YAML read as a number (`1.10` became `1.1`) is refused with a message to quote it, and two
  models with the same id are refused.
- YAML lint: `Actions/Checkout`, in any case, must drop the token like `actions/checkout`. Model manifest: a missing
  or malformed manifest is a message, not a traceback.
- Agent policy: only `True` approves a tool that writes. `"false"`, `"no"` and `{"approved": false}` count as true
  in Python and were taken for an approval. A URL with a tab, a line break or a leading space is denied: `urlparse`
  drops those, so the URL judged was not the one fetched.
- Resource policy: a limit of zero is refused, in Kyverno and in the offline check. Kubernetes accepts `cpu: "0"`
  and runs the container without a limit.
- The image: a `.env` below the top directory (`apps/.env`) was copied into it. Git ignores ECDSA and DSA key files,
  as SECURITY.md says it does.
- Offline manifest check: `.yml` files and the items of a `kind: List` were skipped, and so was a workload without a
  pod; a container without a name or an image gave a traceback. Each is a named problem now.
- Secret scanner: a credential without quotes on a line that is only `NAME=value` is found (a properties file, a
  compose list, `ENV`, `export`). The file, the address or the name of a credential is not reported as one:
  `password_file`, `token_url`, `secretName`. `--all` scans the whole repository from any directory in it, not only
  the one it was run in.
- Gateway: a body cut short of its `Content-Length` was answered if what arrived parsed, and a length of `+49` or
  `4_9`, or two lengths, were accepted. Each is a 400 now.
- AI-BOM: an inventory without a list under `models:` gave a bill of materials that named no model, with exit code
  0. A pickle file whose entry says safetensors, and a sha256 that ends in a newline, are refused too.
- Model manifest: an empty directory got a manifest, and that manifest verified. Both are refused.
- The corpus runner fails a leak if any eight characters in a row of the secret survive; a token redacted only at
  its start passed.
- `scripts/install-hooks.sh` run from another repository changed that repository's hooks. A lock override keeps the
  environment marker of the entry it replaces.
- The Semgrep job installs wcmatch 13.0, which fixes a denial of service in patterns with several `**`
  (GHSA-5fhc-4v76-7q52). Every Semgrep release up to 1.190.0 pins an older one.
- Gateway: SIGTERM stops it, after the requests it has begun. As process 1 of its container it ignored the signal,
  so every rollout waited out the grace period. The pod now waits five seconds before the signal (a `preStop` sleep,
  Kubernetes 1.30 or newer), while the nodes learn that it is going.
- Gateway: a key between underscores (Markdown's `_key_`) or after `%3D` or `\u003d` is redacted, and so is a Slack
  app-level token (`xapp-`). A `PORT` that is not a port is refused by name.
- Secret scanner: a `NAME=value` line that only a merge commit adds, or that follows a byte order mark, is found. A
  finding in a file whose name git puts in quotes named the file before it. It knows `xapp-` tokens too.
- Agent policy: `credentials.json`, `kubeconfig`, `*.kubeconfig` and `.git-credentials` are protected.
- YAML lint refuses `permissions: write-all` in a job too. A workflow file that is a list, a word or empty is a
  problem with its name; it was a traceback, or passed.
- Model manifest and AI-BOM refuse `.ckpt` as they do `.pt`. The AI-BOM refuses a field that is not text:
  `serialization: [pickle]` passed.
- The offline manifest check reads ReplicationControllers, and a malformed file or field is a problem, not a
  traceback.
- Gateway: a whole instruction can hide in a run of variation selectors, which nobody sees and a model reads. One is
  kept after a character, for emoji, Chinese and Japanese; the rest are removed, and so are soft hyphens, U+206A to
  U+206F and U+FFF9 to U+FFFB. A message of only zero-width joiners is empty, and refused.
- Secret scanner: a credential after a harmless name on the same line (`{secretName: tls, password: "..."}`), and a
  token right after a written `\n` or `\u003d`, after `%3D` or `_`, or after Chinese or Japanese text, were missed. A
  user's `log.showRoot=false` hid the first commit from it, and `diff.relative=true` the files outside the current
  directory.
- Lock overrides: an override older than what the lock already has is refused, with the line to drop; it put the older
  version back. So is a package pinned twice, and `typing_extensions` is found under the lock's `typing-extensions`.
- AI-BOM: a `sha256` beside a `path` is checked against the file. It was ignored, and changed weights went into the
  bill under their new digest. A version that is a list is refused.
- Offline manifest check: a pod's `runAsNonRoot: "false"`, in quotes, passed as true. An impossible date or a `kind`
  that is a list is a problem with the file's name, not a traceback.
- YAML lint: `persist-credentials: "false"` in quotes is accepted, as the action reads it. A file that is not UTF-8,
  or that has a date there is not, is named.
- Model manifest: `verify` names the weights file it could not read, not `MANIFEST.json`; `create` gave a traceback.
- Kyverno and the offline check admitted a container whose CPU or memory request is `"0"`: Kubernetes keeps a zero
  beside a limit, and reserves nothing for the pod. Both refuse it now.
- The offline check reads the items of a `DeploymentList`, a `PodList` and the like, and `.json` manifests. It took the
  first for no workload and skipped the second.
- Secret scanner: with git's `log.showSignature` set, a signed commit of `.env` passed `--history`. `--all` reads a
  symbolic link as git stores it: it opened the file the link points to, also one outside the repository.
- AI-BOM: a license that is no SPDX id (`llama3.1`, `Apache 2.0`) is written as a name, and a known one in SPDX's
  spelling. CycloneDX refuses anything else as an id.
- `make requirements` fails when either lock cannot be compiled; the result of the first was lost.
- A release tag that does not match the version stops the build with the reason in the log. The message went into the
  step's output file.
- **Agent policy: private key files and Terraform state are refused too:** `*.pem`, `*.key`, `.p12`, `.pfx`, `.jks`,
  `id_rsa_old` and the like, and `*.tfstate`, as the secret scanner forbids them in git. Public files of those names
  (`ca.pem`, `id_rsa.pub`) are refused with them.
- Gateway: marks of direction, and the characters Unicode reserves for more invisible ones, are removed from prompts. A
  text could still be hidden in them.
- Secret scanner: Slack's legacy `xoxo-` token is found. The gateway no longer takes `xoxo-Grandma-Betty` for one: two
  numbers follow `xoxo-` in a token.
- Secret scanner: `.git-credentials`, git's own password file, may not be committed.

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
