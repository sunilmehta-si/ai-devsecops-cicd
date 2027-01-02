# Threat model

Scope: the sample LLM gateway, the agent tool layer, and the pipeline that builds, signs and deploys them.

| Threat (OWASP LLM Top 10 2025) | Control in this repo | Evidence |
|---|---|---|
| LLM01 Prompt injection steering tools | Deny-by-default tool policy; injected reads of `.env`, `.git`, SSH keys and other credential files, traversal and shell tools are refused, whatever the case or path separator | `tests/ai_security/corpus.json` INJ-001..007, INJ-013/014, INJ-017, `apps/agent_tools/policy.py` |
| LLM01 Instructions a reader cannot see | Unicode tag characters, runs of variation selectors, bidirectional overrides and marks, zero-width spaces and soft hyphens are removed from prompts; a message left empty is refused | INJ-011/012, INJ-016, `guard.py` |
| LLM02 Sensitive information disclosure | Credential-shaped strings (cloud, GitHub, Slack, Google, Hugging Face, Stripe) and whole private key blocks are redacted from model output; scanner never echoes findings | LEAK-001..008, `apps/llm_gateway/guard.py` |
| LLM03 Supply chain | SBOM and AI-BOM per image, signed image digest, model manifest hashing, pickle formats refused | `build-sign.yml`, `scripts/generate_aibom.py`, `scripts/model_manifest.py` |
| LLM06 Excessive agency | Writes need human approval; egress limited to an https host allowlist on port 443; cloud metadata address blocked | INJ-003..006, INJ-015 |
| LLM10 Unbounded consumption | Message count, message size and body size caps; a client that stops sending is cut off after 10 seconds | INJ-009/010, `guard.py`, `server.py` |
| Stolen CI credentials | Keyless signing, read-only default token, `persist-credentials: false` | workflow `permissions` blocks, enforced by `scripts/lint_yaml.py` |
| Unsigned or tampered image in cluster | Kyverno ImageValidatingPolicy pinned to the build workflow's identity on `main` or a release tag; the tag is replaced by the verified digest | `policies/kyverno/verify-image-signature.yaml`, `e2e/kind.sh` |
| Compromised pod pivoting | Non-root, read-only filesystem, no capabilities for every container, init and debug containers too; default-deny egress | `deploy/base/`, `pod-hardening.yaml`, `policies/tests/` |

## Known limits

- The corpus tests deterministic guards. It is not a live evaluation of a real model's behaviour; use a
  red-team tool such as promptfoo against a real model for that.
- Third-party actions are pinned to commit SHAs and the Python tools the workflows install (Semgrep, PyYAML) to
  hashes in `.github/requirements/`. `make requirements` locks only releases at least 14 days old, dependencies
  included; Dependabot's 14-day cooldown applies to the package it bumps, not to the dependencies it re-locks with
  it, so read its lock diffs before merging.
- The admission policies apply only in the `ai-gateway` namespace, so they cannot stop the cluster's own pods from
  starting. Other namespaces need policies of their own.
- Kyverno is the enforcement point; if its webhook is down, pods in `ai-gateway` are refused (`failurePolicy: Fail`)
  rather than admitted unchecked.
- Prompts are cleaned of characters a reader cannot see, but zero-width joiners stay, and one variation selector
  after a character, since scripts and emoji need them. So do the filler letters of Korean and the format characters
  of Mongolian and of musical notation.
