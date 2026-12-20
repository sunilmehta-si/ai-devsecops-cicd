# AI DevSecOps CI/CD

[![ci](https://github.com/sunilmehta-si/ai-devsecops-cicd/actions/workflows/ci.yml/badge.svg)](https://github.com/sunilmehta-si/ai-devsecops-cicd/actions/workflows/ci.yml) [![security-scan](https://github.com/sunilmehta-si/ai-devsecops-cicd/actions/workflows/security.yml/badge.svg)](https://github.com/sunilmehta-si/ai-devsecops-cicd/actions/workflows/security.yml) [![ai-security](https://github.com/sunilmehta-si/ai-devsecops-cicd/actions/workflows/ai-security.yml/badge.svg)](https://github.com/sunilmehta-si/ai-devsecops-cicd/actions/workflows/ai-security.yml) [![build-scan-sign](https://github.com/sunilmehta-si/ai-devsecops-cicd/actions/workflows/build-sign.yml/badge.svg)](https://github.com/sunilmehta-si/ai-devsecops-cicd/actions/workflows/build-sign.yml) [![code-review](https://github.com/sunilmehta-si/ai-devsecops-cicd/actions/workflows/code-review.yml/badge.svg)](https://github.com/sunilmehta-si/ai-devsecops-cicd/actions/workflows/code-review.yml)

A reference pipeline for shipping LLM and AI-agent services safely: **scan, test, sign, gate, deploy**.
Built by [Sunil Mehta](https://github.com/sunilmehta-si) as a companion to
[llm-inference-platform](https://github.com/sunilmehta-si/llm-inference-platform),
[jev-inference-router](https://github.com/sunilmehta-si/jev-inference-router) and
[agentic-code-review-tool](https://github.com/sunilmehta-si/agentic-code-review-tool), which reviews pull requests
for the same classes of risk this pipeline blocks.

The point is the pipeline, not the app. A small dependency-free gateway and agent tool layer give the
controls something real to protect.

## Pipeline

```mermaid
flowchart TB
    dev[Developer commit] --> hook[pre-commit secret scan]
    hook --> pr[Push / pull request]
    pr --> ci[ci.yml<br/>tests · history secret scan<br/>YAML + permission lint · manifest rules]
    pr --> sec[security.yml<br/>Gitleaks · Semgrep SARIF · Trivy config]
    pr --> ai[ai-security.yml<br/>OWASP LLM injection + leakage corpus<br/>gateway auth smoke test]
    ci & sec & ai --> main[Merge to main]
    main --> build[build-sign.yml]
    subgraph supply[Supply chain on main]
        build --> scan[Trivy image scan<br/>blocks HIGH/CRITICAL]
        scan --> bom[SBOM + AI-BOM]
        bom --> sign[Keyless cosign sign + attest]
        sign --> verify[Verify signature<br/>against this workflow]
    end
    verify --> argo[Argo CD GitOps sync<br/>self-heal]
    argo --> kyverno{Kyverno admission}
    kyverno -->|signed, hardened, trusted registry| run[Running in cluster]
    kyverno -->|anything else| deny[Rejected]
```

Every workflow runs with a least-privilege token, and every action is pinned to a full commit SHA that Dependabot keeps current.
The Python tools the workflows install (Semgrep, PyYAML) come from hash-locked files in `.github/requirements/`, locked by
`make requirements` from releases at least 14 days old, and a test fails any workflow that installs a package another way.
Every pull request is also reviewed by [agentic-code-review-tool](https://github.com/sunilmehta-si/agentic-code-review-tool)
(`code-review.yml`), which comments on risky changes to the app, workflows, manifests and AI code.

## What is in the box

| Area | Files |
|---|---|
| Secret safety | `.gitignore`, `scripts/check_secrets.py`, `.githooks/pre-commit`, `SECURITY.md` |
| Sample LLM gateway | `apps/llm_gateway/` (auth, validation, output redaction) |
| Agent tool controls | `apps/agent_tools/` (deny-by-default policy, approval for writes, egress allowlist) |
| AI security tests | `tests/ai_security/corpus.json`, `scripts/run_ai_security.py` (25 cases, includes benign controls) |
| Model supply chain | `models.yaml`, `scripts/generate_aibom.py` (CycloneDX 1.6), `scripts/model_manifest.py` |
| CI/CD | `.github/workflows/` (five workflows, least-privilege tokens, keyless signing) |
| Admission policy | `policies/kyverno/` (Kyverno 1.20 CEL policies), test pods in `policies/tests/`, offline mirror in `scripts/validate_manifests.py` |
| Deploy | `deploy/base/` (kustomize), `deploy/argocd/`, tested on kind by `e2e/kind.sh` |
| Threat model | `docs/threat-model.md` |

## Run it locally

```sh
make hooks     # enable the pre-commit secret scan
make verify    # unit tests, working-tree + history secret scan, YAML lint
python3 scripts/run_ai_security.py
python3 scripts/validate_manifests.py
```

Python 3.10+ and PyYAML are the only requirements. No GPU, API key or cloud account is needed.

## Honest status

- Verified locally: unit tests, the AI security corpus, manifest validation, YAML lint and a secret scan of
  every commit.
- Verified in GitHub Actions: all five workflows pass on `main`, including the image build, Trivy scan,
  SBOM and AI-BOM generation, keyless cosign signing and signature verification.
- Verified on a cluster in CI (`e2e/kind.sh`): Kyverno 1.20 refuses each test pod in `policies/tests` that breaks a
  rule and names the policy, refuses a Deployment that breaks one when it is applied, admits the image that
  `build-sign.yml` signed on `main` and pins it to the verified digest, and refuses an image it cannot verify.
  `deploy/base` starts under the restricted Pod Security level, and only namespaces labelled
  `gateway-access=allowed` reach it.
- Not covered: Argo CD itself does not run in CI, and the policies guard only the `ai-gateway` namespace.
- Limits and next steps are listed in [docs/threat-model.md](docs/threat-model.md).

## Related projects

Other open-source infrastructure work by [Sunil Mehta](https://github.com/sunilmehta-si):

- [agentic-code-review-tool](https://github.com/sunilmehta-si/agentic-code-review-tool): Scanner-grounded AI code review for the whole pull request: app, infrastructure and AI/agent code.
- [k8s-gpu-scheduler-benchmark](https://github.com/sunilmehta-si/k8s-gpu-scheduler-benchmark): Benchmarks Kubernetes GPU schedulers (default, Kueue, Volcano, KAI) in simulation and on real clusters.
- [llm-inference-platform](https://github.com/sunilmehta-si/llm-inference-platform): GPU-backed LLM serving with a streaming gateway, monitoring and reproducible benchmarks.
- [jev-inference-router](https://github.com/sunilmehta-si/jev-inference-router): Observable decision routing for local GPU inference, evaluated against rule-based and classifier baselines.
