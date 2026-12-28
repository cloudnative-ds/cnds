# Contributing to CNDS

Thanks for your interest in CNDS. This document explains how to contribute.

## Developer Certificate of Origin (DCO)

This project uses the [Developer Certificate of Origin](https://developercertificate.org/)
(DCO). All commits must be signed off to certify that you wrote or have the right to submit the
code:

```sh
git commit -s -m "feat: short description"
```

This adds a `Signed-off-by: Your Name <you@example.com>` line. PRs with unsigned commits are
not merged. See [DCO](DCO) for the full text.

## Getting started

```sh
git clone https://github.com/cloudnative-ds/cnds
cd cnds
make build        # compile the operator and component binaries
make test         # run the unit tests
```

The project is a single Go module (`github.com/cloudnative-ds/cnds`): the operator, the in-pod
agent, and the CEP/CES and Windows-update servers all share `api/v1alpha1` and one Helm chart.

## Development

- **Generate after changing the API.** Editing `api/v1alpha1/*_types.go` requires regenerating
  the deepcopy code and the CRDs, then syncing the chart:

  ```sh
  make manifests generate      # CRDs, RBAC, zz_generated.deepcopy.go
  make chart-sync              # mirror config/ into charts/cnds/
  ```

  CI fails if `charts/cnds/` drifts from `config/` (`make chart-sync-check`).

- **Lint and vet.** `make lint` (golangci-lint) and `go vet ./...` must pass.
- **Formal specs.** Changes to the FSMO or restore state machines should keep `formal/*/` in
  step (TLC-checked); see `formal/README.md`.
- **Container images** build from `images/` and `hack/`; the Samba DC image recipe is in
  `hack/mssntp-14757/` — do not rewrite it from scratch, reuse it.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`,
`refactor:`, `test:`, `chore:`. Keep the subject imperative and scoped.

## Pull request process

1. Fork and branch from `main`.
2. Make your change with tests; run `make test lint` and the generators if you touched the API.
3. Sign off every commit (`-s`).
4. Open a PR describing the change and its motivation. A maintainer reviews it.

## Reporting issues

Use the [issue tracker](https://github.com/cloudnative-ds/cnds/issues) with the bug-report or
feature-request template. For security issues, follow [SECURITY.md](SECURITY.md) instead — do
not open a public issue.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0.
