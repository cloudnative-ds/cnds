# cnds — cibles de développement. Voir docs/decisions/0001 et 0002 :
# tests e2e sur le cluster de ~/.kube/remote, images construites par podman, poussées sur $(IMAGE_REPO).
SHELL := /usr/bin/env bash -o pipefail
.SHELLFLAGS := -ec
ROOT := $(abspath .)
export PATH := $(ROOT)/bin:$(PATH)
export GOPATH := $(ROOT)/.go
export GOCACHE := $(ROOT)/.go/cache
export GOMODCACHE := $(ROOT)/.go/mod
export GOTOOLCHAIN := local

LOCALBIN := $(ROOT)/bin
CONTROLLER_TOOLS_VERSION ?= v0.22.0
ENVTEST_K8S_VERSION ?= 1.35.0
CONTROLLER_GEN := $(LOCALBIN)/controller-gen
ENVTEST := $(LOCALBIN)/setup-envtest
KUSTOMIZE := $(LOCALBIN)/kustomize
KUSTOMIZE_VERSION ?= v5.8.1
GOSEC := $(LOCALBIN)/gosec
GOSEC_VERSION ?= v2.31.0
# gosec rules excluded as inherent to an AD operator / protocol-mandated. Every other rule stays
# active; genuine safe call sites keep the rule on and carry a `//#nosec <rule> -- <reason>`:
#   G101           hardcoded-credential heuristic — false positives on "password"/"token" field names
#   G115           integer conversions in binary protocol encoders (Kerberos/SID/GPP) — all bounded
#   G204           subprocess launched with a variable — the agent runs samba-tool/net, never via a shell
#   G301/G302/G306 file/dir permissions — shared configs read by samba/bind/clients; secrets live in k8s Secrets
#   G304           file read/write by a computed path — the agent's core job (certs, keytabs, SYSVOL, configs)
#   G401/G505      SHA-1 / weak-crypto import — mandated by Kerberos, the WSUS catalog hashes and GPP
#   G706           log formatting of tainted values — local operator logs, low severity
GOSEC_EXCLUDE ?= G101,G115,G204,G301,G302,G304,G306,G401,G505,G706

AGENT_VERSION ?= $(shell git describe --always --dirty 2>/dev/null || echo dev)
E2E_FOCUS ?=
E2E_KEEP ?= 0
E2E_TIMEOUT ?= 60m

.PHONY: all
all: build

##@ Outils

.PHONY: tools
tools: ## Installe les outils épinglés dans ./bin
	hack/install-tools.sh
	@test -x $(CONTROLLER_GEN) || GOBIN=$(LOCALBIN) go install sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_TOOLS_VERSION)
	@test -x $(ENVTEST) || GOBIN=$(LOCALBIN) go install sigs.k8s.io/controller-runtime/tools/setup-envtest@release-0.25
	@test -x $(KUSTOMIZE) || GOBIN=$(LOCALBIN) go install sigs.k8s.io/kustomize/kustomize/v5@$(KUSTOMIZE_VERSION)

##@ Développement

.PHONY: generate
generate: tools ## Code DeepCopy
	$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="./api/...;./internal/...;./cmd/..."

.PHONY: manifests
manifests: tools ## CRD et ClusterRole
	$(CONTROLLER_GEN) rbac:roleName=manager-role crd paths="./api/...;./internal/...;./cmd/..." output:crd:artifacts:config=config/crd/bases

.PHONY: fmt
fmt:
	go fmt ./...

.PHONY: vet
vet:
	go vet ./...

.PHONY: build
build: generate manifests fmt vet ## Binaire de l'opérateur (bin/manager)
	CGO_ENABLED=0 go build -trimpath -o bin/manager ./cmd
	CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(AGENT_VERSION)" -o bin/agent ./cmd/agent
	CGO_ENABLED=0 go build -trimpath -o bin/ces-server ./cmd/ces-server
	CGO_ENABLED=0 go build -trimpath -o bin/update-server ./cmd/update-server
	CGO_ENABLED=0 go build -trimpath -o bin/update-mirror ./cmd/update-mirror

##@ Tests

.PHONY: test
test: generate manifests fmt vet ## Tests unitaires (sans cluster, sans Samba)
	# Tous les packages SAUF le controller (envtest, cf. test-envtest) et e2e (build-tag).
	# Liste dynamique : un nouveau package est couvert d'office (plus d'énumération qui pourrit).
	go test $$(go list ./... | grep -vE '/internal/controller$$') -coverprofile cover.out

.PHONY: test-envtest
test-envtest: generate manifests tools ## Tests d'intégration envtest (CEL, finalizers, status)
	KUBEBUILDER_ASSETS="$$($(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test ./internal/controller/... -v -count=1

.PHONY: gosec
gosec: ## Analyse de sécurité statique (gosec) sur l'opérateur et la passerelle LDAP
	@test -x $(GOSEC) || GOBIN=$(LOCALBIN) go install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)
	$(GOSEC) -exclude-generated -exclude-dir=.go -exclude-dir=bin -exclude=$(GOSEC_EXCLUDE) ./...
	cd images/ldap-proxy/gateway && go mod download && $(GOSEC) -exclude-generated -exclude=$(GOSEC_EXCLUDE) ./...

.PHONY: e2e
e2e: build images ## Tests e2e sur le cluster distant (E2E_FOCUS=J1, E2E_KEEP=1)
	E2E_FOCUS="$(E2E_FOCUS)" E2E_KEEP="$(E2E_KEEP)" hack/e2e.sh

##@ Images et déploiement

.PHONY: images
images: build ## Construit et pousse les images (podman), références dans _build/*.ref
	hack/build-image.sh dc
	hack/build-image.sh toolbox
	hack/build-image.sh fileserver
	hack/build-image.sh radius
	hack/build-image.sh update-server
	hack/build-image.sh update-mirror
	hack/build-image.sh operator

.PHONY: chart-sync
chart-sync: ## Synchronise le chart Helm depuis config/ (CRD, RBAC)
	hack/chart-sync.sh

.PHONY: chart-sync-check
chart-sync-check: ## Échoue si le chart dérive de config/ (règle RBAC ajoutée au chart sans la source, etc.)
	hack/chart-sync.sh >/dev/null
	@if ! git diff --quiet -- charts/cnds/crds charts/cnds/files; then \
		echo "ERREUR: le chart Helm diverge de config/ (lancez 'make chart-sync' et committez) :"; \
		git --no-pager diff --stat -- charts/cnds/crds charts/cnds/files; \
		exit 1; \
	fi
	@echo "chart Helm synchrone avec config/"

.PHONY: deploy
deploy: manifests tools ## Déploie l'opérateur avec l'image de _build/operator.ref
	hack/deploy.sh deploy

.PHONY: undeploy
undeploy: tools
	hack/deploy.sh undeploy
