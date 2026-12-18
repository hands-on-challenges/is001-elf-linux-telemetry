.DEFAULT_GOAL := help

CC                := gcc
CONTAINER_RUNTIME ?= podman
CONTAINERFILE     ?= $(if $(wildcard Containerfile),Containerfile,Dockerfile)
IMAGE_NAME        ?= lab-01-pktd:latest
CONTAINER_NAME    ?= lab-01-pktd
PLATFORM          ?= linux/amd64
SELINUX_LABEL     ?= :Z
WORKDIR           ?= /lab
TARGET            ?= test-all

.PHONY: help all clean \
        build-c build-vuln build-hardened \
        inspect-elf inspect-disasm test-c test-all \
        run-pause-vuln run-pause-hardened trace-wx \
        container-build container-up container-shell container-run \
        container-exec container-status container-logs \
        container-stop container-rm container-destroy

help: ## Lista todos os comandos disponíveis no Lab 01 (pktd)
	@echo "Lab 01 (pktd) — Memória, Binários ELF, Mitigações e Telemetria Linux"
	@echo "Runtime: $(CONTAINER_RUNTIME) | Arquivo: $(CONTAINERFILE) | SELinux: $(SELINUX_LABEL)"
	@echo ""
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@echo ""
	@echo "Dicas:"
	@echo "  - Em hosts sem SELinux, use: make container-up SELINUX_LABEL="
	@echo "  - Para executar um alvo no container ativo: make container-exec TARGET=inspect-elf"

# ---------------------------------------------------------------------------
# Alvos de build, testes e telemetria/instrumentação (dentro do container ou host Linux)
# ---------------------------------------------------------------------------

all: build-c ## Compila os binários pktd-vuln e pktd-hardened

build-c: build-vuln build-hardened ## Compila ambos os binários em C

build-vuln: pktd-vuln ## Compila pktd-vuln (-fno-stack-protector -no-pie)

build-hardened: pktd-hardened ## Compila pktd-hardened (-fstack-protector-strong -fPIE -pie Full RELRO)

pktd-vuln: pktd.c
	$(CC) -O0 -g -fno-stack-protector -no-pie pktd.c -o pktd-vuln

pktd-hardened: pktd.c
	$(CC) -O2 -g -DHARDENED -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now pktd.c -o pktd-hardened

inspect-elf: build-c ## Inspeciona Type (EXEC/DYN), GNU_STACK (NX) e RELRO/BIND_NOW via readelf
	@echo "=== pktd-vuln ==="
	@readelf -hW pktd-vuln | grep Type
	@readelf -lW pktd-vuln | grep -E "GNU_STACK|GNU_RELRO"
	@readelf -dW pktd-vuln | grep BIND_NOW || echo "  (sem BIND_NOW -> Partial RELRO)"
	@echo "=== pktd-hardened ==="
	@readelf -hW pktd-hardened | grep Type
	@readelf -lW pktd-hardened | grep -E "GNU_STACK|GNU_RELRO"
	@readelf -dW pktd-hardened | grep BIND_NOW

inspect-disasm: build-vuln ## Exibe disassembly Intel de handle_frame (pktd-vuln) via objdump
	objdump -d -M intel pktd-vuln | sed -n '/<handle_frame>:/,/^$$/p'

test-c: build-c ## Executa testes sintéticos de frames e validação de limites (send_frame.py)
	@echo "=== [1/3] Frame normal (16B little-endian) em pktd-vuln ==="
	python3 send_frame.py --len 16 --endian little | ./pktd-vuln
	@echo "=== [2/3] Frame normal (16B big-endian) em pktd-hardened ==="
	python3 send_frame.py --len 16 --endian big | ./pktd-hardened
	@echo "=== [3/3] Frame 128B (big-endian) rejeitado por pktd-hardened ==="
	python3 send_frame.py --len 128 --endian big | ./pktd-hardened

test-all: build-c inspect-elf test-c ## Executa bateria completa não interativa (build + ELF + testes)

run-pause-vuln: build-vuln ## Executa pktd-vuln --pause para inspeção de /proc/<pid>/maps
	./pktd-vuln --pause

run-pause-hardened: build-hardened ## Executa pktd-hardened --pause para inspeção de /proc/<pid>/maps
	./pktd-hardened --pause

trace-wx: build-vuln ## Roda demo W^X (mmap -> mprotect -> munmap) sob strace
	strace -e trace=mmap,mprotect,munmap ./pktd-vuln --demo-wx

clean: ## Remove binários compilados localmente
	rm -f pktd-vuln pktd-hardened

# ---------------------------------------------------------------------------
# Ciclo de vida completo de container em Podman
# ---------------------------------------------------------------------------

container-build: ## Constrói a imagem do laboratório em Podman
	$(CONTAINER_RUNTIME) build --platform $(PLATFORM) -f $(CONTAINERFILE) -t $(IMAGE_NAME) .

container-up: ## Sobe container persistente em background com volume montado
	@if $(CONTAINER_RUNTIME) ps -a --format '{{.Names}}' | grep -qx "$(CONTAINER_NAME)"; then \
		$(CONTAINER_RUNTIME) start $(CONTAINER_NAME); \
	else \
		$(CONTAINER_RUNTIME) run -d --name $(CONTAINER_NAME) \
			--platform $(PLATFORM) \
			--cap-add=SYS_PTRACE \
			--security-opt seccomp=unconfined \
			-v "$(CURDIR):$(WORKDIR)$(SELINUX_LABEL)" \
			-w $(WORKDIR) \
			$(IMAGE_NAME) sleep infinity; \
	fi

container-shell: ## Abre shell interativo (/bin/bash) no container ativo
	$(CONTAINER_RUNTIME) exec -it $(CONTAINER_NAME) /bin/bash

container-run: ## Executa a bateria completa (test-all) em container efêmero (--rm)
	$(CONTAINER_RUNTIME) run --rm \
		--platform $(PLATFORM) \
		--cap-add=SYS_PTRACE \
		--security-opt seccomp=unconfined \
		-v "$(CURDIR):$(WORKDIR)$(SELINUX_LABEL)" \
		-w $(WORKDIR) \
		$(IMAGE_NAME) make test-all

container-exec: ## Executa alvo específico no container ativo (ex.: make container-exec TARGET=inspect-elf)
	$(CONTAINER_RUNTIME) exec -it $(CONTAINER_NAME) make $(TARGET)

container-status: ## Mostra status do container e da imagem no Podman
	@echo "=== Container ==="
	@$(CONTAINER_RUNTIME) ps -a --filter "name=^/$(CONTAINER_NAME)$$"
	@echo "=== Imagem ==="
	@$(CONTAINER_RUNTIME) images $(IMAGE_NAME)

container-logs: ## Exibe logs do container
	$(CONTAINER_RUNTIME) logs $(CONTAINER_NAME)

container-stop: ## Para o container em execução
	-$(CONTAINER_RUNTIME) stop $(CONTAINER_NAME)

container-rm: ## Para e remove o container
	-$(CONTAINER_RUNTIME) rm -f $(CONTAINER_NAME)

container-destroy: container-rm clean ## Reset total: remove container, imagem e artefatos locais
	-$(CONTAINER_RUNTIME) rmi -f $(IMAGE_NAME)
