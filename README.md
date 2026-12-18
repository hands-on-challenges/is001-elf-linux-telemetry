# Lab 001 — `pktd`: Memória, Binários ELF, Mitigações e Telemetria Linux

Laboratório focado em verificação empírica ofensiva e defensiva de memória virtual, binários ELF, mitigações de compilação/kernel e telemetria de chamadas de sistema no Linux.

## Objetivos Técnicos

- **Layout de Stack e Endianness:** Provar no disassembly (`objdump`/`gdb`) a direção de crescimento da stack, o layout real de `header`, `frame_buf` e `len` emitido pelo compilador e o efeito do *endianness* (`little-endian` vs. `ntohs()`).  
- **Memória Não-Executável (NX/DEP):** Verificar a flag `GNU_STACK` (`RW` vs. `RWE` / bit NX) no cabeçalho ELF e observar o comportamento em violações de memória.  
- **Mitigações ELF e Kernel (PIE, ASLR, RELRO e Stack Canary):** Comparar empiricamente `pktd-vuln` (`-no-pie`, sem stack canary) vs. `pktd-hardened` (`-pie`, `Full RELRO`, `stack canary`) via `readelf` e `/proc/<pid>/maps`.  
- **Telemetria de Transição `W^X`:** Observar ao vivo a sequência `mmap rw-p` → `mprotect r-xp` → `munmap` em `/proc/<pid>/maps` e via `strace`, compreendendo os limites de snapshots pontuais frente à telemetria contínua de kernel (`auditd`/eBPF).

## 1. Subindo o Ambiente com Podman e `Makefile`

Liste todos os alvos disponíveis (alvo padrão `help`):

```sh
make
```

Fluxo recomendado com **Podman** (o volume usa `:Z` por padrão para SELinux; em hosts sem SELinux, adicione `SELINUX_LABEL=`):

```sh
# 1) Construir a imagem (usa Containerfile)
make container-build

# 2) Rodar a bateria não interativa (build + readelf + testes) em container efêmero (--rm)
make container-run

# 3) Subir container persistente em background para experimentos interativos
make container-up
make container-shell
```

Se preferir usar `podman compose` diretamente:

```sh
podman compose run --rm lab
```

Comandos úteis do ciclo de vida do container:

- `make container-exec TARGET=inspect-elf` — executa um alvo específico dentro do container ativo.  
- `make container-status` / `make container-logs` — verifica status da imagem/container e logs.  
- `make container-stop` / `make container-rm` — para ou remove o container.  
- `make container-destroy` — reset total (remove container, imagem e binários locais).

Dentro do container (`/lab`), os dois binários (`pktd-vuln` e `pktd-hardened`) podem ser recompilados a qualquer momento com `make all`.

## 2. Roteiro Empírico Passo a Passo

### Experimento A — Inspecionar Mitigações no ELF (`readelf`)

Rode `make inspect-elf` (ou `make container-exec TARGET=inspect-elf`) para comparar o tipo do ELF (`EXEC` vs. `DYN`/PIE), a flag `GNU_STACK` (NX) e `GNU_RELRO`/`BIND_NOW`:

```sh
readelf -hW pktd-vuln | grep Type
readelf -hW pktd-hardened | grep Type

readelf -lW pktd-vuln | grep -E "GNU_STACK|GNU_RELRO"
readelf -lW pktd-hardened | grep -E "GNU_STACK|GNU_RELRO"

readelf -dW pktd-hardened | grep BIND_NOW
```

**O que observar:**

- `pktd-vuln` aparece como `EXEC` (sem PIE) e sem `BIND_NOW` (Partial RELRO).  
- `pktd-hardened` aparece como `DYN` (PIE) com `GNU_RELRO` \+ `BIND_NOW` (Full RELRO).  
- Em ambos, `GNU_STACK` tem flag `RW` (sem `E`), indicando **NX ativo**.

### Experimento B — Provar `-no-pie` vs. PIE e ASLR em `/proc/<pid>/maps`

No terminal 1 do container (`make container-shell`), execute com `--pause` duas vezes seguidas e observe o endereço de `main`:

```sh
make run-pause-vuln
make run-pause-vuln

make run-pause-hardened
make run-pause-hardened
```

Em um segundo terminal no mesmo container (`make container-shell` ou `podman exec -it lab-01-pktd /bin/bash`), enquanto estiver pausado, rode:

```sh
cat /proc/$(pidof pktd-vuln)/maps
# ou
cat /proc/$(pidof pktd-hardened)/maps
```

**O que observar:**

- `pktd-vuln` carrega sempre na faixa fixa `00400000-...`, enquanto `libc` e `[stack]` mudam a cada execução (ASLR ativo no kernel).  
- `pktd-hardened` muda a própria faixa base (tipicamente `55...` / `56...`) a cada execução.  
- Para comparar sem ASLR no processo atual sem mexer no host: `setarch x86_64 -R ./pktd-hardened --pause`.

### Experimento C — Layout Real da Stack e Endianness (`objdump` \+ `send_frame.py`)

Inspecione o frame de `handle_frame` no disassembly (`make inspect-disasm`):

```sh
objdump -d -M intel pktd-vuln | sed -n '/<handle_frame>:/,/^$/p'
```

Teste frames normais, *endianness* e overflow controlado (`make test-c` executa os casos seguros automaticamente):

```sh
# Frame normal (16 bytes)
python3 send_frame.py --len 16 --endian little | ./pktd-vuln

# Mesmo 16 em big-endian vira 4096 (0x1000) em x86-64 sem ntohs()!
python3 send_frame.py --len 16 --endian big | ./pktd-vuln

# Overflow de 128 bytes: pktd-vuln quebra no ret; pktd-hardened rejeita antes
python3 send_frame.py --len 128 --endian little | ./pktd-vuln
python3 send_frame.py --len 128 --endian big    | ./pktd-hardened
```

### Experimento D — Transição `W^X` ao Vivo (`/proc/<pid>/maps` \+ `strace`)

No terminal 1 dentro do container, execute a demonstração benigna com `strace` (`make trace-wx`):

```sh
strace -e trace=mmap,mprotect,munmap ./pktd-vuln --demo-wx
```

Em um segundo terminal (`make container-shell` ou `podman exec -it lab-01-pktd /bin/bash`), execute o comando `grep` exibido na tela **antes** e **depois** de cada `ENTER`:

1. Após `mmap`: confirme `rw-p` e `00:00 0` (página anônima sem arquivo em disco).  
2. Após `mprotect`: confirme `r-xp` e `00:00 0` (executável sem `rwxp`, mas ainda sem arquivo em disco).  
3. Após `munmap`: confirme que a página sumiu do `/proc/<pid>/maps`, enquanto o `strace` registrou toda a sequência (`mmap` → `mprotect(..., PROT_READ|PROT_EXEC)` → `munmap`).

## 3. Perguntas de Verificação Prática

Ao concluir os 4 experimentos, valide os seguintes pontos:

1. Qual endereço base apareceu no `/proc/<pid>/maps` para `pktd-vuln` vs. `pktd-hardened`?  
2. No `objdump` de `handle_frame`, qual offset relativo a `rbp` o compilador atribuiu a `frame_buf` e a `len`?  
3. Por que o `strace` capturou a execução `W^X` mesmo após o `munmap`, e qual técnica de ataque ainda passaria invisível por um filtro exclusivo de `mprotect(PROT_EXEC)`?