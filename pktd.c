/*
 * Lab 001 (Educacional / Isolado) — Daemon sintético pktd
 *
 * Objetivo:
 *   1) Comparar binário compilado sem proteções (pktd-vuln: -fno-stack-protector -no-pie)
 *      vs. binário endurecido (pktd-hardened: -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now).
 *   2) Inspecionar layout real de stack, endianness, NX/GNU_STACK,
 *      PIE vs. ASLR em /proc/<pid>/maps e transição W^X + syscalls.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static ssize_t read_exact(int fd, void *buf, size_t n) {
    size_t total = 0;
    uint8_t *p = (uint8_t *)buf;
    while (total < n) {
        ssize_t r = read(fd, p + total, n - total);
        if (r <= 0) {
            return r;
        }
        total += (size_t)r;
    }
    return (ssize_t)total;
}

static void process_frame(const char *buf, uint16_t len) {
    printf("[pktd] Frame recebido (%u bytes). Primeiros 8 bytes: ", len);
    for (uint16_t i = 0; i < len && i < 8; i++) {
        printf("%02x ", (unsigned char)buf[i]);
    }
    printf("\n");
}

void handle_frame(int fd) {
    char header[8];
    char frame_buf[64];
    uint16_t len = 0;

    if (read_exact(fd, header, sizeof(header)) != sizeof(header)) {
        fprintf(stderr, "[pktd] Erro ao ler header de 8 bytes.\n");
        return;
    }

    memcpy(&len, header + 4, sizeof(uint16_t));
#ifdef HARDENED
    len = ntohs(len);
    if (len > sizeof(frame_buf)) {
        fprintf(stderr, "[pktd-hardened] Frame rejeitado: len=%u excede limite (%zu).\n",
                len, sizeof(frame_buf));
        return;
    }
#endif

    printf("[pktd] Lendo payload de %u bytes para frame_buf (%p)...\n", len, (void *)frame_buf);
    if (read_exact(fd, frame_buf, len) != len) {
        fprintf(stderr, "[pktd] Payload incompleto.\n");
        return;
    }

    process_frame(frame_buf, len);
}

/*
 * Demonstração benigna de transição W^X (mmap rw-p -> mprotect r-xp -> munmap)
 * para inspeção ao vivo em /proc/<pid>/maps e strace.
 * Stub x86-64 benigno: mov eax, 42; ret (retorna apenas o inteiro 42).
 */
static int demo_wx_telemetry(void) {
    const unsigned char stub_x86_64[] = { 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3 };
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);

    printf("[demo-wx] PID = %d\n", getpid());
    printf("[demo-wx] Passo 1: alocando página anônima como RW (PROT_READ|PROT_WRITE)...\n");

    void *mem = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    memcpy(mem, stub_x86_64, sizeof(stub_x86_64));
    printf("[demo-wx] Página alocada em %p (rw-p, inode 0).\n", mem);
    printf("[demo-wx] Em outro terminal, rode: grep %lx /proc/%d/maps\n",
           (unsigned long)mem, getpid());
    printf("[demo-wx] Pressione ENTER para chamar mprotect -> RX (PROT_READ|PROT_EXEC)...");
    getchar();

    if (mprotect(mem, page_size, PROT_READ | PROT_EXEC) != 0) {
        perror("mprotect");
        munmap(mem, page_size);
        return 1;
    }

    printf("[demo-wx] Permissão alterada para r-xp (sem rwxp, mas ainda inode 0!).\n");
    printf("[demo-wx] Rode novamente: grep %lx /proc/%d/maps\n",
           (unsigned long)mem, getpid());
    printf("[demo-wx] Pressione ENTER para executar o stub benigno e chamar munmap...");
    getchar();

    int (*fn)(void) = (int (*)(void))mem;
    int result = fn();
    printf("[demo-wx] Stub executado com sucesso -> retorno = %d\n", result);

    if (munmap(mem, page_size) != 0) {
        perror("munmap");
        return 1;
    }
    printf("[demo-wx] Página removida via munmap(). Snapshot de /proc/%d/maps não a verá mais.\n",
           getpid());
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);

    if (argc > 1 && strcmp(argv[1], "--demo-wx") == 0) {
        return demo_wx_telemetry();
    }

    if (argc > 1 && strcmp(argv[1], "--pause") == 0) {
        printf("[pktd] PID = %d (main=%p). Inspecione /proc/%d/maps e pressione ENTER...",
               getpid(), (void *)main, getpid());
        getchar();
        return 0;
    }

    handle_frame(STDIN_FILENO);
    return 0;
}
