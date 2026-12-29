/*
 * coreburnd -- Fenwick Systems legacy field-logging daemon, noob tier.
 * Classic stack buffer overflow. Compiled with no stack canary, no
 * PIE, and an executable stack (no NX) -- the only mitigation this
 * tier doesn't have is the one that can't actually be turned off on
 * this platform: Docker's default seccomp profile rejects
 * personality(ADDR_NO_RANDOMIZE), so real kernel ASLR stays on for
 * every tier here regardless of compile flags. Since ASLR-defeat
 * isn't this tier's lesson (that's intermediate/veteran, via a real
 * format-string leak), the LEAK command below hands the buffer
 * address over directly and honestly -- it's constant for the life of
 * one running instance (fork() never re-randomizes), so the real
 * lesson -- building and placing a working shellcode payload past a
 * raw, unprotected stack smash -- is still squarely on the player.
 *
 * Flags 1-2 are free recon (banner + `strings` on the downloaded
 * binary). Flag 3 is a checkpoint that fires the instant the attacker
 * proves they can redirect RIP to an exact, recognizable address
 * (the standard "send AAAA..., confirm RIP == 0x4141414141414141"
 * step every stack-smashing tutorial starts with). Flag 4 fires once
 * a real shell is spawned via injected shellcode. Flags 5-10 are the
 * OS-level foothold chain reached from that shell.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <ucontext.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7601
#define RIP_MARKER 0x0000414141414141ULL /* canonical: top 2 bytes zeroed, or a GP-fault (non-canonical) never updates RIP to the target at all */

static const char *DEBUG_BUILD_TAG = "DBG_BUILD=HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "coreburn-noob-shellcode";
static char FLAG_PREFIX[16] = "HLC";
static int g_client_fd = -1;

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "%s{%.10s}", FLAG_PREFIX, hex);
}

static void send_line(int fd, const char *s) { write(fd, s, strlen(s)); }

/* Fires on SIGSEGV. If the faulting RIP is exactly our well-known
 * marker, the attacker proved precise control over the return address
 * -- reward flag 3 directly over the still-open client fd, then exit
 * so the parent can reap us and keep serving new connections. */
static void segv_handler(int sig, siginfo_t *info, void *ucontext_v) {
    (void)sig; (void)info;
    ucontext_t *uc = (ucontext_t *)ucontext_v;
    unsigned long long rip = (unsigned long long)uc->uc_mcontext.gregs[REG_RIP];
#if defined(COREBURN_DEBUG_ADDR) || defined(COREBURN_DEBUG_FAULT)
    { char dbg[128]; int dl = snprintf(dbg, sizeof(dbg), "FAULT_RIP:%p si_code=%d si_addr=%p errcode=%llx RSP=%p\n",
          (void*)rip, info->si_code, info->si_addr, (unsigned long long)uc->uc_mcontext.gregs[REG_ERR],
          (void*)uc->uc_mcontext.gregs[REG_RSP]);
      if (g_client_fd>=0) write(g_client_fd, dbg, dl);
      char rbytes[64]; int rp = snprintf(rbytes, sizeof(rbytes), "AT_RIP:");
      unsigned char *rp8 = (unsigned char *)rip;
      for (int i = 0; i < 16; i++) rp += snprintf(rbytes+rp, sizeof(rbytes)-rp, "%02x", rp8[i]);
      rp += snprintf(rbytes+rp, sizeof(rbytes)-rp, "\n");
      if (g_client_fd>=0) write(g_client_fd, rbytes, rp); }
#endif
    if (rip == RIP_MARKER && g_client_fd >= 0) {
        char f3[64];
        hlc_flag(3, f3, sizeof(f3));
        char msg[128];
        snprintf(msg, sizeof(msg), "CHECKPOINT: RIP control confirmed. Flag 3: %s\n", f3);
        send_line(g_client_fd, msg);
    }
    _exit(139); /* 128+SIGSEGV, same as an unhandled crash would report */
}

/* The vulnerable function: an unbounded copy into a fixed 64-byte
 * stack buffer. No length check against sizeof(name) anywhere -- this
 * is the entire bug. With no canary/PIE/NX, a long enough ECHO payload
 * overwrites saved RBP and the return address outright, and (if the
 * payload contains a NOP sled + shellcode before the return address)
 * can redirect execution straight into attacker-supplied code on the
 * stack. */
static void vuln_echo(const char *data, size_t len) {
    char name[64];
    memcpy(name, data, len); /* VULN: len is attacker-controlled, no bound check */
    send_line(g_client_fd, "echo: ");
    write(g_client_fd, name, len < 64 ? len : 64);
    send_line(g_client_fd, "\n");
#ifdef COREBURN_DEBUG_ADDR
    { char hexline[256]; int hp = 0;
      hp += snprintf(hexline+hp, sizeof(hexline)-hp, "POSTWRITE_DUMP@%p+80:", (void*)name);
      for (int i = 80; i < 80+32 && i < (int)len; i++) hp += snprintf(hexline+hp, sizeof(hexline)-hp, "%02x", (unsigned char)name[i]);
      hp += snprintf(hexline+hp, sizeof(hexline)-hp, "\n");
      write(g_client_fd, hexline, hp); }
#endif
}

/* Identical local-variable shape to vuln_echo(), called from the same
 * depth in handle_client()'s loop -- with -O0 and no reordering, that
 * makes its "name" land at the exact same stack address vuln_echo's
 * does, so the address this leaks is the real one to target. */
static void leak_addr(int fd) {
    char name[64];
    char msg[64];
    int ml = snprintf(msg, sizeof(msg), "BUF_ADDR:%p\n", (void *)name);
    write(fd, msg, ml);
}

/* Reads exactly `want` bytes (looping over short reads -- a single
 * read() on a TCP socket is not guaranteed to return everything a
 * peer sent in one write(), especially once payloads get past a few
 * dozen bytes). Returns 0 on success, -1 if the peer closes early. */
static int readn(int fd, char *out, size_t want) {
    size_t got = 0;
    while (got < want) {
        ssize_t n = read(fd, out + got, want - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

/* Reads one byte at a time until `stop` is seen (included in the
 * result) or `cap` bytes have been buffered. Small-scale and
 * inefficient, but this server only ever handles one line of command
 * framing at a time, so simplicity wins over throughput here. */
static ssize_t read_until(int fd, char *out, size_t cap, char stop) {
    size_t i = 0;
    while (i + 1 < cap) {
        ssize_t n = read(fd, out + i, 1);
        if (n <= 0) return -1;
        i++;
        if (out[i - 1] == stop) break;
    }
    out[i] = '\0';
    return (ssize_t)i;
}

static void handle_client(int fd) {
    g_client_fd = fd;

    struct sigaction sa = {0};
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);

    char f1[64];
    hlc_flag(1, f1, sizeof(f1));

    char banner[640];
    snprintf(banner, sizeof(banner),
        "=== FENWICK SYSTEMS coreburnd (noob/shellcode build) ===\n"
        "Recon flag: %s\n"
        "No canary/PIE/NX on this build. Challenge binary: GET /coreburnd on the file port.\n"
        "Commands: HELP, LEAK, ECHO <len>\\n<len raw bytes>\n",
        f1);
    send_line(fd, banner);

    char line[64];
    static char payload[8192];
    for (;;) {
        /* Every command is one newline-terminated header line. ECHO's
         * payload is framed by an explicit byte count read separately
         * via readn() -- never by scanning for a delimiter inside
         * attacker-controlled bytes, and never assumed to arrive in
         * the same read() as the header (a single read() on a TCP
         * socket is not a message boundary). */
        ssize_t n = read_until(fd, line, sizeof(line), '\n');
        if (n <= 0) break;
        while (n > 0 && (line[n-1] == '\n' || line[n-1] == '\r')) line[--n] = '\0';

        if (strncmp(line, "HELP", 4) == 0) {
            send_line(fd, "LEAK prints the ECHO buffer's live stack address (ASLR stays on at the kernel level "
                          "on this platform; that's not this tier's lesson, so it's handed to you straight).\n"
                          "ECHO <len> followed by exactly <len> raw bytes (no header framing inside the payload itself).\n");
        } else if (strncmp(line, "LEAK", 4) == 0) {
            leak_addr(fd);
#ifdef COREBURN_DEBUG_ADDR
        } else if (strncmp(line, "MAPS", 4) == 0) {
            FILE *mf = fopen("/proc/self/maps", "r");
            char ml[256];
            while (fgets(ml, sizeof(ml), mf)) {
                if (strstr(ml, "stack")) write(fd, ml, strlen(ml));
            }
            fclose(mf);
        } else if (strncmp(line, "PEEK ", 5) == 0) {
            unsigned long long a; int l;
            if (sscanf(line + 5, "%llx:%d", &a, &l) == 2 && l > 0 && l <= 512) {
                write(fd, (void *)(unsigned long)a, (size_t)l);
            }
#endif
        } else if (strncmp(line, "ECHO ", 5) == 0) {
            long want = atol(line + 5);
            if (want <= 0 || (size_t)want > sizeof(payload)) { send_line(fd, "ERR bad length\n"); continue; }
            if (readn(fd, payload, (size_t)want) < 0) break;
            vuln_echo(payload, (size_t)want);
        } else {
            send_line(fd, "ERR unknown command\n");
        }
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    const char *prefix = getenv("FLAG_PREFIX");
    if (prefix) snprintf(FLAG_PREFIX, sizeof(FLAG_PREFIX), "%s", prefix);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "coreburnd listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
