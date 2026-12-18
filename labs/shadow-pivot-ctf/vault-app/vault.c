#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int read_exact(int fd, char *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

#ifndef PATCHED
__attribute__((noreturn)) void win(void) {
    execl("/bin/sh", "sh", NULL);
    _exit(0);
}
#endif

static void audit_note(void) {
    char entry[128];
    printf("audit note: ");
    fflush(stdout);
    if (!fgets(entry, sizeof(entry), stdin)) return;
    printf("logged: ");
#ifdef PATCHED
    printf("%s", entry);
#else
    printf(entry);
#endif
    printf("\n");
    fflush(stdout);
}

static void restore_snapshot(void) {
    char lenbuf[32];
    char buf[64];
    printf("snapshot length: ");
    fflush(stdout);
    if (!fgets(lenbuf, sizeof(lenbuf), stdin)) return;
    int len = atoi(lenbuf);
    if (len <= 0) return;
    if (len > 256) len = 256;
#ifdef PATCHED
    if (len > (int)sizeof(buf)) {
        printf("snapshot too large\n");
        fflush(stdout);
        return;
    }
#endif
    printf("snapshot bytes: ");
    fflush(stdout);
    if (read_exact(0, buf, (size_t)len) != 0) return;
    printf("snapshot restored\n");
    fflush(stdout);
}

int main(void) {
    const char *expected = getenv("VAULT_ACCESS_CODE");
    char code[128];
    char line[32];
    if (!expected || !*expected) {
        printf("service misconfigured\n");
        return 1;
    }
    printf("ARCTIC VAULT 2.3\nauthorized access code: ");
    fflush(stdout);
    if (!fgets(code, sizeof(code), stdin)) return 1;
    code[strcspn(code, "\r\n")] = '\0';
    if (strcmp(code, expected) != 0) {
        printf("access denied\n");
        fflush(stdout);
        return 1;
    }
    while (1) {
        printf("1) audit\n2) restore\n3) quit\n> ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;
        if (line[0] == '1') audit_note();
        else if (line[0] == '2') restore_snapshot();
        else break;
    }
    return 0;
}
