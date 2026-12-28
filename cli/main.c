// hushssh: the small SSH client on a computer. It uses the same code as the WiFi modem, so it
// is the place to test it against real servers.
#include "ssh.h"
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static ssh_client ssh;
static struct termios oldTerm;
static int rawMode, acceptNew, slow, opened;
static const char* passwordFile;
static char hostName[300], dir[600], known[640];
static uint8_t out[65536];
static size_t outLen;
static volatile sig_atomic_t resized;

static void cooked(void) { if (rawMode) tcsetattr(0, TCSAFLUSH, &oldTerm); rawMode = 0; }
static void die(const char* what) { cooked(); fprintf(stderr, "hushssh: %s\n", what); exit(255); }
static void onWinch(int n) { resized = 1; }

static void raw(void) {
    if (!isatty(0) || rawMode) return;
    tcgetattr(0, &oldTerm);
    struct termios t = oldTerm;
    cfmakeraw(&t);
    tcsetattr(0, TCSAFLUSH, &t);
    rawMode = 1;
}

static void seedFrom(uint8_t* p, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, p, n) != (ssize_t)n) die("no randomness");
    close(fd);
}

static void base64(const uint8_t* p, size_t n, char* o, int pad) {
    static const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = p[i] << 16 | (i + 1 < n ? p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        *o++ = a[v >> 18]; *o++ = a[v >> 12 & 63];
        if (i + 1 < n) *o++ = a[v >> 6 & 63]; else if (pad) *o++ = '=';
        if (i + 2 < n) *o++ = a[v & 63]; else if (pad) *o++ = '=';
    }
    *o = 0;
}

static int readKey(const char* path, uint8_t key[32]) {
    FILE* f = fopen(path, "r");
    if (!f) return 0;
    int ok = 1;
    for (int i = 0; i < 32; i++) { unsigned v; if (fscanf(f, "%2x", &v) != 1) { ok = 0; break; } key[i] = v; }
    fclose(f);
    return ok;
}

static void printPublic(const uint8_t key[32]) {
    uint8_t blob[SSH_KEY_BLOB];
    char text[200];
    if (!ssh_public_blob(key, blob)) die("bad key file");
    base64(blob, sizeof blob, text, 1);
    printf("ecdsa-sha2-nistp256 %s hushssh\n", text);
}

// A question on the terminal itself, not on standard input
static int ask(const char* question, char* answer, size_t size, int echo) {
    FILE* t = fopen("/dev/tty", "r+");
    if (!t) return 0;
    struct termios o, n;
    int wasRaw = rawMode;
    cooked();
    tcgetattr(fileno(t), &o);
    n = o;
    if (!echo) n.c_lflag &= ~ECHO;
    tcsetattr(fileno(t), TCSAFLUSH, &n);
    fputs(question, t); fflush(t);
    int ok = fgets(answer, size, t) != 0;
    tcsetattr(fileno(t), TCSAFLUSH, &o);
    if (!echo) { fputs("\n", t); fflush(t); }
    fclose(t);
    if (ok) answer[strcspn(answer, "\r\n")] = 0;
    if (wasRaw) raw();
    return ok;
}

static int onHostKey(void* ctx, const uint8_t point[65], const uint8_t sha[32]) {
    char print[64], line[1024], host[300], stored[64];
    base64(sha, 32, print, 0);
    FILE* f = fopen(known, "r");
    if (f) {
        while (fgets(line, sizeof line, f))
            if (sscanf(line, "%299s %63s", host, stored) == 2 && !strcmp(host, hostName)) {
                fclose(f);
                if (!strcmp(stored, print)) return SSH_HOSTKEY_ACCEPT;
                fprintf(stderr, "\r\nWARNING: %s has a different key than before.\r\nSomeone may be "
                        "pretending to be it. If you know why it changed,\r\nremove its line from %s\r\n", hostName, known);
                return SSH_HOSTKEY_REFUSE;
            }
        fclose(f);
    }
    if (!acceptNew) {
        char q[500], a[16];
        snprintf(q, sizeof q, "First connection to %s. Its key is\nSHA256:%s\nIs that right (yes/no)? ", hostName, print);
        if (!ask(q, a, sizeof a, 1) || strcmp(a, "yes")) return SSH_HOSTKEY_REFUSE;
    }
    if (!(f = fopen(known, "a"))) die("cannot write the list of known servers");
    fprintf(f, "%s %s\n", hostName, print);
    fclose(f);
    return SSH_HOSTKEY_ACCEPT;
}

static void onPassword(void* ctx, int tries) {
    char pw[130] = "";
    if (passwordFile) {
        FILE* f = fopen(passwordFile, "r");
        if (!f || tries) die("login refused");
        if (!fgets(pw, sizeof pw, f)) pw[0] = 0;
        fclose(f);
        pw[strcspn(pw, "\r\n")] = 0;
    } else if (!ask(tries ? "Wrong. Password: " : "Password: ", pw, sizeof pw, 0)) die("no password");
    ssh_password(&ssh, pw);
    memset(pw, 0, sizeof pw);
}

static void onData(void* ctx, const uint8_t* p, size_t n) {
    if (outLen + n > sizeof out) die("the server sent more than the window allows");
    memcpy(out + outLen, p, n);
    outLen += n;
}
static void onText(void* ctx, const char* p, size_t n) {
    for (size_t i = 0; i < n; i++) { if (p[i] == '\n' && rawMode) fputc('\r', stderr); fputc(p[i], stderr); }
}
static void onOpen(void* ctx) { opened = 1; raw(); }

static int dial(const char* host, const char* port) {
    struct addrinfo hint, *list, *a;
    memset(&hint, 0, sizeof hint);
    hint.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hint, &list)) die("unknown host");
    int fd = -1;
    for (a = list; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd >= 0 && !connect(fd, a->ai_addr, a->ai_addrlen)) break;
        if (fd >= 0) close(fd);
        fd = -1;
    }
    freeaddrinfo(list);
    if (fd < 0) die("cannot connect");
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    return fd;
}

static const char usage[] =
    "hushssh [options] user@host[:port]\n"
    "hushssh --keygen              make this program's own key and show its public line\n"
    "  -i FILE                    use this key file (default ~/.hushssh/key)\n"
    "  --exec COMMAND             run a command instead of a shell\n"
    "  --home DIR                 keep the key and the known servers here\n"
    "  --accept-new               trust a server's key the first time without asking\n"
    "  --allow-old                accept servers without strict key exchange\n"
    "  --password-file FILE       read the password from a file\n"
    "  --window N, --rekey N, --slow, --no-pty   for the tests\n";

int main(int argc, char** argv) {
    ssh_config cfg;
    memset(&cfg, 0, sizeof cfg);
    const char *target = 0, *keyFile = 0, *home = 0;
    char keyPath[640];
    int keygen = 0;
    for (int i = 1; i < argc; i++) {
        const char* a = argv[i];
        const char* v = i + 1 < argc ? argv[i + 1] : 0;
        if (!strcmp(a, "--keygen")) keygen = 1;
        else if (!strcmp(a, "--accept-new")) acceptNew = 1;
        else if (!strcmp(a, "--allow-old")) cfg.allowOldServer = 1;
        else if (!strcmp(a, "--slow")) slow = 1;
        else if (!strcmp(a, "--no-pty")) cfg.noPty = 1;
        else if (a[0] == '-' && !v) { fputs(usage, stderr); return 2; }
        else if (!strcmp(a, "-i")) { keyFile = v; i++; }
        else if (!strcmp(a, "--exec")) { cfg.command = v; i++; }
        else if (!strcmp(a, "--home")) { home = v; i++; }
        else if (!strcmp(a, "--password-file")) { passwordFile = v; i++; }
        else if (!strcmp(a, "--window")) { cfg.window = atoi(v); i++; }
        else if (!strcmp(a, "--rekey")) { cfg.rekeyBytes = atoi(v); i++; }
        else if (a[0] == '-' || target) { fputs(usage, stderr); return 2; }
        else target = a;
    }
    if (home) snprintf(dir, sizeof dir, "%s", home);
    else snprintf(dir, sizeof dir, "%s/.hushssh", getenv("HOME") ? getenv("HOME") : ".");
    mkdir(dir, 0700);
    snprintf(known, sizeof known, "%s/known_hosts", dir);
    snprintf(keyPath, sizeof keyPath, "%s/key", dir);
    if (!keyFile) keyFile = keyPath;

    static uint8_t key[32], seed[64];
    int haveKey = readKey(keyFile, key);
    if (keygen) {
        if (!haveKey) {
            seedFrom(seed, sizeof seed);
            if (!ssh_make_key(seed, sizeof seed, key)) die("cannot make a key");
            int fd = open(keyFile, O_WRONLY | O_CREAT | O_EXCL, 0600);   // never replaces a file
            if (fd < 0) die("cannot write the key file");
            char hex[66];
            for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", key[i]);
            hex[64] = '\n';
            if (write(fd, hex, 65) != 65) die("cannot write the key file");
            close(fd);
        }
        printPublic(key);
        return 0;
    }
    if (!target) { fputs(usage, stderr); return 2; }

    static char user[64], host[256];
    const char* port = "22";
    const char* at = strrchr(target, '@');
    if (!at || at == target || (size_t)(at - target) >= sizeof user) die("say user@host");
    memcpy(user, target, at - target);
    snprintf(host, sizeof host, "%s", at + 1);
    char* colon = strchr(host, ':');
    if (colon && !strchr(colon + 1, ':')) { *colon = 0; port = colon + 1; }
    snprintf(hostName, sizeof hostName, "%s:%s", host, port);

    struct winsize ws;
    cfg.user = user;
    cfg.term = "vt100";
    if (!ioctl(0, TIOCGWINSZ, &ws)) { cfg.cols = ws.ws_col; cfg.rows = ws.ws_row; }
    if (haveKey) cfg.key = key;
    cfg.hostkey = onHostKey; cfg.password = onPassword; cfg.data = onData; cfg.text = onText; cfg.open = onOpen;
    if (cfg.window > sizeof out) die("window too large");

    signal(SIGPIPE, SIG_IGN);
    signal(SIGWINCH, onWinch);
    int fd = dial(host, port), eof = 0, hungUp = 0;
    seedFrom(seed, sizeof seed);
    ssh_init(&ssh, &cfg, seed, sizeof seed);
    memset(seed, 0, sizeof seed);

    time_t limit = time(0) + 60;       // for the login, like a server's own limit
    static uint8_t in[4096], typed[1024];
    size_t inLen = 0, typedLen = 0, typedAt = 0;
    for (;;) {
        const uint8_t* p;
        size_t n;
        if (resized && !ioctl(0, TIOCGWINSZ, &ws)) { resized = 0; ssh_resize(&ssh, ws.ws_col, ws.ws_row); }
        if (inLen) {
            size_t used = ssh_input(&ssh, in, inLen);
            memmove(in, in + used, inLen - used);
            inLen -= used;
        }
        if (outLen) {
            size_t want = slow && outLen > 100 ? 100 : outLen;
            ssize_t k = write(1, out, want);
            if (k < 0 && errno != EAGAIN) die("cannot write");
            if (k > 0) { memmove(out, out + k, outLen - k); outLen -= k; ssh_consumed(&ssh, k); }
        }
        size_t before;
        do {                               // the send buffer is small: fill and empty it until all is gone
            before = typedAt;
            while (typedAt < typedLen && (n = ssh_write(&ssh, typed + typedAt, typedLen - typedAt))) typedAt += n;
            while ((n = ssh_pending(&ssh, &p))) {
                ssize_t k = write(fd, p, n);
                if (k <= 0) { if (k < 0 && errno != EAGAIN) hungUp = 1; break; }
                ssh_sent(&ssh, k);
            }
        } while (typedAt != before && typedAt < typedLen);
        n = ssh_pending(&ssh, &p);
        if (ssh_closed(&ssh) && !outLen) {
            if (n && !hungUp && write(fd, p, n) < 0) { /* it was only a goodbye */ }
            break;
        }
        if (!opened && time(0) > limit) die("the server does not answer");
        if (hungUp && !inLen && !outLen) die("the connection broke");
        struct pollfd f[2] = { { fd, 0, 0 }, { 0, 0, 0 } };
        if (inLen < sizeof in && !hungUp) f[0].events |= POLLIN;
        if (n) f[0].events |= POLLOUT;
        if (typedAt == typedLen && !eof) f[1].events = POLLIN;
        if (hungUp) f[0].fd = -1;
        if (eof) f[1].fd = -1;
        if (poll(f, 2, inLen || outLen ? (slow ? 1 : 0) : 200) < 0 && errno != EINTR) die("poll");
        if (f[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t k = read(fd, in + inLen, sizeof in - inLen);
            if (k > 0) inLen += k;
            else if (inLen < sizeof in && (k == 0 || errno != EAGAIN)) hungUp = 1;
        }
        if (f[1].revents & (POLLIN | POLLHUP)) {
            ssize_t k = read(0, typed, sizeof typed);
            typedAt = 0; typedLen = k > 0 ? k : 0;
            if (k <= 0) eof = 1;
        }
    }
    cooked();
    const char* error = ssh.error;
    int status = ssh.exitStatus;
    ssh_wipe(&ssh);
    memset(key, 0, sizeof key);
    if (error) die(error);
    return status < 0 ? 0 : status;
}
