// The SSH client on a real ESP8266, without WiFi: the serial cable carries the connection and
// sshbench.py on the computer passes it on to a server. It measures the login, the speed and
// the stack.
//
// From the computer: one line "mhz user keyhex seedhex command", then the server's bytes.
// To the computer: frames of a type (N network, D data, T text), a length and that many bytes.
#include <StackThunk.h>
#include <user_interface.h>
#include "src/ssh.h"

// The client gets a stack of its own: the ordinary one has 4KB
extern "C" {
size_t thunk_ssh_input(ssh_client*, const uint8_t*, size_t);
size_t thunk_ssh_pending(ssh_client*, const uint8_t**);
make_stack_thunk(ssh_input);
make_stack_thunk(ssh_pending);
}

static ssh_client ssh;
static uint32_t openAt, busy, loginBusy, longest, bytes;
static bool isOpen;

static void frame(char type, const uint8_t* p, size_t n) {
    while (n) {
        uint8_t k = n > 255 ? 255 : n;
        Serial.write(type); Serial.write(k); Serial.write(p, k);
        p += k; n -= k;
    }
}
static int onHostKey(void*, const uint8_t*, const uint8_t*) { return SSH_HOSTKEY_ACCEPT; }
static void onData(void*, const uint8_t* p, size_t n) { bytes += n; }     // counted, not sent back: that would be the slow part
static void onText(void*, const char* p, size_t n) { frame('T', (const uint8_t*)p, n); }
static void onOpen(void*) { isOpen = true; openAt = millis(); }

static void say(const char* name, uint32_t v) {
    char b[48];
    snprintf(b, sizeof b, "%s %u\n", name, v);
    frame('T', (const uint8_t*)b, strlen(b));
}

static void hex(const String& t, uint8_t* out) {
    for (int i = 0; i < 32; i++) out[i] = strtoul(t.substring(2 * i, 2 * i + 2).c_str(), 0, 16);
}

static String word(String& line) {
    int i = line.indexOf(' ');
    String w = line.substring(0, i);
    line = line.substring(i + 1);
    return w;
}

void setup() {
    Serial.setRxBufferSize(4096);
    Serial.begin(115200);
    Serial.setTimeout(200);
}

void loop() {
    static String user, command;
    static uint8_t key[32], seed[32], in[256];
    String line;
    while (!line.endsWith("\n")) {
        Serial.print("SSHBENCH\n");
        for (int i = 0; i < 100 && !Serial.available(); i++) delay(10);
        if (Serial.available()) line = Serial.readStringUntil('\n') + "\n";
    }
    line.trim();
    int mhz = word(line).toInt();
    user = word(line); hex(word(line), key); hex(word(line), seed); command = line;
    system_update_cpu_freq(mhz == 160 ? 160 : 80);

    ssh_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.user = user.c_str(); cfg.command = command.c_str(); cfg.key = key; cfg.noPty = 1;
    cfg.hostkey = onHostKey; cfg.data = onData; cfg.text = onText; cfg.open = onOpen;
    isOpen = false; busy = loginBusy = longest = bytes = 0;
    stack_thunk_add_ref();
    stack_thunk_repaint();
    say("heap_free", ESP.getFreeHeap());
    ESP.wdtDisable();                               // to see how long a call takes; the hardware one stays
    uint32_t start = millis(), quiet = start;
    ssh_init(&ssh, &cfg, seed, sizeof seed);
    for (;;) {
        const uint8_t* p;
        uint32_t t = micros();
        size_t n = thunk_ssh_pending(&ssh, &p);
        t = micros() - t;
        busy += t; if (t > longest) longest = t;
        frame('N', p, n);
        ssh_sent(&ssh, n);
        if (ssh_closed(&ssh) || millis() - quiet > 15000) break;
        size_t have = Serial.available();
        if (have) {
            quiet = millis();
            have = Serial.readBytes(in, have > sizeof in ? sizeof in : have);
            size_t at = 0;
            while (at < have && !ssh_closed(&ssh)) {
                uint32_t before = bytes;
                bool was = isOpen;
                t = micros();
                at += thunk_ssh_input(&ssh, in + at, have - at);
                t = micros() - t;
                busy += t; if (t > longest) longest = t;
                if (isOpen && !was) loginBusy = busy;
                if (bytes != before) ssh_consumed(&ssh, bytes - before);
                n = thunk_ssh_pending(&ssh, &p);
                frame('N', p, n);
                ssh_sent(&ssh, n);
            }
        }
        ESP.wdtFeed();
    }
    uint32_t end = millis();
    say("mhz", system_get_cpu_freq());
    say("login_ms", isOpen ? openAt - start : 0);
    say("login_cpu_ms", loginBusy / 1000);
    say("longest_call_ms", longest / 1000);
    say("data_bytes", bytes);
    say("data_ms", isOpen ? end - openAt : 0);
    say("data_cpu_ms", (busy - loginBusy) / 1000);
    say("stack", stack_thunk_get_max_usage());
    say("state", sizeof ssh);
    say("exit", ssh.error ? 255 : ssh.exitStatus);
    if (ssh.error) onText(0, ssh.error, strlen(ssh.error));
    frame('T', (const uint8_t*)"\nEND\n", 5);
    stack_thunk_del_ref();
    ssh_wipe(&ssh);
    ESP.wdtEnable(0);
}
