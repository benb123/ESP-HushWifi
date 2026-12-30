// TLS 1.2 with BearSSL's client, for servers without TLS 1.3. The ESP32 core has another library;
// this one checks certificates with the same code and authorities as TLS 1.3 does.
// Included by modem.ino.
class Tls12 : public Net {
    Net raw;
    struct State {
        br_ssl_client_context c;
        br_x509_minimal_context x;
        uint8_t in[BR_SSL_BUFSIZE_MONO], out[1024];
    }* s = 0;
    unsigned state() { return br_ssl_engine_current_state(&s->c.eng); }
    void pump() {                                           // until there is data, or nothing can move
        while (s) {
            unsigned now = state();
            size_t n;
            if (now & BR_SSL_SENDREC) {
                const uint8_t* p = br_ssl_engine_sendrec_buf(&s->c.eng, &n);
                size_t room = raw.availableForWrite();
                if (n > room) n = room;
                if (n) n = raw.write(p, n);
                if (!n) return;
                br_ssl_engine_sendrec_ack(&s->c.eng, n);
            } else if (now & BR_SSL_RECVAPP) return;
            else if (now & BR_SSL_RECVREC && raw.available()) {
                uint8_t* p = br_ssl_engine_recvrec_buf(&s->c.eng, &n);
                n = raw.read(p, n);
                if (!n) return;
                br_ssl_engine_recvrec_ack(&s->c.eng, n);
            } else return;
        }
    }
public:
    ~Tls12() override { stop(); }
    // Why not: BearSSL's number, or -1 for no answer, -2 for no memory; 0 for connected
    int open(const char* host, int port) {
        static const uint16_t ciphers[] = {
            BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            BR_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 };
        if (!(s = (State*)malloc(sizeof *s))) return -2;
        br_ssl_engine_context* e = &s->c.eng;
        br_ssl_client_zero(&s->c);
        br_ssl_engine_set_versions(e, BR_TLS12, BR_TLS12);
        br_ssl_engine_set_suites(e, ciphers, sizeof ciphers / sizeof *ciphers);
        br_ssl_engine_set_default_ec(e);
        br_ssl_engine_set_default_rsavrfy(e);
        br_ssl_engine_set_default_ecdsa(e);
        br_ssl_engine_set_default_aes_gcm(e);
        br_ssl_engine_set_default_chapol(e);
        br_ssl_engine_set_prf_sha256(e, br_tls12_sha256_prf);
        br_ssl_engine_set_prf_sha384(e, br_tls12_sha384_prf);
        br_x509_minimal_init(&s->x, &br_sha256_vtable, 0, 0);
        authorities.installCertStore(&s->x);
        br_x509_minimal_set_rsa(&s->x, br_rsa_pkcs1_vrfy_get_default());
        br_x509_minimal_set_ecdsa(&s->x, br_ec_get_default(), br_ecdsa_vrfy_asn1_get_default());
        static const struct { int id; const br_hash_class* h; } hashes[] = {
            { br_sha256_ID, &br_sha256_vtable }, { br_sha384_ID, &br_sha384_vtable }, { br_sha512_ID, &br_sha512_vtable } };
        for (auto& h : hashes) { br_ssl_engine_set_hash(e, h.id, h.h); br_x509_minimal_set_hash(&s->x, h.id, h.h); }
        time_t now = time(0);
        br_x509_minimal_set_time(&s->x, 719528 + now / 86400, now % 86400);
        br_ssl_engine_set_x509(e, &s->x.vtable);
        br_ssl_engine_add_flags(e, BR_OPT_NO_RENEGOTIATION);
        br_ssl_engine_set_buffers_bidi(e, s->in, sizeof s->in, s->out, sizeof s->out);
        uint8_t seed[64];
        randomSeed64(seed);
        br_ssl_engine_inject_entropy(e, seed, sizeof seed);
        memset(seed, 0, sizeof seed);
        if (!br_ssl_client_reset(&s->c, host, 0)) return br_ssl_engine_last_error(e);
        raw.setTimeout(8000);
        if (!raw.connect(host, port)) return -1;
        uint32_t last = millis();
        while (!(state() & (BR_SSL_SENDAPP | BR_SSL_CLOSED)) && millis() - last < 15000) {
            if (raw.available()) last = millis();
            else if (!raw.connected()) break;
            pump();
            delay(1);
        }
        int error = br_ssl_engine_last_error(e);
        return error ? error : state() & BR_SSL_SENDAPP ? 0 : -1;
    }
    void stop() override {
        if (!s) return;
        if (state() & BR_SSL_SENDAPP) { br_ssl_engine_close(&s->c.eng); pump(); }
        raw.stop();
        memset(s, 0, sizeof *s);
        free(s); s = 0;
    }
    int available() override {
        size_t n = 0;
        pump();
        return s && br_ssl_engine_recvapp_buf(&s->c.eng, &n) ? n : 0;
    }
    uint8_t connected() override { return s && (available() || (!(state() & BR_SSL_CLOSED) && raw.connected())); }
    int read(uint8_t* to, size_t n) override {
        size_t k = available(), have;
        if (k > n) k = n;
        if (k) { memcpy(to, br_ssl_engine_recvapp_buf(&s->c.eng, &have), k); br_ssl_engine_recvapp_ack(&s->c.eng, k); }
        return k;
    }
    int read() override { uint8_t b; return read(&b, 1) == 1 ? b : -1; }
    int peek() override { size_t n; return available() ? *br_ssl_engine_recvapp_buf(&s->c.eng, &n) : -1; }
    size_t write(const uint8_t* p, size_t n) override {
        size_t done = 0;
        for (uint32_t start = millis(); s && done < n && millis() - start < 8000;) {
            size_t k = 0;
            uint8_t* to = br_ssl_engine_sendapp_buf(&s->c.eng, &k);
            if (!to) {                                      // the last record is not away yet, or data came that nobody read
                if (state() & (BR_SSL_CLOSED | BR_SSL_RECVAPP)) break;
                pump(); delay(1); continue;
            }
            if (k > n - done) k = n - done;
            memcpy(to, p + done, k); done += k;
            br_ssl_engine_sendapp_ack(&s->c.eng, k);
            br_ssl_engine_flush(&s->c.eng, 0);
            pump();
        }
        return done;
    }
    size_t write(uint8_t b) override { return write(&b, 1); }
    int availableForWrite() override { size_t k = 0; pump(); return s && br_ssl_engine_sendapp_buf(&s->c.eng, &k) ? k : 0; }
};

static const char* startTls12(const String& host, int port) {
    static char text[60];
    Tls12* t = new Tls12;
    net = tls = t;
    int error = t->open(host.c_str(), port);
    if (!error) return 0;
    if (error == -1) return "";
    if (error == -2) return "not enough memory";
    if (error >= BR_ERR_RECV_FATAL_ALERT && error < BR_ERR_SEND_FATAL_ALERT) {     // with the server's reason
        error -= BR_ERR_RECV_FATAL_ALERT;
        if (error == 40 || error == 70 || error == 71) return "the server has only outdated encryption";
        snprintf(text, sizeof text, "the server refused, for reason %d", error);
        return text;
    }
    if (error > BR_ERR_X509_OK && error <= BR_ERR_X509_NOT_TRUSTED) return certificateError(error);
    snprintf(text, sizeof text, "the encryption failed (%d)", error);
    return text;
}
