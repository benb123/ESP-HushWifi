// TLS 1.2 with the ESP8266 core's own BearSSL client. Included by modem.ino.
static const char* startTls12(const String& host, int port) {
    static char text[80];
    free(big); big = 0;
    WiFiClientSecure* t = new WiFiClientSecure;
    net = tls = t;
    t->setCertStore(&authorities);
    t->setSSLVersion(BR_TLS12, BR_TLS12);
    // Without this the library also offers 3DES, CBC and key exchange without forward secrecy
    static const uint16_t ciphers[] = {
        BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        BR_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 };
    if (!t->setCiphers(ciphers, sizeof ciphers / sizeof *ciphers)) return "not enough memory";
    t->setBufferSizes(16384, 512);
    t->setTimeout(15000);
    if (t->connect(host.c_str(), port)) return 0;
    int error = t->getLastSSLError(text, sizeof text);
    if (strstr(text, "received fatal alert")) {             // the number is then the server's reason
        if (error == 40 || error == 70 || error == 71) return "the server has only outdated encryption";
        snprintf(text, sizeof text, "the server refused, for reason %d", error);
        return text;
    }
    return !error ? "" : error > BR_ERR_X509_OK && error <= BR_ERR_X509_NOT_TRUSTED ? certificateError(error) : text;
}
