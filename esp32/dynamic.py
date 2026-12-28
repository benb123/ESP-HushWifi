"""BearSSL wants all authorities in memory. The ESP8266 core's BearSSL can ask for one by the hash of
its name instead; this adds the same to a copy of x509_minimal.c.   dynamic.py COPY.c"""
import sys
path = sys.argv[1]; s = open(path).read()
mark = "\t\t\t\t/* check-trust-anchor-CA */\n\n\tsize_t u;\n"
top = '#include "inner.h"\n'
if s.count(mark) != 1 or top not in s: sys.exit("x509_minimal.c is not as it was")
s = s.replace(mark, mark + """
	if (x509_find) {
		const br_x509_trust_anchor *ta = x509_find(x509_store, CTX->saved_dn_hash, DNHASH_LEN);
		if (ta) {
			int bad = verify_signature(CTX, &ta->pkey);
			x509_done(x509_store, ta);
			if (!bad) {
				CTX->err = BR_ERR_X509_OK;
				T0_CO();
			}
		}
	}
""").replace(top, top + """const br_x509_trust_anchor *(*x509_find)(void *, void *, size_t);
void (*x509_done)(void *, const br_x509_trust_anchor *);
void *x509_store;
""", 1)
open(path, "w").write(s)
