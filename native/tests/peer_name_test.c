#include "../openconnect_peer_name.h"

#include <assert.h>

static X509 *name_fixture(const char *san)
{
    X509 *cert = X509_new();
    assert(cert);
    // A matching common name must never replace a missing or wrong DNS SAN.
    assert(X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC,
                                     (const unsigned char *)"vpn.ntut.edu.tw", -1, -1, 0) == 1);
    if (san) {
        X509_EXTENSION *extension = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
        assert(extension && X509_add_ext(cert, extension, -1) == 1);
        X509_EXTENSION_free(extension);
    }
    return cert;
}

int main(void)
{
    const struct {
        const char *san;
        int matches;
    } cases[] = {
        {"DNS:vpn.ntut.edu.tw", 1},
        {"DNS:*.ntut.edu.tw", 1},
        {"DNS:portal.ntut.edu.tw", 0},
        {"DNS:v*.ntut.edu.tw", 0},
        {"DNS:vpn.ntut.edu.tw.example", 0},
        {NULL, 0},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        X509 *cert = name_fixture(cases[i].san);
        assert(tattoo_peer_name_matches(cert, "vpn.ntut.edu.tw") == cases[i].matches);
        X509_free(cert);
    }
    return 0;
}
