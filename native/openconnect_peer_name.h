#ifndef TATTOO_OPENCONNECT_PEER_NAME_H
#define TATTOO_OPENCONNECT_PEER_NAME_H

#include <openssl/x509v3.h>

static inline int tattoo_peer_name_matches(X509 *cert, const char *hostname)
{
    // Accept DNS SANs only. Allow a whole-label wildcard, not partial wildcards.
    return X509_check_host(cert, hostname, 0, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
                          X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, NULL) == 1;
}

#endif
