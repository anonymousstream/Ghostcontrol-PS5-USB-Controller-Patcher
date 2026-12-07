/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * StadiaCast DTLS credential accessor.
 *
 * NOTE: the embedded chain (GhosttoothAPI/certs/certs_embed.h) is REVOKED by
 * its issuing CA. It is usable only against clients that skip revocation and
 * certificate-date validation, i.e. the Stadia controller. Normal TLS
 * verification will (correctly) reject it -- do not assume a stock TLS stack
 * can negotiate with it, and do not reuse it for anything else.
 */
#include "gc_stadiacast_certs.h"

#include <string.h>

/* The generator emits internal-linkage statics, so this is the only TU that
 * may include it; the globals below hand the same bytes out with linkage. */
#include "../../GhosttoothAPI/certs/certs_embed.h"

const char *const gcs_tls_fullchain_pem = gc_tls_fullchain_pem;
const unsigned int gcs_tls_fullchain_pem_len = gc_tls_fullchain_pem_len;
const char *const gcs_tls_privkey_pem = gc_tls_privkey_pem;
const unsigned int gcs_tls_privkey_pem_len = gc_tls_privkey_pem_len;

#define GCS_PEM_BEGIN "-----BEGIN"
#define GCS_PEM_BEGIN_LEN (sizeof(GCS_PEM_BEGIN) - 1u)

static int pem_looks_valid(const char *pem, unsigned int pem_len)
{
    if (!pem || pem_len <= GCS_PEM_BEGIN_LEN) return 0;
    /* The generated blob is NUL-terminated one past the declared length. */
    if (pem[pem_len] != '\0') return 0;
    return memcmp(pem, GCS_PEM_BEGIN, GCS_PEM_BEGIN_LEN) == 0;
}

int gcs_tls_certs_sane(void)
{
    if (!gcs_tls_fullchain_pem_len || !gcs_tls_privkey_pem_len) return 0;
    if (!pem_looks_valid(gcs_tls_fullchain_pem, gcs_tls_fullchain_pem_len)) return 0;
    if (!pem_looks_valid(gcs_tls_privkey_pem, gcs_tls_privkey_pem_len)) return 0;
    return 1;
}
