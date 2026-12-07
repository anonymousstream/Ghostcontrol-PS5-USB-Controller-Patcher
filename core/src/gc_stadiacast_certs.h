/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/* Stadia DTLS credential, exported from the generated GhosttoothAPI blob.
 *
 * The chain is the controller-facing identity (leaf CN stadiacast.lol). It was
 * revoked by its CA before publication, so it only works with clients that
 * skip revocation and certificate-date checks -- which is what the Stadia
 * controller does. Do not present it to ordinary TLS clients.
 */
extern const char *const gcs_tls_fullchain_pem;
extern const unsigned int gcs_tls_fullchain_pem_len;
extern const char *const gcs_tls_privkey_pem;
extern const unsigned int gcs_tls_privkey_pem_len;

/* Returns nonzero if both blobs look like PEM (start with "-----BEGIN"). */
int gcs_tls_certs_sane(void);

#ifdef __cplusplus
}
#endif
