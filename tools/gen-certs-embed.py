#!/usr/bin/env python3
"""Generate GhosttoothAPI/certs/certs_embed.h from DTLS credential secrets.

Reads GCS_FULLCHAIN_PEM and GCS_PRIVKEY_PEM from the environment,
normalises line endings, validates that each blob looks like PEM,
and emits a C header with the two credentials as static const char arrays.
"""

import os
import sys


def esc_chunk(text: str) -> str:
    """Return a double-quoted, C-escaped string literal fragment."""
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + escaped + '\\n"'


def emit(name: str, pem: str) -> str:
    pem = pem.replace("\r\n", "\n").replace("\r", "\n")
    if not pem.endswith("\n"):
        pem += "\n"
    if "-----BEGIN" not in pem:
        sys.exit("::error::%s does not look like PEM" % name)

    chunks = []
    for line in pem.split("\n"):
        # Drop the trailing empty artifact produced by the final newline.
        if line == "":
            continue
        chunks.append("    " + esc_chunk(line))

    body = "\n".join(chunks)
    return "static const char %s[] =\n%s\n    ;\n" % (name, body)


def main() -> int:
    full = os.environ.get("GCS_FULLCHAIN_PEM")
    key = os.environ.get("GCS_PRIVKEY_PEM")

    if not full or not key:
        print("::error::GCS_FULLCHAIN_PEM and/or GCS_PRIVKEY_PEM are not set", file=sys.stderr)
        return 1

    full = full.replace("\r\n", "\n").replace("\r", "\n")
    key = key.replace("\r\n", "\n").replace("\r", "\n")

    if "-----BEGIN" not in full:
        print("::error::GCS_FULLCHAIN_PEM does not look like PEM", file=sys.stderr)
        return 1
    if "-----BEGIN" not in key:
        print("::error::GCS_PRIVKEY_PEM does not look like PEM", file=sys.stderr)
        return 1

    out = []
    out.append("/* Generated at build time from Actions secrets. Do not commit. */")
    out.append("#ifndef GHOSTTOOTH_CERTS_EMBED_H")
    out.append("#define GHOSTTOOTH_CERTS_EMBED_H")
    out.append("")
    out.append(emit("gc_tls_fullchain_pem", full))
    out.append("static const unsigned int gc_tls_fullchain_pem_len = sizeof(gc_tls_fullchain_pem) - 1u; /* excludes the NUL */")
    out.append("")
    out.append(emit("gc_tls_privkey_pem", key))
    out.append("static const unsigned int gc_tls_privkey_pem_len = sizeof(gc_tls_privkey_pem) - 1u; /* excludes the NUL */")
    out.append("")
    out.append("#endif /* GHOSTTOOTH_CERTS_EMBED_H */")
    out.append("")

    path = "GhosttoothAPI/certs/certs_embed.h"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(out))

    begin_count = full.count("-----BEGIN") + key.count("-----BEGIN")
    print("wrote %s (%d bytes, %d BEGIN block%s)" % (
        path, os.path.getsize(path), begin_count, "" if begin_count == 1 else "s"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
