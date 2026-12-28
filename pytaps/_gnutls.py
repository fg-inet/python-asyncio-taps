"""Small ABI binding to the public GnuTLS 3.x external-key and memory I/O APIs."""
import sys
from ctypes.util import find_library
from pathlib import Path

from cffi import FFI


ffi = FFI()
ffi.cdef("""
    typedef struct { unsigned char *data; unsigned int size; } datum;
    typedef struct { void *pubkey; datum cert; int type; } pcert;
    typedef struct { int type; unsigned char *data; unsigned int size; } verify_data;
    typedef int (*sign_fn)(void *, int, void *, unsigned, const datum *, datum *);
    typedef int (*decrypt_fn)(void *, void *, const datum *, datum *);
    typedef void (*deinit_fn)(void *, void *);
    typedef int (*info_fn)(void *, unsigned, void *);
    typedef int (*retrieve_fn)(void *, const datum *, int, const int *, int,
                               pcert **, unsigned *, void **);
    typedef ssize_t (*pull_fn)(void *, void *, size_t);
    typedef ssize_t (*push_fn)(void *, const void *, size_t);

    const char *gnutls_check_version(const char *);
    const char *gnutls_strerror(int);
    extern void *(*gnutls_malloc)(size_t);
    int gnutls_certificate_allocate_credentials(void **);
    void gnutls_certificate_free_credentials(void *);
    int gnutls_certificate_set_x509_system_trust(void *);
    int gnutls_certificate_set_x509_trust_file(void *, const char *, int);
    void gnutls_certificate_set_flags(void *, unsigned);
    int gnutls_certificate_set_key(void *, const char **, int, pcert *, int, void *);
    void gnutls_certificate_set_retrieve_function2(void *, retrieve_fn);
    int gnutls_sign_algorithm_get_requested(void *, size_t, int *);
    int gnutls_pcert_import_x509_raw(pcert *, const datum *, int, unsigned);
    void gnutls_pcert_deinit(pcert *);
    int gnutls_privkey_init(void **);
    void gnutls_privkey_deinit(void *);
    int gnutls_privkey_import_ext4(void *, void *, sign_fn, sign_fn, decrypt_fn, deinit_fn, info_fn, unsigned);

    int gnutls_init(void **, unsigned);
    void gnutls_deinit(void *);
    int gnutls_priority_set_direct(void *, const char *, const char **);
    int gnutls_credentials_set(void *, int, void *);
    int gnutls_server_name_set(void *, int, const void *, size_t);
    void gnutls_certificate_server_set_request(void *, int);
    void gnutls_session_set_verify_cert2(void *, verify_data *, unsigned, unsigned);
    int gnutls_alpn_set_protocols(void *, const datum *, unsigned, unsigned);
    int gnutls_alpn_get_selected_protocol(void *, datum *);
    void gnutls_transport_set_ptr(void *, void *);
    void gnutls_transport_set_pull_function(void *, pull_fn);
    void gnutls_transport_set_push_function(void *, push_fn);
    int gnutls_handshake(void *);
    ssize_t gnutls_record_recv(void *, void *, size_t);
    ssize_t gnutls_record_send(void *, const void *, size_t);
    int gnutls_bye(void *, int);
    const datum *gnutls_certificate_get_peers(void *, unsigned *);
    int gnutls_protocol_get_version(void *);
    const char *gnutls_protocol_get_name(int);
    int gnutls_cipher_get(void *);
    size_t gnutls_cipher_get_key_size(int);
    const char *gnutls_ciphersuite_get(void *);
""")

path = find_library("gnutls")
if not path and sys.platform == "darwin":
    # Older Python builds don't search the Apple Silicon Homebrew prefix.
    for prefix in ("/opt/homebrew", "/usr/local"):
        candidate = Path(prefix, "opt/gnutls/lib/libgnutls.30.dylib")
        if candidate.is_file():
            path = str(candidate)
            break
if not path:
    raise ImportError("GnuTLS is not installed")
try:
    lib = ffi.dlopen(path)
except OSError as exc:
    raise ImportError("Cannot load GnuTLS") from exc
if not lib.gnutls_check_version(b"3.7.0"):
    raise ImportError("External TLS signing requires GnuTLS 3.7 or later")
