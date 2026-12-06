/**
 * @file mldsa_cli.c
 * @brief ML-DSA-87 command-line helper for the cross-SDK matrix (scripts/mldsa-matrix.sh).
 * Test helper: secrets and seeds are command-line arguments. Use test vectors only.
 *
 * Byte arguments are lowercase hex, "-" means empty; secret, token and position are literal text.
 * One line on stdout; exit 0 on success (a "false" verdict included), 2 on bad usage, 1 on any
 * other failure with the reason on stderr.
 *
 *   backend
 *   pubkey <seed>
 *   sign <seed> <message> <context>
 *   sign-deterministic <seed> <message> <context>
 *   verify <publicKey> <message> <signature> <context>
 *   wallet-pubkey <secret> <token> <position> <otsVersion>
 *   wallet-sign <secret> <token> <position> <otsVersion> <message>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "knishio/knishio.h"
#include "knishio/wallet.h"
#include "knishio/crypto/mldsa.h"
#include "mldsa_internal.h"

#define EXIT_USAGE 2

static int usage(void) {
    fprintf(stderr,
            "Usage: mldsa_cli backend | pubkey <seed> | sign <seed> <message> <context> |\n"
            "       sign-deterministic <seed> <message> <context> |\n"
            "       verify <publicKey> <message> <signature> <context> |\n"
            "       wallet-pubkey <secret> <token> <position> <otsVersion> |\n"
            "       wallet-sign <secret> <token> <position> <otsVersion> <message>\n");
    return EXIT_USAGE;
}

static int nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/** Decodes a hex argument ("-" is empty) into a fresh buffer of *len bytes. NULL on bad input. */
static uint8_t *arg_bytes(const char *arg, size_t *len) {
    const char *hex = strcmp(arg, "-") == 0 ? "" : arg;
    const size_t n = strlen(hex);
    if (n % 2) return NULL;
    uint8_t *out = malloc(n / 2 + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < n / 2; i++) {
        const int hi = nibble(hex[2 * i]), lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(out);
            return NULL;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *len = n / 2;
    return out;
}

static void print_hex(const uint8_t *bytes, size_t len) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        putchar(digits[bytes[i] >> 4]);
        putchar(digits[bytes[i] & 0x0f]);
    }
    putchar('\n');
}

static int fail(const char *what) {
    fprintf(stderr, "mldsa_cli: %s\n", what);
    return 1;
}

/** Builds the wallet as tests/mldsa_vectors.c does; NULL (and a usage complaint) on bad input. */
static knishio_wallet_t *make_wallet(char *const *args, int *rc) {
    const char *ver = args[3];
    if (strcmp(ver, "1") != 0 && strcmp(ver, "2") != 0) {
        *rc = usage();
        return NULL;
    }
    knishio_wallet_t *w = NULL;
    if (!knishio_wallet_create_with_ots_version(&w, args[0], args[1], args[2], ver[0] - '0') || !w) {
        *rc = fail("wallet creation failed");
        return NULL;
    }
    return w;
}

static int cmd_sign(char *const *args, bool deterministic) {
    size_t seed_len = 0, msg_len = 0, ctx_len = 0;
    uint8_t *seed = arg_bytes(args[0], &seed_len);
    uint8_t *msg = arg_bytes(args[1], &msg_len);
    uint8_t *ctx = arg_bytes(args[2], &ctx_len);
    int rc;
    if (!seed || !msg || !ctx || seed_len != KNISHIO_MLDSA87_SEED_BYTES) {
        rc = usage();
    } else {
        uint8_t sig[KNISHIO_MLDSA87_SIGNATURE_BYTES];
        const knishio_error_t err =
            deterministic ? knishio_mldsa87_sign_deterministic(seed, msg, msg_len, ctx, ctx_len, sig)
                          : knishio_mldsa87_sign(seed, msg, msg_len, ctx, ctx_len, sig);
        if (err == KNISHIO_SUCCESS) {
            print_hex(sig, sizeof sig);
            rc = 0;
        } else {
            rc = fail(err == KNISHIO_ERROR_INVALID_ARGS ? "context longer than 255 bytes" : "signing failed");
        }
    }
    free(seed);
    free(msg);
    free(ctx);
    return rc;
}

static int cmd_verify(char *const *args) {
    size_t pk_len = 0, msg_len = 0, sig_len = 0, ctx_len = 0;
    uint8_t *pk = arg_bytes(args[0], &pk_len);
    uint8_t *msg = arg_bytes(args[1], &msg_len);
    uint8_t *sig = arg_bytes(args[2], &sig_len);
    uint8_t *ctx = arg_bytes(args[3], &ctx_len);
    int rc;
    if (!pk || !msg || !sig || !ctx) {
        rc = usage();
    } else {
        /* The fixed-size C API cannot take a key or signature of another length: that is a reject. */
        const bool valid = pk_len == KNISHIO_MLDSA87_PUBLIC_KEY_BYTES && sig_len == KNISHIO_MLDSA87_SIGNATURE_BYTES &&
                           knishio_mldsa87_verify(pk, msg, msg_len, ctx, ctx_len, sig);
        puts(valid ? "true" : "false");
        rc = 0;
    }
    free(pk);
    free(msg);
    free(sig);
    free(ctx);
    return rc;
}

static int cmd_wallet(char *const *args, bool sign) {
    int rc = 0;
    size_t msg_len = 0;
    uint8_t *msg = NULL;
    if (sign && !(msg = arg_bytes(args[4], &msg_len))) return usage();
    knishio_wallet_t *w = make_wallet(args, &rc);
    if (w) {
        if (sign) {
            uint8_t sig[KNISHIO_MLDSA87_SIGNATURE_BYTES];
            if (knishio_wallet_sign_mldsa(w, msg, msg_len, sig) == KNISHIO_SUCCESS) {
                print_hex(sig, sizeof sig);
            } else {
                rc = fail("wallet signing failed");
            }
        } else {
            uint8_t pk[KNISHIO_MLDSA87_PUBLIC_KEY_BYTES];
            if (knishio_wallet_mldsa_public_key(w, pk) == KNISHIO_SUCCESS) {
                print_hex(pk, sizeof pk);
            } else {
                rc = fail("wallet public key failed");
            }
        }
        knishio_wallet_free(w);
    }
    free(msg);
    return rc;
}

int main(int argc, char *argv[]) {
    if (argc < 2) return usage();
    const char *cmd = argv[1];
    char *const *args = argv + 2;
    const int n = argc - 2;
    if (strcmp(cmd, "backend") == 0 && n == 0) {
        puts(knishio_mldsa87_backend());
        return 0;
    }
    if (strcmp(cmd, "pubkey") == 0 && n == 1) {
        size_t seed_len = 0;
        uint8_t *seed = arg_bytes(args[0], &seed_len);
        if (!seed || seed_len != KNISHIO_MLDSA87_SEED_BYTES) {
            free(seed);
            return usage();
        }
        uint8_t pk[KNISHIO_MLDSA87_PUBLIC_KEY_BYTES];
        const knishio_error_t err = knishio_mldsa87_public_key_from_seed(seed, pk);
        free(seed);
        if (err != KNISHIO_SUCCESS) return fail("key generation failed");
        print_hex(pk, sizeof pk);
        return 0;
    }
    if (strcmp(cmd, "sign") == 0 && n == 3) return cmd_sign(args, false);
    if (strcmp(cmd, "sign-deterministic") == 0 && n == 3) return cmd_sign(args, true);
    if (strcmp(cmd, "verify") == 0 && n == 4) return cmd_verify(args);
    if (strcmp(cmd, "wallet-pubkey") == 0 && n == 4) return cmd_wallet(args, false);
    if (strcmp(cmd, "wallet-sign") == 0 && n == 5) return cmd_wallet(args, true);
    return usage();
}
