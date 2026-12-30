/**
 * @file self-test.c
 * @brief KnishIO C SDK Self-Test Program - Complete JavaScript Parity
 * 
 * This program performs self-contained tests to validate SDK functionality
 * and ensure cross-SDK compatibility. It follows the JavaScript SDK 
 * methodology exactly using modern C17 practices.
 * 
 * Features complete parity with JavaScript SDK:
 * - Identical crypto test logic
 * - Identical metadata molecule creation (M + I atoms)
 * - Identical simple transfer logic (V atoms UTXO pattern)
 * - Identical complex transfer logic (V atoms with remainder)
 * - ML-KEM768 encryption test following JavaScript pattern
 * - Cross-SDK validation support
 * - JSON output compatible with other SDKs
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <math.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <unistd.h>
#include <cjson/cJSON.h>
#include "knishio/knishio.h"
#include "knishio/wallet.h"
#include "knishio/molecule.h"
#include "knishio/atom.h"
#include "knishio/client.h"
#include "knishio/operations/auth.h"
#include "knishio/operations/token.h"
#include "knishio/crypto/shake256.h"
#include "knishio/utils/encoding.h"
#include "knishio/crypto/mlkem.h"
#include "knishio/crypto/aes_gcm.h"
#include "tests/echo_hash.h"

/* C17 Static assertions for cross-platform compatibility */
_Static_assert(sizeof(time_t) >= 4, "time_t must be at least 32-bit");

/* ANSI Color codes for terminal output */
#define COLOR_RESET   "\033[0m"
#define COLOR_GREEN   "\033[32m"  
#define COLOR_RED     "\033[31m"
#define COLOR_YELLOW  "\033[33m"
#define COLOR_BLUE    "\033[34m"
#define COLOR_CYAN    "\033[36m"

/* Constants */
#define MAX_PATH_LENGTH 1024
#define ISO8601_LENGTH 32

// Embedded test configuration for SDK self-containment (C17 best practices)
static const char* DEFAULT_CONFIG_JSON = "{"
    "\"tests\": {"
        "\"crypto\": {"
            "\"seed\": \"TESTSEED\","
            "\"secret\": \"e8ffc86d60fc6a73234a834166e7436e21df6c3209dfacc8d0bd6595707872c3799abbf7deee0f9c4b58de1fd89b9abb67a207558208d5ccf550c227d197c24e9fcc3707aeb53c4031d38392020ff72bcaa0f728aa8bc3d47d95ff0afc04d8fcdb69bff638ce56646c154fc92aa517d3c40f550d2ccacbd921724e1d94b82aed2c8e172a8a7ed5a6963f5890157fe77222b97af3787741f9d3cec0b40aec6f07ae4b2b24614f0a20e035aee0df04e176175dc100eb1b00dd7ea95c28cdec47958336945333c3bef24719ed949fa56d1541f24c725d4f374a533bf255cf22f4596147bcd1ba05abcecbe9b12095e1fdddb094616894c366498be0b5785c180100efb3c5b689fc1c01131633fe1775df52a970e9472ab7bc0c19f5742b9e9436753cd16024b2d326b763eca68c414755a0d2fdbb927f007e9413f1190578b2033a03d29387f5aea71b07a5ce80fbfd45be4a15440faadeac50e41846022894fc683a52328b470bc1860c8b038d7258f504178918502b93d84d8b0fbef3e02f89f83cb1ff033a2bdbdf2a2ba78d80c12aa8b2d6c10d76c468186bd4a4e9eacc758546bb50ed7b1ee241cc5b93ff924c7bbee6778b27789e1f9104c917fc93f735eee5b25c07a883788f3d2e0771e751c4f59b76f8426027ac2b07a2ca84534433d0a1b86cef3288e7d79e8b175a3955848cfd1dfbdcd6b5bafcf6789e56e8ef40af09a764147640eb10b426349f6ffc8e299cdcebffc3a9d6be362ba33fbf648bf06ea4c35890c705df479030fd1d0669d289dcbabaaf78f945c37fc69f3823dbfa99bdf3cf7bb7be8f810a7eab5167e26691642c3982aa203687d0e674154c970cfc1822f9917f2100ae8950cf0fcab074bfb578f4f6e78df490f0fd9becdba7151f2a5733cc2a3df845aa17bdc49765163d635de5c3a1c376683e622fe3e0a6092a35dfedc4bc5bc9c120d2ed06d899775bcd16417318f4b5c7ba27fdc0a442884a69e71543a13cb26762a0df4f47807924a15da7895b6c96accb09394fdf0232d922a99f4a9f95d46da7b9050eb661f3329fe98372175a82d5e5296e4a31c040da6407194251b5baa7338071d1edfc51f55ca409ffd885045e47412f97a4bbe2e73794d8b276ccb446843bbc38c7e580dc4dc2ba94556de0d80681f60d1b2953021e08a60e26685adf61eff91d9ca7daa04a72de9dc2822655648f3c0f5016967b0e8104d70add65b9b9ce98b3aaa10106f5f32133775a71ab9b006307e390b697c77bb828c3ad07bfdcc3ecf3149ac98dc8a230c281365719d67fd2450c717ad1391880d9c17cb8ba96b6254ac783aeae04f84f14829e4efc6ee73b77670cb9ea96dc73e5464bc4cf46cdd2ebe75009d9c4ce6097eab2858ef2899b3dcd147c579939f45c4ad2aa283b6e9c8ca2539abd5e2332cff851f4fa8c4767732d7977\","
            "\"bundle\": \"2b77ff69a6d2f8108250389377faa6cbd42caaefa2f966e1b68a4b3fc022c83e\""
        "},"
        "\"metaCreation\": {"
            "\"seed\": \"TESTSEED\","
            "\"token\": \"USER\","
            "\"sourcePosition\": \"0123456789abcdeffedcba9876543210fedcba9876543210fedcba9876543210\","
            "\"metaType\": \"TestMeta\","
            "\"metaId\": \"TESTMETA123\","
            "\"metadata\": {"
                "\"name\": \"Test Metadata\","
                "\"description\": \"This is a test metadata for SDK testing.\""
            "}"
        "},"
        "\"simpleTransfer\": {"
            "\"sourceSeed\": \"TESTSEED\","
            "\"recipientSeed\": \"RECIPIENTSEED\","
            "\"balance\": 1000,"
            "\"amount\": 1000,"
            "\"token\": \"TEST\","
            "\"sourcePosition\": \"0123456789abcdeffedcba9876543210fedcba9876543210fedcba9876543210\","
            "\"recipientPosition\": \"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\""
        "},"
        "\"complexTransfer\": {"
            "\"sourceSeed\": \"TESTSEED\","
            "\"recipient1Seed\": \"RECIPIENTSEED\","
            "\"recipient2Seed\": \"RECIPIENT2SEED\","
            "\"sourceBalance\": 1000,"
            "\"amount1\": 500,"
            "\"amount2\": 500,"
            "\"token\": \"TEST\","
            "\"sourcePosition\": \"0123456789abcdeffedcba9876543210fedcba9876543210fedcba9876543210\","
            "\"recipient1Position\": \"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\","
            "\"recipient2Position\": \"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\""
        "},"
        "\"tokenCreation\": {"
            "\"sourceSeed\": \"TESTSEED\","
            "\"recipientSeed\": \"RECIPIENTSEED\","
            "\"sourceToken\": \"USER\","
            "\"newToken\": \"TESTTOKEN\","
            "\"amount\": 1000000,"
            "\"sourcePosition\": \"0123456789abcdeffedcba9876543210fedcba9876543210fedcba9876543210\","
            "\"recipientPosition\": \"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\","
            "\"metadata\": {"
                "\"name\": \"Test Token\","
                "\"fungibility\": \"fungible\","
                "\"supply\": \"limited\","
                "\"decimals\": \"0\""
            "}"
        "},"
        "\"walletCreation\": {"
            "\"sourceSeed\": \"TESTSEED\","
            "\"newWalletSeed\": \"NEWWALLETSEED\","
            "\"sourceToken\": \"USER\","
            "\"newToken\": \"TESTTOKEN\","
            "\"sourcePosition\": \"0123456789abcdeffedcba9876543210fedcba9876543210fedcba9876543210\","
            "\"newWalletPosition\": \"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\""
        "},"
        "\"shadowWalletClaim\": {"
            "\"sourceSeed\": \"TESTSEED\","
            "\"claimSeed\": \"CLAIMSEED\","
            "\"sourceToken\": \"USER\","
            "\"claimToken\": \"TESTTOKEN\","
            "\"sourcePosition\": \"0123456789abcdeffedcba9876543210fedcba9876543210fedcba9876543210\","
            "\"claimPosition\": \"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\""
        "},"
        "\"mlkem768\": {"
            "\"seed\": \"TESTSEED\","
            "\"token\": \"ENCRYPT\","
            "\"position\": \"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef\","
            "\"plaintext\": \"Hello ML-KEM768 cross-platform test message!\""
        "}"
    "}"
"}";

/* Test result structures matching JavaScript SDK format */
typedef struct {
    bool passed;
    char *secret;
    char *bundle;
    char *expected_secret;
    char *expected_bundle;
    char *error;
} crypto_test_result_t;

typedef struct {
    bool passed;
    bool skipped;          /**< true when a required fixture was absent; NEVER a pass */
    char *molecular_hash;
    int atom_count;
    bool has_remainder;
    char *validation_error;
} molecule_test_result_t;

typedef struct {
    bool passed;
    bool public_key_generated;
    bool encryption_success;
    bool decryption_success;
    int plaintext_length;
    char *error;
} mlkem768_test_result_t;

typedef struct {
    bool passed;
    char *description;
    int test_count;
    char *error;
} negative_test_result_t;

typedef struct {
    char *sdk;
    char *version;
    char *timestamp;
    crypto_test_result_t crypto;
    molecule_test_result_t meta_creation;
    molecule_test_result_t simple_transfer;
    molecule_test_result_t complex_transfer;
    molecule_test_result_t token_creation;
    molecule_test_result_t wallet_creation;
    molecule_test_result_t shadow_wallet_claim;
    molecule_test_result_t buffer_family;
    molecule_test_result_t phase_b;          /**< P1: replenish, stackable fusion, fresh-remainder withdraw */
    molecule_test_result_t wots_roundtrip;
    mlkem768_test_result_t mlkem768;
    molecule_test_result_t mlkem768_vector;  /**< 5b: passed / skipped / validation_error only */
    negative_test_result_t negative_cases;
    char *molecules_metadata;
    char *molecules_simple_transfer;
    char *molecules_complex_transfer;
    char *molecules_token_creation;
    char *molecules_wallet_creation;
    char *molecules_shadow_wallet_claim;
    char *molecules_mlkem768;
    bool cross_sdk_compatible;
    /* Cross-validation COVERAGE, not just its verdict.
     *
     * cross_sdk_compatible on its own cannot distinguish "validated all seven peers and
     * they all passed" from "validated nothing and therefore found no failures". Both
     * used to serialise as true. Recording how many peers were actually validated makes
     * a vacuous pass detectable by the orchestrator and by anyone reading the file. */
    int cross_peers_expected;
    int cross_peers_validated;
    bool cross_validation_ran;
} test_results_t;

/* Global test configuration and results */
static cJSON *g_config = NULL;
static test_results_t g_results = {0};

/* Memory management helpers */
static char *safe_strdup(const char *src) {
    if (!src) return NULL;
    size_t len = strlen(src);
    char *dst = malloc(len + 1);
    if (!dst) return NULL;
    memcpy(dst, src, len + 1);
    return dst;
}

static bool safe_strcmp(const char *a, const char *b) {
    if (!a && !b) return true;
    if (!a || !b) return false;
    return strcmp(a, b) == 0;
}

/* Logging functions */
static void log_message(const char *message, const char *color) {
    printf("%s%s%s\n", color ? color : "", message, COLOR_RESET);
}

static void log_test(const char *test_name, bool passed, const char *error_detail) {
    const char *status = passed ? "✅ PASS" : "❌ FAIL";
    const char *color = passed ? COLOR_GREEN : COLOR_RED;
    printf("  %s%s: %s%s\n", color, status, test_name, COLOR_RESET);
    if (!passed && error_detail) {
        printf("    %s%s%s\n", COLOR_RED, error_detail, COLOR_RESET);
    }
}

/* Generate ISO8601 timestamp */
static void get_iso8601_timestamp(char *buffer, size_t size) {
    time_t now = time(NULL);
    struct tm *utc_tm = gmtime(&now);
    strftime(buffer, size, "%Y-%m-%dT%H:%M:%S.000Z", utc_tm);
}

/* Convert isotope enum to string */
static const char* isotope_to_string(knishio_isotope_t isotope) {
    switch (isotope) {
        case KNISHIO_ISOTOPE_V: return "V";
        case KNISHIO_ISOTOPE_C: return "C";
        case KNISHIO_ISOTOPE_M: return "M";
        case KNISHIO_ISOTOPE_U: return "U";
        case KNISHIO_ISOTOPE_I: return "I";
        case KNISHIO_ISOTOPE_R: return "R";
        case KNISHIO_ISOTOPE_T: return "T";
        case KNISHIO_ISOTOPE_L: return "L";
        case KNISHIO_ISOTOPE_S: return "S";
        case KNISHIO_ISOTOPE_F: return "F";
        default: return "?";
    }
}

/* Inspect molecule for debugging (matches JavaScript pattern exactly) */
static void inspect_molecule(const knishio_molecule_t *molecule, const char *name) {
    printf("\n%s🔍 INSPECTING %s:%s\n", COLOR_BLUE, name, COLOR_RESET);
    
    printf("  Molecular Hash: %s\n", molecule->molecular_hash ? molecule->molecular_hash : "NOT_SET");
    if (molecule->secret) {
        printf("  Secret: SET (length: %zu)\n", strlen(molecule->secret));
    } else {
        printf("  Secret: NOT_SET\n");
    }
    
    printf("  Bundle: %s\n", molecule->bundle ? molecule->bundle : "NOT_SET");
    
    /* Show wallet addresses with JavaScript canonical truncation (first 16 chars + ...) */
    if (molecule->source_wallet && molecule->source_wallet->address) {
        printf("  Source Wallet: %.16s...\n", molecule->source_wallet->address);
    } else {
        printf("  Source Wallet: NOT_SET\n");
    }
    
    if (molecule->remainder_wallet && molecule->remainder_wallet->address) {
        printf("  Remainder Wallet: %.16s...\n", molecule->remainder_wallet->address);
    } else {
        printf("  Remainder Wallet: NOT_SET\n");
    }
    
    printf("  Atoms (%zu):\n", molecule->atom_count);
    
    /* Inspect each atom with JavaScript canonical format */
    double total_value = 0.0;
    for (size_t i = 0; i < molecule->atom_count; i++) {
        knishio_atom_t *atom = knishio_molecule_get_atom(molecule, i);
        if (atom) {
            const char *isotope_str = isotope_to_string(atom->isotope);
            const char *value_str = atom->value ? atom->value : "null";
            const char *wallet_address = atom->wallet_address ? atom->wallet_address : "unknown";
            
            if (value_str && strlen(value_str) > 0 && strcmp(value_str, "null") != 0) {
                total_value += atof(value_str);
            }
            
            printf("    [%zu] %s: %s (%.16s...) index=%d\n", 
                   i, isotope_str, value_str, wallet_address, atom->index);
        }
    }
    
    const char *balanced = (fabs(total_value) < 0.01) ? "✅ BALANCED" : "❌ UNBALANCED";
    printf("  Total Value: %.1f %s\n", total_value, balanced);
    printf("  Cell Slug: %s\n", molecule->cell_slug ? molecule->cell_slug : "NOT_SET");
    printf("  Status: NOT_SET\n");  // Always show as "NOT_SET" string like JavaScript canonical
}

/* Diagnose validation step-by-step */
static void diagnose_validation(const knishio_molecule_t *molecule, 
                               const knishio_wallet_t *sender_wallet, 
                               const char *name) {
    printf("\n%s🔬 VALIDATING %s STEP-BY-STEP:%s\n", COLOR_BLUE, name, COLOR_RESET);
    
    printf("  Molecule has %zu atoms\n", molecule->atom_count);
    
    if (molecule->atom_count > 0) {
        knishio_atom_t *first_atom = knishio_molecule_get_atom(molecule, 0);
        if (first_atom) {
            printf("  First atom isotope: %s\n", isotope_to_string(first_atom->isotope));
        }
    }
    
    printf("  Molecular hash present: %s\n", molecule->molecular_hash ? "true" : "false");
    printf("  Source wallet provided: %s\n", sender_wallet ? "true" : "false");
    
    /* Check atom indices */
    for (size_t i = 0; i < molecule->atom_count; i++) {
        knishio_atom_t *atom = knishio_molecule_get_atom(molecule, i);
        if (atom) {
            printf("    %s✅ Atom %zu index: %d%s\n", COLOR_GREEN, i, atom->index, COLOR_RESET);
        }
    }
}

/**
 * Test 1: Crypto Test
 * Validates secret generation and bundle hash following JavaScript pattern exactly
 */
static bool test_crypto(test_results_t *results, const cJSON *config) {
    log_message("\n1. Crypto Test", COLOR_BLUE);
    
    /* Get test configuration */
    const cJSON *crypto_config = cJSON_GetObjectItem(config, "crypto");
    if (!crypto_config) {
        results->crypto.error = safe_strdup("Missing crypto configuration");
        return false;
    }
    
    const char *seed = cJSON_GetStringValue(cJSON_GetObjectItem(crypto_config, "seed"));
    const char *expected_secret = cJSON_GetStringValue(cJSON_GetObjectItem(crypto_config, "secret"));
    const char *expected_bundle = cJSON_GetStringValue(cJSON_GetObjectItem(crypto_config, "bundle"));
    
    if (!seed || !expected_secret || !expected_bundle) {
        results->crypto.error = safe_strdup("Invalid crypto configuration");
        return false;
    }
    
    bool success = true;
    char *generated_secret = NULL;
    char *generated_bundle = NULL;
    
    /* Generate secret from seed */
    if (!knishio_generate_secret(seed, 2048, &generated_secret)) {
        results->crypto.error = safe_strdup("Failed to generate secret");
        return false;
    }
    
    printf("  Generated secret length: %zu\n", strlen(generated_secret));
    printf("  First 64 chars: %.64s...\n", generated_secret);
    printf("  Expected length: %zu\n", strlen(expected_secret));
    printf("  Expected first 64: %.64s...\n", expected_secret);
    
    bool secret_match = safe_strcmp(generated_secret, expected_secret);
    log_test("Secret generation (seed: \"TESTSEED\")", secret_match, NULL);
    
    if (!secret_match) {
        success = false;
    }
    
    /* Generate bundle hash (matches JavaScript SDK - only uses secret) */
    if (!knishio_generate_bundle_hash(generated_secret, NULL, NULL, &generated_bundle)) {
        results->crypto.error = safe_strdup("Failed to generate bundle hash");
        free(generated_secret);
        return false;
    }
    
    printf("  Generated bundle: %s\n", generated_bundle);
    printf("  Expected bundle: %s\n", expected_bundle);
    
    bool bundle_match = safe_strcmp(generated_bundle, expected_bundle);
    log_test("Bundle hash generation", bundle_match, NULL);
    
    if (!bundle_match) {
        success = false;
    }
    
    /* Store results */
    results->crypto.passed = success;
    results->crypto.secret = safe_strdup(generated_secret);
    results->crypto.bundle = safe_strdup(generated_bundle);
    results->crypto.expected_secret = safe_strdup(expected_secret);
    results->crypto.expected_bundle = safe_strdup(expected_bundle);
    
    free(generated_secret);
    free(generated_bundle);
    
    return success;
}

/**
 * Test 2: Metadata Creation Test
 * Creates metadata molecule with M and I isotopes following JavaScript pattern exactly
 */
/* Set deterministic per-atom timestamps before signing (mirrors JS setFixedTimestamps).
 * The molecular hash serializes created_at*1000 (ms, see molecule.c update_sponge_with_atom),
 * so a seconds base of 1700000000 + i yields hash timestamps 1700000000000 + i*1000 —
 * byte-identical to the JS reference. Call AFTER all atoms are added, BEFORE generate_hash. */
static void set_canonical_timestamps(knishio_molecule_t *molecule) {
    if (!molecule) return;
    for (size_t i = 0; i < molecule->atom_count; i++) {
        if (molecule->atoms[i]) {
            molecule->atoms[i]->created_at = (time_t)(1700000000L + (long)i);
        }
    }
}

static bool test_meta_creation(test_results_t *results, const cJSON *config) {
    log_message("\n2. Metadata Creation Test", COLOR_BLUE);
    
    /* Get test configuration */
    const cJSON *meta_config = cJSON_GetObjectItem(config, "metaCreation");
    if (!meta_config) {
        results->meta_creation.validation_error = safe_strdup("Missing metaCreation configuration");
        return false;
    }
    
    const char *seed = cJSON_GetStringValue(cJSON_GetObjectItem(meta_config, "seed"));
    const char *token = cJSON_GetStringValue(cJSON_GetObjectItem(meta_config, "token"));
    const char *source_position = cJSON_GetStringValue(cJSON_GetObjectItem(meta_config, "sourcePosition"));
    const char *meta_type = cJSON_GetStringValue(cJSON_GetObjectItem(meta_config, "metaType"));
    const char *meta_id = cJSON_GetStringValue(cJSON_GetObjectItem(meta_config, "metaId"));
    
    if (!seed || !token || !source_position || !meta_type || !meta_id) {
        results->meta_creation.validation_error = safe_strdup("Invalid metaCreation configuration");
        return false;
    }
    
    bool success = false;  /* set only by the final check: a setup failure (goto cleanup) fails the step */
    knishio_wallet_t *source_wallet = NULL;
    knishio_wallet_t *remainder_wallet = NULL;
    knishio_molecule_t *molecule = NULL;
    char *secret = NULL;
    char *bundle = NULL;

    /* Generate secret and bundle */
    if (!knishio_generate_secret(seed, 2048, &secret)) {
        results->meta_creation.validation_error = safe_strdup("Failed to generate secret");
        goto cleanup;
    }
    
    if (!knishio_generate_bundle_hash(secret, NULL, NULL, &bundle)) {
        results->meta_creation.validation_error = safe_strdup("Failed to generate bundle");
        goto cleanup;
    }
    
    /* Create source wallet using new simplified function */
    if (knishio_wallet_create_simple(&source_wallet, secret, token, source_position) != KNISHIO_SUCCESS) {
        results->meta_creation.validation_error = safe_strdup("Failed to create source wallet");
        goto cleanup;
    }
    
    log_test("Source wallet creation", true, NULL);

    /* Create canonical USER remainder wallet (matches JS Wallet.create). Token 'USER'
     * keeps the addContinuId guard off so the canonical bbbb... remainder survives,
     * giving the metadata I-atom a deterministic position/address/pubkey. */
    if (knishio_wallet_create_simple(&remainder_wallet, secret, token,
            "bbbb000000000000cccc111111111111dddd222222222222eeee333333333333") != KNISHIO_SUCCESS) {
        results->meta_creation.validation_error = safe_strdup("Failed to create remainder wallet");
        goto cleanup;
    }

    /* Create molecule */
    if (knishio_molecule_create(&molecule, secret, bundle, source_wallet, remainder_wallet, NULL, KNISHIO_VERSION_STRING) != KNISHIO_SUCCESS) {
        results->meta_creation.validation_error = safe_strdup("Failed to create molecule");
        goto cleanup;
    }
    
    /* Initialize metadata molecule using new high-level function */
    const char* meta_keys[] = {"name", "description"};
    const char* meta_values[] = {"Test Metadata", "This is a test metadata for SDK testing."};
    
    if (knishio_molecule_init_meta(molecule, meta_type, meta_id, meta_keys, meta_values, 2) != KNISHIO_SUCCESS) {
        results->meta_creation.validation_error = safe_strdup("Failed to initialize metadata molecule");
        goto cleanup;
    }
    
    log_test("Metadata molecule initialization", true, NULL);
    
    /* Deterministic per-atom timestamps (must precede hashing) */
    set_canonical_timestamps(molecule);

    /* Generate molecular hash */
    if (knishio_molecule_generate_hash(molecule) != KNISHIO_SUCCESS) {
        results->meta_creation.validation_error = safe_strdup("Failed to generate molecular hash");
        goto cleanup;
    }
    
    /* Sign the molecule */
    if (knishio_molecule_sign(molecule, bundle, false, true) != KNISHIO_SUCCESS) {
        results->meta_creation.validation_error = safe_strdup("Failed to sign molecule");
        goto cleanup;
    }
    
    log_test("Molecule signing", true, NULL);
    
    /* Debug: Inspect molecule before validation */
    inspect_molecule(molecule, "METADATA MOLECULE");
    
    /* Step-by-step validation diagnostic */
    diagnose_validation(molecule, source_wallet, "METADATA MOLECULE");
    
    /* Validate the molecule */
    bool is_valid = false;
    char *validation_error = NULL;
    
    if (knishio_molecule_check(molecule, source_wallet) == KNISHIO_SUCCESS) {
        is_valid = true;
    } else {
        validation_error = safe_strdup("Signature verification failed");
    }
    
    log_test("Molecule validation", is_valid, validation_error);
    
    /* Store serialized molecule for cross-SDK verification */
    char *molecule_json = NULL;
    knishio_error_t json_error = knishio_molecule_to_json(molecule, &molecule_json);
    if (json_error == KNISHIO_SUCCESS && molecule_json) {
        results->molecules_metadata = safe_strdup(molecule_json);
        printf("DEBUG: Stored metadata molecule JSON (length=%zu)\n", strlen(molecule_json));
        free(molecule_json);
    } else {
        printf("DEBUG: Failed to serialize metadata molecule, error=%d\n", json_error);
    }
    
    /* Store test results */
    results->meta_creation.passed = is_valid;
    if (molecule->molecular_hash) {
        results->meta_creation.molecular_hash = safe_strdup(molecule->molecular_hash);
    }
    results->meta_creation.atom_count = (int)molecule->atom_count;
    results->meta_creation.validation_error = validation_error;
    
    success = is_valid;

cleanup:
    if (source_wallet) knishio_wallet_free(source_wallet);
    if (remainder_wallet) knishio_wallet_free(remainder_wallet);
    if (molecule) knishio_molecule_free(molecule);
    if (secret) free(secret);
    if (bundle) free(bundle);
    return success;
}

/**
 * Test C1: Token Creation Test
 * C-isotope atom (issue new token) + ContinuID I-atom, following JavaScript initTokenCreation.
 */
static bool test_token_creation(test_results_t *results, const cJSON *config) {
    log_message("\nC1. Token Creation Test", COLOR_BLUE);

    const cJSON *tc = cJSON_GetObjectItem(config, "tokenCreation");
    if (!tc) {
        results->token_creation.validation_error = safe_strdup("Missing tokenCreation configuration");
        return false;
    }

    const char *source_seed = cJSON_GetStringValue(cJSON_GetObjectItem(tc, "sourceSeed"));
    const char *recipient_seed = cJSON_GetStringValue(cJSON_GetObjectItem(tc, "recipientSeed"));
    const char *source_token = cJSON_GetStringValue(cJSON_GetObjectItem(tc, "sourceToken"));
    const char *new_token = cJSON_GetStringValue(cJSON_GetObjectItem(tc, "newToken"));
    const char *source_position = cJSON_GetStringValue(cJSON_GetObjectItem(tc, "sourcePosition"));
    const char *recipient_position = cJSON_GetStringValue(cJSON_GetObjectItem(tc, "recipientPosition"));
    cJSON *amount_item = cJSON_GetObjectItem(tc, "amount");

    if (!source_seed || !recipient_seed || !source_token || !new_token || !source_position || !recipient_position || !amount_item) {
        results->token_creation.validation_error = safe_strdup("Invalid tokenCreation configuration");
        return false;
    }

    /* Amount as a string (the C-atom value); JS hashes 1000000 -> "1000000". */
    char amount_str[32];
    snprintf(amount_str, sizeof(amount_str), "%lld", (long long)cJSON_GetNumberValue(amount_item));

    bool success = false;  /* set only by the final check: a setup failure (goto cleanup) fails the step */
    knishio_wallet_t *source_wallet = NULL;
    knishio_wallet_t *recipient_wallet = NULL;
    knishio_wallet_t *remainder_wallet = NULL;
    knishio_molecule_t *molecule = NULL;
    char *source_secret = NULL;
    char *recipient_secret = NULL;
    char *bundle = NULL;

    if (!knishio_generate_secret(source_seed, 2048, &source_secret)) {
        results->token_creation.validation_error = safe_strdup("Failed to generate source secret");
        goto cleanup;
    }
    if (!knishio_generate_bundle_hash(source_secret, NULL, NULL, &bundle)) {
        results->token_creation.validation_error = safe_strdup("Failed to generate bundle");
        goto cleanup;
    }
    if (!knishio_generate_secret(recipient_seed, 2048, &recipient_secret)) {
        results->token_creation.validation_error = safe_strdup("Failed to generate recipient secret");
        goto cleanup;
    }

    if (knishio_wallet_create_simple(&source_wallet, source_secret, source_token, source_position) != KNISHIO_SUCCESS) {
        results->token_creation.validation_error = safe_strdup("Failed to create source wallet");
        goto cleanup;
    }
    log_test("Source wallet creation", true, NULL);

    if (knishio_wallet_create_simple(&recipient_wallet, recipient_secret, new_token, recipient_position) != KNISHIO_SUCCESS) {
        results->token_creation.validation_error = safe_strdup("Failed to create recipient wallet");
        goto cleanup;
    }
    log_test("Recipient wallet creation", true, NULL);

    /* Canonical USER remainder (token 'USER' keeps the ContinuID guard off -> bbbb... survives). */
    if (knishio_wallet_create_simple(&remainder_wallet, source_secret, source_token,
            "bbbb000000000000cccc111111111111dddd222222222222eeee333333333333") != KNISHIO_SUCCESS) {
        results->token_creation.validation_error = safe_strdup("Failed to create remainder wallet");
        goto cleanup;
    }

    if (knishio_molecule_create(&molecule, source_secret, bundle, source_wallet, remainder_wallet, NULL, KNISHIO_VERSION_STRING) != KNISHIO_SUCCESS) {
        results->token_creation.validation_error = safe_strdup("Failed to create molecule");
        goto cleanup;
    }

    /* Token meta in JS insertion order [name, fungibility, supply, decimals] (hardcoded to
     * preserve order — cJSON object iteration would not guarantee it). */
    {
        const char* token_meta_keys[] = {"name", "fungibility", "supply", "decimals"};
        const char* token_meta_values[] = {"Test Token", "fungible", "limited", "0"};
        if (knishio_molecule_init_token_creation(molecule, recipient_wallet, amount_str, token_meta_keys, token_meta_values, 4) != KNISHIO_SUCCESS) {
            results->token_creation.validation_error = safe_strdup("Failed to initialize token creation molecule");
            goto cleanup;
        }
    }
    log_test("Token creation initialization", true, NULL);

    set_canonical_timestamps(molecule);

    if (knishio_molecule_generate_hash(molecule) != KNISHIO_SUCCESS) {
        results->token_creation.validation_error = safe_strdup("Failed to generate molecular hash");
        goto cleanup;
    }
    if (knishio_molecule_sign(molecule, bundle, false, true) != KNISHIO_SUCCESS) {
        results->token_creation.validation_error = safe_strdup("Failed to sign molecule");
        goto cleanup;
    }
    log_test("Molecule signing", true, NULL);

    inspect_molecule(molecule, "TOKEN CREATION MOLECULE");
    diagnose_validation(molecule, source_wallet, "TOKEN CREATION MOLECULE");

    bool is_valid = false;
    char *validation_error = NULL;
    if (knishio_molecule_check(molecule, source_wallet) == KNISHIO_SUCCESS) {
        is_valid = true;
    } else {
        validation_error = safe_strdup("Signature verification failed");
    }
    log_test("Molecule validation", is_valid, validation_error);

    char *molecule_json = NULL;
    if (knishio_molecule_to_json(molecule, &molecule_json) == KNISHIO_SUCCESS && molecule_json) {
        results->molecules_token_creation = safe_strdup(molecule_json);
        free(molecule_json);
    }

    results->token_creation.passed = is_valid;
    if (molecule->molecular_hash) {
        results->token_creation.molecular_hash = safe_strdup(molecule->molecular_hash);
    }
    results->token_creation.atom_count = (int)molecule->atom_count;
    results->token_creation.validation_error = validation_error;

    success = is_valid;

cleanup:
    if (source_wallet) knishio_wallet_free(source_wallet);
    if (recipient_wallet) knishio_wallet_free(recipient_wallet);
    if (remainder_wallet) knishio_wallet_free(remainder_wallet);
    if (molecule) knishio_molecule_free(molecule);
    if (source_secret) free(source_secret);
    if (recipient_secret) free(recipient_secret);
    if (bundle) free(bundle);
    return success;
}

/**
 * Test C2: Wallet Creation Test
 * C-isotope atom (metaType "wallet") defining a new wallet + ContinuID I-atom (initWalletCreation).
 */
static bool test_wallet_creation(test_results_t *results, const cJSON *config) {
    log_message("\nC2. Wallet Creation Test", COLOR_BLUE);

    const cJSON *wc = cJSON_GetObjectItem(config, "walletCreation");
    if (!wc) {
        results->wallet_creation.validation_error = safe_strdup("Missing walletCreation configuration");
        return false;
    }

    const char *source_seed = cJSON_GetStringValue(cJSON_GetObjectItem(wc, "sourceSeed"));
    const char *new_wallet_seed = cJSON_GetStringValue(cJSON_GetObjectItem(wc, "newWalletSeed"));
    const char *source_token = cJSON_GetStringValue(cJSON_GetObjectItem(wc, "sourceToken"));
    const char *new_token = cJSON_GetStringValue(cJSON_GetObjectItem(wc, "newToken"));
    const char *source_position = cJSON_GetStringValue(cJSON_GetObjectItem(wc, "sourcePosition"));
    const char *new_wallet_position = cJSON_GetStringValue(cJSON_GetObjectItem(wc, "newWalletPosition"));

    if (!source_seed || !new_wallet_seed || !source_token || !new_token || !source_position || !new_wallet_position) {
        results->wallet_creation.validation_error = safe_strdup("Invalid walletCreation configuration");
        return false;
    }

    bool success = false;  /* set only by the final check: a setup failure (goto cleanup) fails the step */
    knishio_wallet_t *source_wallet = NULL;
    knishio_wallet_t *new_wallet = NULL;
    knishio_wallet_t *remainder_wallet = NULL;
    knishio_molecule_t *molecule = NULL;
    char *source_secret = NULL;
    char *new_wallet_secret = NULL;
    char *bundle = NULL;

    if (!knishio_generate_secret(source_seed, 2048, &source_secret)) {
        results->wallet_creation.validation_error = safe_strdup("Failed to generate source secret");
        goto cleanup;
    }
    if (!knishio_generate_bundle_hash(source_secret, NULL, NULL, &bundle)) {
        results->wallet_creation.validation_error = safe_strdup("Failed to generate bundle");
        goto cleanup;
    }
    if (!knishio_generate_secret(new_wallet_seed, 2048, &new_wallet_secret)) {
        results->wallet_creation.validation_error = safe_strdup("Failed to generate new wallet secret");
        goto cleanup;
    }

    if (knishio_wallet_create_simple(&source_wallet, source_secret, source_token, source_position) != KNISHIO_SUCCESS) {
        results->wallet_creation.validation_error = safe_strdup("Failed to create source wallet");
        goto cleanup;
    }
    log_test("Source wallet creation", true, NULL);

    if (knishio_wallet_create_simple(&new_wallet, new_wallet_secret, new_token, new_wallet_position) != KNISHIO_SUCCESS) {
        results->wallet_creation.validation_error = safe_strdup("Failed to create new wallet");
        goto cleanup;
    }
    log_test("New wallet creation", true, NULL);

    if (knishio_wallet_create_simple(&remainder_wallet, source_secret, source_token,
            "bbbb000000000000cccc111111111111dddd222222222222eeee333333333333") != KNISHIO_SUCCESS) {
        results->wallet_creation.validation_error = safe_strdup("Failed to create remainder wallet");
        goto cleanup;
    }

    if (knishio_molecule_create(&molecule, source_secret, bundle, source_wallet, remainder_wallet, NULL, KNISHIO_VERSION_STRING) != KNISHIO_SUCCESS) {
        results->wallet_creation.validation_error = safe_strdup("Failed to create molecule");
        goto cleanup;
    }

    if (knishio_molecule_init_wallet_creation(molecule, new_wallet, NULL, NULL, 0) != KNISHIO_SUCCESS) {
        results->wallet_creation.validation_error = safe_strdup("Failed to initialize wallet creation molecule");
        goto cleanup;
    }
    log_test("Wallet creation initialization", true, NULL);

    set_canonical_timestamps(molecule);

    if (knishio_molecule_generate_hash(molecule) != KNISHIO_SUCCESS) {
        results->wallet_creation.validation_error = safe_strdup("Failed to generate molecular hash");
        goto cleanup;
    }
    if (knishio_molecule_sign(molecule, bundle, false, true) != KNISHIO_SUCCESS) {
        results->wallet_creation.validation_error = safe_strdup("Failed to sign molecule");
        goto cleanup;
    }
    log_test("Molecule signing", true, NULL);

    inspect_molecule(molecule, "WALLET CREATION MOLECULE");
    diagnose_validation(molecule, source_wallet, "WALLET CREATION MOLECULE");

    bool is_valid = false;
    char *validation_error = NULL;
    if (knishio_molecule_check(molecule, source_wallet) == KNISHIO_SUCCESS) {
        is_valid = true;
    } else {
        validation_error = safe_strdup("Signature verification failed");
    }
    log_test("Molecule validation", is_valid, validation_error);

    char *molecule_json = NULL;
    if (knishio_molecule_to_json(molecule, &molecule_json) == KNISHIO_SUCCESS && molecule_json) {
        results->molecules_wallet_creation = safe_strdup(molecule_json);
        free(molecule_json);
    }

    results->wallet_creation.passed = is_valid;
    if (molecule->molecular_hash) {
        results->wallet_creation.molecular_hash = safe_strdup(molecule->molecular_hash);
    }
    results->wallet_creation.atom_count = (int)molecule->atom_count;
    results->wallet_creation.validation_error = validation_error;

    success = is_valid;

cleanup:
    if (source_wallet) knishio_wallet_free(source_wallet);
    if (new_wallet) knishio_wallet_free(new_wallet);
    if (remainder_wallet) knishio_wallet_free(remainder_wallet);
    if (molecule) knishio_molecule_free(molecule);
    if (source_secret) free(source_secret);
    if (new_wallet_secret) free(new_wallet_secret);
    if (bundle) free(bundle);
    return success;
}

/**
 * Test C3: Shadow Wallet Claim Test
 * C-isotope atom (meta [shadowWalletClaim, then 7 wallet* keys]) + ContinuID I-atom
 * (initShadowWalletClaim).
 */
static bool test_shadow_wallet_claim(test_results_t *results, const cJSON *config) {
    log_message("\nC3. Shadow Wallet Claim Test", COLOR_BLUE);

    const cJSON *sc = cJSON_GetObjectItem(config, "shadowWalletClaim");
    if (!sc) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Missing shadowWalletClaim configuration");
        return false;
    }

    const char *source_seed = cJSON_GetStringValue(cJSON_GetObjectItem(sc, "sourceSeed"));
    const char *claim_seed = cJSON_GetStringValue(cJSON_GetObjectItem(sc, "claimSeed"));
    const char *source_token = cJSON_GetStringValue(cJSON_GetObjectItem(sc, "sourceToken"));
    const char *claim_token = cJSON_GetStringValue(cJSON_GetObjectItem(sc, "claimToken"));
    const char *source_position = cJSON_GetStringValue(cJSON_GetObjectItem(sc, "sourcePosition"));
    const char *claim_position = cJSON_GetStringValue(cJSON_GetObjectItem(sc, "claimPosition"));

    if (!source_seed || !claim_seed || !source_token || !claim_token || !source_position || !claim_position) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Invalid shadowWalletClaim configuration");
        return false;
    }

    bool success = false;  /* set only by the final check: a setup failure (goto cleanup) fails the step */
    knishio_wallet_t *source_wallet = NULL;
    knishio_wallet_t *claim_wallet = NULL;
    knishio_wallet_t *remainder_wallet = NULL;
    knishio_molecule_t *molecule = NULL;
    char *source_secret = NULL;
    char *claim_secret = NULL;
    char *bundle = NULL;

    if (!knishio_generate_secret(source_seed, 2048, &source_secret)) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Failed to generate source secret");
        goto cleanup;
    }
    if (!knishio_generate_bundle_hash(source_secret, NULL, NULL, &bundle)) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Failed to generate bundle");
        goto cleanup;
    }
    if (!knishio_generate_secret(claim_seed, 2048, &claim_secret)) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Failed to generate claim secret");
        goto cleanup;
    }

    if (knishio_wallet_create_simple(&source_wallet, source_secret, source_token, source_position) != KNISHIO_SUCCESS) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Failed to create source wallet");
        goto cleanup;
    }
    log_test("Source wallet creation", true, NULL);

    if (knishio_wallet_create_simple(&claim_wallet, claim_secret, claim_token, claim_position) != KNISHIO_SUCCESS) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Failed to create claim wallet");
        goto cleanup;
    }
    log_test("Claim wallet creation", true, NULL);

    if (knishio_wallet_create_simple(&remainder_wallet, source_secret, source_token,
            "bbbb000000000000cccc111111111111dddd222222222222eeee333333333333") != KNISHIO_SUCCESS) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Failed to create remainder wallet");
        goto cleanup;
    }

    if (knishio_molecule_create(&molecule, source_secret, bundle, source_wallet, remainder_wallet, NULL, KNISHIO_VERSION_STRING) != KNISHIO_SUCCESS) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Failed to create molecule");
        goto cleanup;
    }

    if (knishio_molecule_init_shadow_wallet_claim(molecule, claim_wallet) != KNISHIO_SUCCESS) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Failed to initialize shadow wallet claim molecule");
        goto cleanup;
    }
    log_test("Shadow wallet claim initialization", true, NULL);

    set_canonical_timestamps(molecule);

    if (knishio_molecule_generate_hash(molecule) != KNISHIO_SUCCESS) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Failed to generate molecular hash");
        goto cleanup;
    }
    if (knishio_molecule_sign(molecule, bundle, false, true) != KNISHIO_SUCCESS) {
        results->shadow_wallet_claim.validation_error = safe_strdup("Failed to sign molecule");
        goto cleanup;
    }
    log_test("Molecule signing", true, NULL);

    inspect_molecule(molecule, "SHADOW WALLET CLAIM MOLECULE");
    diagnose_validation(molecule, source_wallet, "SHADOW WALLET CLAIM MOLECULE");

    bool is_valid = false;
    char *validation_error = NULL;
    if (knishio_molecule_check(molecule, source_wallet) == KNISHIO_SUCCESS) {
        is_valid = true;
    } else {
        validation_error = safe_strdup("Signature verification failed");
    }
    log_test("Molecule validation", is_valid, validation_error);

    char *molecule_json = NULL;
    if (knishio_molecule_to_json(molecule, &molecule_json) == KNISHIO_SUCCESS && molecule_json) {
        results->molecules_shadow_wallet_claim = safe_strdup(molecule_json);
        free(molecule_json);
    }

    results->shadow_wallet_claim.passed = is_valid;
    if (molecule->molecular_hash) {
        results->shadow_wallet_claim.molecular_hash = safe_strdup(molecule->molecular_hash);
    }
    results->shadow_wallet_claim.atom_count = (int)molecule->atom_count;
    results->shadow_wallet_claim.validation_error = validation_error;

    success = is_valid;

cleanup:
    if (source_wallet) knishio_wallet_free(source_wallet);
    if (claim_wallet) knishio_wallet_free(claim_wallet);
    if (remainder_wallet) knishio_wallet_free(remainder_wallet);
    if (molecule) knishio_molecule_free(molecule);
    if (source_secret) free(source_secret);
    if (claim_secret) free(claim_secret);
    if (bundle) free(bundle);
    return success;
}

/**
 * Test 3: Simple Transfer Test
 * Creates value transfer with no remainder following JavaScript pattern exactly
 */
static bool test_simple_transfer(test_results_t *results, const cJSON *config) {
    log_message("\n3. Simple Transfer Test", COLOR_BLUE);
    
    /* Get test configuration */
    const cJSON *transfer_config = cJSON_GetObjectItem(config, "simpleTransfer");
    if (!transfer_config) {
        results->simple_transfer.validation_error = safe_strdup("Missing simpleTransfer configuration");
        return false;
    }
    
    const char *source_seed = cJSON_GetStringValue(cJSON_GetObjectItem(transfer_config, "sourceSeed"));
    const char *recipient_seed = cJSON_GetStringValue(cJSON_GetObjectItem(transfer_config, "recipientSeed"));
    const char *token = cJSON_GetStringValue(cJSON_GetObjectItem(transfer_config, "token"));
    const char *source_position = cJSON_GetStringValue(cJSON_GetObjectItem(transfer_config, "sourcePosition"));
    const char *recipient_position = cJSON_GetStringValue(cJSON_GetObjectItem(transfer_config, "recipientPosition"));
    int balance = (int)cJSON_GetNumberValue(cJSON_GetObjectItem(transfer_config, "balance"));
    int amount = (int)cJSON_GetNumberValue(cJSON_GetObjectItem(transfer_config, "amount"));
    
    bool success = false;  /* set only by the final check: a setup failure (goto cleanup) fails the step */
    knishio_wallet_t *source_wallet = NULL;
    knishio_wallet_t *recipient_wallet = NULL;
    knishio_molecule_t *molecule = NULL;
    char *source_secret = NULL;
    char *recipient_secret = NULL;
    char *source_bundle = NULL;
    
    /* Create source wallet */
    if (!knishio_generate_secret(source_seed, 2048, &source_secret)) {
        results->simple_transfer.validation_error = safe_strdup("Failed to generate source secret");
        goto cleanup;
    }
    
    if (knishio_wallet_create_simple(&source_wallet, source_secret, token, source_position) != KNISHIO_SUCCESS) {
        results->simple_transfer.validation_error = safe_strdup("Failed to create source wallet");
        goto cleanup;
    }
    
    /* Set balance manually for testing */
    source_wallet->balance = balance;
    log_test("Source wallet creation", true, NULL);
    
    /* Create recipient wallet */
    if (!knishio_generate_secret(recipient_seed, 2048, &recipient_secret)) {
        results->simple_transfer.validation_error = safe_strdup("Failed to generate recipient secret");
        goto cleanup;
    }
    
    if (knishio_wallet_create_simple(&recipient_wallet, recipient_secret, token, recipient_position) != KNISHIO_SUCCESS) {
        results->simple_transfer.validation_error = safe_strdup("Failed to create recipient wallet");
        goto cleanup;
    }
    
    log_test("Recipient wallet creation", true, NULL);
    
    /* Generate source bundle */
    if (!knishio_generate_bundle_hash(source_secret, NULL, NULL, &source_bundle)) {
        results->simple_transfer.validation_error = safe_strdup("Failed to generate source bundle");
        goto cleanup;
    }
    
    /* Create remainder wallet at the canonical fixed position (matches JS createFixedRemainderWallet) */
    knishio_wallet_t *remainder_wallet = NULL;
    char *remainder_position = knishio_strdup("bbbb000000000000cccc111111111111dddd222222222222eeee333333333333");
    if (!remainder_position) {
        results->simple_transfer.validation_error = safe_strdup("Failed to allocate remainder position");
        goto cleanup;
    }

    if (knishio_wallet_create_simple(&remainder_wallet, source_secret, token, remainder_position) != KNISHIO_SUCCESS) {
        results->simple_transfer.validation_error = safe_strdup("Failed to create remainder wallet");
        free(remainder_position);
        goto cleanup;
    }
    
    free(remainder_position);
    
    /* Create molecule for value transfer (with remainder wallet like JavaScript) */
    if (knishio_molecule_create(&molecule, source_secret, source_bundle, source_wallet, remainder_wallet, NULL, KNISHIO_VERSION_STRING) != KNISHIO_SUCCESS) {
        results->simple_transfer.validation_error = safe_strdup("Failed to create molecule");
        goto cleanup;
    }
    
    /* Initialize value transfer using new high-level function */
    if (knishio_molecule_init_value(molecule, recipient_wallet, amount) != KNISHIO_SUCCESS) {
        results->simple_transfer.validation_error = safe_strdup("Failed to initialize value transfer");
        goto cleanup;
    }
    
    log_test("Value transfer initialization", true, NULL);
    
    /* Generate molecular hash */
    set_canonical_timestamps(molecule);
    if (knishio_molecule_generate_hash(molecule) != KNISHIO_SUCCESS) {
        results->simple_transfer.validation_error = safe_strdup("Failed to generate molecular hash");
        goto cleanup;
    }
    
    /* Sign the molecule */
    if (knishio_molecule_sign(molecule, source_bundle, false, true) != KNISHIO_SUCCESS) {
        results->simple_transfer.validation_error = safe_strdup("Failed to sign molecule");
        goto cleanup;
    }
    
    log_test("Molecule signing", true, NULL);
    
    /* Debug: Inspect molecule before validation */
    inspect_molecule(molecule, "SIMPLE TRANSFER MOLECULE");
    
    /* Validate the molecule */
    bool is_valid = false;
    char *validation_error = NULL;
    
    if (knishio_molecule_check(molecule, source_wallet) == KNISHIO_SUCCESS) {
        is_valid = true;
    } else {
        validation_error = safe_strdup("Signature verification failed");
    }
    
    log_test("Molecule validation", is_valid, validation_error);
    
    /* Store serialized molecule */
    char *molecule_json = NULL;
    knishio_error_t json_error = knishio_molecule_to_json(molecule, &molecule_json);
    if (json_error == KNISHIO_SUCCESS && molecule_json) {
        results->molecules_simple_transfer = safe_strdup(molecule_json);
        printf("DEBUG: Stored simple transfer molecule JSON (length=%zu)\n", strlen(molecule_json));
        free(molecule_json);
    } else {
        printf("DEBUG: Failed to serialize simple transfer molecule, error=%d\n", json_error);
    }
    
    /* Store test results */
    results->simple_transfer.passed = is_valid;
    if (molecule->molecular_hash) {
        results->simple_transfer.molecular_hash = safe_strdup(molecule->molecular_hash);
    }
    results->simple_transfer.atom_count = (int)molecule->atom_count;
    results->simple_transfer.validation_error = validation_error;
    
    success = is_valid;

cleanup:
    if (source_wallet) knishio_wallet_free(source_wallet);
    if (recipient_wallet) knishio_wallet_free(recipient_wallet);
    if (remainder_wallet) knishio_wallet_free(remainder_wallet);
    if (molecule) knishio_molecule_free(molecule);
    if (source_secret) free(source_secret);
    if (recipient_secret) free(recipient_secret);
    if (source_bundle) free(source_bundle);
    return success;
}

/**
 * Test 4: Complex Transfer Test
 * Creates value transfer with remainder following JavaScript pattern exactly
 */
static bool test_complex_transfer(test_results_t *results, const cJSON *config) {
    log_message("\n4. Complex Transfer Test", COLOR_BLUE);
    
    /* Get test configuration */
    const cJSON *transfer_config = cJSON_GetObjectItem(config, "complexTransfer");
    if (!transfer_config) {
        results->complex_transfer.validation_error = safe_strdup("Missing complexTransfer configuration");
        return false;
    }
    
    const char *source_seed = cJSON_GetStringValue(cJSON_GetObjectItem(transfer_config, "sourceSeed"));
    const char *recipient_seed = cJSON_GetStringValue(cJSON_GetObjectItem(transfer_config, "recipient1Seed"));
    const char *token = cJSON_GetStringValue(cJSON_GetObjectItem(transfer_config, "token"));
    const char *source_position = cJSON_GetStringValue(cJSON_GetObjectItem(transfer_config, "sourcePosition"));
    const char *recipient_position = cJSON_GetStringValue(cJSON_GetObjectItem(transfer_config, "recipient1Position"));
    int balance = (int)cJSON_GetNumberValue(cJSON_GetObjectItem(transfer_config, "sourceBalance"));
    int amount = (int)cJSON_GetNumberValue(cJSON_GetObjectItem(transfer_config, "amount1"));
    
    bool success = false;  /* set only by the final check: a setup failure (goto cleanup) fails the step */
    knishio_wallet_t *source_wallet = NULL;
    knishio_wallet_t *recipient_wallet = NULL;
    knishio_wallet_t *remainder_wallet = NULL;
    knishio_molecule_t *molecule = NULL;
    char *source_secret = NULL;
    char *recipient_secret = NULL;
    char *source_bundle = NULL;
    
    /* Create source wallet */
    if (!knishio_generate_secret(source_seed, 2048, &source_secret)) {
        results->complex_transfer.validation_error = safe_strdup("Failed to generate source secret");
        goto cleanup;
    }
    
    if (knishio_wallet_create_simple(&source_wallet, source_secret, token, source_position) != KNISHIO_SUCCESS) {
        results->complex_transfer.validation_error = safe_strdup("Failed to create source wallet");
        goto cleanup;
    }
    
    /* Set balance manually for testing */
    source_wallet->balance = balance;
    log_test("Source wallet creation", true, NULL);
    
    /* Create remainder wallet with fixed position (matches JavaScript pattern) */
    const char *remainder_position = "bbbb000000000000cccc111111111111dddd222222222222eeee333333333333";
    if (knishio_wallet_create_simple(&remainder_wallet, source_secret, token, remainder_position) != KNISHIO_SUCCESS) {
        results->complex_transfer.validation_error = safe_strdup("Failed to create remainder wallet");
        goto cleanup;
    }
    
    log_test("Remainder wallet creation", true, NULL);
    
    /* Create recipient wallet */
    if (!knishio_generate_secret(recipient_seed, 2048, &recipient_secret)) {
        results->complex_transfer.validation_error = safe_strdup("Failed to generate recipient secret");
        goto cleanup;
    }
    
    if (knishio_wallet_create_simple(&recipient_wallet, recipient_secret, token, recipient_position) != KNISHIO_SUCCESS) {
        results->complex_transfer.validation_error = safe_strdup("Failed to create recipient wallet");
        goto cleanup;
    }
    
    log_test("Recipient wallet creation", true, NULL);
    
    /* Generate source bundle */
    if (!knishio_generate_bundle_hash(source_secret, NULL, NULL, &source_bundle)) {
        results->complex_transfer.validation_error = safe_strdup("Failed to generate source bundle");
        goto cleanup;
    }
    
    /* Create molecule for value transfer with remainder */
    if (knishio_molecule_create(&molecule, source_secret, source_bundle, source_wallet, remainder_wallet, NULL, KNISHIO_VERSION_STRING) != KNISHIO_SUCCESS) {
        results->complex_transfer.validation_error = safe_strdup("Failed to create molecule");
        goto cleanup;
    }
    
    /* Initialize value transfer with remainder using new high-level function */
    if (knishio_molecule_init_value(molecule, recipient_wallet, amount) != KNISHIO_SUCCESS) {
        results->complex_transfer.validation_error = safe_strdup("Failed to initialize value transfer");
        goto cleanup;
    }
    
    log_test("Value transfer with remainder initialization", true, NULL);
    
    /* Generate molecular hash */
    set_canonical_timestamps(molecule);
    if (knishio_molecule_generate_hash(molecule) != KNISHIO_SUCCESS) {
        results->complex_transfer.validation_error = safe_strdup("Failed to generate molecular hash");
        goto cleanup;
    }
    
    /* Sign the molecule */
    if (knishio_molecule_sign(molecule, source_bundle, false, true) != KNISHIO_SUCCESS) {
        results->complex_transfer.validation_error = safe_strdup("Failed to sign molecule");
        goto cleanup;
    }
    
    log_test("Molecule signing", true, NULL);
    
    /* Debug: Inspect molecule before validation */
    inspect_molecule(molecule, "COMPLEX TRANSFER MOLECULE");
    
    /* Step-by-step validation diagnostic */
    diagnose_validation(molecule, source_wallet, "COMPLEX TRANSFER MOLECULE");
    
    /* Validate the molecule */
    bool is_valid = false;
    char *validation_error = NULL;
    
    if (knishio_molecule_check(molecule, source_wallet) == KNISHIO_SUCCESS) {
        is_valid = true;
    } else {
        validation_error = safe_strdup("Signature verification failed");
    }
    
    log_test("Molecule validation", is_valid, validation_error);
    
    /* Store serialized molecule */
    char *molecule_json = NULL;
    knishio_error_t json_error = knishio_molecule_to_json(molecule, &molecule_json);
    if (json_error == KNISHIO_SUCCESS && molecule_json) {
        results->molecules_complex_transfer = safe_strdup(molecule_json);
        printf("DEBUG: Stored complex transfer molecule JSON (length=%zu)\n", strlen(molecule_json));
        free(molecule_json);
    } else {
        printf("DEBUG: Failed to serialize complex transfer molecule, error=%d\n", json_error);
    }
    
    /* Store test results */
    results->complex_transfer.passed = is_valid;
    if (molecule->molecular_hash) {
        results->complex_transfer.molecular_hash = safe_strdup(molecule->molecular_hash);
    }
    results->complex_transfer.atom_count = (int)molecule->atom_count;
    results->complex_transfer.has_remainder = true;
    results->complex_transfer.validation_error = validation_error;
    
    success = is_valid;

cleanup:
    if (source_wallet) knishio_wallet_free(source_wallet);
    if (recipient_wallet) knishio_wallet_free(recipient_wallet);
    if (remainder_wallet) knishio_wallet_free(remainder_wallet);
    if (molecule) knishio_molecule_free(molecule);
    if (source_secret) free(source_secret);
    if (recipient_secret) free(recipient_secret);
    if (source_bundle) free(source_bundle);
    return success;
}

/**
 * Test 5: ML-KEM768 Encryption Test
 * Tests post-quantum encryption/decryption compatibility following JavaScript pattern exactly
 */
static bool test_mlkem768(test_results_t *results, const cJSON *config) {
    log_message("\n5. ML-KEM768 Encryption Test", COLOR_BLUE);
    
    /* Get test configuration */
    const cJSON *mlkem_config = cJSON_GetObjectItem(config, "mlkem768");
    if (!mlkem_config) {
        results->mlkem768.error = safe_strdup("Missing mlkem768 configuration");
        return false;
    }
    
    const char *seed = cJSON_GetStringValue(cJSON_GetObjectItem(mlkem_config, "seed"));
    const char *token = cJSON_GetStringValue(cJSON_GetObjectItem(mlkem_config, "token"));
    const char *position = cJSON_GetStringValue(cJSON_GetObjectItem(mlkem_config, "position"));
    const char *plaintext = cJSON_GetStringValue(cJSON_GetObjectItem(mlkem_config, "plaintext"));
    
    if (!seed || !token || !position || !plaintext) {
        results->mlkem768.error = safe_strdup("Invalid mlkem768 configuration");
        return false;
    }
    
    bool success = false;  /* set only by the final check: a setup failure (goto cleanup) fails the step */
    char *secret = NULL;
    char *bundle = NULL;
    knishio_wallet_t *encryption_wallet = NULL;
    knishio_mlkem_keypair_t keypair = {0};
    uint8_t *ciphertext = NULL;
    uint8_t *decrypted_text = NULL;
    size_t ciphertext_len = 0;
    size_t decrypted_len = 0;
    char *public_key_hex = NULL;
    char *encrypted_data_json = NULL;
    
    /* Create encryption wallet from seed (following JavaScript pattern) */
    if (!knishio_generate_secret(seed, 2048, &secret)) {
        results->mlkem768.error = safe_strdup("Failed to generate secret");
        return false;
    }
    
    if (!knishio_generate_bundle_hash(secret, NULL, NULL, &bundle)) {
        results->mlkem768.error = safe_strdup("Failed to generate bundle");
        goto cleanup;
    }
    
    if (knishio_wallet_create_simple(&encryption_wallet, secret, token, position) != KNISHIO_SUCCESS) {
        results->mlkem768.error = safe_strdup("Failed to create encryption wallet");
        goto cleanup;
    }
    
    log_test("Encryption wallet creation", true, NULL);
    
    /* Generate ML-KEM768 seed following JavaScript pattern exactly */
    /* JavaScript: const seedHex = generateSecret(this.key, 128) → 128 hex chars = 64 bytes */
    char *seed_hex = NULL;
    if (!knishio_generate_secret(encryption_wallet->private_key, 128, &seed_hex)) {
        results->mlkem768.error = safe_strdup("Failed to generate ML-KEM768 seed");
        goto cleanup;
    }

    /* Verify seed length matches JavaScript output (128 hex chars = 64 bytes) */
    if (!seed_hex || strlen(seed_hex) != 128) {
        results->mlkem768.error = safe_strdup("Invalid ML-KEM768 seed length (expected 128 hex chars)");
        if (seed_hex) free(seed_hex);
        goto cleanup;
    }

    /* Convert 128 hex chars to the full 64-byte (d||z) seed (matches JS Wallet.initializeMLKEM) */
    uint8_t seed_bytes[64];
    for (int i = 0; i < 64; i++) {
        char hex_pair[3] = {seed_hex[i*2], seed_hex[i*2+1], '\0'};
        seed_bytes[i] = (uint8_t)strtol(hex_pair, NULL, 16);
    }
    
    free(seed_hex); // Clean up seed
    
    /* Generate key pair from deterministic seed */
    if (knishio_mlkem_keypair_from_seed(&keypair, seed_bytes, 64, KNISHIO_MLKEM_768) != KNISHIO_SUCCESS) {
        results->mlkem768.error = safe_strdup("Failed to generate ML-KEM768 key pair from seed");
        goto cleanup;
    }
    
    /* Convert public key to base64 for storage (matching Noble crypto format) */
    size_t pk_len = keypair.public_key_len ? keypair.public_key_len : 1184;
    if (!knishio_base64_encode(keypair.public_key, pk_len, &public_key_hex)) {
        results->mlkem768.error = safe_strdup("Failed to convert public key to base64");
        goto cleanup;
    }
    
    bool public_key_generated = (public_key_hex != NULL);
    log_test("ML-KEM768 public key generation", public_key_generated, NULL);

    /* Encapsulate to get KEM ciphertext and shared secret (JavaScript SDK pattern) */
    knishio_mlkem_ciphertext_t kem_ciphertext;
    knishio_mlkem_shared_secret_t shared_secret;

    if (knishio_mlkem_encapsulate(keypair.public_key, keypair.public_key_len, &kem_ciphertext, &shared_secret) != KNISHIO_SUCCESS) {
        results->mlkem768.error = safe_strdup("Failed to encapsulate shared secret");
        goto cleanup;
    }

    /* Wrap message in JSON for cross-SDK compatibility (JavaScript SDK pattern) */
    cJSON *message_json = cJSON_CreateString(plaintext);
    char *json_message = cJSON_PrintUnformatted(message_json);
    cJSON_Delete(message_json);

    if (!json_message) {
        results->mlkem768.error = safe_strdup("Failed to create JSON message");
        goto cleanup;
    }

    /* Encrypt JSON-wrapped message using AES-256-GCM with shared secret (JavaScript SDK pattern) */
    uint8_t *encrypted_message = NULL;
    size_t encrypted_message_len = 0;

    if (knishio_aes_gcm_encrypt((const uint8_t*)json_message, strlen(json_message),
                                shared_secret.shared_secret,
                                &encrypted_message, &encrypted_message_len) != KNISHIO_SUCCESS) {
        results->mlkem768.error = safe_strdup("Failed to encrypt message with AES-GCM");
        free(json_message);
        goto cleanup;
    }

    free(json_message);

    bool encryption_success = (encrypted_message != NULL && encrypted_message_len > 0);
    log_test("Message encryption (encapsulate + AES-GCM)", encryption_success, NULL);

    /* Decrypt the encrypted message for validation */
    /* Decapsulate to recover shared secret */
    knishio_mlkem_shared_secret_t recovered_secret;

    if (knishio_mlkem_decapsulate(keypair.private_key, keypair.private_key_len, &kem_ciphertext, &recovered_secret) != KNISHIO_SUCCESS) {
        results->mlkem768.error = safe_strdup("Failed to decapsulate shared secret");
        if (encrypted_message) free(encrypted_message);
        goto cleanup;
    }

    /* Decrypt message using AES-256-GCM with recovered shared secret */
    if (knishio_aes_gcm_decrypt(encrypted_message, encrypted_message_len,
                                recovered_secret.shared_secret,
                                &decrypted_text, &decrypted_len) != KNISHIO_SUCCESS) {
        results->mlkem768.error = safe_strdup("Failed to decrypt message with AES-GCM");
        if (encrypted_message) free(encrypted_message);
        goto cleanup;
    }

    /* Parse JSON-wrapped message and verify it matches original plaintext (JavaScript SDK compatibility) */
    bool decryption_success = false;
    if (decrypted_text && decrypted_len > 0) {
        /* Null-terminate for JSON parsing */
        char *decrypted_json = malloc(decrypted_len + 1);
        if (decrypted_json) {
            memcpy(decrypted_json, decrypted_text, decrypted_len);
            decrypted_json[decrypted_len] = '\0';

            /* Parse JSON to extract message */
            cJSON *parsed = cJSON_Parse(decrypted_json);
            if (parsed && cJSON_IsString(parsed)) {
                const char *unwrapped_message = cJSON_GetStringValue(parsed);
                if (unwrapped_message) {
                    decryption_success = (strcmp(unwrapped_message, plaintext) == 0);
                }
            }

            if (parsed) cJSON_Delete(parsed);
            free(decrypted_json);
        }
    }

    log_test("Message decryption and verification (decapsulate + AES-GCM)", decryption_success, NULL);
    
    bool test_passed = public_key_generated && encryption_success && decryption_success;
    
    /* Store ML-KEM768 data for cross-SDK verification (following JavaScript format) */
    cJSON *mlkem_data = cJSON_CreateObject();
    cJSON_AddItemToObject(mlkem_data, "publicKey", cJSON_CreateString(public_key_hex ? public_key_hex : ""));
    
    /* Create encrypted data structure like JavaScript with separate KEM ciphertext and encrypted message */
    cJSON *encrypted_data = cJSON_CreateObject();

    /* Convert KEM ciphertext to base64 - this is the encapsulation result */
    char *kem_ciphertext_base64 = NULL;
    size_t ct_len = kem_ciphertext.ciphertext_len ? kem_ciphertext.ciphertext_len : 1088;
    if (knishio_base64_encode(kem_ciphertext.ciphertext, ct_len, &kem_ciphertext_base64)) {
        cJSON_AddItemToObject(encrypted_data, "cipherText", cJSON_CreateString(kem_ciphertext_base64));
        free(kem_ciphertext_base64);
    }

    /* Convert encrypted message (IV + encrypted + tag) to base64 - this is the AES-GCM result */
    if (encrypted_message && encrypted_message_len > 0) {
        char *encrypted_message_base64 = NULL;
        if (knishio_base64_encode(encrypted_message, encrypted_message_len, &encrypted_message_base64)) {
            cJSON_AddItemToObject(encrypted_data, "encryptedMessage", cJSON_CreateString(encrypted_message_base64));
            free(encrypted_message_base64);
        }
    }
    
    cJSON_AddItemToObject(mlkem_data, "encryptedData", encrypted_data);
    cJSON_AddItemToObject(mlkem_data, "originalPlaintext", cJSON_CreateString(plaintext));
    cJSON_AddItemToObject(mlkem_data, "sdk", cJSON_CreateString("C"));
    
    encrypted_data_json = cJSON_Print(mlkem_data);
    if (encrypted_data_json) {
        results->molecules_mlkem768 = safe_strdup(encrypted_data_json);
    }
    
    cJSON_Delete(mlkem_data);
    
    /* Store test results */
    results->mlkem768.passed = test_passed;
    results->mlkem768.public_key_generated = public_key_generated;
    results->mlkem768.encryption_success = encryption_success;
    results->mlkem768.decryption_success = decryption_success;
    results->mlkem768.plaintext_length = (int)strlen(plaintext);
    
    success = test_passed;

cleanup:
    if (encryption_wallet) knishio_wallet_free(encryption_wallet);
    if (secret) free(secret);
    if (bundle) free(bundle);
    if (encrypted_message) free(encrypted_message);
    if (decrypted_text) free(decrypted_text);
    if (public_key_hex) free(public_key_hex);
    if (encrypted_data_json) free(encrypted_data_json);
    return success;
}

/**
 * Test 5b: ML-KEM768 cross-SDK VECTOR assertion (cycle 136)
 * Asserts the committed cross-platform-test-vectors.json `vectors.mlkem768`:
 *   keygen  → wallet ML-KEM pubkey (base64) == expectedPubkey ("nzuf1Bq2…")
 *   decrypt → decapsulate + AES-256-GCM the frozen {cipherText,encryptedMessage} == expectedPlaintext
 * C's AES-GCM is OpenSSL EVP (portable) → both asserts run on ARM + x86.
 * Reads the vendored vector. If it is absent the step is recorded as SKIPPED (never as a
 * pass) and does not fail the run, unless KNISHIO_REQUIRE_VECTORS=true.
 */
static bool test_mlkem768_vector_assertion(test_results_t *results) {
    log_message("\n5b. ML-KEM768 Cross-SDK Vector Assertion", COLOR_BLUE);

    /* Locate the committed cross-platform-test-vectors.json (env override → vendored → shared dir) */
    const char *candidates[3];
    int n = 0;
    char shared_candidate[1024];
    const char *env_path = getenv("KNISHIO_CROSS_PLATFORM_VECTORS");
    if (env_path) candidates[n++] = env_path;
    candidates[n++] = "tests/fixtures/cross-platform-test-vectors.json";
    const char *shared_dir = getenv("KNISHIO_SHARED_RESULTS");
    if (shared_dir) {
        snprintf(shared_candidate, sizeof(shared_candidate), "%s/cross-platform-test-vectors.json", shared_dir);
        candidates[n++] = shared_candidate;
    }

    char *file_content = NULL;
    for (int i = 0; i < n && !file_content; i++) {
        FILE *f = fopen(candidates[i], "r");
        if (!f) continue;
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (sz > 0) {
            file_content = malloc((size_t)sz + 1);
            if (file_content) {
                size_t rd = fread(file_content, 1, (size_t)sz, f);
                file_content[rd] = '\0';
            }
        }
        fclose(f);
    }
    if (!file_content) {
        const char *require = getenv("KNISHIO_REQUIRE_VECTORS");
        bool must_have = require && strcmp(require, "true") == 0;
        results->mlkem768_vector.passed = false;
        results->mlkem768_vector.skipped = !must_have;
        results->mlkem768_vector.validation_error =
            safe_strdup("cross-platform-test-vectors.json absent");
        if (must_have) {
            log_message("  FAILED: cross-platform-test-vectors.json absent "
                        "(KNISHIO_REQUIRE_VECTORS=true)", COLOR_RED);
            return false;
        }
        log_message("  SKIPPED: cross-platform-test-vectors.json absent (standalone CI)", COLOR_YELLOW);
        return true;  /* skipped and recorded as such — never counted as a pass */
    }

    /* Declare all locals up front (single cleanup label, mirrors test_mlkem768) */
    bool ok = false;
    bool keygen_ok = false;
    bool decrypt_ok = false;
    bool keygen1024_ok = false;
    bool decrypt1024_ok = false;
    cJSON *root = NULL;
    knishio_wallet_t *wallet = NULL;
    char *seed_hex = NULL;
    char *pubkey_b64 = NULL;
    unsigned char *kem_bytes = NULL;
    unsigned char *enc_bytes = NULL;
    uint8_t *plaintext_out = NULL;
    char *plaintext_str = NULL;
    cJSON *parsed = NULL;
    size_t kem_len = 0, enc_len = 0, plaintext_len = 0;
    knishio_mlkem_keypair_t keypair = {0};
    knishio_mlkem_ciphertext_t kem_ct = {0};
    knishio_mlkem_shared_secret_t ss = {0};
    uint8_t seed_bytes[64];

    /* ML-KEM-1024 locals */
    knishio_wallet_t *wallet1024 = NULL;
    char *seed1024_hex = NULL;
    char *pubkey1024_b64 = NULL;
    unsigned char *kem1024_bytes = NULL;
    unsigned char *enc1024_bytes = NULL;
    uint8_t *plaintext1024_out = NULL;
    char *plaintext1024_str = NULL;
    cJSON *parsed1024 = NULL;
    size_t kem1024_len = 0, enc1024_len = 0, plaintext1024_len = 0;
    knishio_mlkem_keypair_t kp1024 = {0};
    knishio_mlkem_ciphertext_t kem1024_ct = {0};
    knishio_mlkem_shared_secret_t ss1024 = {0};
    uint8_t seed1024_bytes[64];
    root = cJSON_Parse(file_content);
    free(file_content);
    cJSON *mlkem = root ? cJSON_GetObjectItem(cJSON_GetObjectItem(root, "vectors"), "mlkem768") : NULL;
    cJSON *kg = mlkem ? cJSON_GetObjectItem(mlkem, "keygen") : NULL;
    cJSON *dec = mlkem ? cJSON_GetObjectItem(mlkem, "decrypt") : NULL;
    if (!kg || !dec) {
        log_test("ML-KEM768 vector parse", false, "missing vectors.mlkem768");
        goto vcleanup;
    }
    cJSON *mlkem1024 = root ? cJSON_GetObjectItem(cJSON_GetObjectItem(root, "vectors"), "mlkem1024") : NULL;
    cJSON *kg1024 = mlkem1024 ? cJSON_GetObjectItem(mlkem1024, "keygen") : NULL;
    cJSON *dec1024 = mlkem1024 ? cJSON_GetObjectItem(mlkem1024, "decrypt") : NULL;
    if (!kg1024 || !dec1024) {
        log_test("ML-KEM1024 vector parse", false, "missing vectors.mlkem1024");
        goto vcleanup;
    }

    const char *secret1024 = cJSON_GetStringValue(cJSON_GetObjectItem(kg1024, "secret"));
    const char *token1024 = cJSON_GetStringValue(cJSON_GetObjectItem(kg1024, "token"));
    const char *position1024 = cJSON_GetStringValue(cJSON_GetObjectItem(kg1024, "position"));
    const char *expected_pubkey1024 = cJSON_GetStringValue(cJSON_GetObjectItem(kg1024, "expectedPubkey"));
    const char *cipher_text1024_b64 = cJSON_GetStringValue(cJSON_GetObjectItem(dec1024, "cipherText"));
    const char *enc_msg1024_b64 = cJSON_GetStringValue(cJSON_GetObjectItem(dec1024, "encryptedMessage"));
    const char *expected_plaintext1024 = cJSON_GetStringValue(cJSON_GetObjectItem(dec1024, "expectedPlaintext"));
    if (!secret1024 || !token1024 || !position1024 || !expected_pubkey1024 || !cipher_text1024_b64 || !enc_msg1024_b64 || !expected_plaintext1024) {
        log_test("ML-KEM1024 vector fields", false, "missing field(s)");
        goto vcleanup;
    }

    const char *secret = cJSON_GetStringValue(cJSON_GetObjectItem(kg, "secret"));
    const char *token = cJSON_GetStringValue(cJSON_GetObjectItem(kg, "token"));
    const char *position = cJSON_GetStringValue(cJSON_GetObjectItem(kg, "position"));
    const char *expected_pubkey = cJSON_GetStringValue(cJSON_GetObjectItem(kg, "expectedPubkey"));
    const char *cipher_text_b64 = cJSON_GetStringValue(cJSON_GetObjectItem(dec, "cipherText"));
    const char *enc_msg_b64 = cJSON_GetStringValue(cJSON_GetObjectItem(dec, "encryptedMessage"));
    const char *expected_plaintext = cJSON_GetStringValue(cJSON_GetObjectItem(dec, "expectedPlaintext"));
    if (!secret || !token || !position || !expected_pubkey || !cipher_text_b64 || !enc_msg_b64 || !expected_plaintext) {
        log_test("ML-KEM768 vector fields", false, "missing field(s)");
        goto vcleanup;
    }

    /* --- keygen assertion --- */
    if (knishio_wallet_create_simple(&wallet, secret, token, position) != KNISHIO_SUCCESS) {
        log_test("ML-KEM768 vector wallet create", false, "wallet create failed");
        goto vcleanup;
    }
    if (!knishio_generate_secret(wallet->private_key, 128, &seed_hex) || strlen(seed_hex) != 128) {
        log_test("ML-KEM768 vector seed derive", false, "seed derive failed");
        goto vcleanup;
    }
    for (int i = 0; i < 64; i++) {
        char hp[3] = {seed_hex[i * 2], seed_hex[i * 2 + 1], '\0'};
        seed_bytes[i] = (uint8_t)strtol(hp, NULL, 16);
    }
    if (knishio_mlkem_keypair_from_seed(&keypair, seed_bytes, 64, KNISHIO_MLKEM_768) != KNISHIO_SUCCESS) {
        log_test("ML-KEM768 vector keypair", false, "keygen failed");
        goto vcleanup;
    }
    size_t v_pk_len = keypair.public_key_len ? keypair.public_key_len : 1184;
    if (!knishio_base64_encode(keypair.public_key, v_pk_len, &pubkey_b64)) {
        log_test("ML-KEM768 vector pubkey encode", false, "b64 encode failed");
        goto vcleanup;
    }
    keygen_ok = (strcmp(pubkey_b64, expected_pubkey) == 0);
    log_test("ML-KEM768 keygen pubkey matches vector", keygen_ok, keygen_ok ? NULL : "pubkey mismatch");

    /* --- decrypt assertion (OpenSSL EVP AES-GCM → portable) --- */
    if (!knishio_base64_decode(cipher_text_b64, &kem_bytes, &kem_len) || kem_len != 1088) {
        log_test("ML-KEM768 vector cipherText decode", false, "bad KEM ciphertext length");
        goto v1024;
    }
    memcpy(kem_ct.ciphertext, kem_bytes, kem_len);
    kem_ct.ciphertext_len = kem_len;
    if (knishio_mlkem_decapsulate(keypair.private_key, keypair.private_key_len, &kem_ct, &ss) != KNISHIO_SUCCESS) {
        log_test("ML-KEM768 vector decapsulate", false, "decapsulate failed");
        goto v1024;
    }
    if (!knishio_base64_decode(enc_msg_b64, &enc_bytes, &enc_len)) {
        log_test("ML-KEM768 vector encryptedMessage decode", false, "b64 decode failed");
        goto v1024;
    }
    if (knishio_aes_gcm_decrypt(enc_bytes, enc_len, ss.shared_secret, &plaintext_out, &plaintext_len) != KNISHIO_SUCCESS) {
        log_test("ML-KEM768 vector AES-GCM decrypt", false, "aes-gcm decrypt failed");
        goto v1024;
    }
    if (plaintext_out && plaintext_len > 0) {
        plaintext_str = malloc(plaintext_len + 1);
        if (plaintext_str) {
            memcpy(plaintext_str, plaintext_out, plaintext_len);
            plaintext_str[plaintext_len] = '\0';
            parsed = cJSON_Parse(plaintext_str); /* JS JSON.stringify'd the plaintext → unwrap */
            if (parsed && cJSON_IsString(parsed)) {
                const char *unwrapped = cJSON_GetStringValue(parsed);
                decrypt_ok = (unwrapped && strcmp(unwrapped, expected_plaintext) == 0);
            }
        }
    }
    log_test("ML-KEM768 frozen sample decrypts to vector plaintext", decrypt_ok, decrypt_ok ? NULL : "plaintext mismatch");


v1024:
    /* --- ML-KEM-1024 keygen assertion --- */
    if (knishio_wallet_create_simple(&wallet1024, secret1024, token1024, position1024) != KNISHIO_SUCCESS) {
        log_test("ML-KEM1024 vector wallet create", false, "wallet create failed");
        goto vcleanup;
    }
    if (!knishio_generate_secret(wallet1024->private_key, 128, &seed1024_hex) || strlen(seed1024_hex) != 128) {
        log_test("ML-KEM1024 vector seed derive", false, "seed derive failed");
        goto vcleanup;
    }
    for (int i = 0; i < 64; i++) {
        char hp[3] = {seed1024_hex[i * 2], seed1024_hex[i * 2 + 1], '\0'};
        seed1024_bytes[i] = (uint8_t)strtol(hp, NULL, 16);
    }
    if (knishio_mlkem_keypair_from_seed(&kp1024, seed1024_bytes, 64, KNISHIO_MLKEM_1024) != KNISHIO_SUCCESS) {
        log_test("ML-KEM1024 vector keypair", false, "keygen failed");
        goto vcleanup;
    }
    if (!knishio_base64_encode(kp1024.public_key, kp1024.public_key_len, &pubkey1024_b64)) {
        log_test("ML-KEM1024 vector pubkey encode", false, "b64 encode failed");
        goto vcleanup;
    }
    keygen1024_ok = (strcmp(pubkey1024_b64, expected_pubkey1024) == 0);
    log_test("ML-KEM1024 keygen pubkey matches vector", keygen1024_ok, keygen1024_ok ? NULL : "pubkey mismatch");

    /* --- ML-KEM-1024 decrypt assertion (OpenSSL EVP AES-GCM -> portable) --- */
    if (!knishio_base64_decode(cipher_text1024_b64, &kem1024_bytes, &kem1024_len) || kem1024_len != KNISHIO_MLKEM1024_CIPHERTEXT_BYTES) {
        log_test("ML-KEM1024 vector cipherText decode", false, "bad KEM ciphertext length");
        goto vfinish;
    }
    memcpy(kem1024_ct.ciphertext, kem1024_bytes, kem1024_len);
    kem1024_ct.ciphertext_len = kem1024_len;
    if (knishio_mlkem_decapsulate(kp1024.private_key, kp1024.private_key_len, &kem1024_ct, &ss1024) != KNISHIO_SUCCESS) {
        log_test("ML-KEM1024 vector decapsulate", false, "decapsulate failed");
        goto vfinish;
    }
    if (!knishio_base64_decode(enc_msg1024_b64, &enc1024_bytes, &enc1024_len)) {
        log_test("ML-KEM1024 vector encryptedMessage decode", false, "b64 decode failed");
        goto vfinish;
    }
    if (knishio_aes_gcm_decrypt(enc1024_bytes, enc1024_len, ss1024.shared_secret, &plaintext1024_out, &plaintext1024_len) != KNISHIO_SUCCESS) {
        log_test("ML-KEM1024 vector AES-GCM decrypt", false, "aes-gcm decrypt failed");
        goto vfinish;
    }
    if (plaintext1024_out && plaintext1024_len > 0) {
        plaintext1024_str = malloc(plaintext1024_len + 1);
        if (plaintext1024_str) {
            memcpy(plaintext1024_str, plaintext1024_out, plaintext1024_len);
            plaintext1024_str[plaintext1024_len] = '\0';
            parsed1024 = cJSON_Parse(plaintext1024_str);
            if (parsed1024 && cJSON_IsString(parsed1024)) {
                const char *unwrapped = cJSON_GetStringValue(parsed1024);
                decrypt1024_ok = (unwrapped && strcmp(unwrapped, expected_plaintext1024) == 0);
            }
        }
    }
    log_test("ML-KEM1024 frozen sample decrypts to vector plaintext", decrypt1024_ok, decrypt1024_ok ? NULL : "plaintext mismatch");
vfinish:
    ok = keygen_ok && decrypt_ok && keygen1024_ok && decrypt1024_ok;

vcleanup:
    if (parsed1024) cJSON_Delete(parsed1024);
    if (plaintext1024_str) free(plaintext1024_str);
    if (plaintext1024_out) free(plaintext1024_out);
    if (enc1024_bytes) free(enc1024_bytes);
    if (kem1024_bytes) free(kem1024_bytes);
    if (pubkey1024_b64) free(pubkey1024_b64);
    if (seed1024_hex) free(seed1024_hex);
    if (wallet1024) knishio_wallet_free(wallet1024);
    if (parsed) cJSON_Delete(parsed);
    if (plaintext_str) free(plaintext_str);
    if (plaintext_out) free(plaintext_out);
    if (enc_bytes) free(enc_bytes);
    if (kem_bytes) free(kem_bytes);
    if (pubkey_b64) free(pubkey_b64);
    if (seed_hex) free(seed_hex);
    if (wallet) knishio_wallet_free(wallet);
    if (root) cJSON_Delete(root);
    results->mlkem768_vector.passed = ok;
    results->mlkem768_vector.skipped = false;
    if (!ok) {
        results->mlkem768_vector.validation_error = safe_strdup("ML-KEM vector assertion failed");
    }
    return ok;
}

/**
 * Test 6: Negative Test Cases (Anti-Cheating)
 * Validates that invalid molecules properly fail validation
 */
/* ---- Shared canonical-vector helpers (used by W1 and B1) ---------------------------- */

/* Read the canonical vectors: explicit override, the vendored fixture, then the
 * orchestrator's shared directory. Returns NULL if none is readable. */
static cJSON *load_canonical_vectors(void) {
    const char *candidates[3];
    int count = 0;
    char shared_path[MAX_PATH_LENGTH];

    const char *env_vectors = getenv("KNISHIO_CANONICAL_VECTORS");
    if (env_vectors) candidates[count++] = env_vectors;
    candidates[count++] = "tests/fixtures/canonical-patent-vectors.json";
    const char *shared_dir = getenv("KNISHIO_SHARED_RESULTS");
    if (shared_dir) {
        snprintf(shared_path, sizeof(shared_path), "%s/canonical-patent-vectors.json", shared_dir);
        candidates[count++] = shared_path;
    }

    for (int i = 0; i < count; i++) {
        FILE *f = fopen(candidates[i], "r");
        if (!f) continue;
        fseek(f, 0, SEEK_END);
        long size = ftell(f);
        fseek(f, 0, SEEK_SET);
        cJSON *parsed = NULL;
        if (size > 0) {
            char *buf = malloc((size_t)size + 1);
            if (buf) {
                size_t n = fread(buf, 1, (size_t)size, f);
                buf[n] = '\0';
                parsed = cJSON_Parse(buf);
                free(buf);
            }
        }
        fclose(f);
        if (parsed) return parsed;
    }
    return NULL;
}

static int vec_int(const cJSON *obj, const char *key) {
    const cJSON *item = cJSON_GetObjectItem(obj, key);
    return (item && cJSON_IsNumber(item)) ? (int)cJSON_GetNumberValue(item) : 0;
}

static const char *vec_str(const cJSON *obj, const char *key) {
    const cJSON *item = cJSON_GetObjectItem(obj, key);
    return (item && cJSON_IsString(item)) ? cJSON_GetStringValue(item) : "";
}

/* ---- W1. WOTS+ roundtrip, vector-driven ---------------------------------------------
 *
 * Asserts the OTS address primitive directly, independent of any molecule. The protocol
 * address is a TWO-PASS derivation: hash each of the 16 key chunks 16 times, join the
 * public fragments, digest = SHAKE256(joined, 8192), address = SHAKE256(digest, 256).
 * A single-pass derivation produces a different, wrong address — the canonical vector was
 * corrected for exactly that across all SDKs.
 *
 * This isolates the primitive from the plumbing: if this passes and CheckMolecule's OTS
 * verification fails, the fault is in the molecule path, not the crypto. C and C++ were
 * the only SDKs without this coverage.
 */
static bool test_wots_roundtrip(test_results_t *results) {
    log_message("\nW1. WOTS+ Roundtrip Test (OTS address, vector-driven)", COLOR_BLUE);

    cJSON *vectors_root = load_canonical_vectors();
    if (!vectors_root) {
        const char *require = getenv("KNISHIO_REQUIRE_VECTORS");
        bool must_have = require && strcmp(require, "true") == 0;
        results->wots_roundtrip.passed = false;
        results->wots_roundtrip.skipped = !must_have;
        results->wots_roundtrip.validation_error =
            safe_strdup("canonical-patent-vectors.json absent");
        if (must_have) {
            log_message("  FAILED: canonical-patent-vectors.json absent "
                        "(KNISHIO_REQUIRE_VECTORS=true)", COLOR_RED);
            return false;
        }
        log_message("  SKIPPED: canonical-patent-vectors.json absent (standalone CI)", COLOR_YELLOW);
        return true;
    }

    const cJSON *vectors = cJSON_GetObjectItem(vectors_root, "vectors");
    const cJSON *family = cJSON_GetObjectItem(vectors, "wots_roundtrip");
    const cJSON *tests = family ? cJSON_GetObjectItem(family, "tests") : NULL;
    if (!tests) {
        results->wots_roundtrip.passed = false;
        results->wots_roundtrip.validation_error = safe_strdup("wots_roundtrip absent from vectors");
        log_message("  FAILED: wots_roundtrip absent from vectors", COLOR_RED);
        cJSON_Delete(vectors_root);
        return false;
    }

    bool all_pass = true;
    int case_count = 0;
    char *last_address = NULL;

    const cJSON *tv = NULL;
    cJSON_ArrayForEach(tv, tests) {
        const char *name = vec_str(tv, "name");
        const char *secret = vec_str(tv, "secret");
        const char *token = vec_str(tv, "token");
        const char *position = vec_str(tv, "position");
        const char *expected = vec_str(tv, "expectedOtsAddress");

        char *private_key = NULL;
        char *address = NULL;
        bool ok = knishio_generate_wallet_key(secret, token, position, &private_key);

        /* The key must be 2048 hex chars = 16 chunks of 128, or the chunking below is
         * silently wrong rather than absent. */
        ok = ok && private_key && strlen(private_key) == KNISHIO_PRIVKEY_LENGTH;
        ok = ok && knishio_generate_address(private_key, &address);
        ok = ok && address && strlen(address) == KNISHIO_ADDRESS_LENGTH;

        bool matches = ok && safe_strcmp(address, expected);

        char detail[200];
        if (!ok) {
            snprintf(detail, sizeof(detail), "key/address generation failed");
        } else if (!matches) {
            snprintf(detail, sizeof(detail), "got %s, expected %s", address, expected);
        }

        char label[160];
        snprintf(label, sizeof(label), "%s: OTS address matches canonical vector (two-pass)", name);
        log_test(label, matches, matches ? NULL : detail);
        all_pass = all_pass && matches;
        case_count++;

        if (address) {
            if (last_address) knishio_free(last_address);
            last_address = safe_strdup(address);
            knishio_free(address);
        }
        if (private_key) knishio_free(private_key);
    }

    results->wots_roundtrip.passed = all_pass;
    results->wots_roundtrip.skipped = false;
    results->wots_roundtrip.atom_count = case_count;
    results->wots_roundtrip.molecular_hash = last_address;  /* the derived OTS address */
    if (!all_pass) {
        results->wots_roundtrip.validation_error =
            safe_strdup("OTS address does not match the canonical vector");
    }

    cJSON_Delete(vectors_root);
    return all_pass;
}

/* ---- B1. Buffer family (B-isotope deposit + withdraw), vector-driven ---------------- */

/* A built buffer molecule and the three wallets it aliases. The molecule does NOT own the
 * wallets (see the note in knishio_molecule_free), so the caller frees all four. */
typedef struct {
    knishio_molecule_t *molecule;
    knishio_wallet_t *source;
    knishio_wallet_t *middle;      /* buffer wallet (deposit) or recipient (withdraw) */
    knishio_wallet_t *remainder;
} buffer_case_t;

static void buffer_case_free(buffer_case_t *c) {
    if (c->molecule) knishio_molecule_free(c->molecule);
    if (c->source) knishio_wallet_free(c->source);
    if (c->middle) knishio_wallet_free(c->middle);
    if (c->remainder) knishio_wallet_free(c->remainder);
    memset(c, 0, sizeof(*c));
}

/* Build (but do not sign) a buffer molecule using the SDK's own builders. Fresh positions
 * throughout, so each wallet has a usable OTS key and molecular hashes are not frozen. */
static bool buffer_case_build(buffer_case_t *c, const char *secret, const char *bundle,
                              const char *token, bool deposit, int balance, int amount) {
    memset(c, 0, sizeof(*c));
    char *p1 = NULL, *p2 = NULL, *p3 = NULL;
    bool ok = false;

    if (!knishio_generate_position(&p1) || !knishio_generate_position(&p2) ||
        !knishio_generate_position(&p3)) {
        goto done;
    }
    if (knishio_wallet_create_simple(&c->source, secret, token, p1) != KNISHIO_SUCCESS ||
        knishio_wallet_create_simple(&c->middle, secret, token, p2) != KNISHIO_SUCCESS ||
        knishio_wallet_create_simple(&c->remainder, secret, token, p3) != KNISHIO_SUCCESS) {
        goto done;
    }
    c->source->balance = balance;

    if (knishio_molecule_create(&c->molecule, secret, bundle, c->source, c->remainder,
                                NULL, "V4") != KNISHIO_SUCCESS) {
        goto done;
    }
    knishio_error_t e = deposit
        ? knishio_molecule_init_deposit_buffer(c->molecule, c->middle, amount)
        : knishio_molecule_init_withdraw_buffer(c->molecule, c->middle, amount);
    if (e != KNISHIO_SUCCESS) {
        goto done;
    }
    set_canonical_timestamps(c->molecule);
    ok = true;

done:
    if (p1) knishio_free(p1);
    if (p2) knishio_free(p2);
    if (p3) knishio_free(p3);
    if (!ok) buffer_case_free(c);
    return ok;
}

/* First (or last) atom of a given isotope, in emission order — the tamper targets the
 * buffer_conservation_negative vector names. */
static knishio_atom_t *buffer_pick_atom(knishio_molecule_t *m, knishio_isotope_t iso, bool first) {
    knishio_atom_t *found = NULL;
    for (size_t i = 0; i < m->atom_count; i++) {
        knishio_atom_t *a = knishio_molecule_get_atom(m, i);
        if (!a || a->isotope != iso) continue;
        if (first) return a;
        found = a;
    }
    return found;
}

/**
 * B1. Buffer family: the three-atom V->B->V deposit and B->V->B withdraw every other SDK
 * builds. For each vector case we build + sign with the real builders and assert the atom
 * shape and values match, the combined V+B sum is 0 (the full-balance debit conserves even
 * for a PARTIAL operation), and knishio_molecule_check accepts — which exercises the
 * cross-isotope bypass, since a buffer molecule's V atoms alone do NOT sum to zero.
 *
 * The negative cases then tamper one field of a valid molecule and require rejection with
 * KNISHIO_ERROR_INVALID_STATE specifically. That code is precise here: every other path
 * returning it now sits inside the !cross_isotope branch, and a hash mismatch has its own
 * code — so for a buffer molecule it can only have come from the conservation delegate. A
 * bare "was rejected" would also pass if some unrelated check happened to fire.
 *
 * Molecular hashes are NOT frozen (positions are random). Skips if the fixture is absent,
 * and fails hard instead when KNISHIO_REQUIRE_VECTORS=true.
 */
static bool test_buffer_family(test_results_t *results) {
    log_message("\nB1. Buffer Family Test (deposit + withdraw, vector-driven)", COLOR_BLUE);

    cJSON *vectors_root = load_canonical_vectors();
    if (!vectors_root) {
        /* In an orchestrated cross-SDK run the vectors are mandatory: silently skipping
         * parity coverage is the false green this gate exists to stop. */
        const char *require = getenv("KNISHIO_REQUIRE_VECTORS");
        bool must_have = require && strcmp(require, "true") == 0;
        results->buffer_family.passed = false;
        results->buffer_family.skipped = !must_have;
        results->buffer_family.validation_error =
            safe_strdup("canonical-patent-vectors.json absent");
        if (must_have) {
            log_message("  FAILED: canonical-patent-vectors.json absent "
                        "(KNISHIO_REQUIRE_VECTORS=true)", COLOR_RED);
            return false;
        }
        log_message("  SKIPPED: canonical-patent-vectors.json absent (standalone CI)", COLOR_YELLOW);
        return true;  /* skipped and recorded as such — never counted as a pass */
    }

    const cJSON *vectors = cJSON_GetObjectItem(vectors_root, "vectors");
    const char *token = "BUFTOK";
    char *secret = NULL;
    char *bundle = NULL;
    bool all_pass = true;
    int atom_total = 0;
    char *last_hash = NULL;

    if (!knishio_generate_secret("buffer-family-self-test-seed", 2048, &secret) ||
        !knishio_generate_bundle_hash(secret, NULL, NULL, &bundle)) {
        results->buffer_family.passed = false;
        results->buffer_family.validation_error = safe_strdup("secret/bundle generation failed");
        if (secret) knishio_free(secret);
        cJSON_Delete(vectors_root);
        return false;
    }

    /* ---- Positive cases: deposit (V -> B -> V) then withdraw (B -> V -> B) ---- */
    const struct { const char *key; bool deposit; const char *middle_field; } families[] = {
        { "buffer_deposit_conservation",  true,  "expectedBufferValue" },
        { "buffer_withdraw_conservation", false, "expectedRecipientValue" },
    };

    for (size_t fam = 0; fam < sizeof(families) / sizeof(families[0]); fam++) {
        const cJSON *family = cJSON_GetObjectItem(vectors, families[fam].key);
        const cJSON *tests = family ? cJSON_GetObjectItem(family, "tests") : NULL;
        if (!tests) {
            printf("  %s✗%s %s absent from vectors\n", COLOR_RED, COLOR_RESET, families[fam].key);
            all_pass = false;
            continue;
        }

        const cJSON *tv = NULL;
        cJSON_ArrayForEach(tv, tests) {
            const char *name = vec_str(tv, "name");
            int balance = vec_int(tv, "sourceBalance");
            int amount = vec_int(tv, "amount");

            buffer_case_t c;
            if (!buffer_case_build(&c, secret, bundle, token, families[fam].deposit,
                                   balance, amount)) {
                log_test(name, false, "builder setup failed");
                all_pass = false;
                continue;
            }

            bool ok = (knishio_molecule_sign(c.molecule, bundle, false, true) == KNISHIO_SUCCESS);

            /* Shape: exactly three atoms, isotopes and values as the vector states. */
            const knishio_isotope_t outer = families[fam].deposit
                ? KNISHIO_ISOTOPE_V : KNISHIO_ISOTOPE_B;
            const knishio_isotope_t middle = families[fam].deposit
                ? KNISHIO_ISOTOPE_B : KNISHIO_ISOTOPE_V;
            ok = ok && c.molecule->atom_count == 3;

            long long sum = 0;
            if (ok) {
                const knishio_atom_t *a0 = knishio_molecule_get_atom(c.molecule, 0);
                const knishio_atom_t *a1 = knishio_molecule_get_atom(c.molecule, 1);
                const knishio_atom_t *a2 = knishio_molecule_get_atom(c.molecule, 2);
                ok = a0 && a1 && a2 &&
                     a0->isotope == outer  && safe_strcmp(a0->value, vec_str(tv, "expectedSourceValue")) &&
                     a1->isotope == middle && safe_strcmp(a1->value, vec_str(tv, families[fam].middle_field)) &&
                     a2->isotope == outer  && safe_strcmp(a2->value, vec_str(tv, "expectedRemainderValue"));
                for (size_t i = 0; i < c.molecule->atom_count; i++) {
                    const knishio_atom_t *a = knishio_molecule_get_atom(c.molecule, i);
                    if (a && a->value &&
                        (a->isotope == KNISHIO_ISOTOPE_V || a->isotope == KNISHIO_ISOTOPE_B)) {
                        sum += strtoll(a->value, NULL, 10);
                    }
                }
            }

            char sum_str[32];
            snprintf(sum_str, sizeof(sum_str), "%lld", sum);
            ok = ok && safe_strcmp(sum_str, vec_str(tv, "expectedSum"));

            /* And the verifier must ACCEPT it — the cross-isotope bypass in action. */
            ok = ok && (knishio_molecule_check(c.molecule, c.source) == KNISHIO_SUCCESS);

            char label[160];
            snprintf(label, sizeof(label), "%s %s conserves (V+B sum 0; cross-isotope bypass)",
                     families[fam].deposit ? "deposit" : "withdraw", name);
            log_test(label, ok, ok ? NULL : "shape, sum or verification failed");
            all_pass = all_pass && ok;

            atom_total += (int)c.molecule->atom_count;
            if (c.molecule->molecular_hash) {
                if (last_hash) knishio_free(last_hash);
                last_hash = safe_strdup(c.molecule->molecular_hash);
            }
            buffer_case_free(&c);
        }
    }

    /* ---- Negative cases: tampered molecules the verifier MUST reject ----
     * A positive-only suite never observes a rejection, so it cannot tell a real
     * conservation check apart from an absent one. */
    const cJSON *negative = cJSON_GetObjectItem(vectors, "buffer_conservation_negative");
    const cJSON *negative_tests = negative ? cJSON_GetObjectItem(negative, "tests") : NULL;
    if (negative_tests) {
        const cJSON *tv = NULL;
        cJSON_ArrayForEach(tv, negative_tests) {
            const char *name = vec_str(tv, "name");
            const cJSON *tamper = cJSON_GetObjectItem(tv, "tamper");
            const char *target = vec_str(tamper, "target");
            const char *field = vec_str(tamper, "field");
            const char *to = vec_str(tamper, "to");
            bool deposit = strcmp(vec_str(tv, "buildFrom"), "deposit") == 0;

            buffer_case_t c;
            if (!buffer_case_build(&c, secret, bundle, token, deposit,
                                   vec_int(tv, "sourceBalance"), vec_int(tv, "amount"))) {
                log_test(name, false, "builder setup failed");
                all_pass = false;
                continue;
            }

            /* Follow the vector's recipe: build valid, mutate ONE field, re-sign. */
            knishio_isotope_t iso = (target[strlen(target) - 1] == 'V')
                ? KNISHIO_ISOTOPE_V : KNISHIO_ISOTOPE_B;
            knishio_atom_t *victim = buffer_pick_atom(c.molecule, iso,
                                                      strncmp(target, "first", 5) == 0);
            bool tampered = false;
            if (victim) {
                if (strcmp(field, "value") == 0) {
                    knishio_free(victim->value);
                    victim->value = knishio_strdup(to);
                    tampered = true;
                } else if (strcmp(field, "metaType") == 0) {
                    knishio_free(victim->meta_type);
                    victim->meta_type = knishio_strdup(to);
                    tampered = true;
                }
            }

            bool ok = false;
            char detail[160];
            if (!tampered) {
                snprintf(detail, sizeof(detail), "could not apply tamper %s/%s", target, field);
            } else {
                knishio_molecule_sign(c.molecule, bundle, false, true);
                knishio_error_t verdict = knishio_molecule_check(c.molecule, c.source);

                /* Require the code the tampered field should produce, not merely "rejected".
                 * A value tamper must break conservation; a metaType tamper must break the
                 * B/F meta shape. Accepting any rejection would let an unrelated check —
                 * OTS, ContinuID — pass this test while conservation did nothing. */
                knishio_error_t want = (strcmp(field, "metaType") == 0)
                    ? KNISHIO_ERROR_META_MISSING
                    : KNISHIO_ERROR_TRANSFER_UNBALANCED;
                ok = (verdict == want);
                if (verdict == KNISHIO_SUCCESS) {
                    snprintf(detail, sizeof(detail), "ACCEPTED a molecule that %s",
                             vec_str(tv, "reason"));
                } else {
                    snprintf(detail, sizeof(detail),
                             "rejected with error %d, but the %s tamper should give %d",
                             (int)verdict, field, (int)want);
                }
            }

            char label[160];
            snprintf(label, sizeof(label), "negative %s rejected", name);
            log_test(label, ok, ok ? NULL : detail);
            all_pass = all_pass && ok;
            buffer_case_free(&c);
        }
    } else {
        const char *require = getenv("KNISHIO_REQUIRE_VECTORS");
        if (require && strcmp(require, "true") == 0) {
            log_message("  FAILED: buffer_conservation_negative absent "
                        "(KNISHIO_REQUIRE_VECTORS=true)", COLOR_RED);
            all_pass = false;
        } else {
            log_message("  SKIPPED: buffer_conservation_negative absent "
                        "(vector not yet vendored)", COLOR_YELLOW);
        }
    }

    results->buffer_family.passed = all_pass;
    results->buffer_family.skipped = false;
    results->buffer_family.atom_count = atom_total;
    results->buffer_family.molecular_hash = last_hash;
    if (!all_pass) {
        results->buffer_family.validation_error =
            safe_strdup("buffer family conservation or rejection assertions failed");
    }

    knishio_free(secret);
    knishio_free(bundle);
    cJSON_Delete(vectors_root);
    return all_pass;
}

/* ---- P1. Phase B vectors: replenish, stackable fusion, fresh-remainder withdraw, createToken units
 *
 * Contract 9.1 / 9.2 / 9.6 (validator 0.6.0/0.6.1). Each case builds the molecule with the
 * SDK's own builder, signs it, and asserts what the vector pins: isotopes and values in order,
 * metaType/metaId, the replenish `action` and meta order, every atom's tokenUnits ids, the
 * fused unit's fusedTokenUnits ids, the V+B/V+F sum — and that knishio_molecule_check accepts
 * the molecule. create_token_units instead drives the public createToken through a loopback
 * stub and pins the byte-exact tokenUnits it sent. Molecular hashes are not frozen (positions
 * are random). */

static const char *atom_meta_value(const knishio_atom_t *atom, const char *key) {
    for (size_t i = 0; atom && i < atom->meta_count; i++) {
        if (atom->meta[i] && atom->meta[i]->key && strcmp(atom->meta[i]->key, key) == 0) {
            return atom->meta[i]->value;
        }
    }
    return NULL;
}

/* Unit ids of a tokenUnits JSON value (triples or bare ids), compared with a JSON array of
 * expected ids. An absent meta reads as []; `expected` JSON null (or absent) requires no meta. */
static bool unit_ids_match(const char *units_json, const cJSON *expected) {
    if (!expected || cJSON_IsNull(expected)) {
        return units_json == NULL;
    }
    cJSON *units = units_json ? cJSON_Parse(units_json) : cJSON_CreateArray();
    bool ok = units && cJSON_IsArray(units) && cJSON_GetArraySize(units) == cJSON_GetArraySize(expected);
    for (int i = 0; ok && i < cJSON_GetArraySize(expected); i++) {
        const cJSON *u = cJSON_GetArrayItem(units, i);
        const cJSON *id = cJSON_IsArray(u) ? cJSON_GetArrayItem(u, 0) : u;
        ok = cJSON_IsString(id) &&
             safe_strcmp(cJSON_GetStringValue(id), cJSON_GetStringValue(cJSON_GetArrayItem(expected, i)));
    }
    if (units) cJSON_Delete(units);
    return ok;
}

/* Wallet token units from a JSON array of triples [id, name, metas] or bare ids. */
static knishio_token_unit_t *units_from_json(const cJSON *arr, size_t *count) {
    *count = arr ? (size_t)cJSON_GetArraySize(arr) : 0;
    if (*count == 0) return NULL;
    knishio_token_unit_t *units = knishio_calloc(*count, sizeof(*units));
    for (size_t i = 0; units && i < *count; i++) {
        const cJSON *u = cJSON_GetArrayItem(arr, (int)i);
        const char *id = cJSON_IsArray(u) ? cJSON_GetStringValue(cJSON_GetArrayItem(u, 0)) : cJSON_GetStringValue(u);
        const char *name = cJSON_IsArray(u) ? cJSON_GetStringValue(cJSON_GetArrayItem(u, 1)) : id;
        const cJSON *metas = cJSON_IsArray(u) ? cJSON_GetArrayItem(u, 2) : NULL;
        char *metas_json = metas ? cJSON_PrintUnformatted(metas) : NULL;
        units[i].id = safe_strdup(id ? id : "");
        units[i].name = safe_strdup(name ? name : "");
        units[i].metas_json = safe_strdup(metas_json ? metas_json : "{}");
        if (metas_json) cJSON_free(metas_json);
    }
    return units;
}

static void units_free(knishio_token_unit_t *units, size_t count) {
    for (size_t i = 0; units && i < count; i++) {
        knishio_free(units[i].id);
        knishio_free(units[i].name);
        knishio_free(units[i].metas_json);
    }
    knishio_free(units);
}

static knishio_wallet_t *fresh_wallet(const char *secret, const char *token) {
    char *position = NULL;
    knishio_wallet_t *w = NULL;
    if (knishio_generate_position(&position)) {
        knishio_wallet_create_simple(&w, secret, token, position);
    }
    if (position) knishio_free(position);
    return w;
}

static bool isotopes_match(const knishio_molecule_t *m, const cJSON *expected) {
    static const char *names = "VMICTURBF";
    static const knishio_isotope_t codes[] = {
        KNISHIO_ISOTOPE_V, KNISHIO_ISOTOPE_M, KNISHIO_ISOTOPE_I, KNISHIO_ISOTOPE_C, KNISHIO_ISOTOPE_T,
        KNISHIO_ISOTOPE_U, KNISHIO_ISOTOPE_R, KNISHIO_ISOTOPE_B, KNISHIO_ISOTOPE_F,
    };
    if (!expected || (size_t)cJSON_GetArraySize(expected) != m->atom_count) return false;
    for (size_t i = 0; i < m->atom_count; i++) {
        const char *want = cJSON_GetStringValue(cJSON_GetArrayItem(expected, (int)i));
        const char *at = want ? strchr(names, want[0]) : NULL;
        if (!at || m->atoms[i]->isotope != codes[at - names]) return false;
    }
    return true;
}

static long long value_sum(const knishio_molecule_t *m) {
    long long sum = 0;
    for (size_t i = 0; i < m->atom_count; i++) {
        const knishio_atom_t *a = m->atoms[i];
        if (a->value && (a->isotope == KNISHIO_ISOTOPE_V || a->isotope == KNISHIO_ISOTOPE_B ||
                         a->isotope == KNISHIO_ISOTOPE_F)) {
            sum += strtoll(a->value, NULL, 10);
        }
    }
    return sum;
}

static bool sum_matches(const knishio_molecule_t *m, const cJSON *tv) {
    char sum[32];
    snprintf(sum, sizeof(sum), "%lld", value_sum(m));
    return safe_strcmp(sum, vec_str(tv, "expectedSum"));
}

/* token_replenish: C(action add) + I. */
static bool phase_b_replenish_case(const cJSON *tv, const char *secret, const char *bundle, int *atoms) {
    const char *token = vec_str(tv, "token");
    const cJSON *amount_item = cJSON_GetObjectItem(tv, "amount");
    int amount = cJSON_IsNumber(amount_item) ? (int)cJSON_GetNumberValue(amount_item) : 0;
    size_t unit_count = 0;
    knishio_token_unit_t *units = units_from_json(cJSON_GetObjectItem(tv, "units"), &unit_count);

    knishio_wallet_t *source = fresh_wallet(secret, "USER");
    knishio_wallet_t *remainder = fresh_wallet(secret, "USER");
    knishio_wallet_t *credited = fresh_wallet(secret, token);
    knishio_molecule_t *m = NULL;
    bool ok = source && remainder && credited &&
              knishio_molecule_create(&m, secret, bundle, source, remainder, NULL, "V4") == KNISHIO_SUCCESS &&
              knishio_molecule_init_replenish(m, credited, amount, units, unit_count) == KNISHIO_SUCCESS;
    if (ok) {
        set_canonical_timestamps(m);
        ok = knishio_molecule_sign(m, bundle, false, true) == KNISHIO_SUCCESS;
    }
    const knishio_atom_t *c = (ok && m->atom_count > 0) ? m->atoms[0] : NULL;
    ok = ok && isotopes_match(m, cJSON_GetObjectItem(tv, "expectedIsotopes"));
    ok = ok && c && safe_strcmp(c->value, vec_str(tv, "expectedCValue")) &&
         safe_strcmp(c->meta_type, vec_str(tv, "expectedMetaType")) &&
         safe_strcmp(c->meta_id, vec_str(tv, "expectedMetaId"));
    /* Meta order: action, address, position, pubkey, [batchId], [tokenUnits] — nothing else. */
    ok = ok && c->meta_count == (unit_count > 0 ? 5u : 4u) &&
         safe_strcmp(c->meta[0]->key, "action") && safe_strcmp(c->meta[0]->value, vec_str(tv, "expectedAction")) &&
         safe_strcmp(c->meta[1]->key, "address") && safe_strcmp(c->meta[1]->value, credited->address) &&
         safe_strcmp(c->meta[2]->key, "position") && safe_strcmp(c->meta[2]->value, credited->position) &&
         safe_strcmp(c->meta[3]->key, "pubkey") && safe_strcmp(c->meta[3]->value, credited->pubkey);
    ok = ok && unit_ids_match(atom_meta_value(c, "tokenUnits"), cJSON_GetObjectItem(tv, "expectedTokenUnitIds"));
    ok = ok && knishio_molecule_check(m, NULL) == KNISHIO_SUCCESS;

    char label[160];
    snprintf(label, sizeof(label), "replenish %s: C(action add)+I, value and units as the vector", vec_str(tv, "name"));
    log_test(label, ok, ok ? NULL : "shape, meta or verification failed");
    if (m) {
        *atoms += (int)m->atom_count;
        knishio_molecule_free_deep(m);
    }
    if (source) knishio_wallet_free(source);
    if (remainder) knishio_wallet_free(remainder);
    if (credited) knishio_wallet_free(credited);
    units_free(units, unit_count);
    return ok;
}

/* stackable_fusion_conservation: V(S) V(burn) F(N) V(remainder), or a client-side refusal.
 * source_batch: give S a batch id and require the batch rule (remainder keeps it; burn and F
 * get fresh ones) that every SDK's CheckMolecule.batchId needs. */
static bool phase_b_fusion_case(const cJSON *tv, const char *secret, const char *bundle,
                                const char *source_batch, int *atoms) {
    const char *token = "FUSETOK";
    const cJSON *fuse = cJSON_GetObjectItem(tv, "fuse");
    size_t fused_count = fuse ? (size_t)cJSON_GetArraySize(fuse) : 0;
    const char *fused_ids[16] = {0};
    for (size_t i = 0; i < fused_count && i < 16; i++) {
        fused_ids[i] = cJSON_GetStringValue(cJSON_GetArrayItem(fuse, (int)i));
    }
    const char *new_id = vec_str(tv, "newUnitId");

    knishio_wallet_t *source = fresh_wallet(secret, token);
    knishio_wallet_t *remainder = fresh_wallet(secret, token);
    knishio_wallet_t *recipient = fresh_wallet(secret, token);
    knishio_molecule_t *m = NULL;
    bool ok = source && remainder && recipient;
    if (ok) {
        source->token_units = units_from_json(cJSON_GetObjectItem(tv, "sourceUnits"), &source->token_unit_count);
        source->balance = (double)source->token_unit_count;
        if (source_batch) source->batch_id = safe_strdup(source_batch);
        ok = knishio_molecule_create(&m, secret, bundle, source, remainder, NULL, "V4") == KNISHIO_SUCCESS;
    }
    knishio_error_t built = ok ? knishio_molecule_init_fuse_token(m, recipient, fused_ids, fused_count, new_id)
                               : KNISHIO_ERROR_INVALID_STATE;
    char label[200];
    const cJSON *must_reject = cJSON_GetObjectItem(tv, "mustReject");
    if (cJSON_IsTrue(must_reject)) {
        const char *why = knishio_molecule_fusion_error(source, fused_ids, fused_count, new_id);
        ok = ok && built == KNISHIO_ERROR_TRANSFER_BALANCE && m->atom_count == 0 &&
             why && strstr(why, vec_str(tv, "expectedErrorContains")) != NULL;
        snprintf(label, sizeof(label), "fusion %s: refused client-side (%s)", vec_str(tv, "name"), why ? why : "no reason");
    } else {
        ok = ok && built == KNISHIO_SUCCESS;
        if (ok) {
            set_canonical_timestamps(m);
            ok = knishio_molecule_sign(m, bundle, false, true) == KNISHIO_SUCCESS;
        }
        ok = ok && isotopes_match(m, cJSON_GetObjectItem(tv, "expectedIsotopes"));
        const knishio_atom_t *s = ok ? m->atoms[0] : NULL;
        const knishio_atom_t *b = ok ? m->atoms[1] : NULL;
        const knishio_atom_t *f = ok ? m->atoms[2] : NULL;
        const knishio_atom_t *r = ok ? m->atoms[3] : NULL;
        ok = ok && safe_strcmp(s->value, vec_str(tv, "expectedSourceValue")) &&
             safe_strcmp(b->value, vec_str(tv, "expectedBurnValue")) &&
             safe_strcmp(f->value, vec_str(tv, "expectedFusionValue")) &&
             safe_strcmp(r->value, vec_str(tv, "expectedRemainderValue"));
        ok = ok && safe_strcmp(b->meta_type, "walletBundle") &&
             safe_strcmp(b->meta_id, "0000000000000000000000000000000000000000000000000000000000000000") &&
             safe_strcmp(f->meta_type, "walletBundle") && safe_strcmp(f->meta_id, recipient->bundle_hash) &&
             safe_strcmp(r->meta_type, "walletBundle") && safe_strcmp(r->meta_id, remainder->bundle_hash);
        ok = ok && unit_ids_match(atom_meta_value(s, "tokenUnits"), cJSON_GetObjectItem(tv, "expectedSourceUnitIds")) &&
             unit_ids_match(atom_meta_value(b, "tokenUnits"), cJSON_GetObjectItem(tv, "expectedBurnUnitIds")) &&
             unit_ids_match(atom_meta_value(r, "tokenUnits"), cJSON_GetObjectItem(tv, "expectedRemainderUnitIds"));
        /* F carries exactly [N]; N = [id, id, {"fusedTokenUnits": the fused triples}]. */
        cJSON *fu = ok ? cJSON_Parse(atom_meta_value(f, "tokenUnits") ? atom_meta_value(f, "tokenUnits") : "") : NULL;
        const cJSON *n = (fu && cJSON_GetArraySize(fu) == 1) ? cJSON_GetArrayItem(fu, 0) : NULL;
        const cJSON *fused_units = n ? cJSON_GetObjectItem(cJSON_GetArrayItem(n, 2), "fusedTokenUnits") : NULL;
        char *fused_units_json = fused_units ? cJSON_PrintUnformatted(fused_units) : NULL;
        ok = ok && n && safe_strcmp(cJSON_GetStringValue(cJSON_GetArrayItem(n, 0)), new_id) &&
             safe_strcmp(cJSON_GetStringValue(cJSON_GetArrayItem(n, 1)), new_id) &&
             unit_ids_match(fused_units_json, cJSON_GetObjectItem(tv, "expectedFusedTokenUnitIds"));
        if (fused_units_json) cJSON_free(fused_units_json);
        if (fu) cJSON_Delete(fu);
        ok = ok && sum_matches(m, tv);
        if (source_batch) {
            ok = ok && safe_strcmp(s->batch_id, source_batch) && safe_strcmp(r->batch_id, source_batch) &&
                 b->batch_id && f->batch_id && strlen(b->batch_id) == 64 && strlen(f->batch_id) == 64 &&
                 !safe_strcmp(b->batch_id, source_batch) && !safe_strcmp(f->batch_id, source_batch) &&
                 !safe_strcmp(b->batch_id, f->batch_id);
        } else {
            ok = ok && !s->batch_id && !b->batch_id && !f->batch_id && !r->batch_id;
        }
        ok = ok && knishio_molecule_check(m, NULL) == KNISHIO_SUCCESS;
        snprintf(label, sizeof(label), "fusion %s%s: V V F V conserves, units and fusedTokenUnits as the vector",
                 vec_str(tv, "name"), source_batch ? " (batch-bearing source)" : "");
    }
    log_test(label, ok, ok ? NULL : "shape, units, batch or verification failed");
    if (m) {
        *atoms += (int)m->atom_count;
        knishio_molecule_free_deep(m);
    }
    if (source) knishio_wallet_free(source);
    if (remainder) knishio_wallet_free(remainder);
    if (recipient) knishio_wallet_free(recipient);
    return ok;
}

/* buffer_withdraw_fresh_remainder: B(S) V(recipient) B(fresh remainder). */
static bool phase_b_withdraw_case(const cJSON *tv, const char *secret, const char *bundle, int *atoms) {
    knishio_wallet_t *source = fresh_wallet(secret, "BUFTOK");
    knishio_wallet_t *remainder = fresh_wallet(secret, "BUFTOK");
    knishio_wallet_t *recipient = knishio_calloc(1, sizeof(knishio_wallet_t));
    knishio_molecule_t *m = NULL;
    bool ok = source && remainder && recipient;
    if (ok) {
        source->balance = vec_int(tv, "sourceBalance");
        recipient->token = safe_strdup("BUFTOK");
        recipient->bundle_hash = safe_strdup("1111111111111111111111111111111111111111111111111111111111111111");
        recipient->position = safe_strdup("");
        recipient->address = safe_strdup("");
        ok = knishio_molecule_create(&m, secret, bundle, source, remainder, NULL, "V4") == KNISHIO_SUCCESS &&
             knishio_molecule_init_withdraw_buffer(m, recipient, vec_int(tv, "amount")) == KNISHIO_SUCCESS;
    }
    if (ok) {
        set_canonical_timestamps(m);
        ok = knishio_molecule_sign(m, bundle, false, true) == KNISHIO_SUCCESS;
    }
    ok = ok && isotopes_match(m, cJSON_GetObjectItem(tv, "expectedIsotopes")) &&
         safe_strcmp(m->atoms[0]->value, vec_str(tv, "expectedSourceValue")) &&
         safe_strcmp(m->atoms[1]->value, vec_str(tv, "expectedRecipientValue")) &&
         safe_strcmp(m->atoms[2]->value, vec_str(tv, "expectedRemainderValue")) &&
         safe_strcmp(m->atoms[1]->meta_id, recipient->bundle_hash) &&
         safe_strcmp(m->atoms[1]->position, "") && sum_matches(m, tv);
    const cJSON *distinct = cJSON_GetObjectItem(tv, "expectedRemainderPositionDistinctFromSource");
    ok = ok && (!cJSON_IsTrue(distinct) || !safe_strcmp(m->atoms[2]->position, m->atoms[0]->position));
    ok = ok && knishio_molecule_check(m, source) == KNISHIO_SUCCESS;
    char label[160];
    snprintf(label, sizeof(label), "withdraw %s: B V B conserves, remainder at a fresh position", vec_str(tv, "name"));
    log_test(label, ok, ok ? NULL : "shape, remainder position or verification failed");
    if (m) {
        *atoms += (int)m->atom_count;
        knishio_molecule_free_deep(m);
    }
    if (source) knishio_wallet_free(source);
    if (remainder) knishio_wallet_free(remainder);
    if (recipient) knishio_wallet_free(recipient);
    return ok;
}

/* create_token_units: the PUBLIC knishio_client_create_token, driven against a scripted loopback
 * GraphQL endpoint (an HTTP/1.1 server on an ephemeral 127.0.0.1 port, in a thread; no external
 * service; the pattern of tests/phaseb_client_ops.c). The stub answers the login and the
 * createToken proposal; the case parses the molecule the client actually sent and pins its C atom:
 * value, metaType/metaId and the byte-exact tokenUnits wire value. */

typedef struct {
    int listen_fd;
    unsigned short port;
    pthread_t thread;
    pthread_mutex_t lock;
    bool stop;
    char *last_proposal;   /* body of the last ProposeMolecule request */
} loopback_stub_t;

static bool stub_send_all(int fd, const char *buf, size_t len) {
    while (len > 0) {
        ssize_t n = send(fd, buf, len, 0);
        if (n <= 0) return false;
        buf += n;
        len -= (size_t)n;
    }
    return true;
}

/* Reads one HTTP request (headers + Content-Length body). Returns the body, or NULL. */
static char *stub_read_request(int fd) {
    size_t cap = 65536, len = 0;
    char *buf = malloc(cap);
    if (!buf) return NULL;
    char *header_end = NULL;
    while (!header_end) {
        if (len + 1 >= cap) {
            cap *= 2;
            char *grown = realloc(buf, cap);
            if (!grown) { free(buf); return NULL; }
            buf = grown;
        }
        ssize_t n = recv(fd, buf + len, cap - len - 1, 0);
        if (n <= 0) { free(buf); return NULL; }
        len += (size_t)n;
        buf[len] = '\0';
        header_end = strstr(buf, "\r\n\r\n");
    }
    size_t header_len = (size_t)(header_end - buf) + 4;
    size_t content_length = 0;
    bool expect_continue = false;
    for (char *line = buf; line < header_end;) {
        char *eol = strstr(line, "\r\n");
        if (!eol) break;
        if (strncasecmp(line, "Content-Length:", 15) == 0) {
            content_length = (size_t)strtoul(line + 15, NULL, 10);
        } else if (strncasecmp(line, "Expect:", 7) == 0 && strstr(line, "100-continue")) {
            expect_continue = true;
        }
        line = eol + 2;
    }
    if (expect_continue && len == header_len) {
        const char *cont = "HTTP/1.1 100 Continue\r\n\r\n";
        if (!stub_send_all(fd, cont, strlen(cont))) { free(buf); return NULL; }
    }
    while (len < header_len + content_length) {
        if (len + 1 >= cap) {
            cap = header_len + content_length + 1;
            char *grown = realloc(buf, cap);
            if (!grown) { free(buf); return NULL; }
            buf = grown;
        }
        ssize_t n = recv(fd, buf + len, cap - len - 1, 0);
        if (n <= 0) { free(buf); return NULL; }
        len += (size_t)n;
        buf[len] = '\0';
    }
    char *body = malloc(content_length + 1);
    if (body) {
        memcpy(body, buf + header_len, content_length);
        body[content_length] = '\0';
    }
    free(buf);
    return body;
}

/* Genesis ContinuID for the login and createToken's source wallet; every proposal accepted. */
static void *stub_serve(void *arg) {
    loopback_stub_t *s = arg;
    for (;;) {
        int fd = accept(s->listen_fd, NULL, NULL);
        pthread_mutex_lock(&s->lock);
        bool stop = s->stop;
        pthread_mutex_unlock(&s->lock);
        if (fd < 0 || stop) {
            if (fd >= 0) close(fd);
            break;
        }
        char *body = stub_read_request(fd);
        const char *reply = "{\"errors\":[{\"message\":\"unscripted operation\"}]}";
        char *verdict = NULL;
        if (body && strstr(body, "QueryContinuId")) {
            reply = "{\"data\":{\"ContinuId\":null}}";
        } else if (body && strstr(body, "ProposeMolecule")) {
            reply = "{\"data\":{\"ProposeMolecule\":{\"molecularHash\":\"h\",\"status\":\"accepted\","
                    "\"reason\":null,\"payload\":\"{\\\"token\\\":\\\"jwt-accepted\\\"}\",\"createdAt\":\"0\"}}}";
            /* A reply about another molecule is an unknown outcome, not an acceptance. */
            verdict = echo_molecular_hash(reply, body);
            if (verdict) reply = verdict;
            pthread_mutex_lock(&s->lock);
            free(s->last_proposal);
            s->last_proposal = body;
            body = NULL;
            pthread_mutex_unlock(&s->lock);
        }
        free(body);
        char head[160];
        int head_len = snprintf(head, sizeof(head),
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                "Content-Length: %zu\r\nConnection: close\r\n\r\n", strlen(reply));
        if (stub_send_all(fd, head, (size_t)head_len)) {
            stub_send_all(fd, reply, strlen(reply));
        }
        cJSON_free(verdict);
        close(fd);
    }
    return NULL;
}

static bool stub_start(loopback_stub_t *s) {
    memset(s, 0, sizeof(*s));
    pthread_mutex_init(&s->lock, NULL);
    s->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (s->listen_fd < 0) return false;
    int one = 1;
    setsockopt(s->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t addr_len = sizeof(addr);
    if (bind(s->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0
        || listen(s->listen_fd, 8) != 0
        || getsockname(s->listen_fd, (struct sockaddr *)&addr, &addr_len) != 0
        || pthread_create(&s->thread, NULL, stub_serve, s) != 0) {
        close(s->listen_fd);
        pthread_mutex_destroy(&s->lock);
        return false;
    }
    s->port = ntohs(addr.sin_port);
    return true;
}

static void stub_stop(loopback_stub_t *s) {
    pthread_mutex_lock(&s->lock);
    s->stop = true;
    pthread_mutex_unlock(&s->lock);
    /* Wake the accept loop with one connection; failing that, shut the listener down. */
    bool woke = false;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(s->port);
        woke = connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0;
        close(fd);
    }
    if (!woke) shutdown(s->listen_fd, SHUT_RDWR);
    pthread_join(s->thread, NULL);
    close(s->listen_fd);
    free(s->last_proposal);
    pthread_mutex_destroy(&s->lock);
}

/* The molecule of the last ProposeMolecule request the client sent. */
static knishio_molecule_t *stub_last_proposal(loopback_stub_t *s) {
    knishio_molecule_t *m = NULL;
    pthread_mutex_lock(&s->lock);
    cJSON *root = s->last_proposal ? cJSON_Parse(s->last_proposal) : NULL;
    pthread_mutex_unlock(&s->lock);
    const cJSON *vars = root ? cJSON_GetObjectItemCaseSensitive(root, "variables") : NULL;
    const cJSON *mol = vars ? cJSON_GetObjectItemCaseSensitive(vars, "molecule") : NULL;
    char *text = mol ? cJSON_PrintUnformatted(mol) : NULL;
    if (text) {
        if (knishio_molecule_from_json(text, &m) != KNISHIO_SUCCESS) m = NULL;
        cJSON_free(text);
    }
    if (root) cJSON_Delete(root);
    return m;
}

/* A fresh client logged in through the stub (first login: AUTH wallet, genesis ContinuID). */
static knishio_client_t *stub_login(const loopback_stub_t *s, const char *secret) {
    char uri[64];
    snprintf(uri, sizeof(uri), "http://127.0.0.1:%u/graphql", (unsigned)s->port);
    knishio_client_config_t config = {0};
    config.uri = uri;
    config.cell_slug = "public";
    knishio_client_t *client = NULL;
    if (knishio_client_create(&client, &config) != KNISHIO_SUCCESS) return NULL;
    knishio_request_profile_auth_token_params_t params = { .secret = secret, .encrypt = false };
    knishio_request_profile_auth_token_result_t *result = NULL;
    knishio_error_t err = knishio_client_request_profile_auth_token(client, &params, &result);
    bool ok = err == KNISHIO_SUCCESS && result && result->success;
    knishio_request_profile_auth_token_result_free(result);
    if (!ok) {
        knishio_client_destroy(client);
        return NULL;
    }
    return client;
}

/* create_token_units: stackable createToken with the vector's unit ids (amount 0). */
static bool phase_b_create_token_case(const cJSON *tv, const char *secret, int *atoms) {
    const char *token = vec_str(tv, "token");
    const cJSON *units = cJSON_GetObjectItem(tv, "units");
    const char *unit_ids[16] = {0};
    size_t unit_count = units ? (size_t)cJSON_GetArraySize(units) : 0;
    for (size_t i = 0; i < unit_count && i < 16; i++) {
        unit_ids[i] = cJSON_GetStringValue(cJSON_GetArrayItem(units, (int)i));
    }
    char label[160];
    snprintf(label, sizeof(label), "createToken %s: C atom value, meta and tokenUnits triples as the vector",
             vec_str(tv, "name"));
    loopback_stub_t s;
    if (unit_count == 0 || unit_count > 16 || !stub_start(&s)) {
        log_test(label, false, "vector units unusable or loopback stub did not start");
        return false;
    }

    knishio_client_t *client = stub_login(&s, secret);
    knishio_create_token_params_t params = {
        .token = token,
        .name = token,
        .amount = 0,
        .fungibility = KNISHIO_TOKEN_STACKABLE,
        .units = unit_ids,
        .unit_count = unit_count,
    };
    knishio_create_token_result_t *res = NULL;
    bool ok = client && knishio_client_create_token(client, &params, &res) == KNISHIO_SUCCESS &&
              res && res->success;
    knishio_molecule_t *m = ok ? stub_last_proposal(&s) : NULL;
    const knishio_atom_t *c = (m && m->atom_count > 0) ? m->atoms[0] : NULL;
    const char *sent_units = atom_meta_value(c, "tokenUnits");
    printf("    tokenUnits sent: %s\n", sent_units ? sent_units : "(absent)");
    ok = ok && c && c->isotope == KNISHIO_ISOTOPE_C &&
         safe_strcmp(c->value, vec_str(tv, "expectedCValue")) &&
         safe_strcmp(c->meta_type, vec_str(tv, "expectedMetaType")) &&
         safe_strcmp(c->meta_id, vec_str(tv, "expectedMetaId"));
    ok = ok && safe_strcmp(sent_units, vec_str(tv, "expectedTokenUnits")) &&
         unit_ids_match(sent_units, cJSON_GetObjectItem(tv, "expectedTokenUnitIds"));
    ok = ok && knishio_molecule_check(m, NULL) == KNISHIO_SUCCESS;

    char detail[256];
    snprintf(detail, sizeof(detail), "sent tokenUnits %s, vector %s",
             sent_units ? sent_units : "(absent)", vec_str(tv, "expectedTokenUnits"));
    log_test(label, ok, ok ? NULL : detail);
    if (m) {
        *atoms += (int)m->atom_count;
        knishio_molecule_free_deep(m);
    }
    knishio_create_token_result_free(res);
    if (client) knishio_client_destroy(client);
    stub_stop(&s);
    return ok;
}

static bool test_phase_b_vectors(test_results_t *results) {
    log_message("\nP1. Phase B Vectors (replenish, stackable fusion, fresh-remainder withdraw, createToken units)", COLOR_BLUE);

    cJSON *vectors_root = load_canonical_vectors();
    if (!vectors_root) {
        const char *require = getenv("KNISHIO_REQUIRE_VECTORS");
        bool must_have = require && strcmp(require, "true") == 0;
        results->phase_b.passed = false;
        results->phase_b.skipped = !must_have;
        results->phase_b.validation_error = safe_strdup("canonical-patent-vectors.json absent");
        log_message(must_have ? "  FAILED: canonical-patent-vectors.json absent (KNISHIO_REQUIRE_VECTORS=true)"
                              : "  SKIPPED: canonical-patent-vectors.json absent (standalone CI)",
                    must_have ? COLOR_RED : COLOR_YELLOW);
        return !must_have;
    }

    const cJSON *vectors = cJSON_GetObjectItem(vectors_root, "vectors");
    char *secret = NULL;
    char *bundle = NULL;
    bool all_pass = knishio_generate_secret("phase-b-self-test-seed", 2048, &secret) &&
                    knishio_generate_bundle_hash(secret, NULL, NULL, &bundle);
    int atoms = 0;
    int cases = 0;

    const char *families[] = { "token_replenish", "stackable_fusion_conservation", "buffer_withdraw_fresh_remainder",
                               "create_token_units" };
    for (size_t fam = 0; all_pass && fam < sizeof(families) / sizeof(families[0]); fam++) {
        const cJSON *family = cJSON_GetObjectItem(vectors, families[fam]);
        const cJSON *tests = family ? cJSON_GetObjectItem(family, "tests") : NULL;
        if (!tests || cJSON_GetArraySize(tests) == 0) {
            printf("  %s✗%s %s absent from vectors\n", COLOR_RED, COLOR_RESET, families[fam]);
            all_pass = false;
            continue;
        }
        const cJSON *tv = NULL;
        cJSON_ArrayForEach(tv, tests) {
            bool ok;
            if (fam == 0) {
                ok = phase_b_replenish_case(tv, secret, bundle, &atoms);
            } else if (fam == 1) {
                ok = phase_b_fusion_case(tv, secret, bundle, NULL, &atoms);
                if (!cJSON_IsTrue(cJSON_GetObjectItem(tv, "mustReject"))) {
                    ok = phase_b_fusion_case(tv, secret, bundle,
                                             "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0",
                                             &atoms) && ok;
                }
            } else if (fam == 2) {
                ok = phase_b_withdraw_case(tv, secret, bundle, &atoms);
            } else {
                ok = phase_b_create_token_case(tv, secret, &atoms);
            }
            all_pass = all_pass && ok;
            cases++;
        }
    }

    results->phase_b.passed = all_pass && cases > 0;
    results->phase_b.skipped = false;
    results->phase_b.atom_count = atoms;
    if (!results->phase_b.passed) {
        results->phase_b.validation_error = safe_strdup("Phase B vector assertions failed");
    }
    if (secret) knishio_free(secret);
    if (bundle) knishio_free(bundle);
    cJSON_Delete(vectors_root);
    return results->phase_b.passed;
}

/* ---- 6. Negative cases ---------------------------------------------------------------
 *
 * Each case injects ONE defect into an otherwise well-formed molecule and passes only
 * when knishio_molecule_check rejects it with that defect's own error code.
 *
 * These cases used to accept any non-success code, and skipped a case silently when its
 * molecule could not be built. A verifier that rejected every molecule (a broken OTS
 * check, say) therefore passed all three, a verifier that never recomputed the molecular
 * hash passed the invalid-hash case, and a failed setup counted as a pass. */

/* Build a V-only molecule from source_wallet with the given atom values. With sign, the
 * molecular hash is generated and the molecule signed; without, it carries no hash.
 * Returns NULL and fills setup_error on any failure. */
static knishio_molecule_t *build_negative_molecule(const char *secret, const char *bundle,
                                                   knishio_wallet_t *wallet,
                                                   const char *const *values, size_t value_count,
                                                   bool sign, char *setup_error, size_t setup_error_len) {
    knishio_molecule_t *molecule = NULL;
    knishio_error_t rc = knishio_molecule_create(&molecule, secret, bundle, wallet, NULL, NULL, KNISHIO_VERSION_STRING);
    if (rc != KNISHIO_SUCCESS || !molecule) {
        snprintf(setup_error, setup_error_len, "setup failed: knishio_molecule_create returned %s (%d)",
                 knishio_error_to_string(rc), (int)rc);
        return NULL;
    }
    for (size_t i = 0; i < value_count; i++) {
        knishio_atom_t *atom = NULL;
        rc = knishio_atom_create(&atom, wallet->position, wallet->address, KNISHIO_ISOTOPE_V, "TEST", values[i], NULL);
        if (rc != KNISHIO_SUCCESS || !atom) {
            snprintf(setup_error, setup_error_len, "setup failed: knishio_atom_create(%s) returned %s (%d)",
                     values[i], knishio_error_to_string(rc), (int)rc);
            knishio_molecule_free_deep(molecule);
            return NULL;
        }
        rc = knishio_molecule_add_atom(molecule, atom);
        if (rc != KNISHIO_SUCCESS) {
            snprintf(setup_error, setup_error_len, "setup failed: knishio_molecule_add_atom returned %s (%d)",
                     knishio_error_to_string(rc), (int)rc);
            knishio_atom_free(atom);
            knishio_molecule_free_deep(molecule);
            return NULL;
        }
    }
    if (molecule->atom_count != value_count) {
        snprintf(setup_error, setup_error_len, "setup failed: molecule has %zu atoms, expected %zu",
                 molecule->atom_count, value_count);
        knishio_molecule_free_deep(molecule);
        return NULL;
    }
    if (sign) {
        rc = knishio_molecule_generate_hash(molecule);
        if (rc == KNISHIO_SUCCESS) {
            rc = knishio_molecule_sign(molecule, bundle, false, true);
        }
        if (rc != KNISHIO_SUCCESS || !molecule->molecular_hash || strlen(molecule->molecular_hash) != 64) {
            snprintf(setup_error, setup_error_len, "setup failed: hashing/signing returned %s (%d)",
                     knishio_error_to_string(rc), (int)rc);
            knishio_molecule_free_deep(molecule);
            return NULL;
        }
    }
    return molecule;
}

/* Log one case's verdict line (text unchanged) and return whether it passed: the check
 * returned exactly `expected`. A setup failure fails the case. */
static bool negative_case_verdict(const char *name, const char *setup_error,
                                  knishio_error_t expected, knishio_error_t got,
                                  char **first_failure) {
    char detail[512];
    bool passed = false;
    if (setup_error && setup_error[0]) {
        snprintf(detail, sizeof(detail), "%s", setup_error);
    } else if (got == expected) {
        passed = true;
    } else if (got == KNISHIO_SUCCESS) {
        snprintf(detail, sizeof(detail), "Invalid molecule passed validation (expected %s (%d))",
                 knishio_error_to_string(expected), (int)expected);
    } else {
        snprintf(detail, sizeof(detail), "Rejected for the wrong reason: expected %s (%d), got %s (%d)",
                 knishio_error_to_string(expected), (int)expected, knishio_error_to_string(got), (int)got);
    }
    log_test(name, passed, passed ? NULL : detail);
    if (!passed && first_failure && !*first_failure) {
        char msg[640];
        snprintf(msg, sizeof(msg), "%s: %s", name, detail);
        *first_failure = safe_strdup(msg);
    }
    return passed;
}

static bool test_negative_cases(test_results_t *results, const cJSON *config) {
    log_message("\n6. Negative Test Cases (Anti-Cheating)", COLOR_BLUE);

    /* Get test configuration */
    const cJSON *crypto_config = cJSON_GetObjectItem(config, "crypto");
    if (!crypto_config) {
        results->negative_cases.error = safe_strdup("Missing crypto configuration");
        return false;
    }

    const char *seed = cJSON_GetStringValue(cJSON_GetObjectItem(crypto_config, "seed"));
    if (!seed) {
        results->negative_cases.error = safe_strdup("Invalid crypto configuration");
        return false;
    }

    bool all_negative_tests_passed = true;
    char *secret = NULL;
    char *bundle = NULL;
    knishio_wallet_t *source_wallet = NULL;

    /* Generate test wallet */
    if (!knishio_generate_secret(seed, 2048, &secret)) {
        results->negative_cases.error = safe_strdup("Failed to generate secret");
        return false;
    }

    if (!knishio_generate_bundle_hash(secret, NULL, NULL, &bundle)) {
        results->negative_cases.error = safe_strdup("Failed to generate bundle");
        free(secret);
        return false;
    }

    /* Create source wallet */
    if (knishio_wallet_create_simple(&source_wallet, secret, "TEST",
                                     "0123456789abcdeffedcba9876543210fedcba9876543210fedcba9876543210") != KNISHIO_SUCCESS) {
        results->negative_cases.error = safe_strdup("Failed to create source wallet");
        free(secret);
        free(bundle);
        return false;
    }

    source_wallet->balance = 1000;

    /* The base molecule: a balanced V transfer of the wallet's whole balance. The control
     * run below must NOT raise the case's own code, which proves the injected defect, not
     * something already wrong with the base molecule, is what the check reports. */
    static const char *const balanced_values[] = { "-1000", "1000" };
    static const char *const unbalanced_values[] = { "-1000", "500" };
    char *first_failure = NULL;
    char setup_error[256];

    /* Test 1: Missing Molecular Hash (should fail) */
    {
        const char *name = "Missing molecular hash validation (should FAIL)";
        const knishio_error_t expected = KNISHIO_ERROR_MOLECULAR_HASH_MISSING;
        knishio_error_t got = KNISHIO_SUCCESS;
        setup_error[0] = '\0';

        knishio_molecule_t *control = build_negative_molecule(secret, bundle, source_wallet, balanced_values, 2,
                                                              true, setup_error, sizeof(setup_error));
        if (control) {
            const knishio_error_t control_rc = knishio_molecule_check(control, source_wallet);
            printf("    ↳ control (same molecule, signed): %s (%d)\n", knishio_error_to_string(control_rc), (int)control_rc);
            if (control_rc == expected) {
                snprintf(setup_error, sizeof(setup_error), "setup failed: the signed control molecule already raises %s",
                         knishio_error_to_string(control_rc));
            }
            knishio_molecule_free_deep(control);
        }
        /* The same molecule, never hashed or signed */
        knishio_molecule_t *invalid_molecule = setup_error[0] ? NULL :
            build_negative_molecule(secret, bundle, source_wallet, balanced_values, 2,
                                    false, setup_error, sizeof(setup_error));
        if (invalid_molecule && invalid_molecule->molecular_hash) {
            snprintf(setup_error, sizeof(setup_error), "setup failed: the unsigned molecule carries a molecular hash");
        }
        if (invalid_molecule && !setup_error[0]) {
            got = knishio_molecule_check(invalid_molecule, source_wallet);
        }
        knishio_molecule_free_deep(invalid_molecule);
        if (!negative_case_verdict(name, setup_error, expected, got, &first_failure)) {
            all_negative_tests_passed = false;
        }
    }

    /* Test 2: Invalid Molecular Hash (should fail) */
    {
        const char *name = "Invalid molecular hash validation (should FAIL)";
        const knishio_error_t expected = KNISHIO_ERROR_MOLECULAR_HASH_MISMATCH;
        knishio_error_t got = KNISHIO_SUCCESS;
        setup_error[0] = '\0';

        knishio_molecule_t *invalid_molecule = build_negative_molecule(secret, bundle, source_wallet, balanced_values, 2,
                                                                       true, setup_error, sizeof(setup_error));
        if (invalid_molecule) {
            const knishio_error_t control_rc = knishio_molecule_check(invalid_molecule, source_wallet);
            printf("    ↳ control (hash not corrupted): %s (%d)\n", knishio_error_to_string(control_rc), (int)control_rc);
            if (control_rc == expected) {
                snprintf(setup_error, sizeof(setup_error), "setup failed: the uncorrupted molecule already raises %s",
                         knishio_error_to_string(control_rc));
            } else {
                /* Corrupt ONE hex digit, keeping 64 lowercase hex characters: only recomputing
                 * the hash from the atoms can detect it, not a format check. (The old
                 * corruption was a 56-character non-hex string, rejected by the length guard.) */
                char *hash = invalid_molecule->molecular_hash;
                hash[0] = (hash[0] == '0') ? '1' : '0';
                got = knishio_molecule_check(invalid_molecule, source_wallet);
            }
            knishio_molecule_free_deep(invalid_molecule);
        }
        if (!negative_case_verdict(name, setup_error, expected, got, &first_failure)) {
            all_negative_tests_passed = false;
        }
    }

    /* Test 3: Unbalanced Transfer (should fail) */
    {
        const char *name = "Unbalanced transfer validation (should FAIL)";
        const knishio_error_t expected = KNISHIO_ERROR_TRANSFER_UNBALANCED;
        knishio_error_t got = KNISHIO_SUCCESS;
        setup_error[0] = '\0';

        knishio_molecule_t *control = build_negative_molecule(secret, bundle, source_wallet, balanced_values, 2,
                                                              true, setup_error, sizeof(setup_error));
        if (control) {
            const knishio_error_t control_rc = knishio_molecule_check(control, source_wallet);
            printf("    ↳ control (balanced transfer): %s (%d)\n", knishio_error_to_string(control_rc), (int)control_rc);
            if (control_rc == expected) {
                snprintf(setup_error, sizeof(setup_error), "setup failed: the balanced control molecule already raises %s",
                         knishio_error_to_string(control_rc));
            }
            knishio_molecule_free_deep(control);
        }
        /* The same transfer with a V sum of -500, signed */
        knishio_molecule_t *invalid_molecule = setup_error[0] ? NULL :
            build_negative_molecule(secret, bundle, source_wallet, unbalanced_values, 2,
                                    true, setup_error, sizeof(setup_error));
        if (invalid_molecule) {
            got = knishio_molecule_check(invalid_molecule, source_wallet);
        }
        knishio_molecule_free_deep(invalid_molecule);
        if (!negative_case_verdict(name, setup_error, expected, got, &first_failure)) {
            all_negative_tests_passed = false;
        }
    }

    /* Store test results */
    results->negative_cases.passed = all_negative_tests_passed;
    results->negative_cases.description = safe_strdup("Anti-cheating validation tests");
    results->negative_cases.test_count = 3;
    results->negative_cases.error = first_failure;

    /* Cleanup */
    if (source_wallet) knishio_wallet_free(source_wallet);
    if (secret) free(secret);
    if (bundle) free(bundle);

    return all_negative_tests_passed;
}

/* The molecule types every peer results file must carry and that must all verify for
 * the peer to count as validated: the six signed molecules (edge-kit acceptance.mjs
 * REQUIRED_TYPES), then the ML-KEM768 decrypt of the peer's ciphertext. */
static const char *const CROSS_SDK_MOLECULE_TYPES[] = {
    "metadata", "simpleTransfer", "complexTransfer", "tokenCreation",
    "walletCreation", "shadowWalletClaim", "mlkem768"
};
#define CROSS_SDK_MOLECULE_TYPE_COUNT (sizeof(CROSS_SDK_MOLECULE_TYPES) / sizeof(CROSS_SDK_MOLECULE_TYPES[0]))

/* the eight SDKs' results files (edge-kit/aggregate.mjs EXPECTED_LANES) */
static const char *const CANONICAL_RESULTS_SDKS[] = {
    "javascript", "typescript", "python", "php", "kotlin", "rust", "c", "cpp"
};
#define CANONICAL_RESULTS_SDK_COUNT (sizeof(CANONICAL_RESULTS_SDKS) / sizeof(CANONICAL_RESULTS_SDKS[0]))
/* The peer names printed in the "Validating <name> SDK molecules:" headers that
 * acceptance.mjs parses, index for index with CANONICAL_RESULTS_SDKS. */
static const char *const CANONICAL_RESULTS_DISPLAY[CANONICAL_RESULTS_SDK_COUNT] = {
    "JavaScript", "TypeScript", "Python", "PHP", "Kotlin", "Rust", "C", "C++"
};
/* This validator's own results file, which it never validates. */
#define SELF_RESULTS_SDK "c"
/* A validator's expected peers: the canonical eight less itself. */
#define CANONICAL_PEERS_EXPECTED ((int)CANONICAL_RESULTS_SDK_COUNT - 1)

/**
 * Cross-SDK Validation
 * Verifies every molecule of the seven canonical peer SDKs' results files
 */
static bool test_cross_sdk_validation(test_results_t *results) {
    log_message("\n6. Cross-SDK Validation", COLOR_BLUE);
    
    /* Round 1 generates molecules and does not cross-validate. It therefore has NO
     * opinion on cross-SDK compatibility, and must not assert one.
     *
     * This used to set cross_sdk_compatible = true, so a round-1 results file claimed
     * full cross-SDK compatibility having validated nothing at all. Round 2 normally
     * overwrites the file and corrects it, which hid the problem — but any consumer
     * reading a round-1 file, or reading after a standalone round-1 run, was handed a
     * fabricated pass. Leave the verdict unset and mark that no cross-validation ran. */
    const char* disable_cross_validation = getenv("KNISHIO_DISABLE_CROSS_VALIDATION");
    if (disable_cross_validation && strcmp(disable_cross_validation, "true") == 0) {
        log_message("  ⏭️  Cross-validation disabled for Round 1 (molecule generation only)", COLOR_YELLOW);
        results->cross_validation_ran = false;
        results->cross_sdk_compatible = false;
        results->cross_peers_validated = 0;
        results->cross_peers_expected = 0;
        return true;
    }

    log_message("  📋 Loading molecules from other SDKs...", COLOR_CYAN);
    
    /* Configurable shared results directory for cross-platform testing */
    const char* shared_dir = getenv("KNISHIO_SHARED_RESULTS");
    char results_dir_path[MAX_PATH_LENGTH];
    if (shared_dir) {
        strncpy(results_dir_path, shared_dir, MAX_PATH_LENGTH - 1);
    } else {
        strncpy(results_dir_path, "../shared-test-results", MAX_PATH_LENGTH - 1);
    }
    results_dir_path[MAX_PATH_LENGTH - 1] = '\0';
    
    struct stat st = {0};

    /* No shared results directory in Round 2 is a HARD FAILURE, not a skip.
     *
     * This returned true — "compatible" — when it could not find a single peer molecule
     * to check. Absence of evidence was reported as evidence of compatibility, which is
     * the one thing a cross-validation test must never do. Round 2 exists to check peers;
     * if the peers are not there, the check did not happen and cannot have passed. */
    results->cross_validation_ran = true;
    if (stat(results_dir_path, &st) == -1) {
        log_message("  ❌ Shared results directory not found — cross-validation CANNOT run", COLOR_RED);
        log_message("     Round 2 requires peer molecules. Reporting failure, not a skip.", COLOR_RED);
        results->cross_sdk_compatible = false;
        results->cross_peers_validated = 0;
        results->cross_peers_expected = CANONICAL_PEERS_EXPECTED;
        return false;
    }
    
    /* Validate each canonical peer except ourselves (CANONICAL_RESULTS_SDKS). Other
     * *-results.json files in the directory are ignored. */
    const char *const *sdk_names = CANONICAL_RESULTS_DISPLAY;
    int passed_validations = 0;
    int total_validations = 0;
    int peers_present = 0;
    int peers_validated = 0;
    bool any_failure = false;

    results->cross_peers_expected = CANONICAL_PEERS_EXPECTED;

    printf("\n");
    for (size_t i = 0; i < CANONICAL_RESULTS_SDK_COUNT; i++) {
        if (strcmp(CANONICAL_RESULTS_SDKS[i], SELF_RESULTS_SDK) == 0) {
            continue;  /* a validator never validates its own results file */
        }
        char peer_file[MAX_PATH_LENGTH];
        snprintf(peer_file, sizeof(peer_file), "%s/%s-results.json", results_dir_path, CANONICAL_RESULTS_SDKS[i]);

        printf("  🧪 Validating %s SDK molecules:\n", sdk_names[i]);

        /* A missing canonical peer is an UNVALIDATED peer: it stays out of
         * targetsValidated, so the count can never reach CANONICAL_PEERS_EXPECTED. */
        FILE* file = fopen(peer_file, "r");
        if (!file) {
            printf("    ❌ %s-results.json missing\n\n", CANONICAL_RESULTS_SDKS[i]);
            continue;
        }
        peers_present++;

        /* A peer counts as validated only when every molecule type below was present and
         * verified, including the ML-KEM768 decrypt of its ciphertext. */
        bool peer_readable = false;
        int peer_types_passed = 0;
        
        /* Read file content (simplified approach) */
        fseek(file, 0, SEEK_END);
        long file_size = ftell(file);
        fseek(file, 0, SEEK_SET);
        
        if (file_size > 0 && file_size < 1000000) { /* Reasonable size check */
            char* file_content = malloc(file_size + 1);
            if (file_content) {
                size_t read_size = fread(file_content, 1, file_size, file);
                file_content[read_size] = '\0';
                
                /* Parse JSON and check for molecules section */
                cJSON* json = cJSON_Parse(file_content);
                if (json) {
                    cJSON* molecules = cJSON_GetObjectItem(json, "molecules");
                    if (molecules && cJSON_IsObject(molecules)) {
                        peer_readable = true;

                        /* Validate each molecule type */
                        const char *const *molecule_types = CROSS_SDK_MOLECULE_TYPES;
                        const int num_types = (int)CROSS_SDK_MOLECULE_TYPE_COUNT;

                        for (int j = 0; j < num_types; j++) {
                            total_validations++;
                            
                            cJSON* molecule_data = cJSON_GetObjectItem(molecules, molecule_types[j]);
                            bool is_valid = false;
                            knishio_error_t peer_error = KNISHIO_SUCCESS;
                            const char *peer_stage = NULL;
                            
                            if (molecule_data && cJSON_IsString(molecule_data)) {
                                /* Basic validation: check if molecule JSON can be parsed */
                                cJSON* molecule_json = cJSON_Parse(cJSON_GetStringValue(molecule_data));
                                if (molecule_json) {
                                    /* Check for required fields (JavaScript canonical validation) */
                                    if (strcmp(molecule_types[j], "mlkem768") == 0) {
                                        /* Real ML-KEM768 validation (matches JavaScript SDK standard) */
                                        cJSON* public_key = cJSON_GetObjectItem(molecule_json, "publicKey");
                                        cJSON* encrypted_data = cJSON_GetObjectItem(molecule_json, "encryptedData");
                                        cJSON* original_plaintext = cJSON_GetObjectItem(molecule_json, "originalPlaintext");
                                        
                                        if (public_key && cJSON_IsString(public_key) &&
                                            encrypted_data && cJSON_IsObject(encrypted_data) &&
                                            original_plaintext && cJSON_IsString(original_plaintext)) {
                                            
                                            /* REAL FUNCTIONAL TEST: Attempt to decrypt their message like JavaScript does */
                                            const char* expected_plaintext = cJSON_GetStringValue(original_plaintext);
                                            
                                            /* Build the TESTSEED wallet — all 8 SDKs share this keypair.
                                             * (cycle 138) The old hardcoded 736-hex secret + knishio_wallet_create
                                             * [which re-derives from a SEED] produced the WRONG ML-KEM keypair; the
                                             * weak encrypt-to-their-pubkey check never used our keypair so it went
                                             * unnoticed. Use generate_secret("TESTSEED") + create_simple [takes a
                                             * SECRET directly], matching test_mlkem768 + the c136 vector test. */
                                            const char* test_token = "ENCRYPT";
                                            const char* test_position = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

                                            char* test_secret = NULL;
                                            knishio_wallet_t* test_wallet = NULL;
                                            bool wallet_result = knishio_generate_secret("TESTSEED", 2048, &test_secret) &&
                                                                 test_secret &&
                                                                 knishio_wallet_create_simple(&test_wallet, test_secret, test_token, test_position) == KNISHIO_SUCCESS;
                                            
                                            if (wallet_result && test_wallet) {
                                                /* STRONG cross-SDK check (cycle 138): decrypt THEIR encryptedData
                                                 * with our TESTSEED keypair (all 8 SDKs share it) and assert the
                                                 * plaintext — real decrypt-interop, not the old weak encrypt-to-pubkey.
                                                 * Re-derive the keypair (the wallet doesn't store the ML-KEM privkey;
                                                 * mirrors test_mlkem768_vector_assertion). C's AES-GCM is OpenSSL EVP
                                                 * (portable) → no AES-NI guard needed. */
                                                cJSON* ct_item = cJSON_GetObjectItem(encrypted_data, "cipherText");
                                                cJSON* em_item = cJSON_GetObjectItem(encrypted_data, "encryptedMessage");
                                                char* seed_hex = NULL;
                                                uint8_t* ct_bytes = NULL;
                                                uint8_t* em_bytes = NULL;
                                                uint8_t* decrypted = NULL;
                                                size_t ct_len = 0, em_len = 0, dec_len = 0;
                                                knishio_mlkem_keypair_t cv_keypair = {0};
                                                knishio_mlkem_ciphertext_t cv_ct = {0};
                                                knishio_mlkem_shared_secret_t cv_ss = {0};

                                                if (ct_item && cJSON_IsString(ct_item) && em_item && cJSON_IsString(em_item) &&
                                                    knishio_generate_secret(test_wallet->private_key, 128, &seed_hex) &&
                                                    seed_hex && strlen(seed_hex) == 128) {
                                                    uint8_t seed_bytes[64];
                                                    for (int b = 0; b < 64; b++) {
                                                        char hp[3] = {seed_hex[b * 2], seed_hex[b * 2 + 1], '\0'};
                                                        seed_bytes[b] = (uint8_t)strtol(hp, NULL, 16);
                                                    }
                                                    if (knishio_mlkem_keypair_from_seed(&cv_keypair, seed_bytes, 64, KNISHIO_MLKEM_768) == KNISHIO_SUCCESS &&
                                                        knishio_base64_decode(cJSON_GetStringValue(ct_item), &ct_bytes, &ct_len) &&
                                                        ct_len == KNISHIO_MLKEM768_CIPHERTEXT_BYTES &&
                                                        knishio_base64_decode(cJSON_GetStringValue(em_item), &em_bytes, &em_len)) {
                                                        cv_ct.ciphertext_len = ct_len;
                                                        memcpy(cv_ct.ciphertext, ct_bytes, ct_len);
                                                        if (knishio_mlkem_decapsulate(cv_keypair.private_key, cv_keypair.private_key_len, &cv_ct, &cv_ss) == KNISHIO_SUCCESS &&
                                                            knishio_aes_gcm_decrypt(em_bytes, em_len, cv_ss.shared_secret, &decrypted, &dec_len) == KNISHIO_SUCCESS &&
                                                            decrypted && dec_len > 0) {
                                                            char* dj = malloc(dec_len + 1);
                                                            if (dj) {
                                                                memcpy(dj, decrypted, dec_len);
                                                                dj[dec_len] = '\0';
                                                                cJSON* parsed = cJSON_Parse(dj); /* JS JSON.stringify'd the plaintext */
                                                                if (parsed && cJSON_IsString(parsed)) {
                                                                    const char* unwrapped = cJSON_GetStringValue(parsed);
                                                                    is_valid = (unwrapped && strcmp(unwrapped, expected_plaintext) == 0);
                                                                }
                                                                if (parsed) cJSON_Delete(parsed);
                                                                free(dj);
                                                            }
                                                        }
                                                    }
                                                }
                                                if (is_valid) {
                                                    printf("    ✅ Successfully decrypted %s's ML-KEM768 message\n", sdk_names[i]);
                                                } else {
                                                    printf("    ❌ Failed to decrypt %s's ML-KEM768 message\n", sdk_names[i]);
                                                }
                                                if (seed_hex) free(seed_hex);
                                                if (ct_bytes) free(ct_bytes);
                                                if (em_bytes) free(em_bytes);
                                                if (decrypted) free(decrypted);
                                                
                                                knishio_wallet_free(test_wallet);
                                            } else {
                                                is_valid = false;  /* Wallet creation failed */
                                            }
                                            if (test_secret) free(test_secret);
                                        } else {
                                            is_valid = false;  /* Missing required JSON fields */
                                        }
                                    } else {
                                        /* Verify the peer's molecule with the verifier C applies to its own:
                                         * deserialize, then knishio_molecule_check() (hash, OTS, batch ID,
                                         * ContinuID, isotopes, conservation). This branch used to accept any
                                         * JSON with a string molecularHash and a non-empty atoms array, so it
                                         * could not reject a forged signature. */
                                        knishio_molecule_t *peer_molecule = NULL;
                                        peer_error = knishio_molecule_from_json(cJSON_GetStringValue(molecule_data), &peer_molecule);
                                        peer_stage = "not deserializable";
                                        if (peer_error == KNISHIO_SUCCESS) {
                                            peer_error = knishio_molecule_check(peer_molecule, NULL);
                                            peer_stage = "rejected by knishio_molecule_check";
                                        }
                                        is_valid = (peer_error == KNISHIO_SUCCESS);
                                        knishio_molecule_free_deep(peer_molecule);
                                    }
                                    
                                    cJSON_Delete(molecule_json);
                                }
                            }
                            
                            if (is_valid) {
                                printf("    ✅ %s molecule: PASSED\n", molecule_types[j]);
                                passed_validations++;
                                peer_types_passed++;
                            } else {
                                printf("    ❌ %s molecule: FAILED\n", molecule_types[j]);
                                if (peer_error != KNISHIO_SUCCESS && peer_stage) {
                                    printf("      ↳ %s: %s (%d)\n", peer_stage,
                                           knishio_error_to_string(peer_error), (int)peer_error);
                                }
                            }
                        }
                    }
                    
                    cJSON_Delete(json);
                }
                
                free(file_content);
            }
        }
        
        fclose(file);

        if (!peer_readable) {
            printf("    ❌ %s-results.json unreadable or has no molecules object — peer NOT validated\n",
                   CANONICAL_RESULTS_SDKS[i]);
            any_failure = true;
        } else if (peer_types_passed == (int)CROSS_SDK_MOLECULE_TYPE_COUNT) {
            peers_validated++;
        } else {
            any_failure = true;
        }
        printf("\n");
    }
    
    /* COVERAGE FLOOR.
     *
     * targetsValidated counts peers whose results file was present and every one of whose
     * molecule types verified (the six signed molecules plus the ML-KEM768 decrypt). It
     * used to count results files that were merely present, so a peer with a forged
     * molecule still counted as validated. A missing peer file is not validated either,
     * and the expected count is the fixed seven canonical peers, never the number of
     * files found. Compatibility requires all seven validated and no check failed. */
    results->cross_peers_validated = peers_validated;

    bool full_coverage = (peers_validated == results->cross_peers_expected);
    bool nothing_failed = (total_validations > 0 && !any_failure &&
                           passed_validations == total_validations);
    bool all_valid = full_coverage && nothing_failed;

    printf("\n");
    printf("  📊 Cross-validation coverage: %d/%d peer SDKs validated (%d results files present), %d/%d molecule checks passed\n",
           peers_validated, results->cross_peers_expected, peers_present, passed_validations, total_validations);

    if (peers_present != results->cross_peers_expected) {
        log_message("  ❌ Incomplete coverage — a canonical peer results file is missing", COLOR_RED);
    }
    if (total_validations == 0) {
        log_message("  ❌ Zero molecule validations ran — nothing was actually checked", COLOR_RED);
    } else if (!nothing_failed) {
        log_message("  ❌ Some cross-SDK molecules failed validation", COLOR_RED);
    }

    if (all_valid) {
        log_message("  ✅ All cross-SDK molecules validated successfully", COLOR_GREEN);
        log_message("  ✅ Cross-SDK Compatible: YES", COLOR_GREEN);
    } else {
        log_message("  ❌ Cross-SDK Compatible: NO", COLOR_RED);
    }

    results->cross_sdk_compatible = all_valid;
    return all_valid;
}

/**
 * Load test configuration from JSON file
 */
/**
 * Load test configuration - embedded for SDK self-containment
 */
static bool load_config(void) {
    // Support optional external config override via environment variable
    const char* config_path = getenv("KNISHIO_TEST_CONFIG");
    
    if (config_path != NULL && access(config_path, F_OK) == 0) {
        // Load external config file
        FILE *file = fopen(config_path, "r");
        if (!file) {
            fprintf(stderr, "Error: Cannot open external config file: %s\n", config_path);
            return false;
        }
        
        /* Read external file content */
        fseek(file, 0, SEEK_END);
        long file_size = ftell(file);
        fseek(file, 0, SEEK_SET);
        
        char *content = malloc(file_size + 1);
        if (!content) {
            fprintf(stderr, "Error: Memory allocation failed\n");
            fclose(file);
            return false;
        }
        
        fread(content, 1, file_size, file);
        content[file_size] = '\0';
        fclose(file);
        
        g_config = cJSON_Parse(content);
        free(content);
        
        if (!g_config) {
            fprintf(stderr, "Error: Failed to parse external JSON configuration\n");
            return false;
        }
        
        printf("📄 Using external config: %s\n", config_path);
    } else {
        // Use embedded configuration
        g_config = cJSON_Parse(DEFAULT_CONFIG_JSON);
        
        if (!g_config) {
            fprintf(stderr, "Error: Failed to parse embedded JSON configuration\n");
            return false;
        }
    }
    
    return true;
}

/**
 * Initialize test results structure
 */
static void init_results(void) {
    memset(&g_results, 0, sizeof(g_results));
    
    g_results.sdk = safe_strdup("C");
    g_results.version = safe_strdup(KNISHIO_VERSION_STRING);
    
    /* Generate timestamp */
    static char timestamp_buffer[ISO8601_LENGTH];
    get_iso8601_timestamp(timestamp_buffer, sizeof(timestamp_buffer));
    g_results.timestamp = safe_strdup(timestamp_buffer);
}

/**
 * Save results to JSON file (matches JavaScript SDK format exactly)
 */
static bool save_results(void) {
    /* Configurable shared results directory */
    const char* shared_dir = getenv("KNISHIO_SHARED_RESULTS");
    char results_path[MAX_PATH_LENGTH];
    
    if (shared_dir) {
        snprintf(results_path, MAX_PATH_LENGTH, "%s/c-results.json", shared_dir);
    } else {
        strncpy(results_path, "../shared-test-results/c-results.json", MAX_PATH_LENGTH - 1);
        results_path[MAX_PATH_LENGTH - 1] = '\0';
    }
    
    /* Create JSON structure matching other SDKs */
    cJSON *root = cJSON_CreateObject();
    
    cJSON_AddItemToObject(root, "sdk", cJSON_CreateString(g_results.sdk));
    cJSON_AddItemToObject(root, "version", cJSON_CreateString(g_results.version));
    cJSON_AddItemToObject(root, "timestamp", cJSON_CreateString(g_results.timestamp));
    
    /* Tests object */
    cJSON *tests = cJSON_CreateObject();
    
    /* Crypto test */
    cJSON *crypto = cJSON_CreateObject();
    cJSON_AddItemToObject(crypto, "passed", cJSON_CreateBool(g_results.crypto.passed));
    cJSON_AddItemToObject(crypto, "secret", cJSON_CreateString(g_results.crypto.secret ? g_results.crypto.secret : ""));
    cJSON_AddItemToObject(crypto, "bundle", cJSON_CreateString(g_results.crypto.bundle ? g_results.crypto.bundle : ""));
    cJSON_AddItemToObject(crypto, "expectedSecret", cJSON_CreateString(g_results.crypto.expected_secret ? g_results.crypto.expected_secret : ""));
    cJSON_AddItemToObject(crypto, "expectedBundle", cJSON_CreateString(g_results.crypto.expected_bundle ? g_results.crypto.expected_bundle : ""));
    cJSON_AddItemToObject(tests, "crypto", crypto);
    
    /* Meta creation test */
    cJSON *meta_creation = cJSON_CreateObject();
    cJSON_AddItemToObject(meta_creation, "passed", cJSON_CreateBool(g_results.meta_creation.passed));
    cJSON_AddItemToObject(meta_creation, "molecularHash", cJSON_CreateString(g_results.meta_creation.molecular_hash ? g_results.meta_creation.molecular_hash : ""));
    cJSON_AddItemToObject(meta_creation, "atomCount", cJSON_CreateNumber(g_results.meta_creation.atom_count));
    cJSON_AddItemToObject(meta_creation, "validationError", cJSON_CreateString(g_results.meta_creation.validation_error ? g_results.meta_creation.validation_error : "null"));
    cJSON_AddItemToObject(tests, "metaCreation", meta_creation);
    
    /* Simple transfer test */
    cJSON *simple_transfer = cJSON_CreateObject();
    cJSON_AddItemToObject(simple_transfer, "passed", cJSON_CreateBool(g_results.simple_transfer.passed));
    cJSON_AddItemToObject(simple_transfer, "molecularHash", cJSON_CreateString(g_results.simple_transfer.molecular_hash ? g_results.simple_transfer.molecular_hash : ""));
    cJSON_AddItemToObject(simple_transfer, "atomCount", cJSON_CreateNumber(g_results.simple_transfer.atom_count));
    cJSON_AddItemToObject(simple_transfer, "validationError", cJSON_CreateString(g_results.simple_transfer.validation_error ? g_results.simple_transfer.validation_error : "null"));
    cJSON_AddItemToObject(tests, "simpleTransfer", simple_transfer);
    
    /* Complex transfer test */
    cJSON *complex_transfer = cJSON_CreateObject();
    cJSON_AddItemToObject(complex_transfer, "passed", cJSON_CreateBool(g_results.complex_transfer.passed));
    cJSON_AddItemToObject(complex_transfer, "molecularHash", cJSON_CreateString(g_results.complex_transfer.molecular_hash ? g_results.complex_transfer.molecular_hash : ""));
    cJSON_AddItemToObject(complex_transfer, "atomCount", cJSON_CreateNumber(g_results.complex_transfer.atom_count));
    cJSON_AddItemToObject(complex_transfer, "hasRemainder", cJSON_CreateBool(g_results.complex_transfer.has_remainder));
    cJSON_AddItemToObject(complex_transfer, "validationError", cJSON_CreateString(g_results.complex_transfer.validation_error ? g_results.complex_transfer.validation_error : "null"));
    cJSON_AddItemToObject(tests, "complexTransfer", complex_transfer);

    /* Token creation test */
    cJSON *token_creation = cJSON_CreateObject();
    cJSON_AddItemToObject(token_creation, "passed", cJSON_CreateBool(g_results.token_creation.passed));
    cJSON_AddItemToObject(token_creation, "molecularHash", cJSON_CreateString(g_results.token_creation.molecular_hash ? g_results.token_creation.molecular_hash : ""));
    cJSON_AddItemToObject(token_creation, "atomCount", cJSON_CreateNumber(g_results.token_creation.atom_count));
    cJSON_AddItemToObject(token_creation, "validationError", cJSON_CreateString(g_results.token_creation.validation_error ? g_results.token_creation.validation_error : "null"));
    cJSON_AddItemToObject(tests, "tokenCreation", token_creation);

    /* Wallet creation test */
    cJSON *wallet_creation = cJSON_CreateObject();
    cJSON_AddItemToObject(wallet_creation, "passed", cJSON_CreateBool(g_results.wallet_creation.passed));
    cJSON_AddItemToObject(wallet_creation, "molecularHash", cJSON_CreateString(g_results.wallet_creation.molecular_hash ? g_results.wallet_creation.molecular_hash : ""));
    cJSON_AddItemToObject(wallet_creation, "atomCount", cJSON_CreateNumber(g_results.wallet_creation.atom_count));
    cJSON_AddItemToObject(wallet_creation, "validationError", cJSON_CreateString(g_results.wallet_creation.validation_error ? g_results.wallet_creation.validation_error : "null"));
    cJSON_AddItemToObject(tests, "walletCreation", wallet_creation);

    /* Shadow wallet claim test */
    cJSON *shadow_wallet_claim = cJSON_CreateObject();
    cJSON_AddItemToObject(shadow_wallet_claim, "passed", cJSON_CreateBool(g_results.shadow_wallet_claim.passed));
    cJSON_AddItemToObject(shadow_wallet_claim, "molecularHash", cJSON_CreateString(g_results.shadow_wallet_claim.molecular_hash ? g_results.shadow_wallet_claim.molecular_hash : ""));
    cJSON_AddItemToObject(shadow_wallet_claim, "atomCount", cJSON_CreateNumber(g_results.shadow_wallet_claim.atom_count));
    cJSON_AddItemToObject(shadow_wallet_claim, "validationError", cJSON_CreateString(g_results.shadow_wallet_claim.validation_error ? g_results.shadow_wallet_claim.validation_error : "null"));
    cJSON_AddItemToObject(tests, "shadowWalletClaim", shadow_wallet_claim);

    /* WOTS+ roundtrip. molecularHash carries the derived OTS address; atomCount the number
     * of vector cases run. */
    cJSON *wots_roundtrip = cJSON_CreateObject();
    cJSON_AddItemToObject(wots_roundtrip, "passed", cJSON_CreateBool(g_results.wots_roundtrip.passed));
    cJSON_AddItemToObject(wots_roundtrip, "skipped", cJSON_CreateBool(g_results.wots_roundtrip.skipped));
    cJSON_AddItemToObject(wots_roundtrip, "molecularHash", cJSON_CreateString(g_results.wots_roundtrip.molecular_hash ? g_results.wots_roundtrip.molecular_hash : ""));
    cJSON_AddItemToObject(wots_roundtrip, "atomCount", cJSON_CreateNumber(g_results.wots_roundtrip.atom_count));
    cJSON_AddItemToObject(wots_roundtrip, "validationError", cJSON_CreateString(g_results.wots_roundtrip.validation_error ? g_results.wots_roundtrip.validation_error : "null"));
    cJSON_AddItemToObject(tests, "wotsRoundtrip", wots_roundtrip);

    /* Buffer family test (B-isotope deposit + withdraw). "skipped" is serialised so a
     * missing fixture is visibly distinct from a pass — the two were indistinguishable
     * when this key was silently dropped altogether. */
    cJSON *buffer_family = cJSON_CreateObject();
    cJSON_AddItemToObject(buffer_family, "passed", cJSON_CreateBool(g_results.buffer_family.passed));
    cJSON_AddItemToObject(buffer_family, "skipped", cJSON_CreateBool(g_results.buffer_family.skipped));
    cJSON_AddItemToObject(buffer_family, "molecularHash", cJSON_CreateString(g_results.buffer_family.molecular_hash ? g_results.buffer_family.molecular_hash : ""));
    cJSON_AddItemToObject(buffer_family, "atomCount", cJSON_CreateNumber(g_results.buffer_family.atom_count));
    cJSON_AddItemToObject(buffer_family, "validationError", cJSON_CreateString(g_results.buffer_family.validation_error ? g_results.buffer_family.validation_error : "null"));
    cJSON_AddItemToObject(tests, "bufferFamily", buffer_family);

    cJSON *phase_b = cJSON_CreateObject();
    cJSON_AddItemToObject(phase_b, "passed", cJSON_CreateBool(g_results.phase_b.passed));
    cJSON_AddItemToObject(phase_b, "skipped", cJSON_CreateBool(g_results.phase_b.skipped));
    cJSON_AddItemToObject(phase_b, "atomCount", cJSON_CreateNumber(g_results.phase_b.atom_count));
    cJSON_AddItemToObject(phase_b, "validationError", cJSON_CreateString(g_results.phase_b.validation_error ? g_results.phase_b.validation_error : "null"));
    cJSON_AddItemToObject(tests, "phaseBVectors", phase_b);

    /* ML-KEM768 test */
    cJSON *mlkem768 = cJSON_CreateObject();
    cJSON_AddItemToObject(mlkem768, "passed", cJSON_CreateBool(g_results.mlkem768.passed));
    cJSON_AddItemToObject(mlkem768, "publicKeyGenerated", cJSON_CreateBool(g_results.mlkem768.public_key_generated));
    cJSON_AddItemToObject(mlkem768, "encryptionSuccess", cJSON_CreateBool(g_results.mlkem768.encryption_success));
    cJSON_AddItemToObject(mlkem768, "decryptionSuccess", cJSON_CreateBool(g_results.mlkem768.decryption_success));
    cJSON_AddItemToObject(mlkem768, "plaintextLength", cJSON_CreateNumber(g_results.mlkem768.plaintext_length));
    if (g_results.mlkem768.error) {
        cJSON_AddItemToObject(mlkem768, "error", cJSON_CreateString(g_results.mlkem768.error));
    }
    cJSON_AddItemToObject(tests, "mlkem768", mlkem768);

    /* ML-KEM768/1024 cross-SDK vector assertion (5b). "skipped" marks an absent vector
     * file, which is missing coverage and never a pass. */
    cJSON *mlkem768_vector = cJSON_CreateObject();
    cJSON_AddItemToObject(mlkem768_vector, "passed", cJSON_CreateBool(g_results.mlkem768_vector.passed));
    cJSON_AddItemToObject(mlkem768_vector, "skipped", cJSON_CreateBool(g_results.mlkem768_vector.skipped));
    cJSON_AddItemToObject(mlkem768_vector, "validationError", cJSON_CreateString(g_results.mlkem768_vector.validation_error ? g_results.mlkem768_vector.validation_error : "null"));
    cJSON_AddItemToObject(tests, "mlkem768Vector", mlkem768_vector);

    /* Negative test cases */
    cJSON *negative_cases = cJSON_CreateObject();
    cJSON_AddItemToObject(negative_cases, "passed", cJSON_CreateBool(g_results.negative_cases.passed));
    if (g_results.negative_cases.description) {
        cJSON_AddItemToObject(negative_cases, "description", cJSON_CreateString(g_results.negative_cases.description));
    }
    cJSON_AddItemToObject(negative_cases, "testCount", cJSON_CreateNumber(g_results.negative_cases.test_count));
    if (g_results.negative_cases.error) {
        cJSON_AddItemToObject(negative_cases, "error", cJSON_CreateString(g_results.negative_cases.error));
    }
    cJSON_AddItemToObject(tests, "negativeCases", negative_cases);

    cJSON_AddItemToObject(root, "tests", tests);
    
    /* Molecules object */
    cJSON *molecules = cJSON_CreateObject();
    cJSON_AddItemToObject(molecules, "metadata", cJSON_CreateString(g_results.molecules_metadata ? g_results.molecules_metadata : ""));
    cJSON_AddItemToObject(molecules, "simpleTransfer", cJSON_CreateString(g_results.molecules_simple_transfer ? g_results.molecules_simple_transfer : ""));
    cJSON_AddItemToObject(molecules, "complexTransfer", cJSON_CreateString(g_results.molecules_complex_transfer ? g_results.molecules_complex_transfer : ""));
    cJSON_AddItemToObject(molecules, "tokenCreation", cJSON_CreateString(g_results.molecules_token_creation ? g_results.molecules_token_creation : ""));
    cJSON_AddItemToObject(molecules, "walletCreation", cJSON_CreateString(g_results.molecules_wallet_creation ? g_results.molecules_wallet_creation : ""));
    cJSON_AddItemToObject(molecules, "shadowWalletClaim", cJSON_CreateString(g_results.molecules_shadow_wallet_claim ? g_results.molecules_shadow_wallet_claim : ""));
    cJSON_AddItemToObject(molecules, "mlkem768", cJSON_CreateString(g_results.molecules_mlkem768 ? g_results.molecules_mlkem768 : ""));
    cJSON_AddItemToObject(root, "molecules", molecules);
    
    /* Cross-SDK compatibility, plus the coverage behind the verdict.
     *
     * crossSdkCompatible alone is not falsifiable by a reader: true could mean "checked
     * seven peers, all good" or "checked nothing". crossValidation.targetsValidated makes
     * the difference visible, and lets the orchestrator assert a floor. */
    cJSON_AddItemToObject(root, "crossSdkCompatible", cJSON_CreateBool(g_results.cross_sdk_compatible));

    cJSON *cross_validation = cJSON_CreateObject();
    cJSON_AddItemToObject(cross_validation, "ran", cJSON_CreateBool(g_results.cross_validation_ran));
    cJSON_AddItemToObject(cross_validation, "targetsExpected", cJSON_CreateNumber(g_results.cross_peers_expected));
    cJSON_AddItemToObject(cross_validation, "targetsValidated", cJSON_CreateNumber(g_results.cross_peers_validated));
    cJSON_AddItemToObject(root, "crossValidation", cross_validation);

    /* Run identity. The shared results directory holds one mutable file per SDK with no
     * record of which run wrote it, so a later standalone run silently replaces the
     * evidence an already-published report was built from. Stamping the orchestrator's
     * run id lets the coherence gate assert identity instead of guessing from mtimes. */
    const char *run_id = getenv("KNISHIO_RUN_ID");
    cJSON_AddItemToObject(root, "runId", run_id && *run_id
        ? cJSON_CreateString(run_id)
        : cJSON_CreateNull());

    /* Convert to string and write to file */
    char *json_string = cJSON_Print(root);
    if (!json_string) {
        cJSON_Delete(root);
        return false;
    }
    
    FILE *file = fopen(results_path, "w");
    if (!file) {
        fprintf(stderr, "Error: Cannot create results file: %s\n", results_path);
        free(json_string);
        cJSON_Delete(root);
        return false;
    }
    
    fprintf(file, "%s\n", json_string);
    fclose(file);
    
    printf("\n%s📁 Results saved to: %s%s\n", COLOR_BLUE, results_path, COLOR_RESET);
    
    free(json_string);
    cJSON_Delete(root);
    return true;
}

/**
 * Display test summary following JavaScript pattern exactly
 */
static void display_summary(void) {
    log_message("\n═══════════════════════════════════════════", COLOR_BLUE);
    log_message("            TEST SUMMARY REPORT", COLOR_BLUE);
    log_message("═══════════════════════════════════════════", COLOR_BLUE);
    log_message("", NULL);
    
    printf("SDK: C v%s\n", g_results.version);
    printf("Timestamp: %s\n", g_results.timestamp);
    
    /* Count passed tests (including cross-SDK validation). A step skipped for a missing
     * fixture, or cross-validation disabled for Round 1, is never counted as passed and
     * is listed under Skipped Tests rather than Failed Tests. */
    int total_tests = 14; // crypto + 3 base + 3 extended + WOTS + buffer family + Phase B + ML-KEM768 + ML-KEM768 vector + negative + cross-SDK
    int passed_tests = 0;
    if (g_results.crypto.passed) passed_tests++;
    if (g_results.meta_creation.passed) passed_tests++;
    if (g_results.simple_transfer.passed) passed_tests++;
    if (g_results.complex_transfer.passed) passed_tests++;
    if (g_results.token_creation.passed) passed_tests++;
    if (g_results.wallet_creation.passed) passed_tests++;
    if (g_results.shadow_wallet_claim.passed) passed_tests++;
    if (g_results.wots_roundtrip.passed) passed_tests++;
    if (g_results.buffer_family.passed) passed_tests++;
    if (g_results.phase_b.passed) passed_tests++;
    if (g_results.mlkem768.passed) passed_tests++;
    if (g_results.mlkem768_vector.passed) passed_tests++;
    if (g_results.negative_cases.passed) passed_tests++;
    if (g_results.cross_sdk_compatible) passed_tests++;
    int skipped_tests = 0;
    if (g_results.wots_roundtrip.skipped) skipped_tests++;
    if (g_results.buffer_family.skipped) skipped_tests++;
    if (g_results.phase_b.skipped) skipped_tests++;
    if (g_results.mlkem768_vector.skipped) skipped_tests++;
    if (!g_results.cross_validation_ran) skipped_tests++;
    const int failed_tests = total_tests - passed_tests - skipped_tests;
    const char *color = (failed_tests > 0) ? COLOR_RED : (skipped_tests > 0 ? COLOR_YELLOW : COLOR_GREEN);
    printf("\n%sTests Passed: %d/%d%s\n", color, passed_tests, total_tests, COLOR_RESET);
    if (skipped_tests > 0) {
        printf("%sTests Skipped: %d%s\n", COLOR_YELLOW, skipped_tests, COLOR_RESET);
    }

    /* Show failed tests */
    if (failed_tests > 0) {
        printf("\n%sFailed Tests:%s\n", COLOR_RED, COLOR_RESET);
        if (!g_results.crypto.passed) {
            printf("  - crypto: %s\n", g_results.crypto.error ? g_results.crypto.error : "Validation failed");
        }
        if (!g_results.meta_creation.passed) {
            printf("  - metaCreation: Validation failed\n");
        }
        if (!g_results.simple_transfer.passed) {
            printf("  - simpleTransfer: Validation failed\n");
        }
        if (!g_results.complex_transfer.passed) {
            printf("  - complexTransfer: Validation failed\n");
        }
        if (!g_results.token_creation.passed) {
            printf("  - tokenCreation: Validation failed\n");
        }
        if (!g_results.wallet_creation.passed) {
            printf("  - walletCreation: Validation failed\n");
        }
        if (!g_results.shadow_wallet_claim.passed) {
            printf("  - shadowWalletClaim: Validation failed\n");
        }
        if (!g_results.wots_roundtrip.passed && !g_results.wots_roundtrip.skipped) {
            printf("  - wotsRoundtrip: %s\n",
                   g_results.wots_roundtrip.validation_error ? g_results.wots_roundtrip.validation_error : "Validation failed");
        }
        if (!g_results.buffer_family.passed && !g_results.buffer_family.skipped) {
            printf("  - bufferFamily: %s\n",
                   g_results.buffer_family.validation_error ? g_results.buffer_family.validation_error : "Validation failed");
        }
        if (!g_results.phase_b.passed && !g_results.phase_b.skipped) {
            printf("  - phaseBVectors: %s\n",
                   g_results.phase_b.validation_error ? g_results.phase_b.validation_error : "Validation failed");
        }
        if (!g_results.mlkem768.passed) {
            printf("  - mlkem768: %s\n", g_results.mlkem768.error ? g_results.mlkem768.error : "Validation failed");
        }
        if (!g_results.mlkem768_vector.passed && !g_results.mlkem768_vector.skipped) {
            printf("  - mlkem768Vector: %s\n",
                   g_results.mlkem768_vector.validation_error ? g_results.mlkem768_vector.validation_error : "Validation failed");
        }
        if (!g_results.negative_cases.passed) {
            printf("  - negativeCases: %s\n", g_results.negative_cases.error ? g_results.negative_cases.error : "Validation failed");
        }
        if (g_results.cross_validation_ran && !g_results.cross_sdk_compatible) {
            printf("  - crossSdk: %d/%d peer SDKs validated\n",
                   g_results.cross_peers_validated, g_results.cross_peers_expected);
        }
    }

    /* Show skipped tests: missing coverage, never a pass */
    if (skipped_tests > 0) {
        printf("\n%sSkipped Tests:%s\n", COLOR_YELLOW, COLOR_RESET);
        if (g_results.wots_roundtrip.skipped) {
            printf("  - wotsRoundtrip: %s (SKIPPED — missing coverage, not a pass)\n",
                   g_results.wots_roundtrip.validation_error ? g_results.wots_roundtrip.validation_error : "fixture absent");
        }
        if (g_results.buffer_family.skipped) {
            printf("  - bufferFamily: %s (SKIPPED — missing coverage, not a pass)\n",
                   g_results.buffer_family.validation_error ? g_results.buffer_family.validation_error : "fixture absent");
        }
        if (g_results.phase_b.skipped) {
            printf("  - phaseBVectors: %s (SKIPPED — missing coverage, not a pass)\n",
                   g_results.phase_b.validation_error ? g_results.phase_b.validation_error : "fixture absent");
        }
        if (g_results.mlkem768_vector.skipped) {
            printf("  - mlkem768Vector: %s (SKIPPED — missing coverage, not a pass)\n",
                   g_results.mlkem768_vector.validation_error ? g_results.mlkem768_vector.validation_error : "fixture absent");
        }
        if (!g_results.cross_validation_ran) {
            printf("  - crossSdk: cross-validation disabled (KNISHIO_DISABLE_CROSS_VALIDATION=true)\n");
        }
    }
    
    const char *compat_color = g_results.cross_sdk_compatible ? COLOR_GREEN : COLOR_RED;
    const char *compat_status = g_results.cross_sdk_compatible ? "✅ YES" : "❌ NO";
    printf("\n%sCross-SDK Compatible: %s%s\n", compat_color, compat_status, COLOR_RESET);
    
    log_message("═══════════════════════════════════════════", COLOR_BLUE);
}

/**
 * Cleanup function for program exit
 */
static void cleanup_resources(void) {
    if (g_config) {
        cJSON_Delete(g_config);
        g_config = NULL;
    }
    
    /* Free result strings */
    free(g_results.crypto.secret);
    free(g_results.crypto.bundle);
    free(g_results.crypto.expected_secret);
    free(g_results.crypto.expected_bundle);
    free(g_results.crypto.error);
    
    free(g_results.meta_creation.molecular_hash);
    free(g_results.meta_creation.validation_error);
    
    free(g_results.simple_transfer.molecular_hash);
    free(g_results.simple_transfer.validation_error);
    
    free(g_results.complex_transfer.molecular_hash);
    free(g_results.complex_transfer.validation_error);
    
    free(g_results.mlkem768.error);

    free(g_results.negative_cases.description);
    free(g_results.negative_cases.error);

    free(g_results.molecules_metadata);
    free(g_results.molecules_simple_transfer);
    free(g_results.molecules_complex_transfer);
    free(g_results.molecules_token_creation);
    free(g_results.molecules_wallet_creation);
    free(g_results.molecules_shadow_wallet_claim);
    free(g_results.molecules_mlkem768);
    
    free(g_results.sdk);
    free(g_results.version);
    free(g_results.timestamp);
}

/**
 * Main program entry point
 */
int main(void) {
    /* Register cleanup function */
    atexit(cleanup_resources);
    
    /* Check for cross-validation-only mode (Round 2) */
    const char* cross_validation_only = getenv("KNISHIO_CROSS_VALIDATION_ONLY");
    if (cross_validation_only && strcmp(cross_validation_only, "true") == 0) {
        log_message("═══════════════════════════════════════════", COLOR_BLUE);
        log_message("    Knish.IO C SDK Cross-Validation Only", COLOR_BLUE);
        log_message("═══════════════════════════════════════════", COLOR_BLUE);

        /* CRITICAL FIX: Load existing Round 1 results instead of reinitializing */
        /* Try to load existing results from Round 1 first */
        const char* shared_dir = getenv("KNISHIO_SHARED_RESULTS");
        char existing_results_path[MAX_PATH_LENGTH];
        bool loaded_existing = false;
        
        if (shared_dir) {
            snprintf(existing_results_path, MAX_PATH_LENGTH, "%s/c-results.json", shared_dir);
        } else {
            strncpy(existing_results_path, "../shared-test-results/c-results.json", MAX_PATH_LENGTH - 1);
            existing_results_path[MAX_PATH_LENGTH - 1] = '\0';
        }
        
        /* Try to load existing Round 1 results */
        FILE* existing_file = fopen(existing_results_path, "r");
        if (existing_file) {
            fseek(existing_file, 0, SEEK_END);
            long file_size = ftell(existing_file);
            fseek(existing_file, 0, SEEK_SET);
            
            if (file_size > 0 && file_size < 100000) {
                char* existing_content = malloc(file_size + 1);
                if (existing_content) {
                    size_t read_size = fread(existing_content, 1, file_size, existing_file);
                    existing_content[read_size] = '\0';
                    
                    /* Parse existing results to preserve Round 1 data */
                    cJSON* existing_json = cJSON_Parse(existing_content);
                    if (existing_json) {
                        /* Initialize results structure first */
                        init_results();
                        
                        /* Copy Round 1 test results */
                        cJSON* existing_tests = cJSON_GetObjectItem(existing_json, "tests");
                        if (existing_tests) {
                            /* Copy crypto test results */
                            cJSON* crypto_test = cJSON_GetObjectItem(existing_tests, "crypto");
                            if (crypto_test) {
                                cJSON* passed = cJSON_GetObjectItem(crypto_test, "passed");
                                if (passed && cJSON_IsBool(passed)) {
                                    g_results.crypto.passed = cJSON_IsTrue(passed);
                                }
                            }

                            /* Copy each molecule test result (passed / molecularHash / atomCount)
                             * so the Round 2 rewrite doesn't zero them out. */
                            struct { const char* key; molecule_test_result_t* dst; } test_map[] = {
                                { "metaCreation",      &g_results.meta_creation },
                                { "simpleTransfer",    &g_results.simple_transfer },
                                { "complexTransfer",   &g_results.complex_transfer },
                                { "tokenCreation",     &g_results.token_creation },
                                { "walletCreation",    &g_results.wallet_creation },
                                { "shadowWalletClaim", &g_results.shadow_wallet_claim },
                                { "bufferFamily",      &g_results.buffer_family },
                                { "wotsRoundtrip",     &g_results.wots_roundtrip },
                                { "mlkem768Vector",    &g_results.mlkem768_vector },
                                { "phaseBVectors",     &g_results.phase_b },
                            };
                            for (size_t tm = 0; tm < sizeof(test_map) / sizeof(test_map[0]); tm++) {
                                cJSON* t = cJSON_GetObjectItem(existing_tests, test_map[tm].key);
                                if (!t) continue;
                                cJSON* tp = cJSON_GetObjectItem(t, "passed");
                                if (tp && cJSON_IsBool(tp)) test_map[tm].dst->passed = cJSON_IsTrue(tp);
                                /* Only bufferFamily, wotsRoundtrip, mlkem768Vector and phaseBVectors emit "skipped"; absent elsewhere, so this
                                 * is a no-op for the others. Losing it would turn a Round 1
                                 * skip into what reads as a Round 2 failure. */
                                cJSON* ts = cJSON_GetObjectItem(t, "skipped");
                                if (ts && cJSON_IsBool(ts)) test_map[tm].dst->skipped = cJSON_IsTrue(ts);
                                cJSON* tve = cJSON_GetObjectItem(t, "validationError");
                                if (tve && cJSON_IsString(tve) && strcmp(cJSON_GetStringValue(tve), "null") != 0) {
                                    test_map[tm].dst->validation_error = safe_strdup(cJSON_GetStringValue(tve));
                                }
                                cJSON* th = cJSON_GetObjectItem(t, "molecularHash");
                                if (th && cJSON_IsString(th) && strlen(cJSON_GetStringValue(th)) > 0) {
                                    test_map[tm].dst->molecular_hash = safe_strdup(cJSON_GetStringValue(th));
                                }
                                cJSON* ta = cJSON_GetObjectItem(t, "atomCount");
                                if (ta && cJSON_IsNumber(ta)) test_map[tm].dst->atom_count = (int)cJSON_GetNumberValue(ta);
                                cJSON* tr = cJSON_GetObjectItem(t, "hasRemainder");
                                if (tr && cJSON_IsBool(tr)) test_map[tm].dst->has_remainder = cJSON_IsTrue(tr);
                            }

                            /* Copy mlkem768 test result */
                            cJSON* mlkem_test = cJSON_GetObjectItem(existing_tests, "mlkem768");
                            if (mlkem_test) {
                                cJSON* mp = cJSON_GetObjectItem(mlkem_test, "passed");
                                if (mp && cJSON_IsBool(mp)) g_results.mlkem768.passed = cJSON_IsTrue(mp);
                                cJSON* mk = cJSON_GetObjectItem(mlkem_test, "publicKeyGenerated");
                                if (mk && cJSON_IsBool(mk)) g_results.mlkem768.public_key_generated = cJSON_IsTrue(mk);
                                cJSON* me = cJSON_GetObjectItem(mlkem_test, "encryptionSuccess");
                                if (me && cJSON_IsBool(me)) g_results.mlkem768.encryption_success = cJSON_IsTrue(me);
                                cJSON* md = cJSON_GetObjectItem(mlkem_test, "decryptionSuccess");
                                if (md && cJSON_IsBool(md)) g_results.mlkem768.decryption_success = cJSON_IsTrue(md);
                                cJSON* ml = cJSON_GetObjectItem(mlkem_test, "plaintextLength");
                                if (ml && cJSON_IsNumber(ml)) g_results.mlkem768.plaintext_length = (int)cJSON_GetNumberValue(ml);
                            }

                            /* Preserve negative-case results. Omitted from test_map above
                             * because negative_test_result_t is a different struct type, and
                             * so it was silently dropped on every Round-2 rewrite: C's log
                             * printed "Tests Passed: 9/9" while the results file it wrote said
                             * negativeCases {passed:false, testCount:0}. The summary and the
                             * serialized results disagreed, which is the whole class of defect
                             * this harness now gates against. */
                            cJSON* negative_test = cJSON_GetObjectItem(existing_tests, "negativeCases");
                            if (negative_test) {
                                cJSON* np = cJSON_GetObjectItem(negative_test, "passed");
                                if (np && cJSON_IsBool(np)) g_results.negative_cases.passed = cJSON_IsTrue(np);
                                cJSON* nd = cJSON_GetObjectItem(negative_test, "description");
                                if (nd && cJSON_IsString(nd) && strlen(cJSON_GetStringValue(nd)) > 0) {
                                    g_results.negative_cases.description = safe_strdup(cJSON_GetStringValue(nd));
                                }
                                cJSON* nc = cJSON_GetObjectItem(negative_test, "testCount");
                                if (nc && cJSON_IsNumber(nc)) g_results.negative_cases.test_count = (int)cJSON_GetNumberValue(nc);
                            }

                            loaded_existing = true;
                            printf("✅ Loaded existing Round 1 results for preservation\n");
                        }

                        /* CRITICAL: Copy Round 1 molecules to preserve for Round 2 */
                        cJSON* existing_molecules = cJSON_GetObjectItem(existing_json, "molecules");
                        if (existing_molecules) {
                            cJSON* metadata = cJSON_GetObjectItem(existing_molecules, "metadata");
                            if (metadata && cJSON_IsString(metadata)) {
                                const char* metadata_str = cJSON_GetStringValue(metadata);
                                if (metadata_str && strlen(metadata_str) > 0) {
                                    g_results.molecules_metadata = safe_strdup(metadata_str);
                                }
                            }

                            cJSON* simple = cJSON_GetObjectItem(existing_molecules, "simpleTransfer");
                            if (simple && cJSON_IsString(simple)) {
                                const char* simple_str = cJSON_GetStringValue(simple);
                                if (simple_str && strlen(simple_str) > 0) {
                                    g_results.molecules_simple_transfer = safe_strdup(simple_str);
                                }
                            }

                            cJSON* complex = cJSON_GetObjectItem(existing_molecules, "complexTransfer");
                            if (complex && cJSON_IsString(complex)) {
                                const char* complex_str = cJSON_GetStringValue(complex);
                                if (complex_str && strlen(complex_str) > 0) {
                                    g_results.molecules_complex_transfer = safe_strdup(complex_str);
                                }
                            }

                            cJSON* token_creation = cJSON_GetObjectItem(existing_molecules, "tokenCreation");
                            if (token_creation && cJSON_IsString(token_creation)) {
                                const char* token_creation_str = cJSON_GetStringValue(token_creation);
                                if (token_creation_str && strlen(token_creation_str) > 0) {
                                    g_results.molecules_token_creation = safe_strdup(token_creation_str);
                                }
                            }

                            cJSON* wallet_creation = cJSON_GetObjectItem(existing_molecules, "walletCreation");
                            if (wallet_creation && cJSON_IsString(wallet_creation)) {
                                const char* wallet_creation_str = cJSON_GetStringValue(wallet_creation);
                                if (wallet_creation_str && strlen(wallet_creation_str) > 0) {
                                    g_results.molecules_wallet_creation = safe_strdup(wallet_creation_str);
                                }
                            }

                            cJSON* shadow_claim = cJSON_GetObjectItem(existing_molecules, "shadowWalletClaim");
                            if (shadow_claim && cJSON_IsString(shadow_claim)) {
                                const char* shadow_claim_str = cJSON_GetStringValue(shadow_claim);
                                if (shadow_claim_str && strlen(shadow_claim_str) > 0) {
                                    g_results.molecules_shadow_wallet_claim = safe_strdup(shadow_claim_str);
                                }
                            }

                            cJSON* mlkem = cJSON_GetObjectItem(existing_molecules, "mlkem768");
                            if (mlkem && cJSON_IsString(mlkem)) {
                                const char* mlkem_str = cJSON_GetStringValue(mlkem);
                                if (mlkem_str && strlen(mlkem_str) > 0) {
                                    g_results.molecules_mlkem768 = safe_strdup(mlkem_str);
                                }
                            }

                            printf("✅ Preserved Round 1 molecules for cross-validation\n");
                        }

                        cJSON_Delete(existing_json);
                    }
                    free(existing_content);
                }
            }
            fclose(existing_file);
        }
        
        /* If couldn't load existing results, initialize fresh */
        if (!loaded_existing) {
            init_results();
            printf("⚠️  No existing Round 1 results found, initializing fresh\n");
        }

        /* Only run cross-SDK validation */
        bool cross_sdk_result = test_cross_sdk_validation(&g_results);

        /* Save results and print summary (cross-validation only) */
        if (!save_results()) {
            fprintf(stderr, "Failed to save test results\n");
            return EXIT_FAILURE;
        }

        printf("\n%s═══════════════════════════════════════════%s\n", COLOR_BLUE, COLOR_RESET);
        printf("%s            CROSS-VALIDATION SUMMARY%s\n", COLOR_BLUE, COLOR_RESET);
        printf("%s═══════════════════════════════════════════%s\n", COLOR_BLUE, COLOR_RESET);
        const char *compat_color = cross_sdk_result ? COLOR_GREEN : COLOR_RED;
        const char *compat_status = cross_sdk_result ? "✅ YES" : "❌ NO";
        printf("%sCross-SDK Compatible: %s%s\n", compat_color, compat_status, COLOR_RESET);
        printf("%s═══════════════════════════════════════════%s\n", COLOR_BLUE, COLOR_RESET);

        /* Exit based on cross-validation results only */
        return cross_sdk_result ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    /* Normal mode: Run all tests (Round 1 or standalone) */
    log_message("═══════════════════════════════════════════", COLOR_BLUE);
    log_message("    Knish.IO C SDK Self-Test", COLOR_BLUE);
    log_message("═══════════════════════════════════════════", COLOR_BLUE);
    
    /* Initialize results */
    init_results();
    
    /* Load configuration */
    if (!load_config()) {
        fprintf(stderr, "Failed to load test configuration\n");
        return EXIT_FAILURE;
    }
    
    const cJSON *tests_config = cJSON_GetObjectItem(g_config, "tests");
    if (!tests_config) {
        fprintf(stderr, "Missing tests configuration\n");
        return EXIT_FAILURE;
    }
    
    /* Run all tests following JavaScript SDK pattern exactly */
    bool crypto_result = test_crypto(&g_results, tests_config);
    bool meta_result = test_meta_creation(&g_results, tests_config);
    bool simple_result = test_simple_transfer(&g_results, tests_config);
    bool complex_result = test_complex_transfer(&g_results, tests_config);
    bool token_result = test_token_creation(&g_results, tests_config);
    bool wallet_result = test_wallet_creation(&g_results, tests_config);
    bool shadow_result = test_shadow_wallet_claim(&g_results, tests_config);
    bool wots_result = test_wots_roundtrip(&g_results);
    bool buffer_result = test_buffer_family(&g_results);
    bool phase_b_result = test_phase_b_vectors(&g_results);
    bool mlkem768_result = test_mlkem768(&g_results, tests_config);
    bool mlkem768_vector_result = test_mlkem768_vector_assertion(&g_results);
    bool negative_result = test_negative_cases(&g_results, tests_config);
    bool cross_sdk_result = test_cross_sdk_validation(&g_results);

    /* Save results */
    if (!save_results()) {
        fprintf(stderr, "Failed to save test results\n");
        return EXIT_FAILURE;
    }

    /* Display summary */
    display_summary();

    /* Exit with appropriate code */
    int total_tests = 14; // crypto + 3 base + 3 extended (token/wallet/shadow) + WOTS + buffer family + Phase B + ML-KEM768 + ML-KEM768 vector + negative + cross-SDK
    int passed_tests = (crypto_result ? 1 : 0) + (meta_result ? 1 : 0) +
                      (simple_result ? 1 : 0) + (complex_result ? 1 : 0) +
                      (token_result ? 1 : 0) + (wallet_result ? 1 : 0) + (shadow_result ? 1 : 0) +
                      (wots_result ? 1 : 0) + (buffer_result ? 1 : 0) + (phase_b_result ? 1 : 0) +
                      (mlkem768_result ? 1 : 0) + (mlkem768_vector_result ? 1 : 0) + (negative_result ? 1 : 0) +
                      (cross_sdk_result ? 1 : 0);
    return (passed_tests == total_tests) ? EXIT_SUCCESS : EXIT_FAILURE;
}