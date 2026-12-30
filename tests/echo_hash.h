/**
 * @file echo_hash.h
 * @brief A scripted ProposeMolecule reply about the molecule that was actually proposed
 */
#ifndef KNISHIO_TESTS_ECHO_HASH_H
#define KNISHIO_TESTS_ECHO_HASH_H

#include <cjson/cJSON.h>

/* `reply` with data.ProposeMolecule.molecularHash set to the hash of the molecule in the request
 * `body`, as the validator answers. Free with cJSON_free. */
static inline char *echo_molecular_hash(const char *reply, const char *body) {
    cJSON *request = cJSON_Parse(body);
    cJSON *root = cJSON_Parse(reply);
    const cJSON *molecule = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(request, "variables"), "molecule");
    const char *hash = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(molecule, "molecularHash"));
    cJSON *result = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "data"), "ProposeMolecule");
    if (cJSON_IsObject(result) && hash) {
        cJSON_ReplaceItemInObjectCaseSensitive(result, "molecularHash", cJSON_CreateString(hash));
    }
    char *text = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    cJSON_Delete(request);
    return text;
}

#endif /* KNISHIO_TESTS_ECHO_HASH_H */
