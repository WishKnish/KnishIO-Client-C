# Changelog

All notable changes to the KnishIO Client C SDK are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
This SDK has **no package registry**: it is distributed as source, and a release
is a git tag (`CMakeLists.txt` `project(... VERSION ...)` is the version of
record). GitHub Releases are being set up separately.
Conventions for tags, commits, and these entries: `docs/SDK-RELEASE-CONVENTIONS.md`
in the KnishIOClientSDK monorepo.

This file was backfilled on 2026-07-27 from the repository's own tag and commit
history rather than written at release time; where the history does not
substantiate a detail, the entry says so instead of guessing.

## [Unreleased]

### Added

- Validator key pin: `knishio_client_set_validator_key_fingerprint(client, hex64)` (64 hex
  characters, the lowercase hex SHA-256 of the validator's raw ML-KEM public key, as the validator
  computes its `kem_fingerprint`; NULL clears it). With a pin set,
  `knishio_client_set_cipher_context` returns `KNISHIO_ERROR_AUTHORIZATION_REJECTED` for a key that
  is absent, not canonical base64 or of another fingerprint, and stores no key. The config struct
  is unchanged.
- `KNISHIO_ERROR_OUTCOME_UNKNOWN` (-205): a signed molecule was sent, and the reply does not say what
  the validator decided (lost connection, timeout, HTTP 408 or 5xx, an unreadable reply, GraphQL
  errors without a result, another molecule's hash, or "Molecule with this hash already exists"). It
  may have been accepted, so do not send a replacement.
- `knishio/operations/recovery.h`, to find out what became of such a molecule:
  `knishio_last_unknown_outcome` returns its recovery handle on the calling thread, also after
  `knishio_client_init_authenticated` failed, and `knishio_last_unknown_outcome_reason` the cause.
  `knishio_recovery_handle_serialize` / `_deserialize` / `_free` store and restore a handle, and
  `knishio_recovery_handle_get_molecular_hash` / `_get_uri` / `_get_cell_slug` read it.
  `knishio_client_resolve_outcome` asks the validator for the status without signing in, and
  `knishio_client_resubmit` sends the identical molecule once more; when the session is gone it
  signs in for that one request from a fresh AUTH wallet. A handle holds a recovery secret: store
  it like a credential. Resolving needs a validator that offers `RecoverMolecule`, or
  `moleculeStatus` and a session; an older one leaves the outcome unknown.
- `knishio_last_unexecuted_molecule`: the recovery handle of a molecule that was signed, but refused with
  an HTTP status, rejected or not sent, to send the identical one with `knishio_client_resubmit`.

### Changed

- **Every signed molecule, and every other mutation, is sent once.** libcurl used to send it again
  when a reused connection closed without a reply. Queries are still repeated in that case.
- Operations that lose the reply to a molecule return `KNISHIO_ERROR_OUTCOME_UNKNOWN`. Before, they
  returned `KNISHIO_ERROR_NETWORK`, or `KNISHIO_SUCCESS` with a failed result, which looked like a
  refusal. A refused connection is still `KNISHIO_ERROR_NETWORK`, and a rejection is reported as
  before.
- A molecule or sign-in the validator refuses with an HTTP status before executing it returns an
  error: `KNISHIO_ERROR_UNAUTHENTICATED` for 401 and 403, `KNISHIO_ERROR_HTTP_REQUEST` for 400, 404,
  413 and 429, with the status in the error handler's message. Before, operations returned
  `KNISHIO_SUCCESS` with `success` false, as for a rejection by the ledger.
- `knishio_client_get_source_wallet` returns a wallet at a fresh random position (before, always at
  the same constant one, where two signatures would have used one one-time key twice).
- **A client signs one molecule per signing position while the process runs.** The process remembers
  every position its clients signed at, together for all clients and threads, whether the molecule was
  lost, refused with an HTTP status, rejected, accepted or not sent. A second molecule at the same
  position is not signed: the call returns `KNISHIO_ERROR_OUTCOME_UNKNOWN`, and
  `knishio_last_unknown_outcome_reason` names the earlier molecule and what became of it. Writing
  continues when the validator reports a new position, as it does after an acceptance or an ordinary
  rejection. After an HTTP refusal, such as 401 for an expired session or 429, or a refused connection,
  send that molecule with `knishio_client_resubmit` first. An operation that fails before it signs uses
  up nothing; invalid input, such as a malformed policy or rule, is now refused before the signature.
  Not covered: other processes, a restart (store the handle), and molecules signed with
  `knishio_molecule_sign` until they are submitted. `knishio_graphql_propose_molecule` follows the same
  rule.
- A profile sign-in signed from the ContinuID pointer falls back to a fresh AUTH wallet only when the
  validator definitively rejects it (before, also after an HTTP or GraphQL error).
- `knishio_graphql_propose_molecule` sends a valid request (before, it wrapped the mutation twice and
  no validator could read it), and its `success` means the molecule was accepted.
- `knishio_client_propose_molecule` returns `KNISHIO_ERROR_MOLECULAR_HASH_MISSING` for a molecule
  without a hash.
- Debug logging names mutations instead of printing their bodies, which carry signatures.
- The guest and profile sign-ins now return the result of setting the transport key (before, it
  was ignored). A refused or unsettable key fails the sign-in and clears the token it brought.
- **A failed read of the ContinuID head no longer leads to a signature.** Every write, and the
  profile sign-in, first asks the validator for the identity's signing position. When that read
  failed (an HTTP error, GraphQL errors, a missing or malformed field, a wallet of another bundle or
  token, a timeout, a dropped connection), a write was signed anyway, always at the same constant
  position, so two writes could use one one-time key twice. These calls now return an error and sign
  and send nothing. Only an explicit `null` counts as an identity that has not written yet, and it
  starts at a fresh random position. `knishio_client_query_continuId` reports such replies with
  `success` false and an `error_message`.
- A profile sign-in whose ContinuID pointer is not a USER wallet of the secret now returns
  `KNISHIO_ERROR_INVALID_RESPONSE` or `KNISHIO_ERROR_WALLET_MISMATCH` (before, it signed in from a
  fresh AUTH wallet).
- `knishio_client_claim_shadow_wallets` stops at the first claim that returns an error and returns
  that error, with the claims made before it in `*result` (before, it went on, returned
  `KNISHIO_SUCCESS`, and left uninitialized entries in `results`).

## [1.9.0] — 2026-12-08

### Added

- ML-DSA-87 (FIPS 204) signatures: `include/knishio/crypto/mldsa.h` with
  `knishio_mldsa87_public_key_from_seed`, `knishio_mldsa87_sign` (pure, hedged: fresh randomness
  per signature; the private key is the 32-byte seed), `knishio_mldsa87_sign_deterministic` (FIPS
  204 deterministic variant, `rnd` = 32 zero bytes; FIPS 204 recommends hedged signing where side
  channels are a concern) and `knishio_mldsa87_verify`. Sign and verify take an optional context
  string (`context`, `context_len`; at most `KNISHIO_MLDSA87_CONTEXT_MAX_BYTES` = 255 bytes, longer
  gives `KNISHIO_ERROR_INVALID_ARGS` / `false`). The experimental wallet functions
  `knishio_wallet_mldsa_public_key` and `knishio_wallet_sign_mldsa` (hedged, empty context) derive
  the seed as SHAKE256 over `"KnishIO-ML-DSA-87|"` + the wallet key (`KNISHIO_ERROR_INVALID_ARGS`
  for a wallet without a key); the derivation is not a protocol commitment. The backend is the
  vendored `external/mldsa-native` submodule (v2.1.0, `c9999d77`, portable C), or kcore when built
  with `KNISHIO_USE_KCORE=ON` against kcore 0.3.0 or later. The new `MldsaVectors` test checks the
  shared cross-SDK vectors (`tests/fixtures/mldsa-vectors.json`: key generation, deterministic,
  fixed-`rnd` and context signatures, verification, wallet identity, NIST ACVP key-generation and
  verification samples), and the new `mldsa_cli` test helper (`KNISHIO_BUILD_TESTS=ON`) exposes the
  API to the cross-SDK ML-DSA matrix. Clones need `git submodule update --init` for the new
  submodule. No molecule or wire format uses ML-DSA.

### Changed

- Built and tested with Knish.IO Crypto Core 0.5.0 when `KNISHIO_USE_KCORE=ON` (was 0.2.1). CI and
  the prebuilt release packages link the sha256-pinned 0.5.0 packages, so ML-DSA-87 runs in kcore
  there (the configure log prints `kcore: ML-DSA-87 through kcore`). The `find_package` minimum
  stays 0.2.1. kcore 0.5.0's native libraries embed a statically linked OpenSSL 3.5.9 libcrypto
  (only `kcore_*` symbols are exported); the release packages ship its licence and kcore's NOTICE
  under `share/licenses/knishio-crypto-core/` (`LICENSE-openssl.txt`, `NOTICE`).

## [1.8.0] — 2026-11-17

### Upgrade notes

- `knishio_request_tokens_params_t` gained a trailing `batch_id` field (see Added). Callers must
  zero-initialise the struct (designated initialisers do); binaries built against the old header
  must be rebuilt.
- `knishio_client_transfer_tokens` and `knishio_client_transfer_tokens_multi` now refuse units
  together with a positive amount with `KNISHIO_ERROR_STACKABLE_UNIT_AMOUNT` instead of
  `KNISHIO_ERROR_INVALID_ARGS` (see Fixed). Callers that test for the old code must test for the
  new one.
- `knishio_client_burn_tokens` no longer returns `KNISHIO_ERROR_INVALID_ARGS` for an amount ≤ 0:
  units with amount 0 burn the unit count, a negative amount returns
  `KNISHIO_ERROR_NEGATIVE_AMOUNT`, units with a positive amount return
  `KNISHIO_ERROR_STACKABLE_UNIT_AMOUNT`, and amount 0 without units is proposed as JS does (see
  Fixed).
- `knishio_client_transfer_tokens`, `knishio_client_transfer_tokens_multi`,
  `knishio_client_burn_tokens` (with units), `knishio_client_query_balance_wallet` and
  `knishio_client_query_balance_wallet_of_type` (and the operations built on them: replenish,
  fuse, deposit and withdraw), and `knishio_client_query_wallets` can return
  `KNISHIO_ERROR_JSON_PARSE` when a reply unit's `metas` string is not JSON (see Fixed);
  `knishio_client_query_wallets` fails instead of skipping that wallet.

### Added

- `knishio_request_tokens_params_t.batch_id`, the `batchId` argument of JS `requestTokens`: a
  stackable token uses the caller's batch id (NULL generates one, as before); a batch id for a
  non-stackable token is refused with `KNISHIO_ERROR_BATCH_ID` before anything is proposed, as JS
  does (`BatchIdException`). Test: `PhaseBClientOps`.

### Fixed

- **Signed bytes:** a token unit's `metas` are signed as JS signs them (`JSON.stringify` of
  `JSON.parse(metas)`): array-index keys first in ascending order, then the other keys in
  document order, recursively, and numbers as JS prints them. The validator serves `metas` with
  keys sorted bytewise, and C signed that order with cJSON's number text, so
  `{"10":2,"2":{"z":1e-7}}` went out as `{"10":2,"2":{"z":1e-07}}` where JS sends
  `{"2":{"z":1e-7},"10":2}`. Transfers, multi-transfers and burns now serialise `tokenUnits`
  through the same path as replenish and fuse. Units with `{}` or null metas sign the same bytes
  as before, and caller metas whose value is JS-falsy (`null`, `false`, `0`, `""`) sign `{}` as in
  JS. Test: `PhaseBClientOps` `case_unit_metas_js_order`.
- A reply unit whose `metas` string is not JSON (`{bad`, or a value followed by text such as
  `{}x` or `nullx`) was signed as `{}`. JS `TokenUnit.createFromGraphQL` throws there
  (`JSON.parse`), so the call fails before anything is proposed. Reading now also refuses text
  after the value, as `JSON.parse` does, and burn, transfer, multi-transfer, the balance-wallet
  query (replenish, fuse, deposit, withdraw) and `knishio_client_query_wallets` return
  `KNISHIO_ERROR_JSON_PARSE` and propose nothing. `knishio_response_wallet_list_to_client_wallet`
  returns NULL for such a row. Caller-supplied replenish metas keep the `{}` fallback. Test:
  `PhaseBClientOps` `case_unit_metas_not_json`.

- `knishio_response_wallet_list_to_client_wallet` leaked the JSON wrappers of `tokenUnits` and of
  each unit's `id`, `name` and `metas`; `knishio_client_query_wallets` leaked each list item;
  `knishio_client_transfer_tokens` and `knishio_client_transfer_tokens_multi` leaked the
  `data.Balance` wrapper.
  All are freed now (checked with `leaks --atExit` on `PhaseBClientOps` and `OtsV2Client`).
- `KNISHIO_ENABLE_SANITIZERS=ON` did nothing with AppleClang (the compiler check matched only
  `GNU` and `Clang`) and did not link the sanitizer runtime into executables that use the static
  library. It now covers AppleClang, links the runtime through the static library's interface, and
  stops configuration with an error for any other compiler.
- `knishio_client_transfer_tokens` and `knishio_client_transfer_tokens_multi` refused stackable
  units together with an amount with the generic `KNISHIO_ERROR_INVALID_ARGS`; they now return
  `KNISHIO_ERROR_STACKABLE_UNIT_AMOUNT`, as JS throws `StackableUnitAmountException`, still before
  any request. `PhaseBClientOps` gains `case_transfer_multi`: one molecule of four V atoms
  (values -4, +2, +1, +1), each recipient's bundle, batch id and units, and the SDK check.
- `knishio_json_parse` leaked the parsed tree when the root was a scalar (`null`, a boolean, a
  number or a string): `knishio_json_free` deletes trees only through array and object wrappers.
  It showed as one leak per stackable unit with null `metas` in every V atom a stackable transfer
  built (`build_token_units_json` parses each unit's metas). Scalar roots are now deleted once
  their value is copied into the wrapper; a string root's bytes live in the wrapper's own block.
  Checked with `leaks --atExit` on `PhaseBClientOps` (7 leaks before, 0 after).
- `knishio_client_burn_tokens` did not follow JS `burnTokens` for stackable units: it refused
  amount 0 (so a units-only burn was impossible), burned the explicit amount when units were also
  given, and never read the source's units from `Balance`, so the units split did nothing and no
  atom carried `tokenUnits`. The amount is now the unit count, units with an amount return
  `KNISHIO_ERROR_STACKABLE_UNIT_AMOUNT` and a negative amount `KNISHIO_ERROR_NEGATIVE_AMOUNT`
  before any request, and the source carries its `Balance` units, so the source atom lists the
  burned units and the remainder the kept ones. Test: `PhaseBClientOps` `case_burn_units`.
- Stackable units whose `Balance` reply carried `"metas": null` were signed as
  `["u1","u1",null]` in the `tokenUnits` meta, where JS (`TokenUnit.createFromGraphQL`) signs
  `["u1","u1",{}]`, so every transfer, multi-recipient transfer and burn of such units had a
  molecular hash different from JS. `knishio_response_wallet_list_to_client_wallet` now reads
  `metas` as JS does: absent, `null`, `false`, `0`, `""` and a string holding one of those become
  `{}`. `PhaseBClientOps` compares the `tokenUnits` metas byte for byte with the JS SDK's.

## [1.7.1] — 2026-11-13

### Upgrade notes

- `knishio_client_request_tokens` needs a client secret and proposes a signed T molecule instead of
  a mutation the validator does not have (see Fixed).
- Guest authorization sets the client's cell slug (see Fixed).

### Added

- `knishio_molecule_init_token_request` (JS `Molecule.initTokenRequest`): a T atom signed by the
  source wallet, with the caller's meta plus `token` and `amount`, then the ContinuID I atom. Test:
  `SignedBytesParity` (`token_request_units`, `token_request_wallet`; digests pinned from the JS SDK).
- `knishio_client_set_cell_slug` (JS `setCellSlug`): sets the client's cell slug from a copy. Test:
  `ClientOperationsLoopback_o3`.

### Fixed

- `knishio_client_request_tokens` sent a `RequestTokens` mutation the validator does not have. It
  now follows JS `requestTokens`: it looks the token up (`Token(slug) { fungibility }`), gives a
  stackable token a new batch id, turns `requested_units` into the amount and a `tokenUnits` meta
  (and refuses units together with a positive amount with `KNISHIO_ERROR_STACKABLE_UNIT_AMOUNT`),
  targets the client's own bundle, a given bundle hash or the token wallet of a given secret, and
  proposes a signed T + I molecule. The client needs a secret. Test: `PhaseBClientOps`,
  `ClientOperationsLoopback_s2`.
- `knishio_auth_token_restore` read the snapshot's `expiresAt` number into an `int64_t` through a
  `double*`, so a restored token kept the float64 bit pattern (4102444800 became
  4750893857938341888). It now reads a `double` and keeps it when finite and within 0 to 2^53-1.
  Test: `ProfileAuthContinuId`.
- `knishio_client_claim_shadow_wallet`, `create_wallet`, `transfer_tokens`,
  `transfer_tokens_multi`, `burn_tokens`, `deposit_buffer_token` and `withdraw_buffer_token` freed
  their molecule with `knishio_molecule_free`, leaking every atom and its meta; they now use
  `knishio_molecule_free_deep`. The failure paths of the ContinuID atom and wallet-creation builders
  free their atom's meta too. Checked with macOS `leaks` and an ASan/LSan build.
- `knishio_client_request_guest_auth_token` sent the requested cell slug but never stored it; it
  now sets it on the client (JS `setCellSlug`), so later molecules carry it. Test:
  `ClientOperationsLoopback_o3`.

## [1.7.0] — 2026-11-12

### Upgrade notes

- Headers whose functions the library never compiled or defined are removed (see Removed).
- Amounts are 64-bit: `knishio_molecule_init_value` and `init_values` take `int64_t` (see Fixed).

### Added

- `KcoreParityVectors` ctest (`tests/kcore_parity_vectors.c`): the 16 shared kcore parity vectors
  (`tests/fixtures/kcore-parity-vectors.json`, vendored from the monorepo master) — metadata, value
  transfer, token creation and wallet creation molecules at OTS v1 and v2, with unique and with
  colliding `createdAt`. Each molecule must parse, pass `knishio_molecule_check_ots()` and rehash to
  its expected molecular hash; re-signed from its secret and source wallet it must reproduce the
  molecular hash and every `otsFragment` byte for byte. It runs in both CI lanes, so the pure build and
  the `KNISHIO_USE_KCORE=ON` build are each held to the same bytes; with kcore linked it also checks
  that kcore answers at run time. A missing fixture fails the test.

### Changed

- `OtsV2Vectors` reads the vendored `tests/fixtures/ots-v2-vectors.json` (synced from the monorepo
  master) instead of `../shared-test-results/`, so a standalone checkout and CI run it. A missing or
  unparsable file now fails `OtsV2Vectors`, and missing fixtures fail `ServedMolecules`; neither test
  can exit as skipped (code 77) any more.
- `README.md` is rewritten against the installed headers and library: every C example compiles and
  links (the guide's DIY example signs and checks a molecule offline), with the real function names
  and signatures, the parameter-struct operations, `int64_t` amounts, prerequisites
  (`git clone --recursive`, OpenSSL, libcurl, cJSON, GMP), pkg-config/CMake linking, and a
  "Not implemented (compared with the JavaScript SDK)" section. References to removed headers,
  `examples/` and `KNISHIO_BUILD_EXAMPLES` are gone.
- `-DKNISHIO_USE_KCORE=ON` requires KnishIO-Crypto-Core 0.2.1 or a later 0.x release (`find_package`
  minimum was 0.2.0); CI and the release builds link the sha256-pinned 0.2.1 packages. Crypto-Core
  0.2.1 zeroes ML-KEM secrets, WOTS+ chain preimages and Keccak state on the stack before each call
  returns. Outputs and the ABI are unchanged.

### Removed

- Headers whose functions the library never compiled or defined: `client_auth.h`,
  `js_equivalent_constructors.h`, `operations/graphql_operations.h`, `policy/engine.h`,
  `http/client.h`, `query/queries.h`, `mutation/mutations.h`, `subscribe/subscriptions.h`, and 21
  `response/response_*.h` headers (their uncompiled sources, the unbuilt tests that used them and the
  never-linked `examples/` with the `KNISHIO_BUILD_EXAMPLES` option are removed too); the 66
  declarations without a definition left in `wallet.h`, `token_unit.h`, `utils/string.h`,
  `json/serializers.h`, `response/response_wallet_list.h`, `crypto/shake256.h` and
  `operations/transfer.h`; and `knishio_client_request_auth_token`, which only returned
  `KNISHIO_ERROR_NOT_IMPLEMENTED`. `knishio_client_authenticate` and `knishio_client_configure_auth`
  are now declared in `client_ops.h`. `knishio_get_fingerprint_data` and the platform getters that
  returned fixed mock data are removed from `fingerprint.h`. New ctest `HeaderSymbols`
  (`packaging/check-header-symbols.sh`) fails when an installed header declares a function the
  static library does not define; `packaging/header-check-exclusions.txt` is empty.

### Fixed

- **Security:** `knishio_secure_random` and `knishio_random_bytes` use OpenSSL `RAND_bytes` only;
  the `/dev/urandom`, `/dev/random` and `rand()` fallbacks are gone.
- **Security:** signing wipes the WOTS+ private key, its chunks and every intermediate chain value
  before freeing them, and `knishio_molecule_free` wipes the molecule secret.
- GraphQL variables are built with cJSON (escaped, sized to the content) in `request_tokens`,
  `query_atom`, `query_active_session`, `query_meta`, `query_batch`, `query_batch_history`,
  `query_balance` and `query_bundle`; a token longer than about 1000 characters overflowed a stack
  buffer in `knishio_client_request_tokens`. `knishio_meta_array_to_json` and
  `knishio_molecule_to_json` grow their output with the content instead of truncating it.
  `json_get_path` uses `strtok_r`; the storage backends copy a value before freeing the old one.
  Test: `ClientOperationsLoopback_s2` (ASan/UBSan build).
- Client operations (`execute_query`, `execute_mutation`, `query_meta`, `query_batch`,
  `query_batch_history`, `query_atom`, `query_active_session`, `query_policy`, `query_bundle`,
  `active_session`, `request_tokens`, `create_identifier`, `create_policy`, `create_rule`, guest auth)
  passed the client to `knishio_graphql_execute` cast to a different struct and crashed; they now go
  through `knishio_client_execute_graphql` (auth token, TLS settings, CipherHash). Test:
  `ClientOperationsLoopback_o1`.
- `knishio_client_create_identifier`, `create_policy` and `create_rule` sent hand-written molecules
  signed with the literal secret `"placeholder_secret"` (identifier: the cleartext contact, isotope I).
  They now build, sign and check real molecules with the new
  `knishio_molecule_init_identifier_creation`, `knishio_molecule_add_policy_atom`,
  `knishio_molecule_add_continuid_atom` and `knishio_molecule_create_rule` (JS
  `initIdentifierCreation`, `addPolicyAtom`, `createRule`): signed bytes change, and no other SDK
  reproduced the old ones. The policy JSON follows JS `PolicyMeta` (defaults keyed by meta index,
  JavaScript key order) and the rule JSON JS `Rule.toObject`. Tests: `SignedBytesParity` (digests
  pinned from the JS SDK), `ClientOperationsLoopback_o2`.
- Guest authorization used a hardcoded fingerprint shared by every C process, sent the wallet
  address as `pubkey`, asked for a `reason` field the validator does not have and kept nothing it
  returned. The fingerprint is now SHAKE256-256 of 32 CSPRNG bytes, one per process; the AUTH wallet
  (from `generateSecret(fingerprint)`, at the client's OTS version and ML-KEM set) sends its ML-KEM
  public key; the token, its expiry and the validator key are bound to the client. Profile auth tokens
  now carry the expiry from the response (`expires_at` was 0, so every token read as expired). Test:
  `ClientOperationsLoopback_o3`.
- `knishio_error_message`, `knishio_query_atom_result_free` and
  `knishio_query_active_session_result_free` were declared but not defined; they are now.
- `knishio_molecule_check()` follows the JS reference verifier (`CheckMolecule.js`). It accepted
  correctly signed molecules that every other SDK rejects: a negative V value after the first atom,
  a V atom paying back to the signing address, a V value that is not a number (`atof` read it as
  0), a V sum within 0.01 of zero (now exactly zero, in the same double arithmetic as JS), M
  `readPolicy`/`writePolicy` entries that name no meta key or list values other than bundle hashes,
  `all` or `self`, T atoms missing `token` (or, for `wallet`, `position`/`bundle`) meta, and any R
  atom (policy keys and rule structure were never checked). Atoms are now checked in index order,
  so a molecule whose JSON lists atoms out of order verifies like JS instead of failing the
  signature check, and the per-atom V rules cannot be dodged by reordering. New codes:
  `KNISHIO_ERROR_TRANSFER_MALFORMED`, `_TO_SELF`, `_BALANCE`, `_REMAINDER`, `KNISHIO_ERROR_POLICY_INVALID`,
  `KNISHIO_ERROR_RULE_INVALID`, `KNISHIO_ERROR_WRONG_TOKEN_TYPE` (P/A). `knishio_molecule_check_ots()`
  also reads fragments in index order. Test: `CheckMoleculeRules`.
- The P (peering) and A (append request) isotopes are now `KNISHIO_ISOTOPE_P`/`KNISHIO_ISOTOPE_A`,
  so molecules carrying them parse (`knishio_molecule_from_json`, served data) and are checked by
  the JS P/A rules instead of being refused as unknown isotopes.
- Signed bytes now match the JS SDK; each case below changes the molecular hash (and so the
  signature) of the molecules it covers, and no other SDK reproduced the old C bytes. Digests are
  pinned against the JS SDK in the new `SignedBytesParity` ctest.
  - Authorization (U) atoms carry only `encrypt` and `walletPubkey`, as `requestAuthToken` sends
    them; C also wrote `pubkey` and `characters`.
  - A molecule created with version `"4"` gives every atom version `"4"` (JS `Molecule.addAtom`),
    so it hashes the Version 4 view; before, the atoms carried no version. Client operations now
    create unversioned molecules (they passed the unknown version `"V4"`, which JS drops).
  - Burn molecules carry the source and remainder wallets' `batchId` (it was dropped).
  - Amounts are 64-bit: `knishio_molecule_init_value`, `init_values` (now `const int64_t*`),
    `init_deposit_buffer`, `init_withdraw_buffer`, `init_replenish`, `init_burn`, the
    `amount` fields of `knishio_create_token_params_t` and `knishio_transfer_recipient_t`, and
    `knishio_client_deposit_buffer_token`/`withdraw_buffer_token`/`replenish_token` take
    `int64_t`, and served balances are read with `strtoll`. Values at or above 2^31 were truncated
    or wrapped (`atoi`, `(int)`, `%d`); a transfer of 9007199254740991 now writes
    `-9007199254740991`/`9007199254740991`/`0`, and a zero balance debits `0`, not `-0`.
    Breaking for callers that pass an `int*` to `init_values`.
- `knishio_generate_bundle_hash()` hashes any secret string, as JS `generateBundleHash` does; it
  refused anything that was not 2048 hex characters, leaving wallets made from a passphrase
  without a bundle.

### Security

- Encrypted transport refuses a server ML-KEM key that is not the client's own parameter set (JS
  `Wallet.encryptMessage`): a 1024 client given a 1184-byte key now fails with
  `KNISHIO_ERROR_CRYPTO` instead of encapsulating at ML-KEM-768. `knishio_client_create` no longer
  changes the process-wide wallet default (`knishio_wallet_set_default_mlkem_param`), so creating a
  768 client no longer turned another client's new wallets into 768 wallets; client operations
  build wallets with the new `knishio_wallet_create_with_mlkem_param` at the client's own set.
- Overflow guards: `knishio_base64_encode`, `knishio_base64_to_hex` and the ML-KEM hex helper refuse
  lengths whose output size would wrap `size_t`; the AES-256-GCM functions refuse lengths beyond
  `INT_MAX` (OpenSSL takes an `int`) instead of truncating them, and wipe the plaintext buffer
  before freeing it when the tag check fails.

## [1.6.2] — 2026-10-31

### Fixed

- `knishio_client_execute_graphql()` now reuses `client->http_client` instead of calling
  `knishio_graphql_client_create()` and `knishio_graphql_client_free()` on every operation. Release
  1.6.1 added a libcurl handle pool to `knishio_http_client_t`, but `knishio_client_execute_graphql()`
  still created and destroyed a fresh `knishio_graphql_client_t` — and with it a fresh
  `knishio_http_client_t` — on each GraphQL request, so high-level `knishio_client_t` operations
  (`knishio_client_submit_molecule()`, `knishio_client_create_meta()`, `knishio_client_query_continuid()`)
  continued to open a new TCP connection per request and exhausted local ports at 14,115 accepted
  molecules (~28,230 requests). `knishio_client_set_auth_token(client, NULL)` also clears the
  authentication headers on `client->http_client`.

## [1.6.1] — 2026-10-29

### Added

- CI generates a CycloneDX SBOM from `.github/sbom-components.json`: the mlkem-native submodule, the
  KnishIO-Crypto-Core release packages bundled into the binary tarballs, the adapted tiny_sha3 source and the
  consumer-provided system libraries. `sbom.sh` checks the file against the submodule gitlink and the publish
  workflow's sha256 pins, and OSV scans the pinned upstream commit on every push and weekly. Each GitHub Release
  attaches it as `knishio-client-c-<version>.cdx.json`.

### Fixed

- The HTTP client reuses its TCP connection across requests. Every request used to create and
  destroy its own libcurl handle, and so a new connection: a client submitting at a sustained rate
  (about 235 molecules/s from four processes in a test rig) left so many sockets in TIME_WAIT that
  it ran out of local ports within a minute (`Cannot assign requested address`), and requests then
  failed with `KNISHIO_ERROR_HTTP_REQUEST`. Each `knishio_http_client_t` now keeps up to 8 idle
  libcurl handles, whose keep-alive connections the next requests reuse; concurrent requests on one
  client each take their own handle. A connection the server closed while idle is detected and
  replaced. `knishio_http_client_t` gains an internal `handle_pool` field, so create the client
  only with `knishio_http_client_create()`, as before.

## [1.6.0] — 2026-10-21

### Changed

- `knishio_client_create()` defaults to OTS version 2 and ML-KEM-1024. It creates keys and signs
  at OTS version 2 (was 1); ML-KEM-1024 stays the post-quantum transport parameter set, as it has
  been by default since 1.0.0 (ML-KEM-768 remains the opt-in step-back). An identity a version-2
  client signs for moves to version 2 and stays there, so the client needs a validator that
  accepts version 2 (0.8.0 or later). Pass `.ots_version = KNISHIO_OTS_V1` in
  `knishio_client_config_t` to keep version 1. Standalone wallet construction
  (`knishio_wallet_create*`) still defaults to version 1.

### Fixed

- `knishio_molecule_from_json()` and `knishio_atom_from_json()` accept an atom `createdAt` at any
  millisecond: it is kept in `knishio_atom_t.created_at_ms` and hashed as given. A molecule another
  SDK signed at a non-zero millisecond verifies; before, it was rejected with
  `KNISHIO_ERROR_INVALID_JSON`.

## [1.5.0] — 2026-10-16

### Added

- `knishio_verify_from_server_data` verifies a molecule exactly as a validator's GraphQL API
  serves it: RFC 3339 timestamps, `metasJson`, atoms carrying any version, and molecules
  served without their atom versions. It fills a `knishio_served_verification_t`
  (`verified`, `molecular_hash`, `error`); malformed input gives `verified=false` with an
  error, and an unparseable `createdAt` gives the error `invalid createdAt`.
- `knishio_molecule_from_server_data`: builds the molecule from its served form (the mapping
  `knishio_verify_from_server_data` checks).
- `knishio_atoms_version4_view_json`: the Version4 view an atom list hashes when every atom
  carries a version.
- `knishio_atom_t.created_at_ms`, appended as the struct's last member: an atom's createdAt in
  milliseconds. When it is set, the molecular hash and `knishio_atom_to_json` use it instead
  of `created_at * 1000`, so molecules created at any millisecond verify.
- ctest entry `ServedMolecules`: the shared served-molecule and Version4 hash fixtures
  (`tests/fixtures/served-molecules.json`, `tests/fixtures/version4-hash-vectors.json`).

### Changed

- A molecule whose atoms all carry a version (any value) hashes the Version4 view of its
  atoms, as the other KnishIO SDKs do. Molecules this SDK signs carry no atom versions, so
  their hashes and wire bytes are unchanged.
- `knishio_atom_from_json` / `knishio_molecule_from_json` read a numeric atom `version` as its
  decimal string, and keep a meta entry whose value is null (as a NULL value) on a versioned
  atom; on an unversioned atom it is still dropped. `knishio_atom_to_json` writes such an
  entry as `"value":null`.

## [1.4.0] — 2026-10-13

### Added

- Opt-in OTS v2 one-time signatures: 8192-hex private keys with 64 WOTS+ chains, next to the
  default v1 (2048 hex, 16 chains). New `knishio_ots_version_t` (`KNISHIO_OTS_V1`,
  `KNISHIO_OTS_V2`), the wallet field `ots_version`, and
  `knishio_generate_wallet_key_with_ots_version`, `knishio_wallet_create_with_ots_version` and
  `knishio_wallet_create_from_params_with_ots_version`. The existing key and wallet functions
  are unchanged and produce v1. Any version other than 1 or 2 is refused.
- `knishio_molecule_check_ots`: verifies a molecule's one-time signature on its own, returning
  `KNISHIO_ERROR_SIGNATURE_MALFORMED` or `KNISHIO_ERROR_SIGNATURE_MISMATCH`.
- `knishio_molecule_hash_is_signable`: whether a molecular hash is exactly 64 characters of
  `[0-9a-g]`.
- ctest entries `OtsV2RoundTrip` (a v2 wallet signs and verifies a molecule) and `OtsV2Vectors`
  (the shared OTS v2 vectors; skipped with exit code 77 when they are absent, as in a
  standalone checkout).
- **Client-level OTS version.** `knishio_client_config_t.ots_version` (1 default, 0 counts as
  1, or 2), `knishio_client_get_ots_version()` and `knishio_client_set_ots_version()`. Keys the
  client creates from its secret (the first source wallet, the AUTH login wallet,
  `knishio_client_create_wallet`, token and claim wallets) use it.
- `knishio_detect_ots_version(secret, token, position, address, preferred)`: the OTS version
  whose derived address equals `address`, or 0. `knishio_check_ots_version()`, and
  `knishio_wallet_set_ots_version()` for a wallet that holds no key.
- `AuthToken` snapshots carry `wallet.otsVersion` (also `knishio_auth_token_snapshot_t`
  `wallet.ots_version`); a snapshot without it restores at 1.
- ctest entry `OtsV2Client` (the client OTS version option, own-wallet version detection and
  AuthToken snapshots, against a loopback GraphQL stub).
- ctest entry `OtsMigrationLive` (one identity signed in at OTS version 1, then 2, then 1
  against a live validator; skipped with exit code 77 unless `OTS_MIGRATION_TEST_URL` is set).

### Changed

- `knishio_molecule_sign` derives the key at the source wallet's OTS version (v1 without a
  source wallet), and refuses a molecular hash that is not exactly 64 characters of `[0-9a-g]`
  with `KNISHIO_ERROR_SIGNATURE_MALFORMED`.
- `knishio_molecule_check` verifies v1 and v2 signatures (2048 or 8192 hex characters, as hex
  or base64). A malformed molecular hash, or a signature that is neither size (including an
  unsigned molecule), is now `KNISHIO_ERROR_SIGNATURE_MALFORMED` instead of
  `KNISHIO_ERROR_SIGNATURE_MISMATCH`.
- Key derivation accepts any non-empty secret and position: a hex value is used as-is and any
  other value is hashed first (SHAKE256, 1024 bits for the secret, 256 bits for the position),
  as in the JavaScript and Rust SDKs. Non-hex secrets and positions other than 64 characters
  used to be refused. Hex input derives the same keys as before.
- `knishio_generate_address` accepts 2048- and 8192-hex keys.
- `knishio_wallet_create_from_params` (and the constructors built on it) fails when the wallet
  address cannot be derived, instead of returning a wallet without an address.
- Remainder and buffer wallets the client creates for a signing wallet use the higher of that
  wallet's and the client's OTS version.
- A client set to `ots_version` 2 creates the ContinuID head, token remainders and deposit buffer
  of every molecule it signs at version 2, so an identity created at version 1 moves to version 2
  on its next sign-in or molecule. A client at version 1 keeps a version 2 identity at version 2.
- kcore backend: the chains of v2 signing and verification also run in kcore (64 chains per
  call).
- With `KNISHIO_USE_KCORE=ON`, OTS v2 addresses are computed by kcore 0.2.0
  (`kcore_wots_address_v2`); the kcore backend requires `KnishIOCryptoCore` 0.2.0.
- Wallets the ledger returns for this client (the ContinuID head in
  `knishio_client_get_source_wallet_continuid()` and the login pointer, and the balance wallets
  that transfers, burns, buffer deposits and withdrawals, fusion and replenishment sign from or
  credit) are used at the OTS version their address was derived at. They fail with
  `KNISHIO_ERROR_WALLET_MISMATCH` when neither version derives the address; the login pointer
  falls back to an AUTH wallet as before. Messages go to the global error handler.
- The CipherHash transport wallet uses the OTS version of the wallet that signed in.

## [1.3.1] — 2026-10-09

### Fixed

- Self-test: the cross-validation-only run (round 2) now carries `phaseBVectors` over from
  round 1. The test was missing from the preserved-results map, so after every round 2 the
  rewritten `c-results.json` reported `phaseBVectors` as `passed: false`, although all Phase B
  checks had passed.

### Removed

- Self-test: the unused `ENABLE_DEBUG_OUTPUT` switch and its `DEBUG_PRINTF`/`DEBUG_FPRINTF`
  macros. Nothing called them, and the monorepo's anti-cheating scan flagged the
  `#define ENABLE_DEBUG_OUTPUT 0` as possible failure masking.

## [1.3.0] — 2026-10-04

### Added

- Optional kcore backend: CMake option `KNISHIO_USE_KCORE` (default OFF) finds
  `KnishIOCryptoCore` 0.1.0 (`find_package(... CONFIG REQUIRED)`, via `CMAKE_PREFIX_PATH`)
  and links `KnishIO::kcore-static` privately into both libraries. With it,
  `knishio_generate_address`, the signing chains in `knishio_molecule_sign`, the OTS
  verification chains in `knishio_molecule_check` and ML-KEM-1024/768 keypair / encaps /
  decaps run in kcore. Only 2048-character lowercase-hex keys/signatures with chain counts
  0..64 go to kcore; other input runs the existing loop, so the output and verifier verdicts
  are the same with the option on or off. Encapsulation still draws its coins from
  `knishio_secure_random` and zeroes them.
- CI job `gate-kcore`: the build, `c_self_test` and ctest with `KNISHIO_USE_KCORE=ON` against
  the sha256-pinned kcore 0.1.0 linux-x64-gnu release package, on every push. The job also
  asserts that configure reports `kcore: KnishIOCryptoCore 0.1.0`.
- Thread-safety contract (README "Thread safety"; comments on
  `knishio_wallet_set_default_mlkem_param` and `knishio_set_error_handler`): those two are
  process-wide setters to call during single-threaded initialization; a `knishio_client_t` must
  not be shared between threads without external locking; signing and verification on separate
  objects are thread-safe. Documentation only, no behaviour change.

### Changed

- The prebuilt release packages (`linux-x86_64`, `macos-arm64`) are built with
  `KNISHIO_USE_KCORE=ON` against the sha256-pinned kcore 0.1.0 package for their platform
  (linux-x64-gnu, darwin-universal) and bundle it in the same prefix: `include/kcore.h`,
  `lib/libkcore.*`, `lib/cmake/KnishIOCryptoCore/`, `lib/pkgconfig/knishio-crypto-core.pc`, and
  kcore's `LICENSE` under `share/licenses/knishio-crypto-core/`. The installed
  `KnishIOClientConfig.cmake` finds kcore from that prefix. The source tarball and source builds
  keep `KNISHIO_USE_KCORE` OFF by default.

### Fixed

- A ProposeMolecule the validator answers with `status` other than `"accepted"` is now a
  failure: `knishio_graphql_response_apply_body()` sets `success = false` and, unless GraphQL
  `errors` are already present, sets `errors` to
  `[{"message":"ProposeMolecule <status>: <reason>"}]`. The validator returns HTTP 200 for a
  rejected molecule and no C caller read `status`, so rejected transfers, burns, tokens,
  wallets and metas all reported success. Pinned by the `propose_status_tests` ctest.

### Notes

- The bundled kcore includes its shared library (`libkcore.so*` / `libkcore*.dylib`) next to
  `libkcore.a`, although the SDK links kcore statically: kcore's exported CMake targets import
  both `KnishIO::kcore` and `KnishIO::kcore-static` and check that every referenced file exists,
  so `find_package(KnishIOCryptoCore)` fails without it.
- `libknishio-client.so` carries kcore inside it (no `libkcore` runtime dependency), but
  `knishio-client.pc` lists `-lkcore` in `Libs.private`. A consumer that links with
  `pkg-config --static` flags against the shared library, on a linker without `--as-needed`,
  therefore records `libkcore.so.1` as an extra, unused runtime dependency; it resolves from the
  same `lib/` as `libknishio-client.so.1`. Linking `libknishio-client-static.a` with `libkcore.a`
  gives a binary with no kcore runtime dependency.

## [1.2.4] — 2026-09-29

### Fixed

- createToken sends tokenUnits as [id, name, metas] triples (a bare id becomes [id, id, {}]), the
  form every other unit operation already uses; pinned by the create_token_units vector.
- The shared library is versioned: VERSION/SOVERSION give libknishio-client.1.2.4.dylib /
  .so.1.2.4 with install name / SONAME at the major version (it reported 0.0.0 before);
  packaging/check-release-package.sh gains a `soname` check.

### Notes

- `self-test.c` P1 consumes the `create_token_units` vectors, driving the public
  `knishio_client_create_token()` against a loopback GraphQL stub.

## [1.2.3] — 2026-09-28

### Fixed

- `knishio_client_replenish_token()` now mints with the C atom validator 0.6.0+ accepts
  (`C(action "add") + I`, signed by the USER wallet at the ContinuID pointer, crediting the
  identity's existing wallet for the token or a new one; contract 9.1). It called the
  `RequestTokens` faucet through an invalid client cast. It gains `units`/`unit_count` for
  stackable and non-fungible tokens; a stackable wallet without new units is refused with
  `KNISHIO_ERROR_STACKABLE_UNIT_AMOUNT`, a fungible amount ≤ 0 with
  `KNISHIO_ERROR_NEGATIVE_AMOUNT`. New builder: `knishio_molecule_init_replenish()`.
- `knishio_client_fuse_token()` (now declared in `knishio/operations/token.h`, with the cross-SDK
  `bundleHash, tokenSlug, newTokenUnit, fusedTokenUnitIds` parameters) builds the stackable fusion
  validator 0.6.0+ accepts: `V(source, -B)`, `V(burn, +(M-1))`, `F(recipient, +1, new unit whose
  metas list the fused units)`, `V(remainder, +(B-M))`, no ContinuID atom (contract 9.2). It
  emitted one negative F atom per unit with no metaType. Fewer than two units, a unit the source
  does not hold, or a new id the source already holds is refused locally with
  `KNISHIO_ERROR_TRANSFER_BALANCE` (`knishio_molecule_fusion_error()` gives the reason). New
  builder: `knishio_molecule_init_fuse_token()`.
- `knishio_client_claim_shadow_wallet()` without a `batch_id` claims the first shadow wallet
  `knishio_client_query_wallets()` lists for the token, as the JS SDK does; it sent no batch id,
  which the validator rejects ("Shadow wallet claim requires batch_id"). No shadow wallet →
  `KNISHIO_ERROR_WALLET_SHADOW`, nothing sent. The claimed wallet gets a fresh position instead of
  a fixed one.
- `knishio_client_query_wallets()` sends the validator's `Wallet(bundleHash, token)` list query
  through the client's GraphQL transport, defaults to the client's own bundle, and reads batch ids,
  shadow flags and token units. It sent a `Wallets(…, token, includeShadow)` query the validator
  does not have, through an invalid client cast.
- `knishio_client_withdraw_buffer_token()` spends the identity's buffer wallet
  (`Balance(type: "buffer")`) instead of its regular wallet, which validator 0.6.1 rejects
  ("B-isotope: debit source is not a buffer wallet"); the remainder keeps the source's batch id at
  a fresh position and the recipient gets a fresh batch id only when the source has one (contract
  9.6). New: `knishio_client_query_balance_wallet_of_type()`; Balance wallets now carry `batchId`.
- Every high-level operation that builds its own molecule (create token, replenish, fuse,
  transfer, multi-transfer, burn, buffer deposit/withdraw, create wallet, claim shadow wallet,
  create meta, policy, rule) now runs `knishio_molecule_check()` on it and sends nothing when it
  fails, through the new `knishio_client_submit_molecule()` (contract 9.7). The raw
  `knishio_client_propose_molecule()` stays unchecked, for deliberate negative tests.
  `knishio_molecule_check()` reports a USER-signed molecule without a ContinuID atom as
  `KNISHIO_ERROR_ATOMS_MISSING` (was `KNISHIO_ERROR_INVALID_STATE`), as JS `AtomsMissingException`.
- `knishio_client_create_meta()` builds `M + I` signed at the ContinuID pointer; it sent an
  unhashed, unsigned M-only molecule, which a USER-signed molecule without an I atom must never be.
- Packaging (from 1.2.2's release package): the package now works with `find_package`,
  `pkg-config` and plain `-I`/`-L`: dependencies link through imported targets instead of host
  paths, the config file finds OpenSSL and uses `CMakeFindDependencyMacro`, `knishio-client.pc` is
  relocatable and requires `libcjson`, and three installed headers compile on their own. CI checks
  every consumer path on a relocated copy of the package before a Release exists.
- The Release carries `knishio-client-c-<ver>-src.tar.gz`, built from the tagged tree including the
  `external/mlkem-native` submodule; GitHub's own source archive omits the submodule and cannot
  build. The tarball's symlink members now always have mode `0777`, so macOS and Linux produce
  byte-identical tarballs (they differed only in symlink modes).

### Notes

- `self-test.c` P1 consumes the `token_replenish`, `stackable_fusion_conservation` and
  `buffer_withdraw_fresh_remainder` vectors (plus each fusion case from a batch-bearing source).
- New ctest `PhaseBClientOps` drives replenish, fuse, claim, withdraw and the pre-submit check
  against a loopback GraphQL stub.

## [1.2.2] — 2026-09-26

### Fixed

- A returning user's login is now signed from the ContinuID pointer:
  `knishio_client_request_profile_auth_token()` queries `ContinuId(bundle, USER)` and signs the
  authorization with the USER wallet registered at that position, so validator 0.5.0+ issues a
  proven token and the user keeps read and subscription access to permissioned and private cells.
  A first login (no pointer) is unchanged. A rejected pointer-signed login falls back once to the
  previous unproven login from a fresh AUTH wallet, so one login proposes at most two molecules.
- `knishio_molecule_check()` accepts a U atom with token USER as well as AUTH; any other token is
  still rejected. It rejected every pointer-signed authorization molecule.
- `knishio_auth_token_get_snapshot()` records the bound wallet's token as `wallet.token`, and
  `knishio_auth_token_restore()` rebuilds the wallet with it; a snapshot without it restores an
  AUTH wallet as before. Restore always rebuilt an AUTH wallet, whose key and ML-KEM pair differ
  from a USER-bound session's.
- The profile login released only the atom array of its authorization molecule, leaking the U and
  I atoms and their meta on every login; it now frees them.
- The SDK's ContinuID query (operation `QueryContinuId`) was not in the encrypted-transport bypass
  set, which named only `ContinuId`, so an encryption-enabled client without keys failed it with
  `KNISHIO_ERROR_INVALID_STATE`. The profile login now sends it first, so it is sent in plaintext
  like the rest of the auth bootstrap; the validator's bypass already includes it.
- Every mutation on an encryption-enabled session was reported as failed, and GraphQL errors in
  an encrypted reply were ignored: `knishio_client_execute_graphql()` read success, errors and
  `molecularHash` from the CipherHash envelope, a reply to a query, and only swapped in the
  decrypted reply's text afterwards. This hit token creation, transfers (single and
  multi-recipient), burns, buffer deposits and withdrawals, wallet creation, shadow-wallet claims
  and `knishio_client_propose_molecule()`. It now derives them from the decrypted reply as the
  original operation. A reply that cannot be decrypted fails closed with `CipherHash response could
  not be decrypted`, unless the envelope already carried GraphQL errors.
- `knishio_client_create_token()` released only the atom array of its molecule, leaking the C and I
  atoms and their meta on every call; it now frees them.

### Security

- No behaviour change: `knishio_molecule_check()` already ignores a `signingWallet` meta and
  compares the signer with atoms[0]'s `walletAddress`. The new `SigningWalletForgery` ctest pins
  that with the cross-SDK fixture `tests/fixtures/signing-wallet-forgery.json` (built with JS
  1.2.1): a molecule that claims one wallet's address but carries another wallet's signature, which
  a verifier honouring the meta (and an offline verifier such as knishproof built on one) reports
  as valid, must fail as `KNISHIO_ERROR_SIGNATURE_MISMATCH`.

### Notes

- Tests only: test: assert SHAKE256 known answers; make self-test verdicts honest (472722d).

## [1.2.1] — 2026-09-23

### Added

- `knishio_molecule_from_json()`, which returned `KNISHIO_ERROR_NOT_IMPLEMENTED`, parses the
  molecule JSON every KnishIO SDK emits and takes every hashed atom field verbatim, so
  `knishio_molecule_check()` can verify another SDK's molecule. The field rules are in
  `knishio/molecule.h`; a molecule with any atom that fails to parse is rejected as a whole.
- `knishio_molecule_free_deep()` and `knishio_atom_free_deep()` release a molecule or atom together
  with the atoms and meta it owns, which `knishio_molecule_free()` and `knishio_atom_free()` do not.
  Use them for anything `knishio_molecule_from_json()` or `knishio_atom_from_json()` returns.

### Changed

- `knishio_atom_from_json()` parses every field `knishio_atom_to_json()` emits; it dropped
  `metaType`, `metaId`, `createdAt` and all meta. Release its result with `knishio_atom_free_deep()`.
- `knishio_atom_from_json()` and `knishio_molecule_from_json()` leave their output NULL on every
  failure, a NULL input included.
- `knishio_atom_from_json_string()`, `knishio_atom_from_json_obj()`,
  `knishio_molecule_from_json_obj()` and `knishio_json_parse_atom_array()`
  (`knishio/json/serializers.h`) parse through the same implementation and leave their outputs
  empty on every failure. They returned success with those four atom fields missing
  (`knishio_molecule_from_json_obj()` was a stub), and `knishio_json_parse_atom_array()` silently
  dropped atoms it could not parse; it now fails the whole array.

### Fixed

- The self-test's cross-validation verified nothing: a peer molecule passed if `molecularHash` was
  a string and `atoms` was non-empty, so `crossSdkCompatible: true` in 1.2.0 and earlier said
  nothing about peers' signatures. Each peer molecule now goes through
  `knishio_molecule_from_json()` and `knishio_molecule_check()`.
- `knishio_molecule_check()` rejected every U+I authorization molecule
  (`KNISHIO_ERROR_TRANSFER_MISMATCHED`) because it required every atom to carry atoms[0]'s token;
  the JS reference and the Rust SDK require that of V atoms only. The SDK's own client code never
  calls `knishio_molecule_check()`, so this affected verification only.
- The unit-test runner's exit status reflected only the last suite it ran, and three ctest entries
  ran the same full binary, so two failing molecule assertions (which expected an unsigned and a
  forged molecule to verify) went unnoticed. Each ctest entry now runs one suite, any failure
  fails the run, a `--filter` that matches no suite fails, and the assertions require rejection.

### Security

- `knishio_base64_decode()` read one and two bytes before its input when given an empty string.
  `knishio_molecule_check()` reaches it for an unsigned molecule (no `otsFragment` on any atom),
  and with this release that includes a peer molecule parsed by `knishio_molecule_from_json()`.
  Empty input is now rejected before the padding check; the function returns failure as before.

### Notes

- Atom `createdAt` must be whole seconds, since `knishio_atom_t.created_at` is `time_t` seconds; a
  sub-second value is rejected with `KNISHIO_ERROR_INVALID_JSON` rather than truncated, which would
  change the molecular hash.
- The P and A isotopes are not representable, and `knishio_molecule_check()` does not honour a
  `signingWallet` meta: it compares the signer with atoms[0]'s `walletAddress`.
- The rest of `knishio/json/serializers.h` is not the wire format (for example,
  `knishio_atom_to_json_obj()` writes `createdAt` in seconds); use `knishio_molecule_to_json()` and
  `knishio_atom_to_json()`.
- `CipherHashLive` reports Skipped, not Passed, when `CIPHERHASH_TEST_URL` is unset.
- Evidence: the aarch64 edge-kit rig (stock Ubuntu 22.04, no network). In its round 2 this SDK
  verifies all seven other SDKs' molecules (49/49 checks); in its round 3 it rejects all seven
  peers' molecules whose signature had one character changed, which the 1.2.0 self-test (its
  source built against this library) accepts.

## [1.2.0] — 2026-09-20

### Changed

- `knishio_client_execute_graphql` **fails closed**: `KNISHIO_ERROR_INVALID_STATE` when
  encryption is enabled but the wallet or the validator ML-KEM key is missing, and
  `KNISHIO_ERROR_CRYPTO` when the CipherHash envelope cannot be produced — instead of falling
  through to the plaintext request in either case (`src/client.c`). The bypass set is decided
  first, so the auth bootstrap still goes out in plaintext.

### Notes

- Registered as `knishio_tests --filter=encrypted_transport` (`tests/test_encrypted_transport.c`).
- Both live CipherHash cases (`tests/cipherhash_live_test.c`) passed against `testnet.knish.io`
  on 2026-09-20 at ML-KEM-1024 and ML-KEM-768, including the validator refusing a plaintext query
  from an `encrypt=true` session.

## [1.1.0] — 2026-09-12

### Added

- **Secret-storage envelope encryption layer** (`knishio_envelope_seal`, `knishio_envelope_open`, `knishio_envelope_seal_json`, `knishio_envelope_open_json` in `include/knishio/storage/envelope.h`):
  - Custody-agnostic AES-256-GCM envelope encryption with PBKDF2-HMAC-SHA256 key derivation (100,000 iterations, 16-byte random salt, 12-byte random IV, 16-byte tag appended to ciphertext, standard padded base64 encoding).
  - Versioned `knishio_encrypted_payload_t` and `knishio_secret_metadata_t` with camelCase JSON framing adhering to the cross-SDK contract (`bundleHash`, `createdAt`, `hardwareBacked`, `providerType`, optional `label` omitted when NULL).
  - Pluggable `knishio_storage_backend_t` interface with in-memory (`knishio_memory_storage_backend_create`) and atomic file-backed (`knishio_file_storage_backend_create`) implementations (0600 permissions, atomic tempfile rename).
  - `knishio_aes_gcm_encrypt_iv` and `knishio_aes_gcm_decrypt_iv` in `include/knishio/crypto/aes_gcm.h` exposing explicit-IV encryption/decryption.
  - Test suite in `tests/test_secret_storage.c` (CTest `test_secret_storage`) verifying cross-SDK decryption of frozen vector `vectors.secret_storage_envelope.tests[0]`, camelCase metadata contract, wrong-passphrase and corrupted-payload rejection, and storage backend operations.

- **Secret Recovery (`knishio_envelope_recover_secret` & `KNISHIO_RECOVERY_KEY_PREFIX`)**:
  - Added `#define KNISHIO_RECOVERY_KEY_PREFIX "knishio:recovery:"` in `include/knishio/storage/types.h`.
  - Added `recovery_passphrase` and `allow_unrecoverable` to `knishio_storage_options_t`.
  - Secondary recovery envelope: when `options->recovery_passphrase` is provided to `knishio_envelope_store_secret`, a secondary software AES-256-GCM envelope is sealed and stored under `knishio:recovery:<bundleHash>`.
  - Secret recovery: `knishio_envelope_recover_secret` opens the recovery envelope under `recovery_passphrase`, re-encrypts the master secret under `new_passphrase`, stores the new primary envelope, and zeroizes plaintext memory without leaking it to the caller.
  - Fail-closed semantics: wrong recovery passphrase or missing recovery envelope fails closed with an error code.
  - Secret deletion: `knishio_envelope_delete_secret` and `knishio_storage_backend_delete_secret` remove both `knishio:secret:<bundleHash>` and `knishio:recovery:<bundleHash>`.
  - Secret listing: `knishio_envelope_list_secrets` filters out all `knishio:recovery:` keys.
- **Secret storage provider vtable** (`include/knishio/storage/provider.h`): `knishio_secret_storage_provider_t` (`provider_type`, `is_hardware_backed`, `store_secret`, `retrieve_secret`, `delete_secret`, `has_secret`, `list_secrets`, `recover_secret`, `free_provider`) with `knishio_aes_gcm_secret_storage_provider_create(backend, default_passphrase, &out)` (`providerType` `aes-gcm`, software custody, delegates to `knishio_envelope_*`) and `knishio_secret_storage_provider_free`.
- **Client secret storage integration** (`include/knishio/client_ops.h`): `knishio_client_set_secret_storage(client, provider, bundle_hash, options)`, `knishio_client_get_secret_storage`, `knishio_client_retrieve_secret`. With a provider attached, `knishio_client_set_secret` stores the secret in the provider and drops the cleartext; `knishio_client_get_source_wallet` and `knishio_client_get_source_wallet_continuid` unwrap it just-in-time and zeroize it after use, so a client given only a bundle hash can sign without ever holding the cleartext. The provider and backend are not owned by the client — free them after `knishio_client_destroy`.

### Changed

- **Client secret held per client, not per process**: the process-global secret state is gone; each `knishio_client_t` owns its secret, bundle hash and storage options, and `knishio_client_destroy` zeroizes them with `knishio_secure_free`.

### Fixed

- **BREAKING:** `knishio_client_get_bundle` now returns the canonical 64-hex bundle hash (`SHAKE256(secret, 256)`, matching every other SDK); 1.0.0 returned 128 hex characters (`knishio_shake256_hash(secret, 512, …)`), which could not serve as a cross-SDK storage key.

## [1.0.0] — 2026-09-10

### Changed

- **ML-KEM-1024 is the default parameter set.** `knishio_client_config_t.mlkem_parameter_set`
  and `knishio_wallet_set_mlkem_param()` / `knishio_wallet_set_default_mlkem_param()` select
  `1024` (default) or `768` (opt-in step-back); a wallet's advertised `pubkey` is 1568 raw bytes
  (2092 base64 chars) instead of 1184 (1580). Encapsulation is unchanged and still rejects a
  recipient key whose decoded length is not a FIPS 203 ML-KEM public key.
- `KNISHIO_MAX_META_VALUE_LENGTH` raised from 2048 to 4096 so a 2092-char base64 ML-KEM-1024
  public key fits in atom meta (`walletPubkey` on the U-atom would otherwise be rejected).

### Added

- **A wallet now decrypts records addressed to its own ML-KEM-768 identity even when configured
  at ML-KEM-1024**, by deriving that identity on demand. The 64-byte (d‖z) seed is
  parameter-set-independent, so `src/crypto/cipher_hash.c` derives the sibling keypair, decapsulates
  with it, and releases it through `knishio_secure_zero()` immediately — it is never cached on the
  wallet. `knishio_cipher_hash_decrypt()` dispatches on the decoded ciphertext length, and its
  `CipherHash` map lookup tries the configured identity's `hashShare` first and then the sibling
  identity's, so an envelope addressed by a pre-bump sender is still found. Reading pre-bump 768
  records needs no configuration change. Encapsulation and the advertised public key are unchanged
  and remain single-set.
- `knishio_cipher_hash_decrypt_envelope()` — decrypt one `{cipherText, encryptedMessage}` envelope
  with a wallet's own identity at either parameter set.
- `tests/mlkem_backcompat.c` (CTest `MlkemBackCompat`) asserts, from a default (1024) build: the
  frozen cross-SDK ML-KEM-768 envelope decrypts directly; the advertised key is still 1568 bytes;
  a ciphertext matching neither set still returns `KNISHIO_ERROR_INVALID_ARGS`; a 768-addressed
  `CipherHash` map is found; a pre-bump session snapshot restores as 768; and the frozen pre-bump
  768 auth molecule (`vectors.legacyMlkem768AuthMolecule`) still recomputes to its recorded
  molecular hash with a 1184-byte `walletPubkey`. The C leg of that fixture covers
  molecular-hash validation rather than full `knishio_molecule_check()`, because the SDK has no
  molecule-from-JSON deserializer (`knishio_molecule_from_json()` returns
  `KNISHIO_ERROR_NOT_IMPLEMENTED`); building one is a feature, not a release change.

### Fixed

- **The auth-token session snapshot now records the wallet's ML-KEM parameter set, and
  `knishio_auth_token_restore()` honours it.** `wallet.mlKemParameterSet` joins `position` and
  `characters` in the snapshot JSON and in `knishio_auth_token_snapshot_t`. Restore resolves the
  set in three tiers: explicit field, else the decoded length of `pubkey` (1184 → 768, 1568 →
  1024), else 768. A session persisted by an 0.9.x build therefore restores as ML-KEM-768 instead
  of silently becoming 1024 and advertising a key the validator never recorded for that token.
- **`knishio_auth_token_get_snapshot()` emitted only the nested `wallet` object**, dropping
  `token`, `expiresAt`, `pubkey` and `encrypt`, so `knishio_auth_token_restore()` rejected the
  SDK's own snapshots. `knishio_json_builder_start_object()` discards the object under
  construction, so the streaming builder cannot nest; the snapshot is now built with cJSON
  directly. (`knishio_auth_token_get_auth_data()` has the same nesting defect and is unchanged
  here — it is a separate wire surface.)
- `knishio_client_set_cipher_context()` now keeps an owned copy of the AUTH wallet rather than a
  bare public/private ML-KEM key pair, which is what lets the transport derive the wallet's other
  identity for a legacy inbound envelope.

### Removed

- The ML-KEM-768 alias layer: `include/knishio/crypto/mlkem768.h`, its three
  `knishio_mlkem768_*_t` typedefs (`keypair`, `ciphertext`, `shared_secret`) and its thirteen
  `knishio_mlkem768_*` wrappers. Use the parameter-set-neutral `knishio/crypto/mlkem.h` API
  (`knishio_mlkem_keypair_from_seed()`, `knishio_mlkem_encapsulate()`,
  `knishio_mlkem_decapsulate()`, …), which dispatches on key/ciphertext length. No aliases
  retained. `src/crypto/mlkem768.c` is renamed `src/crypto/mlkem.c`.
- `knishio_cipher_hash_decrypt()`'s `(my_pubkey_b64, my_privkey, my_privkey_len)` parameters,
  replaced by the `const knishio_wallet_t*` the dual-identity path requires.

### Notes

- `0.9.5`–`0.9.9` were never released; the ML-KEM-1024 cutover is a breaking API change and takes
  the 1.0.0 line.
- Nothing on the wire changed and no hashed bytes changed: the parameter set is recoverable from
  FIPS 203's disjoint key/ciphertext lengths, so no migration is required.

## [0.9.4] — 2026-08-17

### Security

- **ML-KEM-768 encapsulation now draws its randomness from the platform CSPRNG.** It
  previously used the mlkem-native *test* RNG stub (`external/mlkem-native/test/notrandombytes/notrandombytes.c`,
  a SURF PRNG seeded with a compile-time constant — the digits of π), which was compiled
  into the shipped library and supplied the only `randombytes()` in the link. Because ML-KEM
  derandomizes K-PKE (`r = G(m ‖ H(ek))`), the 32-byte message `m` is the sole entropy in an
  encapsulation — so every process replayed the same sequence of ciphertexts and shared
  secrets, making the AES-256-GCM key of any *sent* message recoverable by an attacker.
  `src/crypto/mlkem768.c` now generates `m` with `knishio_secure_random` and calls the
  derandomized `crypto_kem_enc_derand`; `MLK_CONFIG_NO_RANDOMIZED_API` compiles out the
  randomized path (and the stub) entirely, and `notrandombytes.c` is removed from the build.
  Decapsulation, key generation, and cross-SDK parity are byte-unchanged (self-test 11/11,
  Cross-SDK ✅, 6 frozen molecular hashes intact). A new cross-process determinism test
  (`tests/mlkem_encaps_entropy.c`, CTest `MlkemEncapsEntropy`) fails on the old behavior and
  passes on the fix.

## [0.9.3] — 2026-08-05

### Security

- **The SDK now verifies one-time signatures. It previously did not.**
  `src/libraries/check_molecule.c` — the complete `CheckMolecule.js` port, with OTS,
  ContinuID, batch-ID and every isotope check — had been excluded from the build because it
  and `src/molecule.c` both defined `knishio_molecule_check` and macOS `ld64` rejects the
  duplicate. What shipped was a ~110-line subset carrying the comment *"Skip complex OTS
  verification for now"*. **Any molecule whose molecular hash was internally consistent was
  accepted, forged signature and all** — the hash does not cover `otsFragment`, so
  overwriting a signature fragment produced a molecule the SDK called valid.
  The complete verifier is now compiled and is the sole definition; the subset is deleted.
  Observed directly: a molecule with a forged OTS fragment was accepted before and is now
  rejected with `KNISHIO_ERROR_SIGNATURE_MISMATCH`.
- **`check_ots` had two memory defects**, invisible because the code had never run:
  `knishio_molecule_normalize_hash` was called with one pointer as both input and output
  (leaking the enumerated array), and every atom's OTS fragment was `strcat`ed into a fixed
  `malloc(8192)` with no bounds check.

### Added

- **`wotsRoundtrip` self-test**, driven by the canonical `wots_roundtrip` vector. Asserts
  the two-pass OTS address derivation directly, independent of any molecule. C and C++ were
  the only SDKs without this coverage; C++ remains without it.
- **B (buffer) isotope.** `KNISHIO_ISOTOPE_B` added to `knishio_isotope_t`, with
  `knishio_molecule_init_deposit_buffer` and `knishio_molecule_init_withdraw_buffer`
  emitting the canonical three-atom molecules — `V(-balance) → B(+amount) → V(+remainder)`
  for a deposit, `B(-balance) → V(+amount) → B(+remainder)` for a withdraw. The full source
  balance is always debited so a partial operation still conserves. C was the last SDK
  without buffer support.
- **Cross-isotope conservation in the verifier.** `knishio_molecule_check` now recognises
  molecules mixing V with B or F, skips the V-only sum (which cannot balance for them), and
  validates the combined V+B / V+F sum instead, requiring each B/F atom to carry
  `metaType: "walletBundle"` and a non-empty `metaId`, and rejecting negative F values.
- **`bufferFamily` self-test**, driven by `canonical-patent-vectors.json`: four positive
  vectors plus four negative vectors that build a valid molecule, tamper one field, re-sign
  and require rejection. The canonical vectors are vendored at
  `tests/fixtures/canonical-patent-vectors.json`.
- `KNISHIO_ISOTOPE_COUNT` sentinel and a `_Static_assert` binding `isotope_strings[]` to
  the enum, so adding an isotope without its string is now a compile error.

### Fixed

- **Fusion (F) molecules produced a different molecular hash from every other SDK.**
  `KNISHIO_ISOTOPE_F` had been added to the enum but never to `isotope_strings[]`, so
  `knishio_isotope_to_string()` returned `NULL` for it, the JSON serializer silently
  omitted the `isotope` field, and — `isotope` being a hashed property — every F-bearing
  molecule this SDK built hashed differently and would have been rejected cross-SDK.
  Affects `knishio_client_*` paths that create F atoms (`src/operations/token.c`).
- A second copy of the same defect: a hand-rolled isotope→string chain in
  `src/libraries/check_molecule.c` missing `L`, `S` and `F`, replaced with a call to
  `knishio_isotope_to_string()`.
- **`knishio_generate_wallet_key` rejected every secret that was not exactly 2048 hex
  characters.** Nothing in the derivation requires that — the secret is consumed as a
  BigInt — and JavaScript imposes no such limit. Since `generateSecret` emits 1024 hex
  chars in JS, TypeScript and Rust, **C could not derive a wallet from any secret those
  SDKs produce.** Now accepts any non-empty hex secret; the canonical `wots_roundtrip`
  vector pins the result, so the relaxation is verified against five other SDKs rather than
  merely permitted.
- **`check_molecular_hash` reimplemented molecular hashing by hand** — bubble-sorting atoms
  and concatenating hashable values into a fixed buffer instead of calling
  `knishio_molecule_generate_hash`. This third implementation disagreed with the canonical
  one and rejected *every* molecule. It shipped undetected only because the file containing
  it was not compiled. It now delegates.
- The two copies of `check_cross_isotope_conservation` had diverged; the stricter
  (`long double`, `1e-9` tolerance, `errno`/ERANGE handling, C++ parity) copy was kept.
- `config.h`, `cmake_install.cmake` and `KnishIOClientConfigVersion.cmake` were tracked in
  git despite being listed in `.gitignore` — they are build outputs, and the committed
  copies were stale (claiming version 0.6.4 and referencing a drive path that no longer
  exists). Now untracked; CMake generates them into the build directory.

### Changed

- **BREAKING — `knishio_client_deposit_buffer_token` and
  `knishio_client_withdraw_buffer_token` changed signature and wire format.** They
  previously built a single `V` atom of `+amount` with `metaType: "buffer"` and ad-hoc
  `buffer_id`/`operation` meta: no `B` isotope, no conservation (one positive atom with
  nothing debited), and an amount rendered via `"%.8f"` as e.g. `"30.00000000"`, which is
  rejected outright because KnishIO amounts are integer strings. They now build via the
  new molecule builders.
  - `amount` is `int`, was `double`.
  - `buffer_id` is removed — it had no analogue in the protocol. The buffer wallet is
    derived internally, as in every other SDK.
  - withdraw takes `recipient_bundle`, which the recipient `V` atom needs for its `metaId`.
- README buffer-token examples corrected — they previously passed string amounts, a
  `tradeRates` argument no version of the function accepted, and `char*` result pointers.
- `nacl` cross-platform test fixtures synced from the shared canonical master.

- **`knishio_molecule_check` returns a distinct error code per failing check** —
  `SIGNATURE_MISMATCH`, `MOLECULAR_HASH_MISMATCH`, `BATCH_ID`, `TRANSFER_UNBALANCED`,
  `META_MISSING`, `ATOMS_MISSING`, `MOLECULAR_HASH_MISSING` — instead of a blanket
  `INVALID_STATE`. Callers distinguishing rejection reasons should switch on the specific
  codes; `INVALID_STATE` still covers the remaining isotope checks.

### Changed — cross-SDK gauntlet reporting integrity

- The self-test now publishes cross-validation **coverage**, not just a verdict:
  `crossValidation.{ran,targetsExpected,targetsValidated}` and `runId` sit alongside
  `crossSdkCompatible` in the results file. The boolean alone could not distinguish
  "validated every peer, all passed" from "validated nothing and so found no failures".
- `crossSdkCompatible` now defaults to **false** and must be earned.
- Cross-validation **fails** instead of reporting "compatible" when the shared results
  directory is missing or holds no peer results. Absence of evidence is not evidence of
  compatibility.
- Round 1 no longer asserts a cross-SDK verdict it cannot have; it records that no
  cross-validation ran.
- A coverage floor is required before a pass: every expected peer must have been validated,
  in addition to no individual check having failed.
  The previous test was `passed_validations == total_validations`, vacuously true at
  `0 == 0`, so validating nothing reported full cross-SDK compatibility. A peer whose
  results file is absent now counts as unvalidated rather than being skipped silently.
- Each peer is now checked for all 7 required molecule types. The validation loop iterates
  the molecule keys that are **present**, so an omitted molecule was indistinguishable from
  a validated one.

Contract for these fields: `sdks/canonical-test-keys.json` in the KnishIOClientSDK
monorepo. Audit: `docs/audits/REPORTING-INTEGRITY-2026-08-05.md`.

### Known issues

- `check_isotope_v` uses `double`/`atof` with a `< 0.01` tolerance; KnishIO amounts are
  i128 integer strings, so values above 2⁵³ lose precision silently.
- `knishio/utils/string.h` declares `knishio_is_hex_string`, `knishio_string_split`,
  `knishio_string_is_base` and `knishio_string_chunk`, none of which are defined anywhere.
  Calling one produces a link error.
- `knishio_molecule_from_json` cannot parse molecules this SDK itself serialises. It has no
  callers, so nothing depends on it.
- No SDK's verifier is exercised against another SDK's molecule anywhere in the cross-SDK
  suite; round-2 validation compares molecular-hash shape only. OTS verification here is
  proven against this SDK's own molecules.


## [0.9.2] — 2026-07-12

Coordinated dependency-security release across all 8 SDKs. Release record:
`docs/sdk-release-0.9.2-execution-2026-07-12.md` (monorepo).

### Security

- `mlkem-native` bumped to v1.2.0, picking up upstream zeroization and an
  x86-64 assembly overread fix.

### Changed

- Unity test framework bumped to 2.6.1.
- Version constants in `knishio.h` bumped alongside the CMake project version.

### Fixed

- Round-2 self-test results are preserved rather than clobbered, which had made
  cross-SDK validation flaky when rounds ran in parallel.

### Notes

- `0.9.1` was staged in `CMakeLists.txt` on 2026-06-30 (an actionable message for
  the ML-KEM key-size guard) but was never tagged. That change ships in `0.9.2`.

## [0.9.0] — 2026-06-29

Coordinated `0.9.0` across all 8 SDKs, marking the post-quantum ML-KEM transport
milestone. The C SDK was the last to complete the transport. Runbook:
`docs/sdk-release-audit-2026-06-29.md` (monorepo).

### Added

- **ML-KEM768 CipherHash encrypted transport** (PQ Phase E), backed by
  `mlkem-native` vendored as a git submodule at `external/mlkem-native` — clone
  with `--recursive`.
- Live wiring of the whole client: GraphQL transport with TLS and
  `X-Auth-Token`, U-isotope auth molecule → bundle-scoped JWT, ContinuID position
  resolution, and `create_token` round-trips accepted by a live validator.
- Stackable (NFT) support: `TokenUnit` substrate, `split_units`, `tokenUnits`
  emission and response parsing, `query_balance_wallet`, and a multi-recipient
  stackable transfer builder (`transfer_tokens_multi`).
- `tokenCreation`, `walletCreation`, and `shadowWalletClaim` cross-SDK parity
  (8/8 each), plus the `mlkem768` keygen + decrypt vector and a "decrypt their
  message" ML-KEM768 cross-validation.
- A clang-tidy lint gate (`bugprone-*` / `performance-*`) and the repo's first CI
  workflow — build, self-test, unit suites, and lint, all born-enforced.
- Unit test suite resurrected behind `KNISHIO_BUILD_TESTS`.

### Fixed

- **Security:** wallet position and salt generation moved off a time-seeded
  `rand()` onto a CSPRNG.
- Use-after-free in the JSON helper `get_string_path` (SDK-wide), and OTS reuse
  on re-authentication.
- Client transfer rebuilt from a broken single-atom form to the canonical
  3-atom `init_value`; burn rebuilt as a canonical 3-V-atom zero-sum.
- Wire serializer JSON-escapes string values, which had blocked stackable
  `createToken`.
- Legacy `query_balance` modernized (bundle hash + auth + transport);
  `ProposeMolecule` uses the camelCase schema; the `/graphql` path is no longer
  doubled; an insecure-TLS option was added for local development.
- Two GraphQL pointer bugs found by the new lint gate; `_GNU_SOURCE` defined
  globally for Linux glibc.
- Unconditional DEBUG output on production code paths silenced.

### Removed

- Dead `QueryUserActivity` query.

### Notes

- Local version `0.8.1` was staged on 2026-06-16 (the tokenCreation /
  walletCreation / shadowWalletClaim parity work) but was never tagged; it
  reaches consumers here.

## [0.8.0] — 2026-06-15

First tagged release of the C SDK. The manifest had carried an inherited `0.6.4`
since the initial commit; it was set to `0.8.0` to join the coordinated SDK
version line.

### Fixed

- Molecule construction reconciled to the JS reference, bringing the C SDK into
  7-SDK molecular-hash parity.
- Build repaired for release: policy handling aligned to molecule-building, and
  duplicate symbols de-duplicated.

### Added

- README, LICENSE, and examples (from the 2025-10-08 initial import).

[Unreleased]: https://github.com/WishKnish/KnishIO-Client-C/compare/1.9.0...HEAD
[1.9.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.9.0
[1.8.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.8.0
[1.7.1]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.7.1
[1.7.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.7.0
[1.6.2]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.6.2
[1.6.1]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.6.1
[1.6.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.6.0
[1.5.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.5.0
[1.4.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.4.0
[1.3.1]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.3.1
[1.3.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.3.0
[1.2.4]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.2.4
[1.2.3]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.2.3
[1.2.2]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.2.2
[1.2.1]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.2.1
[1.2.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.2.0
[1.1.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.1.0
[1.0.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/1.0.0
[0.9.4]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/0.9.4
[0.9.3]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/0.9.3
[0.9.2]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/0.9.2
[0.9.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/0.9.0
[0.8.0]: https://github.com/WishKnish/KnishIO-Client-C/releases/tag/0.8.0
