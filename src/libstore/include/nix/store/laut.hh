#pragma once
///@file

#include "nix/store/nar-info.hh"
#include "nix/util/signature/laut.hh"

#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nix {

struct StoreDirConfig;

inline constexpr std::string_view LAUT_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json";
inline constexpr std::string_view LAUT_BUNDLE_MEDIA_TYPE_ALT = "application/vnd.dev.sigstore.bundle+json;version=0.3";
inline constexpr std::string_view LAUT_PAYLOAD_TYPE = "application/vnd.in-toto+json";
inline constexpr std::string_view LAUT_STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
inline constexpr std::string_view LAUT_PREDICATE_TYPE = "https://slsa.dev/provenance/v1";
inline constexpr std::string_view LAUT_IA_DIRECT_BUILD_TYPE =
    "https://github.com/mschwaig/laut/slsa/build-types/ia/v1";
inline constexpr std::string_view LAUT_CACHE_PREFIX = "laut";
inline constexpr std::string_view LAUT_IA_DRV_MODULO_SCHEME = "nix-ia-drv-modulo";
inline constexpr std::string_view LAUT_IA_STORE_PATH_SCHEME = "nix-ia-store-path";
inline constexpr std::string_view LAUT_NAR_SHA256_SCHEME = "nix-nar-sha256";
inline constexpr size_t LAUT_MAX_OBJECT_BYTES = 64 * 1024 * 1024;

/// Cache-relative path `laut/nix-ia-drv-modulo/<64-char-hex>`.
std::string makeLautIaCachePath(std::string_view drvModuloHashHex);

/// Parse a JSON document while rejecting duplicate object keys at all depths.
std::optional<nlohmann::json> parseLautJsonUnique(std::string_view text);

/// Build and sign a compact single-line Sigstore Bundle v0.3 JSON string for
/// an input-addressed derivation (`ia/v1`) covering all supplied outputs.
std::string createLautIaDirectBundle(
    std::string_view drvModuloHashHex,
    const std::vector<std::pair<std::string, ref<const NarInfo>>> & outputs,
    const StoreDirConfig & store,
    const LautSecretKey & key,
    std::string_view nixVersion);

struct VerifiedLautIaBundle
{
    std::string bundleLine;
    std::map<StorePath, ref<NarInfo>> outputs;
};

/**
 * Verify a single JSONL Sigstore Bundle v0.3 line for an `ia/v1` claim.
 *
 * When `expectedDrvModuloHashHex` is non-empty, requires
 * `resolvedInput.digest["nix-ia-drv-modulo"] == expectedDrvModuloHashHex`.
 * Returns `std::nullopt` if malformed, untrusted, or rejected by admission rules.
 */
std::optional<VerifiedLautIaBundle> verifyLautIaDirectBundleLine(
    std::string_view expectedDrvModuloHashHex,
    std::string_view bundleLine,
    const StoreDirConfig & store,
    const LautPublicKeys & publicKeys);

/**
 * Verify every JSONL line in a cache object for `expectedDrvModuloHashHex`
 * and return the merged map of verified outputs (with `lautBundles` attached
 * to every returned `NarInfo`).
 */
std::map<StorePath, ref<NarInfo>> verifyLautIaDirectCollection(
    std::string_view expectedDrvModuloHashHex,
    std::string_view jsonlBody,
    const StoreDirConfig & store,
    const LautPublicKeys & publicKeys);

/**
 * Verify that `bundleLine` is a valid trusted `ia/v1` bundle whose signed
 * subject matches `info` (`path`, `narHash`, `narSize`, `references`, `ca`).
 */
bool verifyLautBundleForPathInfo(
    const ValidPathInfo & info,
    std::string_view bundleLine,
    const StoreDirConfig & store,
    const LautPublicKeys & publicKeys);

/**
 * Merge new JSONL bundle lines into an existing JSONL collection (if any),
 * deduplicating identical JSON objects while preserving other publishers'
 * lines.
 */
std::string mergeLautJsonlCollection(
    std::optional<std::string_view> existingBody, const std::vector<std::string> & newLines);

} // namespace nix
