#pragma once
///@file

#include "nix/util/error.hh"

#include <string>
#include <string_view>
#include <vector>

namespace nix {

/**
 * Post-quantum ML-DSA-65 (FIPS 204, NIST Level 3) verifying key for direct
 * Sigstore Bundle v2.0 (`application/vnd.dev.sigstore.bundle.v2.0+json`)
 * signatures.
 */
struct LautPublicKey
{
    std::string name;
    /// DER-encoded RFC 9881 SubjectPublicKeyInfo for ML-DSA-65.
    std::string spkiDer;

    /**
     * Parse an ML-DSA-65 public key in any format accepted by laut:
     * - RFC 9881 SPKI PEM (`-----BEGIN PUBLIC KEY-----`)
     * - Tagged `<name>:ml-dsa-65:<base64-spki-der>` or `ml-dsa-65:<base64-spki-der>`
     */
    static LautPublicKey parse(std::string_view spec);

    /// Lowercase 64-char hex SHA-256 of `spkiDer`.
    std::string spkiFingerprintHex() const;

    /// `urn:laut:builder:sha256:<spkiFingerprintHex()>`.
    std::string builderId() const;

    /// Single-line public key spec (`<name>:ml-dsa-65:<base64-spki-der>`).
    std::string toSpecString() const;

    /// Verify a direct Sigstore Bundle v2.0 ML-DSA-65 signature over `pae`
    /// (signing `"sigstore.dev/v1\0" || SHA256(SHA256(pae))`, empty context).
    bool verifyDirectV2Pae(std::string_view pae, std::string_view sigBytes) const;

    auto operator<=>(const LautPublicKey &) const = default;
};

using LautPublicKeys = std::vector<LautPublicKey>;

/**
 * Post-quantum ML-DSA-65 (FIPS 204) signing key for direct Sigstore Bundle
 * v2.0 signatures.
 */
struct LautSecretKey
{
    std::string name;
    /// DER-encoded RFC 9881 PKCS#8 PrivateKeyInfo for ML-DSA-65.
    std::string pkcs8Der;

    /**
     * Parse an ML-DSA-65 secret key from:
     * - RFC 9881 PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`), seed-only or seed+expanded
     * - Tagged `<name>:ml-dsa-65:<base64-pkcs8-der>`
     */
    static LautSecretKey parse(std::string_view content, std::string_view fallbackName = "local");

    /// Generate a fresh ML-DSA-65 keypair.
    static LautSecretKey generate(std::string_view name);

    LautPublicKey toPublicKey() const;

    /// Format as RFC 9881 PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
    std::string toString() const;

    /// Sign DSSE Pre-Authentication Encoding bytes as a direct Sigstore Bundle
    /// v2.0 ML-DSA-65 signature over `"sigstore.dev/v1\0" || SHA256(SHA256(pae))`.
    std::string signDirectV2Pae(std::string_view pae) const;
};

/// Construct DSSE v1 Pre-Authentication Encoding bytes.
std::string dssePae(std::string_view payloadType, std::string_view payload);

/// Construct the 48-byte direct Sigstore Bundle v2.0 signing preimage:
/// `"sigstore.dev/v1\0" || SHA256(SHA256(pae))`.
std::string sigstoreV2DirectSigningBytes(std::string_view pae);

/// Decode standard or URL-safe Base64 with or without padding.
std::string decodeDsseBase64(std::string_view text);

/// Generate a random 128-bit lowercase 32-character hex invocation ID.
std::string randomInvocationIdHex();

} // namespace nix
