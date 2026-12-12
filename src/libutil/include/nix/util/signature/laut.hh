#pragma once
///@file

#include "nix/util/error.hh"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nix {

enum class LautKeyAlgorithm {
    EcdsaP384,
    Ed25519Ph,
};

std::string_view showLautKeyAlgorithm(LautKeyAlgorithm alg);
LautKeyAlgorithm parseLautKeyAlgorithm(std::string_view s);

/**
 * Algorithm-typed verifying key for laut Sigstore v0.3 / DSSE signatures.
 *
 * Dispatch is always driven by the configured key's algorithm, never by
 * untrusted envelope headers or key hints.
 */
struct LautPublicKey
{
    std::string name;
    LautKeyAlgorithm algorithm;
    /// DER-encoded SubjectPublicKeyInfo.
    std::string spkiDer;
    /// Raw 32-byte Ed25519 public key or 97-byte uncompressed SEC1 P-384 point
    /// (used to compute the SSH SHA256 routing hint).
    std::string rawPublicKey;

    /**
     * Parse any public key format accepted by laut:
     * - SPKI PEM (`-----BEGIN PUBLIC KEY-----`) for ECDSA P-384 or Ed25519
     * - Tagged `<name>:ecdsa-p384:<base64-spki-der>` or `ecdsa-p384:<base64-spki-der>`
     * - Tagged `<name>:ed25519[ph]:<base64>` (32B raw or SPKI DER) or without `<name>:`
     * - Legacy Nix Ed25519 `<name>:<base64-32B>`
     */
    static LautPublicKey parse(std::string_view spec);

    /// Lowercase 64-char hex SHA-256 of `spkiDer`.
    std::string spkiFingerprintHex() const;

    /// `urn:laut:builder:sha256:<spkiFingerprintHex()>`.
    std::string builderId() const;

    /// SSH SHA256 fingerprint (`SHA256:<base64-no-pad>`) matching
    /// `go-securesystemslib` and `laut-sign`.
    std::string sshKeyHint() const;

    /// Single-line public key spec (`<name>:ecdsa-p384:<b64-spki>` or legacy
    /// Nix `<name>:<b64-32B>`).
    std::string toSpecString() const;

    /// Verify a DSSE signature over `pae` using `this->algorithm`.
    bool verifyPae(std::string_view pae, std::string_view sigBytes) const;

    auto operator<=>(const LautPublicKey &) const = default;
};

using LautPublicKeys = std::vector<LautPublicKey>;

/**
 * Algorithm-typed signing key for laut Sigstore v0.3 / DSSE signatures.
 */
struct LautSecretKey
{
    std::string name;
    LautKeyAlgorithm algorithm;
    /// DER-encoded PKCS#8 PrivateKeyInfo.
    std::string pkcs8Der;

    /**
     * Parse a secret key from:
     * - PKCS#8 / SEC1 PEM (`-----BEGIN ...-----`) for ECDSA P-384 or Ed25519
     * - Tagged `<name>:ecdsa-p384:<base64-pkcs8-der>`
     * - Legacy Nix Ed25519 `<name>:<base64-64B>`
     */
    static LautSecretKey parse(std::string_view content, std::string_view fallbackName = "local");

    /**
     * Generate a fresh keypair for `algorithm`.
     */
    static LautSecretKey generate(std::string_view name, LautKeyAlgorithm algorithm);

    LautPublicKey toPublicKey() const;

    /// Format as PKCS#8 PEM (for ECDSA P-384) or legacy Nix `name:base64` (for Ed25519Ph).
    std::string toString() const;

    /// Sign DSSE Pre-Authentication Encoding bytes using `this->algorithm`.
    std::string signPae(std::string_view pae) const;
};

/// Construct DSSE v1 Pre-Authentication Encoding bytes.
std::string dssePae(std::string_view payloadType, std::string_view payload);

/// Decode standard or URL-safe Base64 with or without padding (per DSSE).
std::string decodeDsseBase64(std::string_view text);

/// Generate a random 128-bit lowercase 32-character hex invocation ID.
std::string randomInvocationIdHex();

} // namespace nix
