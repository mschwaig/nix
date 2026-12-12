#include "nix/util/signature/laut.hh"
#include "nix/util/base-n.hh"
#include "nix/util/hash.hh"
#include "nix/util/split.hh"
#include "nix/util/strings.hh"
#include "nix/util/util.hh"

#include "openssl-private.hh"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <array>
#include <cstring>

namespace nix {

namespace {

using AutoBIO = std::unique_ptr<::BIO, Deleter<::BIO_free>>;
using AutoBN = std::unique_ptr<::BIGNUM, Deleter<::BN_free>>;
using AutoPKCS8 = std::unique_ptr<::PKCS8_PRIV_KEY_INFO, Deleter<::PKCS8_PRIV_KEY_INFO_free>>;

std::string toSpkiDer(::EVP_PKEY * pkey)
{
    int len = ::i2d_PUBKEY(pkey, nullptr);
    if (len <= 0)
        throw OpenSSLError("encoding public key to SPKI DER: %s");
    std::string out(static_cast<size_t>(len), '\0');
    auto * ptr = reinterpret_cast<unsigned char *>(out.data());
    if (::i2d_PUBKEY(pkey, &ptr) != len)
        throw OpenSSLError("serializing public key to SPKI DER: %s");
    return out;
}

std::string toPkcs8Der(::EVP_PKEY * pkey)
{
    AutoPKCS8 p8(::EVP_PKEY2PKCS8(pkey));
    if (!p8)
        throw OpenSSLError("converting private key to PKCS#8: %s");
    int len = ::i2d_PKCS8_PRIV_KEY_INFO(p8.get(), nullptr);
    if (len <= 0)
        throw OpenSSLError("measuring PKCS#8 DER length: %s");
    std::string out(static_cast<size_t>(len), '\0');
    auto * ptr = reinterpret_cast<unsigned char *>(out.data());
    if (::i2d_PKCS8_PRIV_KEY_INFO(p8.get(), &ptr) != len)
        throw OpenSSLError("serializing PKCS#8 DER: %s");
    return out;
}

std::string extractRawPublicKey(::EVP_PKEY * pkey, LautKeyAlgorithm alg)
{
    switch (alg) {
    case LautKeyAlgorithm::Ed25519Ph: {
        std::string raw(32, '\0');
        size_t len = raw.size();
        if (::EVP_PKEY_get_raw_public_key(pkey, reinterpret_cast<unsigned char *>(raw.data()), &len) != 1 || len != 32)
            throw OpenSSLError("extracting Ed25519 raw public key: %s");
        return raw;
    }
    case LautKeyAlgorithm::EcdsaP384: {
        ::BIGNUM * xRaw = nullptr;
        ::BIGNUM * yRaw = nullptr;
        if (::EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &xRaw) != 1
            || ::EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &yRaw) != 1) {
            if (xRaw)
                ::BN_free(xRaw);
            if (yRaw)
                ::BN_free(yRaw);
            throw OpenSSLError("extracting ECDSA P-384 public coordinates: %s");
        }
        AutoBN x(xRaw);
        AutoBN y(yRaw);
        std::string uncompressed(97, '\0');
        uncompressed[0] = 0x04;
        if (::BN_bn2binpad(x.get(), reinterpret_cast<unsigned char *>(uncompressed.data() + 1), 48) != 48
            || ::BN_bn2binpad(y.get(), reinterpret_cast<unsigned char *>(uncompressed.data() + 49), 48) != 48)
            throw Error("ECDSA P-384 public key coordinate exceeds 48 bytes");
        return uncompressed;
    }
    }
    unreachable();
}

LautKeyAlgorithm classifyKey(::EVP_PKEY * pkey)
{
    int baseId = ::EVP_PKEY_get_base_id(pkey);
    if (baseId == EVP_PKEY_ED25519)
        return LautKeyAlgorithm::Ed25519Ph;
    if (baseId == EVP_PKEY_EC) {
        char group[64] = {};
        size_t groupLen = 0;
        if (::EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof(group), &groupLen) != 1)
            throw OpenSSLError("reading EC group name: %s");
        std::string_view g(group, groupLen);
        if (g == "secp384r1" || g == "P-384" || g == "prime384v1")
            return LautKeyAlgorithm::EcdsaP384;
        throw Error("unsupported EC curve '%s' for laut key (expected P-384 / secp384r1)", g);
    }
    throw Error("unsupported OpenSSL key type for laut (expected ECDSA P-384 or Ed25519)");
}

openssl::EVPPKey loadPublicEvp(const LautPublicKey & key)
{
    const auto * ptr = reinterpret_cast<const unsigned char *>(key.spkiDer.data());
    openssl::EVPPKey pkey(::d2i_PUBKEY(nullptr, &ptr, static_cast<long>(key.spkiDer.size())));
    if (!pkey)
        throw OpenSSLError("loading SPKI public key: %s");
    return pkey;
}

openssl::EVPPKey loadPrivateEvp(const LautSecretKey & key)
{
    const auto * ptr = reinterpret_cast<const unsigned char *>(key.pkcs8Der.data());
    AutoPKCS8 p8(::d2i_PKCS8_PRIV_KEY_INFO(nullptr, &ptr, static_cast<long>(key.pkcs8Der.size())));
    if (!p8)
        throw OpenSSLError("loading PKCS#8 private key info: %s");
    openssl::EVPPKey pkey(::EVP_PKCS82PKEY(p8.get()));
    if (!pkey)
        throw OpenSSLError("converting PKCS#8 info to EVP_PKEY: %s");
    return pkey;
}

LautPublicKey fromPublicEvp(::EVP_PKEY * pkey, std::string name)
{
    auto alg = classifyKey(pkey);
    auto spki = toSpkiDer(pkey);
    auto raw = extractRawPublicKey(pkey, alg);
    if (name.empty()) {
        auto fp = hashString(HashAlgorithm::SHA256, spki).to_string(HashFormat::Base16, false);
        name = fmt("%s:%s", showLautKeyAlgorithm(alg), fp.substr(0, 16));
    }
    return LautPublicKey{
        .name = std::move(name),
        .algorithm = alg,
        .spkiDer = std::move(spki),
        .rawPublicKey = std::move(raw),
    };
}

LautPublicKey parseTaggedPublic(std::string_view name, std::string_view alg, std::string_view b64)
{
    auto bytes = base64::decode(b64);
    if (alg == "ecdsa-p384") {
        const auto * ptr = reinterpret_cast<const unsigned char *>(bytes.data());
        openssl::EVPPKey pkey(::d2i_PUBKEY(nullptr, &ptr, static_cast<long>(bytes.size())));
        if (!pkey || ptr != reinterpret_cast<const unsigned char *>(bytes.data() + bytes.size()))
            throw Error("invalid ECDSA P-384 SPKI public key");
        if (classifyKey(pkey.get()) != LautKeyAlgorithm::EcdsaP384)
            throw Error("public key tagged 'ecdsa-p384' is not an ECDSA P-384 key");
        return fromPublicEvp(pkey.get(), std::string(name));
    }
    if (alg == "ed25519" || alg == "ed25519ph") {
        if (bytes.size() == 32) {
            openssl::EVPPKey pkey(::EVP_PKEY_new_raw_public_key(
                EVP_PKEY_ED25519, nullptr, reinterpret_cast<const unsigned char *>(bytes.data()), 32));
            if (!pkey)
                throw OpenSSLError("invalid Ed25519 raw public key: %s");
            return fromPublicEvp(pkey.get(), std::string(name));
        }
        const auto * ptr = reinterpret_cast<const unsigned char *>(bytes.data());
        openssl::EVPPKey pkey(::d2i_PUBKEY(nullptr, &ptr, static_cast<long>(bytes.size())));
        if (!pkey || ptr != reinterpret_cast<const unsigned char *>(bytes.data() + bytes.size()))
            throw Error("invalid Ed25519 SPKI public key");
        if (classifyKey(pkey.get()) != LautKeyAlgorithm::Ed25519Ph)
            throw Error("public key tagged '%s' is not an Ed25519 key", alg);
        return fromPublicEvp(pkey.get(), std::string(name));
    }
    throw Error("unsupported laut public key algorithm '%s'", alg);
}

} // namespace

std::string_view showLautKeyAlgorithm(LautKeyAlgorithm alg)
{
    switch (alg) {
    case LautKeyAlgorithm::EcdsaP384:
        return "ecdsa-p384";
    case LautKeyAlgorithm::Ed25519Ph:
        return "ed25519ph";
    }
    unreachable();
}

LautKeyAlgorithm parseLautKeyAlgorithm(std::string_view s)
{
    if (s == "ecdsa-p384" || s == "p384")
        return LautKeyAlgorithm::EcdsaP384;
    if (s == "ed25519" || s == "ed25519ph")
        return LautKeyAlgorithm::Ed25519Ph;
    throw UsageError("unsupported key algorithm '%s' (expected 'ecdsa-p384' or 'ed25519')", s);
}

LautPublicKey LautPublicKey::parse(std::string_view spec)
{
    auto trimmed = trim(spec);
    if (trimmed.empty())
        throw FormatError("empty laut public key");

    if (trimmed.starts_with("-----BEGIN ")) {
        AutoBIO bio(::BIO_new_mem_buf(trimmed.data(), static_cast<int>(trimmed.size())));
        if (!bio)
            throw OpenSSLError("allocating BIO for PEM public key: %s");
        openssl::EVPPKey pkey(::PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
        if (!pkey)
            throw OpenSSLError("parsing PEM public key: %s");
        return fromPublicEvp(pkey.get(), "");
    }

    auto parts = tokenizeString<std::vector<std::string>>(trimmed, ":");
    if (parts.size() == 3) {
        if (parts[0].empty())
            throw FormatError("invalid laut public key name");
        return parseTaggedPublic(parts[0], parts[1], parts[2]);
    }
    if (parts.size() == 2) {
        if (parts[0] == "ecdsa-p384")
            return parseTaggedPublic("", "ecdsa-p384", parts[1]);
        if (parts[0] == "ed25519" || parts[0] == "ed25519ph")
            return parseTaggedPublic("", "ed25519ph", parts[1]);
        // Legacy Nix Ed25519 `<name>:<base64-32B>`
        if (parts[0].empty())
            throw FormatError("empty key name in public key");
        auto raw = base64::decode(parts[1]);
        if (raw.size() != 32)
            throw FormatError("legacy Nix public key '%s' has invalid length %d", parts[0], raw.size());
        openssl::EVPPKey pkey(::EVP_PKEY_new_raw_public_key(
            EVP_PKEY_ED25519, nullptr, reinterpret_cast<const unsigned char *>(raw.data()), 32));
        if (!pkey)
            throw OpenSSLError("invalid Ed25519 public key: %s");
        return fromPublicEvp(pkey.get(), parts[0]);
    }
    throw FormatError("corrupt laut public key specification");
}

std::string LautPublicKey::spkiFingerprintHex() const
{
    return hashString(HashAlgorithm::SHA256, spkiDer).to_string(HashFormat::Base16, false);
}

std::string LautPublicKey::builderId() const
{
    return "urn:laut:builder:sha256:" + spkiFingerprintHex();
}

std::string LautPublicKey::sshKeyHint() const
{
    std::string sshWire;
    switch (algorithm) {
    case LautKeyAlgorithm::Ed25519Ph: {
        static constexpr std::string_view prefix("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20", 19);
        sshWire.reserve(prefix.size() + rawPublicKey.size());
        sshWire.append(prefix);
        sshWire.append(rawPublicKey);
        break;
    }
    case LautKeyAlgorithm::EcdsaP384: {
        static constexpr std::string_view prefix(
            "\x00\x00\x00\x13ecdsa-sha2-nistp384\x00\x00\x00\x08nistp384\x00\x00\x00\x61", 39);
        sshWire.reserve(prefix.size() + rawPublicKey.size());
        sshWire.append(prefix);
        sshWire.append(rawPublicKey);
        break;
    }
    }
    auto digest = hashString(HashAlgorithm::SHA256, sshWire);
    auto b64 = base64::encode(std::as_bytes(std::span(digest.hash, digest.hashSize)));
    while (!b64.empty() && b64.back() == '=')
        b64.pop_back();
    return "SHA256:" + b64;
}

std::string LautPublicKey::toSpecString() const
{
    switch (algorithm) {
    case LautKeyAlgorithm::Ed25519Ph:
        return concatStrings(
            name, ":", base64::encode(std::as_bytes(std::span(rawPublicKey.data(), rawPublicKey.size()))));
    case LautKeyAlgorithm::EcdsaP384:
        return concatStrings(
            name, ":ecdsa-p384:", base64::encode(std::as_bytes(std::span(spkiDer.data(), spkiDer.size()))));
    }
    unreachable();
}

bool LautPublicKey::verifyPae(std::string_view pae, std::string_view sigBytes) const
{
    auto pkey = loadPublicEvp(*this);
    auto mdctx = openssl::EVPMdCtx(::EVP_MD_CTX_new());
    if (!mdctx)
        throw OpenSSLError("creating EVP_MD_CTX: %s");

    switch (algorithm) {
    case LautKeyAlgorithm::EcdsaP384: {
        if (::EVP_DigestVerifyInit(mdctx.get(), nullptr, ::EVP_sha384(), nullptr, pkey.get()) != 1)
            throw OpenSSLError("initializing ECDSA P-384 verify context: %s");
        int rc = ::EVP_DigestVerify(
            mdctx.get(),
            reinterpret_cast<const unsigned char *>(sigBytes.data()),
            sigBytes.size(),
            reinterpret_cast<const unsigned char *>(pae.data()),
            pae.size());
        if (rc != 1)
            ::ERR_clear_error();
        return rc == 1;
    }
    case LautKeyAlgorithm::Ed25519Ph: {
        if (sigBytes.size() != 64)
            return false;
        char instance[] = "Ed25519ph";
        ::OSSL_PARAM params[] = {
            ::OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, instance, 0),
            ::OSSL_PARAM_construct_end(),
        };
        if (::EVP_DigestVerifyInit_ex(mdctx.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(), params) != 1)
            throw OpenSSLError("initializing Ed25519ph verify context: %s");
        int rc = ::EVP_DigestVerify(
            mdctx.get(),
            reinterpret_cast<const unsigned char *>(sigBytes.data()),
            sigBytes.size(),
            reinterpret_cast<const unsigned char *>(pae.data()),
            pae.size());
        if (rc != 1)
            ::ERR_clear_error();
        return rc == 1;
    }
    }
    unreachable();
}

LautSecretKey LautSecretKey::parse(std::string_view content, std::string_view fallbackName)
{
    auto trimmed = trim(content);
    if (trimmed.empty())
        throw FormatError("empty laut secret key");

    if (trimmed.starts_with("-----BEGIN ")) {
        AutoBIO bio(::BIO_new_mem_buf(trimmed.data(), static_cast<int>(trimmed.size())));
        if (!bio)
            throw OpenSSLError("allocating BIO for PEM private key: %s");
        openssl::EVPPKey pkey(::PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
        if (!pkey)
            throw OpenSSLError("parsing PEM private key: %s");
        auto alg = classifyKey(pkey.get());
        return LautSecretKey{
            .name = std::string(fallbackName),
            .algorithm = alg,
            .pkcs8Der = toPkcs8Der(pkey.get()),
        };
    }

    auto parts = tokenizeString<std::vector<std::string>>(trimmed, ":");
    if (parts.size() == 3 && parts[1] == "ecdsa-p384") {
        auto bytes = base64::decode(parts[2]);
        const auto * ptr = reinterpret_cast<const unsigned char *>(bytes.data());
        AutoPKCS8 p8(::d2i_PKCS8_PRIV_KEY_INFO(nullptr, &ptr, static_cast<long>(bytes.size())));
        if (!p8 || ptr != reinterpret_cast<const unsigned char *>(bytes.data() + bytes.size()))
            throw FormatError("invalid PKCS#8 DER in tagged ecdsa-p384 secret key");
        openssl::EVPPKey pkey(::EVP_PKCS82PKEY(p8.get()));
        if (!pkey || classifyKey(pkey.get()) != LautKeyAlgorithm::EcdsaP384)
            throw FormatError("secret key tagged 'ecdsa-p384' is not ECDSA P-384");
        return LautSecretKey{
            .name = parts[0],
            .algorithm = LautKeyAlgorithm::EcdsaP384,
            .pkcs8Der = std::move(bytes),
        };
    }
    if (parts.size() == 2) {
        auto raw = base64::decode(parts[1]);
        if (raw.size() != 64)
            throw FormatError("legacy Nix secret key '%s' has invalid length %d", parts[0], raw.size());
        openssl::EVPPKey pkey(::EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519, nullptr, reinterpret_cast<const unsigned char *>(raw.data()), 32));
        if (!pkey)
            throw OpenSSLError("loading Ed25519 secret key: %s");
        return LautSecretKey{
            .name = parts[0],
            .algorithm = LautKeyAlgorithm::Ed25519Ph,
            .pkcs8Der = toPkcs8Der(pkey.get()),
        };
    }
    throw FormatError("corrupt laut secret key format");
}

LautSecretKey LautSecretKey::generate(std::string_view name, LautKeyAlgorithm algorithm)
{
    openssl::EVPPKey pkey;
    switch (algorithm) {
    case LautKeyAlgorithm::EcdsaP384: {
        pkey.reset(::EVP_EC_gen("P-384"));
        if (!pkey)
            throw OpenSSLError("generating ECDSA P-384 key pair: %s");
        break;
    }
    case LautKeyAlgorithm::Ed25519Ph: {
        auto pctx = openssl::EVPPKeyCtx(::EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
        if (!pctx || ::EVP_PKEY_keygen_init(pctx.get()) != 1 || ::EVP_PKEY_keygen(pctx.get(), Setter(pkey)) != 1)
            throw OpenSSLError("generating Ed25519 key pair: %s");
        break;
    }
    }
    return LautSecretKey{
        .name = std::string(name),
        .algorithm = algorithm,
        .pkcs8Der = toPkcs8Der(pkey.get()),
    };
}

LautPublicKey LautSecretKey::toPublicKey() const
{
    auto pkey = loadPrivateEvp(*this);
    return fromPublicEvp(pkey.get(), name);
}

std::string LautSecretKey::toString() const
{
    auto pkey = loadPrivateEvp(*this);
    switch (algorithm) {
    case LautKeyAlgorithm::EcdsaP384: {
        AutoBIO bio(::BIO_new(::BIO_s_mem()));
        if (!bio)
            throw OpenSSLError("creating memory BIO: %s");
        if (::PEM_write_bio_PKCS8PrivateKey(bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
            throw OpenSSLError("encoding ECDSA P-384 secret key to PKCS#8 PEM: %s");
        char * data = nullptr;
        long len = ::BIO_get_mem_data(bio.get(), &data);
        if (len <= 0 || !data)
            throw Error("failed to read encoded PEM private key");
        return std::string(data, static_cast<size_t>(len));
    }
    case LautKeyAlgorithm::Ed25519Ph: {
        std::array<unsigned char, 64> sk{};
        size_t skLen = 32;
        size_t pkLen = 32;
        if (::EVP_PKEY_get_raw_private_key(pkey.get(), sk.data(), &skLen) != 1 || skLen != 32
            || ::EVP_PKEY_get_raw_public_key(pkey.get(), sk.data() + 32, &pkLen) != 1 || pkLen != 32)
            throw OpenSSLError("extracting Ed25519 keypair bytes: %s");
        return concatStrings(name, ":", base64::encode(std::as_bytes(std::span(sk.data(), sk.size()))));
    }
    }
    unreachable();
}

std::string LautSecretKey::signPae(std::string_view pae) const
{
    auto pkey = loadPrivateEvp(*this);
    auto mdctx = openssl::EVPMdCtx(::EVP_MD_CTX_new());
    if (!mdctx)
        throw OpenSSLError("creating EVP_MD_CTX: %s");

    switch (algorithm) {
    case LautKeyAlgorithm::EcdsaP384: {
        if (::EVP_DigestSignInit(mdctx.get(), nullptr, ::EVP_sha384(), nullptr, pkey.get()) != 1)
            throw OpenSSLError("initializing ECDSA P-384 signing context: %s");
        size_t sigLen = 0;
        if (::EVP_DigestSign(
                mdctx.get(),
                nullptr,
                &sigLen,
                reinterpret_cast<const unsigned char *>(pae.data()),
                pae.size())
            != 1)
            throw OpenSSLError("sizing ECDSA P-384 signature: %s");
        std::string sig(sigLen, '\0');
        if (::EVP_DigestSign(
                mdctx.get(),
                reinterpret_cast<unsigned char *>(sig.data()),
                &sigLen,
                reinterpret_cast<const unsigned char *>(pae.data()),
                pae.size())
            != 1)
            throw OpenSSLError("creating ECDSA P-384 signature: %s");
        sig.resize(sigLen);
        return sig;
    }
    case LautKeyAlgorithm::Ed25519Ph: {
        char instance[] = "Ed25519ph";
        ::OSSL_PARAM params[] = {
            ::OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, instance, 0),
            ::OSSL_PARAM_construct_end(),
        };
        if (::EVP_DigestSignInit_ex(mdctx.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(), params) != 1)
            throw OpenSSLError("initializing Ed25519ph signing context: %s");
        std::string sig(64, '\0');
        size_t sigLen = sig.size();
        if (::EVP_DigestSign(
                mdctx.get(),
                reinterpret_cast<unsigned char *>(sig.data()),
                &sigLen,
                reinterpret_cast<const unsigned char *>(pae.data()),
                pae.size())
            != 1
            || sigLen != 64)
            throw OpenSSLError("creating Ed25519ph signature: %s");
        return sig;
    }
    }
    unreachable();
}

std::string dssePae(std::string_view payloadType, std::string_view payload)
{
    std::string out = fmt("DSSEv1 %d %s %d ", payloadType.size(), payloadType, payload.size());
    out.append(payload);
    return out;
}

std::string decodeDsseBase64(std::string_view text)
{
    std::string normalized;
    normalized.reserve(text.size() + 3);
    for (char c : text) {
        if (c == '-')
            normalized.push_back('+');
        else if (c == '_')
            normalized.push_back('/');
        else
            normalized.push_back(c);
    }
    while (normalized.size() % 4 != 0)
        normalized.push_back('=');
    return base64::decode(normalized);
}

std::string randomInvocationIdHex()
{
    std::array<unsigned char, 16> buf{};
    if (::RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1)
        throw OpenSSLError("generating random invocationId: %s");
    return base16::encode(std::as_bytes(std::span(buf.data(), buf.size())));
}

} // namespace nix
