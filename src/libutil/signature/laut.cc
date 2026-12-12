#include "nix/util/signature/laut.hh"
#include "nix/util/base-n.hh"
#include "nix/util/hash.hh"
#include "nix/util/split.hh"
#include "nix/util/strings.hh"
#include "nix/util/util.hh"

#include "openssl-private.hh"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <array>

namespace nix {

namespace {

using AutoBIO = std::unique_ptr<::BIO, Deleter<::BIO_free>>;
using AutoPKCS8 = std::unique_ptr<::PKCS8_PRIV_KEY_INFO, Deleter<::PKCS8_PRIV_KEY_INFO_free>>;

void requireMlDsa65(::EVP_PKEY * pkey)
{
    if (!pkey || ::EVP_PKEY_is_a(pkey, "ML-DSA-65") != 1)
        throw Error("unsupported OpenSSL key type for laut (expected ML-DSA-65)");
}

std::string toSpkiDer(::EVP_PKEY * pkey)
{
    int len = ::i2d_PUBKEY(pkey, nullptr);
    if (len <= 0)
        throw OpenSSLError("encoding ML-DSA-65 public key to SPKI DER: %s");
    std::string out(static_cast<size_t>(len), '\0');
    auto * ptr = reinterpret_cast<unsigned char *>(out.data());
    if (::i2d_PUBKEY(pkey, &ptr) != len)
        throw OpenSSLError("serializing ML-DSA-65 public key to SPKI DER: %s");
    return out;
}

std::string toPkcs8Der(::EVP_PKEY * pkey)
{
    AutoPKCS8 p8(::EVP_PKEY2PKCS8(pkey));
    if (!p8)
        throw OpenSSLError("converting ML-DSA-65 private key to PKCS#8: %s");
    int len = ::i2d_PKCS8_PRIV_KEY_INFO(p8.get(), nullptr);
    if (len <= 0)
        throw OpenSSLError("measuring ML-DSA-65 PKCS#8 DER length: %s");
    std::string out(static_cast<size_t>(len), '\0');
    auto * ptr = reinterpret_cast<unsigned char *>(out.data());
    if (::i2d_PKCS8_PRIV_KEY_INFO(p8.get(), &ptr) != len)
        throw OpenSSLError("serializing ML-DSA-65 PKCS#8 DER: %s");
    return out;
}

openssl::EVPPKey loadPublicEvp(const LautPublicKey & key)
{
    const auto * ptr = reinterpret_cast<const unsigned char *>(key.spkiDer.data());
    openssl::EVPPKey pkey(::d2i_PUBKEY(nullptr, &ptr, static_cast<long>(key.spkiDer.size())));
    if (!pkey || ptr != reinterpret_cast<const unsigned char *>(key.spkiDer.data() + key.spkiDer.size()))
        throw OpenSSLError("loading ML-DSA-65 SPKI public key: %s");
    requireMlDsa65(pkey.get());
    return pkey;
}

openssl::EVPPKey loadPrivateEvp(const LautSecretKey & key)
{
    const auto * ptr = reinterpret_cast<const unsigned char *>(key.pkcs8Der.data());
    AutoPKCS8 p8(::d2i_PKCS8_PRIV_KEY_INFO(nullptr, &ptr, static_cast<long>(key.pkcs8Der.size())));
    if (!p8 || ptr != reinterpret_cast<const unsigned char *>(key.pkcs8Der.data() + key.pkcs8Der.size()))
        throw OpenSSLError("loading ML-DSA-65 PKCS#8 private key info: %s");
    openssl::EVPPKey pkey(::EVP_PKCS82PKEY(p8.get()));
    if (!pkey)
        throw OpenSSLError("converting ML-DSA-65 PKCS#8 info to EVP_PKEY: %s");
    requireMlDsa65(pkey.get());
    return pkey;
}

LautPublicKey fromPublicEvp(::EVP_PKEY * pkey, std::string name)
{
    requireMlDsa65(pkey);
    auto spki = toSpkiDer(pkey);
    if (name.empty()) {
        auto fp = hashString(HashAlgorithm::SHA256, spki).to_string(HashFormat::Base16, false);
        name = fmt("ml-dsa-65:%s", fp.substr(0, 16));
    }
    return LautPublicKey{
        .name = std::move(name),
        .spkiDer = std::move(spki),
    };
}

LautPublicKey parseTaggedMlDsa65Public(std::string_view name, std::string_view b64)
{
    auto bytes = base64::decode(b64);
    const auto * ptr = reinterpret_cast<const unsigned char *>(bytes.data());
    openssl::EVPPKey pkey(::d2i_PUBKEY(nullptr, &ptr, static_cast<long>(bytes.size())));
    if (!pkey || ptr != reinterpret_cast<const unsigned char *>(bytes.data() + bytes.size()))
        throw FormatError("invalid ML-DSA-65 SPKI public key");
    requireMlDsa65(pkey.get());
    return fromPublicEvp(pkey.get(), std::string(name));
}

} // namespace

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
    if (parts.size() == 3 && parts[1] == "ml-dsa-65") {
        if (parts[0].empty())
            throw FormatError("invalid laut public key name");
        return parseTaggedMlDsa65Public(parts[0], parts[2]);
    }
    if (parts.size() == 2 && parts[0] == "ml-dsa-65")
        return parseTaggedMlDsa65Public("", parts[1]);

    throw FormatError("corrupt or unsupported laut public key specification (expected ML-DSA-65)");
}

std::string LautPublicKey::spkiFingerprintHex() const
{
    return hashString(HashAlgorithm::SHA256, spkiDer).to_string(HashFormat::Base16, false);
}

std::string LautPublicKey::builderId() const
{
    return "urn:laut:builder:sha256:" + spkiFingerprintHex();
}

std::string LautPublicKey::toSpecString() const
{
    return concatStrings(
        name, ":ml-dsa-65:", base64::encode(std::as_bytes(std::span(spkiDer.data(), spkiDer.size()))));
}

bool LautPublicKey::verifyDirectV2Pae(std::string_view pae, std::string_view sigBytes) const
{
    auto pkey = loadPublicEvp(*this);
    auto mdctx = openssl::EVPMdCtx(::EVP_MD_CTX_new());
    if (!mdctx)
        throw OpenSSLError("creating EVP_MD_CTX: %s");

    // Pure FIPS 204 ML-DSA-65 with empty context over the domain-separated
    // 48-byte Sigstore v2.0 direct preimage.
    if (::EVP_DigestVerifyInit_ex(mdctx.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(), nullptr) != 1)
        throw OpenSSLError("initializing ML-DSA-65 verify context: %s");

    auto msg = sigstoreV2DirectSigningBytes(pae);
    int rc = ::EVP_DigestVerify(
        mdctx.get(),
        reinterpret_cast<const unsigned char *>(sigBytes.data()),
        sigBytes.size(),
        reinterpret_cast<const unsigned char *>(msg.data()),
        msg.size());
    if (rc != 1)
        ::ERR_clear_error();
    return rc == 1;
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
        requireMlDsa65(pkey.get());
        return LautSecretKey{
            .name = std::string(fallbackName),
            .pkcs8Der = toPkcs8Der(pkey.get()),
        };
    }

    auto parts = tokenizeString<std::vector<std::string>>(trimmed, ":");
    if (parts.size() == 3 && parts[1] == "ml-dsa-65") {
        if (parts[0].empty())
            throw FormatError("invalid laut secret key name");
        auto bytes = base64::decode(parts[2]);
        const auto * ptr = reinterpret_cast<const unsigned char *>(bytes.data());
        AutoPKCS8 p8(::d2i_PKCS8_PRIV_KEY_INFO(nullptr, &ptr, static_cast<long>(bytes.size())));
        if (!p8 || ptr != reinterpret_cast<const unsigned char *>(bytes.data() + bytes.size()))
            throw FormatError("invalid PKCS#8 DER in tagged ml-dsa-65 secret key");
        openssl::EVPPKey pkey(::EVP_PKCS82PKEY(p8.get()));
        if (!pkey)
            throw OpenSSLError("loading ML-DSA-65 secret key: %s");
        requireMlDsa65(pkey.get());
        return LautSecretKey{
            .name = parts[0],
            .pkcs8Der = std::move(bytes),
        };
    }

    throw FormatError("corrupt or unsupported laut secret key format (expected ML-DSA-65)");
}

LautSecretKey LautSecretKey::generate(std::string_view name)
{
    openssl::EVPPKey pkey(::EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65"));
    if (!pkey)
        throw OpenSSLError("generating ML-DSA-65 key pair: %s");
    return LautSecretKey{
        .name = std::string(name),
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
    AutoBIO bio(::BIO_new(::BIO_s_mem()));
    if (!bio)
        throw OpenSSLError("creating memory BIO: %s");
    if (::PEM_write_bio_PKCS8PrivateKey(bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
        throw OpenSSLError("encoding ML-DSA-65 secret key to PKCS#8 PEM: %s");
    char * data = nullptr;
    long len = ::BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || !data)
        throw Error("failed to read encoded PEM private key");
    return std::string(data, static_cast<size_t>(len));
}

std::string LautSecretKey::signDirectV2Pae(std::string_view pae) const
{
    auto pkey = loadPrivateEvp(*this);
    auto mdctx = openssl::EVPMdCtx(::EVP_MD_CTX_new());
    if (!mdctx)
        throw OpenSSLError("creating EVP_MD_CTX: %s");

    if (::EVP_DigestSignInit_ex(mdctx.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(), nullptr) != 1)
        throw OpenSSLError("initializing ML-DSA-65 signing context: %s");

    auto msg = sigstoreV2DirectSigningBytes(pae);
    size_t sigLen = 0;
    if (::EVP_DigestSign(
            mdctx.get(),
            nullptr,
            &sigLen,
            reinterpret_cast<const unsigned char *>(msg.data()),
            msg.size())
        != 1)
        throw OpenSSLError("sizing ML-DSA-65 signature: %s");
    std::string sig(sigLen, '\0');
    if (::EVP_DigestSign(
            mdctx.get(),
            reinterpret_cast<unsigned char *>(sig.data()),
            &sigLen,
            reinterpret_cast<const unsigned char *>(msg.data()),
            msg.size())
        != 1)
        throw OpenSSLError("creating ML-DSA-65 signature: %s");
    sig.resize(sigLen);
    return sig;
}

std::string dssePae(std::string_view payloadType, std::string_view payload)
{
    std::string out = fmt("DSSEv1 %d %s %d ", payloadType.size(), payloadType, payload.size());
    out.append(payload);
    return out;
}

std::string sigstoreV2DirectSigningBytes(std::string_view pae)
{
    auto inner = hashString(HashAlgorithm::SHA256, pae);
    std::string_view innerView(reinterpret_cast<const char *>(inner.hash), inner.hashSize);
    auto outer = hashString(HashAlgorithm::SHA256, innerView);
    static constexpr std::string_view domain("sigstore.dev/v1\0", 16);
    std::string out;
    out.reserve(domain.size() + outer.hashSize);
    out.append(domain);
    out.append(reinterpret_cast<const char *>(outer.hash), outer.hashSize);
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
