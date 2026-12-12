#include "nix/util/signature/laut.hh"
#include "nix/util/hash.hh"
#include "nix/util/signature/local-keys.hh"

#include <gtest/gtest.h>

namespace nix {

TEST(LautKeys, RoundTripMlDsa65DirectV2)
{
    auto sk = LautSecretKey::generate("builderA");
    auto pk = sk.toPublicKey();
    auto spec = pk.toSpecString();
    EXPECT_NE(spec.find(":ml-dsa-65:"), std::string::npos);

    auto parsedPk = LautPublicKey::parse(spec);
    EXPECT_EQ(parsedPk.name, "builderA");
    EXPECT_EQ(parsedPk.spkiDer, pk.spkiDer);
    EXPECT_EQ(parsedPk.builderId(), pk.builderId());

    auto serializedSk = sk.toString();
    EXPECT_TRUE(serializedSk.starts_with("-----BEGIN PRIVATE KEY-----"));
    auto parsedSk = LautSecretKey::parse(serializedSk, "builderA");
    EXPECT_EQ(parsedSk.toPublicKey().spkiDer, pk.spkiDer);

    auto pae = dssePae("application/vnd.in-toto+json", R"({"hello":"world"})");
    auto sig = parsedSk.signDirectV2Pae(pae);
    EXPECT_EQ(sig.size(), 3309U);
    EXPECT_TRUE(parsedPk.verifyDirectV2Pae(pae, sig));
    EXPECT_FALSE(parsedPk.verifyDirectV2Pae(pae + "x", sig));

    auto badSig = sig;
    badSig[0] ^= 0xFF;
    EXPECT_FALSE(parsedPk.verifyDirectV2Pae(pae, badSig));
}

TEST(LautKeys, RejectsLegacyEd25519Keys)
{
    auto legacySk = SecretKey::generate("legacy-1");
    EXPECT_THROW(LautPublicKey::parse(legacySk.toPublicKey().to_string()), Error);
    EXPECT_THROW(LautSecretKey::parse(legacySk.to_string()), Error);
}

TEST(LautKeys, DssePaeAndV2DirectPreimageVector)
{
    auto pae = dssePae("http://example.com/HelloWorld", "hello world");
    EXPECT_EQ(pae, "DSSEv1 29 http://example.com/HelloWorld 11 hello world");

    auto preimage = sigstoreV2DirectSigningBytes(pae);
    ASSERT_EQ(preimage.size(), 48U);
    EXPECT_EQ(preimage.substr(0, 16), std::string("sigstore.dev/v1\0", 16));

    auto h1 = hashString(HashAlgorithm::SHA256, pae);
    auto h2 = hashString(HashAlgorithm::SHA256, std::string_view(reinterpret_cast<const char *>(h1.hash), h1.hashSize));
    EXPECT_EQ(
        preimage.substr(16),
        std::string(reinterpret_cast<const char *>(h2.hash), h2.hashSize));
}

} // namespace nix
