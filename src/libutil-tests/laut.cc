#include "nix/util/signature/laut.hh"
#include "nix/util/signature/local-keys.hh"

#include <gtest/gtest.h>

namespace nix {

TEST(LautKeys, RoundTripMlDsa65Dsse)
{
    auto sk = LautSecretKey::generate("builderA");
    auto pk = sk.toPublicKey();
    auto spec = pk.toSpecString();
    EXPECT_NE(spec.find(":ml-dsa-65:"), std::string::npos);

    auto parsedPk = LautPublicKey::parse(spec);
    EXPECT_EQ(parsedPk.name, "builderA");
    EXPECT_EQ(parsedPk.spkiDer, pk.spkiDer);
    EXPECT_EQ(parsedPk.keyId(), "sha256:" + pk.spkiFingerprintHex());
    EXPECT_EQ(parsedPk.builderId(), pk.builderId());

    auto serializedSk = sk.toString();
    EXPECT_TRUE(serializedSk.starts_with("-----BEGIN PRIVATE KEY-----"));
    auto parsedSk = LautSecretKey::parse(serializedSk, "builderA");
    EXPECT_EQ(parsedSk.toPublicKey().spkiDer, pk.spkiDer);

    auto pae = dssePae("application/vnd.in-toto+json", R"({"hello":"world"})");
    auto sig = parsedSk.signPae(pae);
    EXPECT_EQ(sig.size(), 3309U);
    EXPECT_TRUE(parsedPk.verifyPae(pae, sig));
    EXPECT_FALSE(parsedPk.verifyPae(pae + "x", sig));

    auto badSig = sig;
    badSig[0] ^= 0xFF;
    EXPECT_FALSE(parsedPk.verifyPae(pae, badSig));
}

TEST(LautKeys, RejectsLegacyEd25519Keys)
{
    auto legacySk = SecretKey::generate("legacy-1");
    EXPECT_THROW(LautPublicKey::parse(legacySk.toPublicKey().to_string()), Error);
    EXPECT_THROW(LautSecretKey::parse(legacySk.to_string()), Error);
}

TEST(LautKeys, DssePaeVector)
{
    EXPECT_EQ(
        dssePae("http://example.com/HelloWorld", "hello world"),
        "DSSEv1 29 http://example.com/HelloWorld 11 hello world");
}

} // namespace nix
