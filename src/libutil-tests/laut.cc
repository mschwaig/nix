#include "nix/util/signature/laut.hh"
#include "nix/util/signature/local-keys.hh"

#include <gtest/gtest.h>

namespace nix {

TEST(LautKeys, RoundTripEcdsaP384AndEd25519Ph)
{
    for (auto alg : {LautKeyAlgorithm::EcdsaP384, LautKeyAlgorithm::Ed25519Ph}) {
        auto sk = LautSecretKey::generate("builderA", alg);
        auto pk = sk.toPublicKey();
        auto spec = pk.toSpecString();
        auto parsedPk = LautPublicKey::parse(spec);
        EXPECT_EQ(parsedPk.algorithm, alg);
        EXPECT_EQ(parsedPk.spkiDer, pk.spkiDer);
        EXPECT_EQ(parsedPk.builderId(), pk.builderId());
        EXPECT_EQ(parsedPk.sshKeyHint(), pk.sshKeyHint());

        auto serializedSk = sk.toString();
        auto parsedSk = LautSecretKey::parse(serializedSk, "builderA");
        EXPECT_EQ(parsedSk.toPublicKey().spkiDer, pk.spkiDer);

        auto pae = dssePae("application/vnd.in-toto+json", R"({"hello":"world"})");
        auto sig = parsedSk.signPae(pae);
        EXPECT_TRUE(parsedPk.verifyPae(pae, sig));
        EXPECT_FALSE(parsedPk.verifyPae(pae + "x", sig));
    }
}

TEST(LautKeys, PureEd25519RejectedUnderEd25519Ph)
{
    auto legacySk = SecretKey::generate("legacy-1");
    auto lautPk = LautPublicKey::parse(legacySk.toPublicKey().to_string());
    EXPECT_EQ(lautPk.algorithm, LautKeyAlgorithm::Ed25519Ph);

    auto pae = dssePae("application/vnd.in-toto+json", "payload");
    auto pureSig = legacySk.signDetached(pae);
    EXPECT_FALSE(lautPk.verifyPae(pae, pureSig.sig));

    auto lautSk = LautSecretKey::parse(legacySk.to_string());
    auto phSig = lautSk.signPae(pae);
    EXPECT_TRUE(lautPk.verifyPae(pae, phSig));
}

TEST(LautKeys, DssePaeVector)
{
    EXPECT_EQ(
        dssePae("http://example.com/HelloWorld", "hello world"),
        "DSSEv1 29 http://example.com/HelloWorld 11 hello world");
}

} // namespace nix
