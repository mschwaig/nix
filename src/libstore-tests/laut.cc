#include "nix/store/laut.hh"
#include "nix/store/store-dir-config.hh"
#include "nix/util/base-n.hh"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

namespace nix {

namespace {

struct TestStoreDirConfig
{
    std::string dir = "/nix/store";
    StoreDirConfig cfg{dir};
};

} // namespace

TEST(LautIaDirect, SignAndVerifyMultiOutputMlDsa65V2)
{
    TestStoreDirConfig holder;
    const StoreDirConfig & store = holder.cfg;
    const std::string drvHash(64, 'a');

    auto outPath = store.parseStorePath("/nix/store/00000000000000000000000000000000-pkg");
    auto devPath = store.parseStorePath("/nix/store/11111111111111111111111111111111-pkg-dev");
    auto depPath = store.parseStorePath("/nix/store/22222222222222222222222222222222-dep");

    auto outNi = make_ref<NarInfo>(
        store,
        outPath,
        Hash::parseExplicitFormatUnprefixed(std::string(64, 'b'), HashAlgorithm::SHA256, HashFormat::Base16));
    outNi->narSize = 4096;
    outNi->references = {depPath, outPath};
    outNi->deriver = StorePath("33333333333333333333333333333333-pkg.drv");
    outNi->url = "nar/out.nar.xz";
    outNi->compression = CompressionAlgo::xz;
    outNi->fileHash =
        Hash::parseExplicitFormatUnprefixed(std::string(64, 'c'), HashAlgorithm::SHA256, HashFormat::Base16);
    outNi->fileSize = 1024;

    auto devNi = make_ref<NarInfo>(
        store,
        devPath,
        Hash::parseExplicitFormatUnprefixed(std::string(64, 'd'), HashAlgorithm::SHA256, HashFormat::Base16));
    devNi->narSize = 512;
    devNi->deriver = StorePath("33333333333333333333333333333333-pkg.drv");
    devNi->url = "nar/dev.nar.xz";
    devNi->compression = CompressionAlgo::xz;
    devNi->fileHash =
        Hash::parseExplicitFormatUnprefixed(std::string(64, 'e'), HashAlgorithm::SHA256, HashFormat::Base16);
    devNi->fileSize = 256;

    std::vector<std::pair<std::string, ref<const NarInfo>>> outputs = {
        {"out", outNi},
        {"dev", devNi},
    };

    auto sk = LautSecretKey::generate("cache-1");
    auto otherSk = LautSecretKey::generate("other");
    auto pk = sk.toPublicKey();
    LautPublicKeys trusted = {pk};
    LautPublicKeys untrusted = {otherSk.toPublicKey()};

    auto line = createLautIaDirectBundle(drvHash, outputs, store, sk, "2.37");
    auto parsed = nlohmann::json::parse(line);
    EXPECT_EQ(parsed["mediaType"], LAUT_BUNDLE_MEDIA_TYPE);
    EXPECT_FALSE(parsed.contains("dsseEnvelope"));
    EXPECT_TRUE(parsed["verificationMaterial"]["publicKey"]["signature"]["signature"].is_string());
    EXPECT_EQ(parsed["payload"]["payloadType"], LAUT_PAYLOAD_TYPE);

    auto verified = verifyLautIaDirectBundleLine(drvHash, line, store, trusted);
    ASSERT_TRUE(verified.has_value());
    ASSERT_EQ(verified->outputs.size(), 2U);

    auto gotOut = verified->outputs.at(outPath);
    EXPECT_EQ(gotOut->narHash, outNi->narHash);
    EXPECT_EQ(gotOut->narSize, 4096U);
    EXPECT_EQ(gotOut->references, outNi->references);
    EXPECT_EQ(gotOut->url, "nar/out.nar.xz");
    EXPECT_EQ(gotOut->compression, CompressionAlgo::xz);
    EXPECT_EQ(gotOut->fileSize, 1024U);
    EXPECT_EQ(gotOut->checkLautSignatures(store, trusted), 1U);
    EXPECT_EQ(gotOut->checkLautSignatures(store, untrusted), 0U);

    // Optional RFC 3161 timestamps field on publicKey is accepted.
    auto withTimestamps = parsed;
    withTimestamps["verificationMaterial"]["publicKey"]["timestamps"] = nlohmann::json::array();
    EXPECT_TRUE(verifyLautIaDirectBundleLine(drvHash, withTimestamps.dump(), store, trusted).has_value());

    // Wrong lookup hash is rejected.
    EXPECT_FALSE(verifyLautIaDirectBundleLine(std::string(64, 'f'), line, store, trusted).has_value());
    // Untrusted key is rejected.
    EXPECT_FALSE(verifyLautIaDirectBundleLine(drvHash, line, store, untrusted).has_value());
    // Unknown top-level field is rejected.
    auto extraField = parsed;
    extraField["extra"] = 1;
    EXPECT_FALSE(verifyLautIaDirectBundleLine(drvHash, extraField.dump(), store, trusted).has_value());
    // Logged v2.0 bundle (transparencyLogProof) is rejected by direct verifier.
    auto logged = parsed;
    logged["verificationMaterial"] = {
        {"transparencyLogProof",
         {{"proof", "AAAA"}, {"signature", parsed["verificationMaterial"]["publicKey"]["signature"]}}}};
    EXPECT_FALSE(verifyLautIaDirectBundleLine(drvHash, logged.dump(), store, trusted).has_value());
    // Classical v0.3 mediaType is rejected.
    auto v03 = parsed;
    v03["mediaType"] = "application/vnd.dev.sigstore.bundle.v0.3+json";
    EXPECT_FALSE(verifyLautIaDirectBundleLine(drvHash, v03.dump(), store, trusted).has_value());

    // Non-empty criticalFeatures is rejected even if validly signed.
    auto parsedBundle = parsed;
    auto payloadStr = decodeDsseBase64(parsedBundle["payload"]["payload"].get<std::string>());
    auto stmt = nlohmann::json::parse(payloadStr);
    stmt["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] = nlohmann::json::array({"gpu"});
    auto mutatedPayload = stmt.dump();
    auto mutatedSig = sk.signDirectV2Pae(dssePae(LAUT_PAYLOAD_TYPE, mutatedPayload));
    parsedBundle["payload"]["payload"] =
        base64::encode(std::as_bytes(std::span(mutatedPayload.data(), mutatedPayload.size())));
    parsedBundle["verificationMaterial"]["publicKey"]["signature"]["signature"] =
        base64::encode(std::as_bytes(std::span(mutatedSig.data(), mutatedSig.size())));
    EXPECT_FALSE(verifyLautIaDirectBundleLine(drvHash, parsedBundle.dump(), store, trusted).has_value());
}

TEST(LautIaDirect, RejectsDuplicateJsonKeys)
{
    EXPECT_FALSE(parseLautJsonUnique(R"({"a":1,"a":2})").has_value());
    EXPECT_FALSE(parseLautJsonUnique(R"({"outer":{"k":1,"k":2}})").has_value());
    EXPECT_TRUE(parseLautJsonUnique(R"({"a":1,"b":{"k":2}})").has_value());
}

} // namespace nix
