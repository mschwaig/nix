#include "nix/store/laut.hh"
#include "nix/store/store-dir-config.hh"
#include "nix/util/base-n.hh"
#include "nix/util/compression-algo.hh"
#include "nix/util/strings.hh"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <set>

namespace nix {

namespace {

bool isLowercaseHexOfLen(std::string_view s, size_t len)
{
    if (s.size() != len)
        return false;
    return std::ranges::all_of(s, [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

/// SAX handler for `nlohmann::json` that builds a DOM while rejecting any
/// duplicate object keys at any nesting depth.
class UniqueKeySax : public nlohmann::json::json_sax_t
{
public:
    nlohmann::json root;
    bool error = false;

    bool null() override { return pushValue(nullptr); }
    bool boolean(bool val) override { return pushValue(val); }
    bool number_integer(number_integer_t val) override { return pushValue(val); }
    bool number_unsigned(number_unsigned_t val) override { return pushValue(val); }
    bool number_float(number_float_t val, const string_t &) override { return pushValue(val); }
    bool string(string_t & val) override { return pushValue(val); }
    bool binary(binary_t & val) override { return pushValue(val); }

    bool start_object(std::size_t) override
    {
        auto * slot = openContainer(nlohmann::json::object());
        if (!slot)
            return false;
        stack.push_back(Frame{slot, {}});
        return true;
    }

    bool key(string_t & val) override
    {
        if (stack.empty() || !stack.back().node->is_object()) {
            error = true;
            return false;
        }
        if (!stack.back().seenKeys.insert(val).second) {
            error = true;
            return false;
        }
        pendingKey = std::move(val);
        return true;
    }

    bool end_object() override
    {
        if (stack.empty()) {
            error = true;
            return false;
        }
        stack.pop_back();
        return true;
    }

    bool start_array(std::size_t) override
    {
        auto * slot = openContainer(nlohmann::json::array());
        if (!slot)
            return false;
        stack.push_back(Frame{slot, {}});
        return true;
    }

    bool end_array() override
    {
        if (stack.empty()) {
            error = true;
            return false;
        }
        stack.pop_back();
        return true;
    }

    bool parse_error(std::size_t, const std::string &, const nlohmann::detail::exception &) override
    {
        error = true;
        return false;
    }

private:
    struct Frame
    {
        nlohmann::json * node;
        std::set<std::string> seenKeys;
    };

    std::vector<Frame> stack;
    std::string pendingKey;
    bool hasRoot = false;

    nlohmann::json * openContainer(nlohmann::json container)
    {
        if (stack.empty()) {
            if (hasRoot) {
                error = true;
                return nullptr;
            }
            hasRoot = true;
            root = std::move(container);
            return &root;
        }
        auto * parent = stack.back().node;
        if (parent->is_array()) {
            parent->push_back(std::move(container));
            return &parent->back();
        }
        if (parent->is_object()) {
            auto [it, inserted] = parent->emplace(std::move(pendingKey), std::move(container));
            if (!inserted) {
                error = true;
                return nullptr;
            }
            return &it.value();
        }
        error = true;
        return nullptr;
    }

    template<typename T>
    bool pushValue(T && val)
    {
        if (stack.empty()) {
            if (hasRoot) {
                error = true;
                return false;
            }
            hasRoot = true;
            root = std::forward<T>(val);
            return true;
        }
        auto * parent = stack.back().node;
        if (parent->is_array()) {
            parent->push_back(std::forward<T>(val));
            return true;
        }
        if (parent->is_object()) {
            auto [_, inserted] = parent->emplace(std::move(pendingKey), std::forward<T>(val));
            if (!inserted) {
                error = true;
                return false;
            }
            return true;
        }
        error = true;
        return false;
    }
};

bool validateIdentityResource(const nlohmann::json & resource)
{
    if (!resource.is_object())
        return false;
    auto digestIt = resource.find("digest");
    if (digestIt == resource.end() || !digestIt->is_object() || digestIt->empty())
        return false;
    for (auto & [k, v] : digestIt->items()) {
        if (k.empty() || !v.is_string() || v.get_ref<const std::string &>().empty())
            return false;
    }
    for (const char * field : {"name", "uri", "downloadLocation", "mediaType", "content"}) {
        if (auto it = resource.find(field); it != resource.end() && !it->is_null() && !it->is_string())
            return false;
    }
    if (auto it = resource.find("annotations"); it != resource.end() && !it->is_null() && !it->is_object())
        return false;
    if (auto it = resource.find("content"); it != resource.end() && it->is_string()) {
        try {
            (void) decodeDsseBase64(it->get_ref<const std::string &>());
        } catch (...) {
            return false;
        }
    }
    return true;
}

std::optional<ref<NarInfo>> parseSubjectToNarInfo(
    const nlohmann::json & subject,
    const StoreDirConfig & store,
    std::string_view bundleLine)
{
    const auto & digest = subject.at("digest");
    auto pathIt = digest.find(std::string(LAUT_IA_STORE_PATH_SCHEME));
    auto narIt = digest.find(std::string(LAUT_NAR_SHA256_SCHEME));
    if (pathIt == digest.end() || !pathIt->is_string() || narIt == digest.end() || !narIt->is_string())
        return std::nullopt;

    const auto & storePathStr = pathIt->get_ref<const std::string &>();
    const auto & narHex = narIt->get_ref<const std::string &>();
    if (!isLowercaseHexOfLen(narHex, 64))
        return std::nullopt;

    StorePath sp = StorePath::dummy;
    Hash narHash = Hash::dummy;
    try {
        sp = store.parseStorePath(storePathStr);
        narHash = Hash::parseExplicitFormatUnprefixed(narHex, HashAlgorithm::SHA256, HashFormat::Base16);
    } catch (...) {
        return std::nullopt;
    }

    auto annIt = subject.find("annotations");
    if (annIt == subject.end() || !annIt->is_object())
        return std::nullopt;
    auto niIt = annIt->find("nix_narinfo");
    if (niIt == annIt->end() || !niIt->is_object())
        return std::nullopt;
    const auto & ni = *niIt;

    auto narSizeIt = ni.find("narSize");
    auto refsIt = ni.find("references");
    auto urlIt = ni.find("url");
    auto compIt = ni.find("compression");
    if (narSizeIt == ni.end() || !narSizeIt->is_number_unsigned())
        return std::nullopt;
    uint64_t narSize = narSizeIt->get<uint64_t>();
    if (narSize == 0)
        return std::nullopt;
    if (refsIt == ni.end() || !refsIt->is_array())
        return std::nullopt;
    if (urlIt == ni.end() || !urlIt->is_string() || urlIt->get_ref<const std::string &>().empty())
        return std::nullopt;
    if (compIt == ni.end() || !compIt->is_string())
        return std::nullopt;

    auto narInfo = make_ref<NarInfo>(store, sp, narHash);
    narInfo->narSize = narSize;
    narInfo->url = urlIt->get<std::string>();
    try {
        narInfo->compression = parseCompressionAlgo(compIt->get_ref<const std::string &>());
    } catch (...) {
        return std::nullopt;
    }

    for (const auto & r : *refsIt) {
        if (!r.is_string())
            return std::nullopt;
        try {
            narInfo->references.insert(StorePath(r.get_ref<const std::string &>()));
        } catch (...) {
            return std::nullopt;
        }
    }

    if (auto it = ni.find("deriver"); it != ni.end() && !it->is_null()) {
        if (!it->is_string())
            return std::nullopt;
        const auto & drvStr = it->get_ref<const std::string &>();
        if (!drvStr.empty() && drvStr != "unknown-deriver") {
            try {
                narInfo->deriver = StorePath(drvStr);
            } catch (...) {
                return std::nullopt;
            }
        }
    }

    if (auto it = ni.find("fileHash"); it != ni.end() && !it->is_null()) {
        if (!it->is_string())
            return std::nullopt;
        try {
            narInfo->fileHash = Hash::parseAnyPrefixed(it->get_ref<const std::string &>());
        } catch (...) {
            return std::nullopt;
        }
    }

    if (auto it = ni.find("fileSize"); it != ni.end() && !it->is_null()) {
        if (!it->is_number_unsigned())
            return std::nullopt;
        narInfo->fileSize = it->get<uint64_t>();
    }

    if (auto it = ni.find("ca"); it != ni.end() && !it->is_null()) {
        if (!it->is_string())
            return std::nullopt;
        try {
            narInfo->ca = ContentAddress::parseOpt(it->get_ref<const std::string &>());
        } catch (...) {
            return std::nullopt;
        }
    }

    narInfo->lautBundles.insert(std::string(bundleLine));
    return narInfo;
}

} // namespace

std::string makeLautIaCachePath(std::string_view drvModuloHashHex)
{
    return concatStrings(LAUT_CACHE_PREFIX, "/", LAUT_IA_DRV_MODULO_SCHEME, "/", drvModuloHashHex);
}

std::optional<nlohmann::json> parseLautJsonUnique(std::string_view text)
{
    if (text.size() > LAUT_MAX_OBJECT_BYTES)
        return std::nullopt;
    UniqueKeySax sax;
    bool ok = nlohmann::json::sax_parse(text.begin(), text.end(), &sax, nlohmann::json::input_format_t::json, false);
    if (!ok || sax.error)
        return std::nullopt;
    return std::move(sax.root);
}

std::string createLautIaDirectBundle(
    std::string_view drvModuloHashHex,
    const std::vector<std::pair<std::string, ref<const NarInfo>>> & outputs,
    const StoreDirConfig & store,
    const LautSecretKey & key,
    std::string_view nixVersion)
{
    if (!isLowercaseHexOfLen(drvModuloHashHex, 64))
        throw Error("invalid nix-ia-drv-modulo hash '%s'", drvModuloHashHex);
    if (outputs.empty())
        throw Error("cannot create laut ia/v1 bundle with no outputs");

    nlohmann::json subjects = nlohmann::json::array();
    std::set<std::string> seenNames;
    for (const auto & [outputName, narInfo] : outputs) {
        if (outputName.empty() || !seenNames.insert(outputName).second)
            throw Error("duplicate or empty output name '%s' in laut ia/v1 bundle", outputName);

        nlohmann::json refs = nlohmann::json::array();
        auto shortRefs = narInfo->shortRefs();
        shortRefs.sort();
        for (const auto & r : shortRefs)
            refs.push_back(r);

        nlohmann::json narinfoAnn = {
            {"narSize", narInfo->narSize},
            {"references", std::move(refs)},
            {"url", narInfo->url},
            {"compression", showCompressionAlgo(narInfo->compression.value_or(CompressionAlgo::none))},
        };
        if (narInfo->deriver)
            narinfoAnn["deriver"] = std::string(narInfo->deriver->to_string());
        if (narInfo->fileHash)
            narinfoAnn["fileHash"] = "sha256:" + narInfo->fileHash->to_string(HashFormat::Base16, false);
        if (narInfo->fileSize)
            narinfoAnn["fileSize"] = narInfo->fileSize;
        if (narInfo->ca)
            narinfoAnn["ca"] = renderContentAddress(*narInfo->ca);

        subjects.push_back({
            {"name", outputName},
            {"digest",
             {
                 {std::string(LAUT_IA_STORE_PATH_SCHEME), store.printStorePath(narInfo->path)},
                 {std::string(LAUT_NAR_SHA256_SCHEME), narInfo->narHash.to_string(HashFormat::Base16, false)},
             }},
            {"annotations", {{"nix_narinfo", std::move(narinfoAnn)}}},
        });
    }

    auto pub = key.toPublicKey();
    nlohmann::json versions = nlohmann::json::object();
    versions["nixFlavor"] = "nix";
    if (!nixVersion.empty())
        versions["nixVersion"] = std::string(nixVersion);

    nlohmann::json statement = {
        {"_type", std::string(LAUT_STATEMENT_TYPE)},
        {"subject", std::move(subjects)},
        {"predicateType", std::string(LAUT_PREDICATE_TYPE)},
        {"predicate",
         {
             {"buildDefinition",
              {
                  {"buildType", std::string(LAUT_IA_DIRECT_BUILD_TYPE)},
                  {"externalParameters",
                   {
                       {"resolvedInput",
                        {{"digest", {{std::string(LAUT_IA_DRV_MODULO_SCHEME), std::string(drvModuloHashHex)}}}}},
                       {"criticalFeatures", nlohmann::json::array()},
                   }},
              }},
             {"runDetails",
              {
                  {"builder", {{"id", pub.builderId()}, {"version", std::move(versions)}}},
                  {"metadata", {{"invocationId", randomInvocationIdHex()}}},
              }},
         }},
    };

    std::string payloadBytes = statement.dump();
    std::string paeBytes = dssePae(LAUT_PAYLOAD_TYPE, payloadBytes);
    std::string sigBytes = key.signPae(paeBytes);
    std::string hint = pub.sshKeyHint();

    nlohmann::json bundle = {
        {"mediaType", std::string(LAUT_BUNDLE_MEDIA_TYPE)},
        {"verificationMaterial", {{"publicKey", {{"hint", hint}}}}},
        {"dsseEnvelope",
         {
             {"payloadType", std::string(LAUT_PAYLOAD_TYPE)},
             {"payload", base64::encode(std::as_bytes(std::span(payloadBytes.data(), payloadBytes.size())))},
             {"signatures",
              nlohmann::json::array({
                  {
                      {"keyid", hint},
                      {"sig", base64::encode(std::as_bytes(std::span(sigBytes.data(), sigBytes.size())))},
                  },
              })},
         }},
    };

    return bundle.dump();
}

std::optional<VerifiedLautIaBundle> verifyLautIaDirectBundleLine(
    std::string_view expectedDrvModuloHashHex,
    std::string_view bundleLine,
    const StoreDirConfig & store,
    const LautPublicKeys & publicKeys)
{
    if (publicKeys.empty() || bundleLine.empty() || bundleLine.size() > LAUT_MAX_OBJECT_BYTES)
        return std::nullopt;

    auto bundleOpt = parseLautJsonUnique(bundleLine);
    if (!bundleOpt || !bundleOpt->is_object())
        return std::nullopt;
    const auto & bundle = *bundleOpt;

    // Reject unknown top-level container fields (matches Rust `deny_unknown_fields`).
    for (auto & [k, _] : bundle.items()) {
        if (k != "mediaType" && k != "verificationMaterial" && k != "dsseEnvelope")
            return std::nullopt;
    }

    auto mtIt = bundle.find("mediaType");
    if (mtIt == bundle.end() || !mtIt->is_string())
        return std::nullopt;
    const auto & mediaType = mtIt->get_ref<const std::string &>();
    if (mediaType != LAUT_BUNDLE_MEDIA_TYPE && mediaType != LAUT_BUNDLE_MEDIA_TYPE_ALT)
        return std::nullopt;

    auto vmIt = bundle.find("verificationMaterial");
    auto envIt = bundle.find("dsseEnvelope");
    if (vmIt == bundle.end() || !vmIt->is_object() || envIt == bundle.end() || !envIt->is_object())
        return std::nullopt;

    for (auto & [k, _] : vmIt->items()) {
        if (k != "publicKey" && k != "tlogEntries" && k != "timestampVerificationData")
            return std::nullopt;
    }
    auto pkIt = vmIt->find("publicKey");
    if (pkIt == vmIt->end() || !pkIt->is_object())
        return std::nullopt;
    auto hintIt = pkIt->find("hint");
    if (hintIt == pkIt->end() || !hintIt->is_string())
        return std::nullopt;
    const auto & vmHint = hintIt->get_ref<const std::string &>();

    const auto & env = *envIt;
    auto ptIt = env.find("payloadType");
    auto payloadIt = env.find("payload");
    auto sigsIt = env.find("signatures");
    if (ptIt == env.end() || !ptIt->is_string() || ptIt->get_ref<const std::string &>() != LAUT_PAYLOAD_TYPE)
        return std::nullopt;
    if (payloadIt == env.end() || !payloadIt->is_string())
        return std::nullopt;
    if (sigsIt == env.end() || !sigsIt->is_array() || sigsIt->size() != 1)
        return std::nullopt;

    const auto & sigEntry = (*sigsIt)[0];
    if (!sigEntry.is_object())
        return std::nullopt;
    auto sigB64It = sigEntry.find("sig");
    if (sigB64It == sigEntry.end() || !sigB64It->is_string())
        return std::nullopt;
    if (auto kidIt = sigEntry.find("keyid"); kidIt != sigEntry.end()) {
        if (!kidIt->is_string())
            return std::nullopt;
        const auto & keyid = kidIt->get_ref<const std::string &>();
        if (!keyid.empty() && keyid != vmHint)
            return std::nullopt;
    }

    std::string payloadBytes;
    std::string sigBytes;
    try {
        payloadBytes = decodeDsseBase64(payloadIt->get_ref<const std::string &>());
        sigBytes = decodeDsseBase64(sigB64It->get_ref<const std::string &>());
    } catch (...) {
        return std::nullopt;
    }

    std::string paeBytes = dssePae(LAUT_PAYLOAD_TYPE, payloadBytes);

    // Find a configured trusted key whose cryptographic verification succeeds.
    const LautPublicKey * matchedKey = nullptr;
    for (const auto & key : publicKeys) {
        try {
            if (key.verifyPae(paeBytes, sigBytes)) {
                matchedKey = &key;
                break;
            }
        } catch (...) {
            continue;
        }
    }
    if (!matchedKey)
        return std::nullopt;

    auto stmtOpt = parseLautJsonUnique(payloadBytes);
    if (!stmtOpt || !stmtOpt->is_object())
        return std::nullopt;
    const auto & stmt = *stmtOpt;

    if (auto it = stmt.find("_type"); it == stmt.end() || !it->is_string()
                                      || it->get_ref<const std::string &>() != LAUT_STATEMENT_TYPE)
        return std::nullopt;
    if (auto it = stmt.find("predicateType");
        it == stmt.end() || !it->is_string() || it->get_ref<const std::string &>() != LAUT_PREDICATE_TYPE)
        return std::nullopt;

    auto predIt = stmt.find("predicate");
    if (predIt == stmt.end() || !predIt->is_object())
        return std::nullopt;
    auto bdIt = predIt->find("buildDefinition");
    auto rdIt = predIt->find("runDetails");
    if (bdIt == predIt->end() || !bdIt->is_object() || rdIt == predIt->end() || !rdIt->is_object())
        return std::nullopt;

    auto btIt = bdIt->find("buildType");
    if (btIt == bdIt->end() || !btIt->is_string() || btIt->get_ref<const std::string &>() != LAUT_IA_DIRECT_BUILD_TYPE)
        return std::nullopt;

    auto epIt = bdIt->find("externalParameters");
    if (epIt == bdIt->end() || !epIt->is_object())
        return std::nullopt;
    for (auto & [k, _] : epIt->items()) {
        if (k != "resolvedInput" && k != "criticalFeatures")
            return std::nullopt;
    }

    // Critical features: absent, null, or [] are accepted; any non-empty or
    // malformed marker list causes the entire claim to be declined.
    if (auto cfIt = epIt->find("criticalFeatures"); cfIt != epIt->end() && !cfIt->is_null()) {
        if (!cfIt->is_array() || !cfIt->empty())
            return std::nullopt;
    }

    auto riIt = epIt->find("resolvedInput");
    if (riIt == epIt->end() || !validateIdentityResource(*riIt))
        return std::nullopt;
    const auto & riDigest = riIt->at("digest");
    auto modIt = riDigest.find(std::string(LAUT_IA_DRV_MODULO_SCHEME));
    if (modIt == riDigest.end() || !modIt->is_string())
        return std::nullopt;
    const auto & claimedHash = modIt->get_ref<const std::string &>();
    if (!isLowercaseHexOfLen(claimedHash, 64))
        return std::nullopt;
    if (!expectedDrvModuloHashHex.empty() && claimedHash != expectedDrvModuloHashHex)
        return std::nullopt;

    // Validate runDetails: builder.id MUST match the verifying key.
    auto builderIt = rdIt->find("builder");
    auto metaIt = rdIt->find("metadata");
    if (builderIt == rdIt->end() || !builderIt->is_object() || metaIt == rdIt->end() || !metaIt->is_object())
        return std::nullopt;
    auto bidIt = builderIt->find("id");
    if (bidIt == builderIt->end() || !bidIt->is_string()
        || bidIt->get_ref<const std::string &>() != matchedKey->builderId())
        return std::nullopt;
    if (auto verIt = builderIt->find("version"); verIt != builderIt->end() && !verIt->is_null()) {
        if (!verIt->is_object())
            return std::nullopt;
        for (auto & [_, v] : verIt->items()) {
            if (!v.is_string())
                return std::nullopt;
        }
    }
    auto invIt = metaIt->find("invocationId");
    if (invIt == metaIt->end() || !invIt->is_string() || !isLowercaseHexOfLen(invIt->get_ref<const std::string &>(), 32))
        return std::nullopt;

    auto subjIt = stmt.find("subject");
    if (subjIt == stmt.end() || !subjIt->is_array() || subjIt->empty())
        return std::nullopt;

    std::set<std::string> seenOutputNames;
    std::map<StorePath, ref<NarInfo>> parsedOutputs;
    for (const auto & subject : *subjIt) {
        if (!validateIdentityResource(subject))
            return std::nullopt;
        auto nameIt = subject.find("name");
        if (nameIt == subject.end() || !nameIt->is_string())
            return std::nullopt;
        const auto & outName = nameIt->get_ref<const std::string &>();
        if (outName.empty() || !seenOutputNames.insert(outName).second)
            return std::nullopt;

        auto niOpt = parseSubjectToNarInfo(subject, store, bundleLine);
        if (!niOpt)
            return std::nullopt;
        parsedOutputs.insert_or_assign((*niOpt)->path, *niOpt);
    }

    return VerifiedLautIaBundle{
        .bundleLine = std::string(bundleLine),
        .outputs = std::move(parsedOutputs),
    };
}

std::map<StorePath, ref<NarInfo>> verifyLautIaDirectCollection(
    std::string_view expectedDrvModuloHashHex,
    std::string_view jsonlBody,
    const StoreDirConfig & store,
    const LautPublicKeys & publicKeys)
{
    std::map<StorePath, ref<NarInfo>> result;
    if (jsonlBody.size() > LAUT_MAX_OBJECT_BYTES)
        return result;

    size_t pos = 0;
    while (pos < jsonlBody.size()) {
        size_t eol = jsonlBody.find('\n', pos);
        if (eol == std::string_view::npos)
            eol = jsonlBody.size();
        auto line = trim(jsonlBody.substr(pos, eol - pos));
        pos = eol + 1;
        if (line.empty())
            continue;

        auto verified = verifyLautIaDirectBundleLine(expectedDrvModuloHashHex, line, store, publicKeys);
        if (!verified)
            continue;
        for (auto & [path, narInfo] : verified->outputs) {
            auto it = result.find(path);
            if (it == result.end()) {
                result.emplace(path, narInfo);
            } else {
                // Keep any additional trusted bundles on matching outputs.
                if (it->second->narHash == narInfo->narHash && it->second->narSize == narInfo->narSize
                    && it->second->references == narInfo->references) {
                    it->second->lautBundles.insert(verified->bundleLine);
                }
            }
        }
    }
    return result;
}

bool verifyLautBundleForPathInfo(
    const ValidPathInfo & info,
    std::string_view bundleLine,
    const StoreDirConfig & store,
    const LautPublicKeys & publicKeys)
{
    auto verified = verifyLautIaDirectBundleLine("", bundleLine, store, publicKeys);
    if (!verified)
        return false;
    auto it = verified->outputs.find(info.path);
    if (it == verified->outputs.end())
        return false;
    const auto & claimed = *it->second;
    return claimed.narHash == info.narHash && claimed.narSize == info.narSize
           && claimed.references == info.references && claimed.ca == info.ca;
}

std::string mergeLautJsonlCollection(
    std::optional<std::string_view> existingBody, const std::vector<std::string> & newLines)
{
    std::vector<std::pair<nlohmann::json, std::string>> entries;
    std::string out;

    auto addExisting = [&](std::string_view rawLine) {
        auto trimmed = trim(rawLine);
        if (trimmed.empty())
            return;
        if (auto parsed = parseLautJsonUnique(trimmed)) {
            entries.emplace_back(std::move(*parsed), std::string(trimmed));
        } else {
            // Preserve unknown lines verbatim (matching laut's openness principle).
            entries.emplace_back(nlohmann::json(), std::string(trimmed));
        }
    };

    if (existingBody) {
        size_t pos = 0;
        while (pos < existingBody->size()) {
            size_t eol = existingBody->find('\n', pos);
            if (eol == std::string_view::npos)
                eol = existingBody->size();
            addExisting(existingBody->substr(pos, eol - pos));
            pos = eol + 1;
        }
    }

    for (const auto & raw : newLines) {
        auto parsed = parseLautJsonUnique(raw);
        if (!parsed)
            continue;
        bool dup = std::ranges::any_of(entries, [&](const auto & e) { return !e.first.is_null() && e.first == *parsed; });
        if (!dup)
            entries.emplace_back(std::move(*parsed), parsed->dump());
    }

    for (const auto & [_, line] : entries) {
        out.append(line);
        out.push_back('\n');
    }
    return out;
}

} // namespace nix
