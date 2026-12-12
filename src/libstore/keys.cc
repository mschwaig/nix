#include "nix/util/file-system.hh"
#include "nix/store/globals.hh"
#include "nix/store/keys.hh"
#include "nix/util/system-error.hh"
#include "nix/util/logging.hh"

namespace nix {

PublicKeys getDefaultPublicKeys()
{
    PublicKeys publicKeys;

    // FIXME: filter duplicates

    for (const auto & s : settings.trustedPublicKeys.get()) {
        try {
            PublicKey key(s);
            publicKeys.emplace(key.name, key);
        } catch (Error & e) {
            // Do not warn if `s` is a valid algorithm-typed laut public key
            // (e.g. ECDSA P-384), which is loaded by `getDefaultLautPublicKeys()`.
            try {
                (void) LautPublicKey::parse(s);
            } catch (Error &) {
                auto name = s.substr(0, s.find(':'));
                warn("ignoring unsupported or invalid trusted public key '%s'", name);
            }
        }
    }

    for (const auto & secretKeyFile : settings.secretKeyFiles.get()) {
        try {
            SecretKey secretKey(readFile(secretKeyFile));
            publicKeys.emplace(secretKey.name, secretKey.toPublicKey());
        } catch (SystemError & e) {
            /* Ignore unreadable key files. That's normal in a
               multi-user installation. */
        } catch (Error & e) {
            try {
                (void) LautSecretKey::parse(readFile(secretKeyFile));
            } catch (Error &) {
                warn("ignoring unsupported or invalid secret key file '%s'", secretKeyFile);
            }
        }
    }

    return publicKeys;
}

LautPublicKeys getDefaultLautPublicKeys()
{
    LautPublicKeys keys;

    auto addUnique = [&](LautPublicKey k) {
        for (const auto & existing : keys) {
            if (existing.algorithm == k.algorithm && existing.spkiDer == k.spkiDer)
                return;
        }
        keys.push_back(std::move(k));
    };

    for (const auto & s : settings.trustedPublicKeys.get()) {
        try {
            addUnique(LautPublicKey::parse(s));
        } catch (Error &) {
        }
    }

    for (const auto & secretKeyFile : settings.secretKeyFiles.get()) {
        try {
            addUnique(LautSecretKey::parse(readFile(secretKeyFile)).toPublicKey());
        } catch (SystemError &) {
        } catch (Error &) {
        }
    }

    return keys;
}

} // namespace nix
