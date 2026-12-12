#pragma once
///@file

#include "nix/util/signature/laut.hh"
#include "nix/util/signature/local-keys.hh"

namespace nix {

PublicKeys getDefaultPublicKeys();
LautPublicKeys getDefaultLautPublicKeys();

}
