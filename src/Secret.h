// Encryption of the node passwords the server has to keep.
//
// The key is 32 random bytes in its own file, outside the database: a copy of
// nodes.db alone does not reveal any node password.
#pragma once

#include <string>

namespace nm {

// Reads the key from `path`, creating the file with fresh random bytes when it
// does not exist. An existing file of the wrong size is an error, never
// silently replaced -- replacing it would orphan every stored password.
bool LoadOrCreateKey(const std::string& path, std::string& key, std::string& error);

// "v1$<nonce hex>$<ciphertext hex>". A fresh nonce every call, so the same
// plaintext never encrypts to the same text twice.
std::string Encrypt(const std::string& key, const std::string& plain);

// False on a wrong key, altered text, or text that is not in the v1 format.
bool Decrypt(const std::string& key, const std::string& text, std::string& plain);

}  // namespace nm
