#include "Secret.h"

#include <filesystem>
#include <fstream>
#include <vector>

#include <sodium.h>

namespace nm {
namespace {

std::string ToHex(const unsigned char* data, size_t size) {
  std::string hex(size * 2 + 1, '\0');
  sodium_bin2hex(hex.data(), hex.size(), data, size);
  hex.resize(size * 2);
  return hex;
}

bool FromHex(const std::string& hex, std::vector<unsigned char>& out) {
  if (hex.size() % 2 != 0) return false;
  out.assign(hex.size() / 2, 0);
  size_t written = 0;
  if (sodium_hex2bin(out.data(), out.size(), hex.data(), hex.size(), nullptr, &written, nullptr) != 0) return false;
  return written == out.size();
}

}  // namespace

bool LoadOrCreateKey(const std::string& path, std::string& key, std::string& error) {
  if (sodium_init() < 0) {
    error = "libsodium failed to initialise";
    return false;
  }

  std::error_code ec;
  if (std::filesystem::exists(path, ec)) {
    std::ifstream in(path, std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (!in.good() && !in.eof()) {
      error = "cannot read key file " + path;
      return false;
    }
    if (data.size() != crypto_secretbox_KEYBYTES) {
      error = "key file " + path + " is not " + std::to_string(crypto_secretbox_KEYBYTES) + " bytes";
      return false;
    }
    key = data;
    return true;
  }

  unsigned char fresh[crypto_secretbox_KEYBYTES];
  randombytes_buf(fresh, sizeof fresh);
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(fresh), sizeof fresh);
  out.close();
  if (!out) {
    error = "cannot write key file " + path;
    return false;
  }
  // Owner-only where the platform has the notion; a no-op on Windows.
  std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                               std::filesystem::perm_options::replace, ec);
  key.assign(reinterpret_cast<const char*>(fresh), sizeof fresh);
  sodium_memzero(fresh, sizeof fresh);
  return true;
}

std::string Encrypt(const std::string& key, const std::string& plain) {
  if (key.size() != crypto_secretbox_KEYBYTES) return std::string();
  unsigned char nonce[crypto_secretbox_NONCEBYTES];
  randombytes_buf(nonce, sizeof nonce);
  std::vector<unsigned char> cipher(plain.size() + crypto_secretbox_MACBYTES);
  crypto_secretbox_easy(cipher.data(), reinterpret_cast<const unsigned char*>(plain.data()), plain.size(), nonce,
                        reinterpret_cast<const unsigned char*>(key.data()));
  return "v1$" + ToHex(nonce, sizeof nonce) + "$" + ToHex(cipher.data(), cipher.size());
}

bool Decrypt(const std::string& key, const std::string& text, std::string& plain) {
  if (key.size() != crypto_secretbox_KEYBYTES) return false;
  if (text.compare(0, 3, "v1$") != 0) return false;
  const size_t split = text.find('$', 3);
  if (split == std::string::npos) return false;

  std::vector<unsigned char> nonce;
  std::vector<unsigned char> cipher;
  if (!FromHex(text.substr(3, split - 3), nonce) || nonce.size() != crypto_secretbox_NONCEBYTES) return false;
  if (!FromHex(text.substr(split + 1), cipher) || cipher.size() < crypto_secretbox_MACBYTES) return false;

  std::vector<unsigned char> out(cipher.size() - crypto_secretbox_MACBYTES + 1);
  if (crypto_secretbox_open_easy(out.data(), cipher.data(), cipher.size(), nonce.data(),
                                 reinterpret_cast<const unsigned char*>(key.data())) != 0) {
    return false;
  }
  plain.assign(reinterpret_cast<const char*>(out.data()), cipher.size() - crypto_secretbox_MACBYTES);
  return true;
}

}  // namespace nm
