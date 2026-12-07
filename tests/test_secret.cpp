#include <fstream>

#include "Secret.h"
#include "TempDir.h"
#include "check.h"

NM_TEST(secret_round_trip) {
  nmtest::TempDir dir;
  std::string key, error;
  NM_CHECK(nm::LoadOrCreateKey(dir.File("secret.key"), key, error));
  NM_CHECK_EQ(key.size(), size_t{32});

  const std::string cipher = nm::Encrypt(key, "p@ss word");
  NM_CHECK(cipher.find("p@ss") == std::string::npos);
  std::string plain;
  NM_CHECK(nm::Decrypt(key, cipher, plain));
  NM_CHECK_EQ(plain, std::string("p@ss word"));

  // An empty password is still a valid value to store.
  NM_CHECK(nm::Decrypt(key, nm::Encrypt(key, ""), plain));
  NM_CHECK(plain.empty());
}

NM_TEST(secret_key_is_stable_across_loads) {
  nmtest::TempDir dir;
  std::string first, second, error;
  NM_CHECK(nm::LoadOrCreateKey(dir.File("secret.key"), first, error));
  NM_CHECK(nm::LoadOrCreateKey(dir.File("secret.key"), second, error));
  NM_CHECK(first == second);
}

NM_TEST(secret_rejects_wrong_key_and_tampering) {
  nmtest::TempDir dir;
  std::string key, other, error;
  NM_CHECK(nm::LoadOrCreateKey(dir.File("a.key"), key, error));
  NM_CHECK(nm::LoadOrCreateKey(dir.File("b.key"), other, error));

  std::string cipher = nm::Encrypt(key, "hello");
  std::string plain;
  NM_CHECK(!nm::Decrypt(other, cipher, plain));

  std::string altered = cipher;
  altered.back() = altered.back() == '0' ? '1' : '0';
  NM_CHECK(!nm::Decrypt(key, altered, plain));
  NM_CHECK(!nm::Decrypt(key, "hello", plain));
  NM_CHECK(!nm::Decrypt(key, "v1$zz$zz", plain));
}

NM_TEST(secret_same_text_encrypts_differently) {
  nmtest::TempDir dir;
  std::string key, error;
  NM_CHECK(nm::LoadOrCreateKey(dir.File("secret.key"), key, error));
  NM_CHECK(nm::Encrypt(key, "same") != nm::Encrypt(key, "same"));
}

NM_TEST(secret_rejects_short_key_file) {
  nmtest::TempDir dir;
  {
    std::ofstream out(dir.File("bad.key"), std::ios::binary);
    out << "12345";
  }
  std::string key, error;
  NM_CHECK(!nm::LoadOrCreateKey(dir.File("bad.key"), key, error));
  NM_CHECK(!error.empty());
}
