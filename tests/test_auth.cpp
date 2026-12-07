#include "Auth.h"
#include "Secret.h"
#include "TempDir.h"
#include "check.h"

namespace {

struct Fixture {
  nmtest::TempDir dir;
  std::string key;
  nm::NodeStore store;
  int64_t now = 10000;
  nm::Auth auth{store, [this] { return now; }};
  Fixture() {
    std::string error;
    nm::LoadOrCreateKey(dir.File("secret.key"), key, error);
    NM_CHECK(store.Open(dir.File("nodes.db"), key, error));
  }
};

}  // namespace

NM_TEST(auth_requires_an_admin) {
  Fixture f;
  std::string error;
  NM_CHECK(!f.auth.Init("", error));
  NM_CHECK_EQ(error, std::string("NO_ADMIN"));
  NM_CHECK(f.auth.Init("hunter2", error));
  // A later start without the variable keeps the stored account.
  nm::Auth second(f.store);
  NM_CHECK(second.Init("", error));
  NM_CHECK(!second.Login("admin", "hunter2", "1.1.1.1").empty());
}

NM_TEST(auth_login_logout_and_expiry) {
  Fixture f;
  std::string error;
  NM_CHECK(f.auth.Init("hunter2", error));
  NM_CHECK(f.auth.Login("admin", "wrong", "1.1.1.1").empty());
  NM_CHECK(f.auth.Login("root", "hunter2", "1.1.1.1").empty());

  const std::string session = f.auth.Login("admin", "hunter2", "1.1.1.1");
  NM_CHECK_EQ(session.size(), size_t{64});
  NM_CHECK(f.auth.Check(session));
  NM_CHECK(!f.auth.Check(""));
  NM_CHECK(!f.auth.Check("not-a-session"));

  f.now += 8 * 3600 - 1;
  NM_CHECK(f.auth.Check(session));
  f.now += 1;
  NM_CHECK(!f.auth.Check(session));

  const std::string again = f.auth.Login("admin", "hunter2", "1.1.1.1");
  f.auth.Logout(again);
  NM_CHECK(!f.auth.Check(again));
}

NM_TEST(auth_limits_failed_attempts_per_address) {
  Fixture f;
  std::string error;
  NM_CHECK(f.auth.Init("hunter2", error));
  for (int i = 0; i < 5; ++i) NM_CHECK(f.auth.Login("admin", "wrong", "2.2.2.2").empty());
  // Sixth attempt: refused even though the password is right.
  NM_CHECK(f.auth.Login("admin", "hunter2", "2.2.2.2").empty());
  // Another address is unaffected.
  NM_CHECK(!f.auth.Login("admin", "hunter2", "3.3.3.3").empty());
  f.now += 5 * 60;
  NM_CHECK(!f.auth.Login("admin", "hunter2", "2.2.2.2").empty());
}
