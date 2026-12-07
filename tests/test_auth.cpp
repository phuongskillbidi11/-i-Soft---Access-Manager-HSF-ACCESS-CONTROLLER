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

NM_TEST(auth_sessions_survive_a_restart) {
  Fixture f;
  std::string error;
  NM_CHECK(f.auth.Init("hunter2", error));
  const std::string kept = f.auth.Login("admin", "hunter2", "1.1.1.1");
  const std::string signedOut = f.auth.Login("admin", "hunter2", "1.1.1.1");
  f.auth.Logout(signedOut);

  // The database holds the session, but not its id.
  const auto stored = f.store.LiveSessions(f.now);
  NM_CHECK_EQ(stored.size(), size_t{1});
  NM_CHECK(stored[0].key != kept);
  NM_CHECK_EQ(stored[0].expiry, f.now + 8 * 3600);

  // A new server on the same data: the open session still works, the closed one does not.
  nm::Auth second(f.store, [&f] { return f.now; });
  NM_CHECK(!second.Check(kept));          // not before it has started
  NM_CHECK(second.Init("", error));
  NM_CHECK(second.Check(kept));
  NM_CHECK(!second.Check(signedOut));
  nm::Operator who;
  NM_CHECK(second.Who(kept, who));
  NM_CHECK_EQ(who.username, std::string("admin"));

  // It still ends when it would have, also across a restart.
  f.now += 8 * 3600;
  nm::Auth third(f.store, [&f] { return f.now; });
  NM_CHECK(third.Init("", error));
  NM_CHECK(!third.Check(kept));
  NM_CHECK(f.store.LiveSessions(f.now).empty());

  // Signing the operator out everywhere reaches the stored ones too.
  const std::string a = third.Login("admin", "hunter2", "1.1.1.1");
  const std::string b = third.Login("admin", "hunter2", "1.1.1.1");
  third.DropSessions(1, a);
  nm::Auth fourth(f.store, [&f] { return f.now; });
  NM_CHECK(fourth.Init("", error));
  NM_CHECK(fourth.Check(a));
  NM_CHECK(!fourth.Check(b));
}
