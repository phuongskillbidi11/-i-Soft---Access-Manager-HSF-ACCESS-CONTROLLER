// Groups, operators and settings in the store, and what sign-in makes of them.
#include "Auth.h"
#include "NodeStore.h"
#include "Secret.h"
#include "TempDir.h"
#include "check.h"
#include "hsf/SqlDatabase.h"
#include "hsf/security/PasswordHash.h"

namespace {

struct Fixture {
  nmtest::TempDir dir;
  std::string key;
  int64_t now = 1000;
  nm::NodeStore store{[this] { return now; }};
  nm::Auth auth{store, [this] { return now; }};

  Fixture() {
    std::string error;
    nm::LoadOrCreateKey(dir.File("secret.key"), key, error);
    NM_CHECK(store.Open(dir.File("nodes.db"), key, error));
  }
  nm::Node Add(const std::string& ip) {
    nm::Node node;
    std::string error;
    NM_CHECK(store.Add(ip, 8080, "n-" + ip, "1.0.0", node, error));
    return node;
  }
};

}  // namespace

NM_TEST(groups_hold_nodes_and_survive_a_reopen) {
  Fixture f;
  const nm::Node a = f.Add("10.0.0.1");
  const nm::Node b = f.Add("10.0.0.2");
  const nm::Node c = f.Add("10.0.0.3");

  nm::Group plant, gate;
  std::string error;
  NM_CHECK(f.store.AddGroup("Plant 2", "north side", plant, error));
  NM_CHECK(f.store.AddGroup("Gate", "", gate, error));
  NM_CHECK(!f.store.AddGroup("plant 2", "", gate, error));  // names differ only in case
  NM_CHECK_EQ(error, std::string("DUPLICATE"));

  NM_CHECK_EQ(f.store.SetGroup({a.id, b.id, 999}, plant.id), 2);  // unknown id skipped
  NM_CHECK_EQ(f.store.SetGroup({a.id}, plant.id), 0);             // already there
  NM_CHECK_EQ(f.store.SetGroup({a.id}, 12345), -1);               // no such group
  f.store.RecordPoll(a.id, true, "1.0.0");

  std::vector<nm::Group> groups = f.store.Groups();
  NM_CHECK_EQ(groups.size(), size_t{2});
  NM_CHECK_EQ(groups[0].name, std::string("Gate"));  // by name
  NM_CHECK_EQ(groups[1].total, size_t{2});
  NM_CHECK_EQ(groups[1].online, size_t{1});

  size_t total = 0;
  NM_CHECK_EQ(f.store.List("", 0, 50, total, "", false, plant.id).size(), size_t{2});
  NM_CHECK_EQ(f.store.List("", 0, 50, total, "", false, 0).size(), size_t{1});  // in no group
  NM_CHECK_EQ(f.store.List("", 0, 50, total).size(), size_t{3});

  NM_CHECK(f.store.UpdateGroup(plant.id, "Plant 3", "moved", error));
  NM_CHECK(!f.store.UpdateGroup(plant.id, "GATE", "", error));
  NM_CHECK_EQ(error, std::string("DUPLICATE"));
  NM_CHECK(!f.store.UpdateGroup(777, "x", "", error));
  NM_CHECK_EQ(error, std::string("NOT_FOUND"));

  f.store.Close();
  nm::NodeStore again;
  NM_CHECK(again.Open(f.dir.File("nodes.db"), f.key, error));
  nm::Node loaded;
  NM_CHECK(again.Get(b.id, loaded));
  NM_CHECK_EQ(loaded.groupId, plant.id);
  NM_CHECK_EQ(again.Groups()[1].name, std::string("Plant 3"));

  // Removing a group keeps its nodes, in no group.
  NM_CHECK(again.RemoveGroup(plant.id));
  NM_CHECK(!again.RemoveGroup(plant.id));
  NM_CHECK(again.Get(b.id, loaded));
  NM_CHECK_EQ(loaded.groupId, int64_t{0});
  NM_CHECK_EQ(again.List("", 0, 50, total).size(), size_t{3});
  (void)c;
}

NM_TEST(operators_keep_at_least_one_administrator) {
  Fixture f;
  std::string error;
  nm::Operator admin, viewer, second;
  NM_CHECK(!f.store.HasAdmin());
  NM_CHECK(f.store.AddOperator("admin", "h1", "admin", admin, error));
  NM_CHECK(f.store.AddOperator("guard", "h2", "viewer", viewer, error));
  NM_CHECK(!f.store.AddOperator("guard", "h3", "viewer", second, error));
  NM_CHECK_EQ(error, std::string("DUPLICATE"));
  NM_CHECK(f.store.HasAdmin());

  // The only administrator cannot be demoted, disabled or removed.
  NM_CHECK(!f.store.UpdateOperator(admin.id, "viewer", true, error));
  NM_CHECK_EQ(error, std::string("LAST_ADMIN"));
  NM_CHECK(!f.store.UpdateOperator(admin.id, "admin", false, error));
  NM_CHECK(!f.store.RemoveOperator(admin.id, error));
  NM_CHECK_EQ(error, std::string("LAST_ADMIN"));

  // With a second one, it can.
  NM_CHECK(f.store.UpdateOperator(viewer.id, "admin", true, error));
  NM_CHECK(f.store.UpdateOperator(admin.id, "operator", true, error));
  NM_CHECK(f.store.RemoveOperator(admin.id, error));
  NM_CHECK(!f.store.RemoveOperator(viewer.id, error));
  NM_CHECK_EQ(f.store.Operators().size(), size_t{1});

  f.now = 2000;
  f.store.RecordLogin(viewer.id);
  f.store.Close();
  nm::NodeStore again;
  NM_CHECK(again.Open(f.dir.File("nodes.db"), f.key, error));
  nm::Operator loaded;
  std::string hash;
  NM_CHECK(again.FindOperator("guard", loaded, hash));
  NM_CHECK_EQ(loaded.role, std::string("admin"));
  NM_CHECK_EQ(loaded.lastLoginAt, int64_t{2000});
  NM_CHECK_EQ(hash, std::string("h2"));
}

NM_TEST(operators_take_over_the_account_of_an_older_database) {
  nmtest::TempDir dir;
  std::string key, error;
  nm::LoadOrCreateKey(dir.File("secret.key"), key, error);
  NM_CHECK(hsf::PasswordHash::Initialise());
  const std::string hash = hsf::PasswordHash::Hash("old-password");
  {
    // What the first version wrote: one account in its own table, nodes without a group.
    hsf::SqlDatabase old;
    NM_CHECK(old.Open(dir.File("nodes.db"), false, error));
    NM_CHECK(old.Execute("CREATE TABLE nodes (id INTEGER PRIMARY KEY, uid TEXT NOT NULL DEFAULT '', name TEXT NOT NULL "
                         "DEFAULT '', ip TEXT NOT NULL, port INTEGER NOT NULL, username TEXT NOT NULL DEFAULT '', "
                         "password_enc TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', state TEXT NOT NULL "
                         "DEFAULT 'unknown', auth_state TEXT NOT NULL DEFAULT 'none', last_seen_at INTEGER NOT NULL "
                         "DEFAULT 0, created_at INTEGER NOT NULL, UNIQUE (ip, port));"
                         "CREATE TABLE admin (id INTEGER PRIMARY KEY CHECK (id = 1), username TEXT NOT NULL, "
                         "password_hash TEXT NOT NULL);",
                         {})
                 .ok);
    NM_CHECK(old.Execute("INSERT INTO nodes (name, ip, port, created_at) VALUES ('Gate', '10.0.0.9', 8080, 5)", {}).ok);
    NM_CHECK(old.Execute("INSERT INTO admin (id, username, password_hash) VALUES (1, 'admin', ?)",
                         {hsf::SqlValue::Text(hash)})
                 .ok);
    old.Close();
  }

  for (int round = 0; round < 2; ++round) {  // the second open finds it already migrated
    nm::NodeStore store;
    NM_CHECK(store.Open(dir.File("nodes.db"), key, error));
    nm::Auth auth(store);
    NM_CHECK(auth.Init("", error));
    NM_CHECK(!auth.Login("admin", "old-password", "1.1.1.1").empty());
    NM_CHECK_EQ(store.Operators().size(), size_t{1});
    NM_CHECK_EQ(store.Operators()[0].role, std::string("admin"));
    NM_CHECK_EQ(store.All().size(), size_t{1});
    if (round == 0) NM_CHECK_EQ(store.All()[0].groupId, int64_t{0});
    nm::Group group;
    NM_CHECK(store.AddGroup("G" + std::to_string(round), "", group, error));
    NM_CHECK_EQ(store.SetGroup({store.All()[0].id}, group.id), 1);
    store.Close();
  }
}

NM_TEST(auth_sessions_follow_the_operator) {
  Fixture f;
  std::string error;
  NM_CHECK(f.auth.Init("hunter2-admin", error));
  nm::Operator guard;
  NM_CHECK(f.store.AddOperator("guard", hsf::PasswordHash::Hash("guard-pass"), "viewer", guard, error));

  const std::string session = f.auth.Login("guard", "guard-pass", "1.1.1.1");
  NM_CHECK(!session.empty());
  nm::Operator who;
  NM_CHECK(f.auth.Who(session, who));
  NM_CHECK_EQ(who.role, std::string("viewer"));
  NM_CHECK_EQ(who.lastLoginAt, f.now);

  // A new role applies to the session that is already open.
  NM_CHECK(f.store.UpdateOperator(guard.id, "operator", true, error));
  NM_CHECK(f.auth.Who(session, who));
  NM_CHECK_EQ(who.role, std::string("operator"));

  // Disabled: the open session stops working and signing in is refused.
  NM_CHECK(f.store.UpdateOperator(guard.id, "operator", false, error));
  NM_CHECK(!f.auth.Check(session));
  NM_CHECK(f.auth.Login("guard", "guard-pass", "1.1.1.1").empty());
  NM_CHECK(f.store.UpdateOperator(guard.id, "operator", true, error));
  NM_CHECK(f.auth.Check(session));

  const std::string other = f.auth.Login("guard", "guard-pass", "1.1.1.1");
  f.auth.DropSessions(guard.id, other);
  NM_CHECK(!f.auth.Check(session));
  NM_CHECK(f.auth.Check(other));

  NM_CHECK(f.store.RemoveOperator(guard.id, error));
  NM_CHECK(!f.auth.Check(other));

  NM_CHECK_EQ(nm::Auth::Rank("admin"), 3);
  NM_CHECK_EQ(nm::Auth::Rank("root"), 0);
}

NM_TEST(auth_start_up_password_brings_the_admin_back) {
  Fixture f;
  std::string error;
  NM_CHECK(f.auth.Init("first-password", error));
  nm::Operator admin, boss;
  std::string hash;
  NM_CHECK(f.store.FindOperator("admin", admin, hash));
  NM_CHECK(f.store.AddOperator("boss", hsf::PasswordHash::Hash("boss-pass"), "admin", boss, error));
  NM_CHECK(f.store.UpdateOperator(admin.id, "viewer", false, error));
  NM_CHECK(f.auth.Login("admin", "first-password", "1.1.1.1").empty());

  NM_CHECK(f.auth.Init("second-password", error));
  NM_CHECK(!f.auth.Login("admin", "second-password", "1.1.1.1").empty());
  NM_CHECK(f.store.FindOperator("admin", admin, hash));
  NM_CHECK_EQ(admin.role, std::string("admin"));
  NM_CHECK_EQ(f.store.Operators().size(), size_t{2});
}

NM_TEST(settings_are_kept_and_applied) {
  Fixture f;
  std::string error;
  nm::Settings settings = f.store.GetSettings();
  NM_CHECK_EQ(settings.pollIntervalSec, 0);
  NM_CHECK_EQ(settings.missesBeforeOffline, 2);
  NM_CHECK_EQ(settings.sessionMinutes, 480);
  NM_CHECK_EQ(settings.eventRetention, 5000);

  settings.pollIntervalSec = 30;
  settings.missesBeforeOffline = 4;
  settings.sessionMinutes = 10;
  settings.eventRetention = 100;
  NM_CHECK(f.store.SetSettings(settings));

  // Offline only after the fourth miss now.
  const nm::Node node = f.Add("10.0.0.1");
  f.store.RecordPoll(node.id, true, "1.0.0");
  nm::Node loaded;
  for (int i = 0; i < 3; ++i) f.store.RecordPoll(node.id, false, "");
  NM_CHECK(f.store.Get(node.id, loaded));
  NM_CHECK_EQ(loaded.state, std::string("online"));
  f.store.RecordPoll(node.id, false, "");
  NM_CHECK(f.store.Get(node.id, loaded));
  NM_CHECK_EQ(loaded.state, std::string("offline"));

  // A sign-in lasts ten minutes now.
  NM_CHECK(f.auth.Init("hunter2-admin", error));
  const std::string session = f.auth.Login("admin", "hunter2-admin", "1.1.1.1");
  f.now += 10 * 60 - 1;
  NM_CHECK(f.auth.Check(session));
  f.now += 1;
  NM_CHECK(!f.auth.Check(session));

  // The history is cut to the lines kept.
  for (int i = 0; i < 150; ++i) f.store.Rename(node.id, "name-" + std::to_string(i));
  size_t total = 0;
  f.store.Events("", "", 0, 10, total);
  NM_CHECK(total > 100);
  settings.eventRetention = 120;  // longer: nothing is cut
  NM_CHECK(f.store.SetSettings(settings));
  size_t after = 0;
  f.store.Events("", "", 0, 10, after);
  NM_CHECK_EQ(after, total);
  settings.eventRetention = 100;
  f.store.Rename(node.id, "one-more");
  settings.eventRetention = 100;
  NM_CHECK(f.store.SetSettings(settings));

  f.store.Close();
  nm::NodeStore again;
  NM_CHECK(again.Open(f.dir.File("nodes.db"), f.key, error));
  NM_CHECK_EQ(again.GetSettings().pollIntervalSec, 30);
  NM_CHECK_EQ(again.GetSettings().missesBeforeOffline, 4);
  NM_CHECK_EQ(again.GetSettings().eventRetention, 100);
}

NM_TEST(nodes_sit_on_one_position_of_a_plan) {
  Fixture f;
  const nm::Node a = f.Add("10.0.0.1");
  const nm::Node b = f.Add("10.0.0.2");
  nm::Node loaded;
  NM_CHECK(f.store.Place(a.id, "nm2", 5));
  NM_CHECK(f.store.Place(b.id, "nm2", 5));  // b takes the position; a is off the plan
  NM_CHECK(!f.store.Place(999, "nm2", 1));
  NM_CHECK(f.store.Get(a.id, loaded));
  NM_CHECK_EQ(loaded.map, std::string(""));
  NM_CHECK_EQ(loaded.slot, 0);
  NM_CHECK(f.store.Place(a.id, "nm1", 5));  // same number on another plan is another position

  std::string error;
  f.store.Close();
  nm::NodeStore again;
  NM_CHECK(again.Open(f.dir.File("nodes.db"), f.key, error));
  NM_CHECK(again.Get(b.id, loaded));
  NM_CHECK_EQ(loaded.map, std::string("nm2"));
  NM_CHECK_EQ(loaded.slot, 5);
  NM_CHECK(again.Get(a.id, loaded));
  NM_CHECK_EQ(loaded.map, std::string("nm1"));

  NM_CHECK(again.Place(b.id, "", 7));  // off the plans: the number is dropped too
  NM_CHECK(again.Get(b.id, loaded));
  NM_CHECK_EQ(loaded.slot, 0);
}
