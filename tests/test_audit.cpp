#include <fstream>
#include <iterator>

#include "NodeStore.h"
#include "Secret.h"
#include "TempDir.h"
#include "check.h"

namespace {

struct Fixture {
  nmtest::TempDir dir;
  std::string key;
  int64_t now = 1000;
  nm::NodeStore store{[this] { return now; }};

  Fixture() {
    std::string error;
    nm::LoadOrCreateKey(dir.File("secret.key"), key, error);
    NM_CHECK(store.Open(dir.File("nodes.db"), key, error));
  }
};

nm::AuditEntry Line(const std::string& op, const std::string& action, const std::string& target) {
  nm::AuditEntry entry;
  entry.op = op;
  entry.action = action;
  entry.target = target;
  entry.address = "127.0.0.1";
  return entry;
}

}  // namespace

NM_TEST(audit_keeps_newest_and_searches) {
  Fixture f;
  f.store.AddAudit(Line("admin", "node_added", "Gate 1"));
  f.now = 1010;
  f.store.AddAudit(Line("admin", "node_renamed", "Gate A"));
  f.now = 1020;
  f.store.AddAudit(Line("guard", "login", ""));

  size_t total = 0;
  auto list = f.store.AuditList("", 0, 10, total);
  NM_CHECK_EQ(total, size_t{3});
  NM_CHECK_EQ(list[0].action, std::string("login"));       // newest first
  NM_CHECK_EQ(list[0].at, int64_t{1020});
  NM_CHECK_EQ(list[2].action, std::string("node_added"));
  NM_CHECK_EQ(f.store.AuditList("rename", 0, 10, total).size(), size_t{1});
  NM_CHECK_EQ(f.store.AuditList("guard", 0, 10, total).size(), size_t{1});
  NM_CHECK_EQ(f.store.AuditList("", 1, 1, total)[0].action, std::string("node_renamed"));

  // The log is as long as the history is allowed to be.
  nm::Settings settings = f.store.GetSettings();
  settings.eventRetention = 2;
  NM_CHECK(f.store.SetSettings(settings));
  f.store.AuditList("", 0, 10, total);
  NM_CHECK_EQ(total, size_t{2});
  f.store.AddAudit(Line("admin", "logout", ""));
  list = f.store.AuditList("", 0, 10, total);
  NM_CHECK_EQ(total, size_t{2});
  NM_CHECK_EQ(list[1].action, std::string("login"));
}

NM_TEST(store_acks_follow_the_alert) {
  Fixture f;
  NM_CHECK(f.store.Acks().empty());
  NM_CHECK(f.store.AckAlert("offline:1", "admin", "on it"));
  NM_CHECK(f.store.AckAlert("offline:2", "guard", ""));
  NM_CHECK_EQ(f.store.Acks().size(), size_t{2});
  NM_CHECK_EQ(f.store.Acks()["offline:1"].note, std::string("on it"));
  NM_CHECK_EQ(f.store.Acks()["offline:1"].at, int64_t{1000});

  f.store.ClearAcksExcept({"offline:2", "login_failed:9"});
  NM_CHECK_EQ(f.store.Acks().size(), size_t{1});
  NM_CHECK(f.store.UnackAlert("offline:2"));
  NM_CHECK(!f.store.UnackAlert("offline:2"));

  // They survive a restart.
  NM_CHECK(f.store.AckAlert("offline:3", "admin", "note"));
  f.store.Close();
  nm::NodeStore again;
  std::string error;
  NM_CHECK(again.Open(f.dir.File("nodes.db"), f.key, error));
  NM_CHECK_EQ(again.Acks().size(), size_t{1});
  NM_CHECK_EQ(again.Acks()["offline:3"].op, std::string("admin"));
}

NM_TEST(store_notify_settings_round_trip) {
  Fixture f;
  nm::Settings settings = f.store.GetSettings();
  NM_CHECK(!settings.notifyEnabled);
  NM_CHECK_EQ(settings.notifyAfterSec, 120);
  settings.notifyEnabled = true;
  settings.notifyAfterSec = 300;
  settings.notifyOnOnline = false;
  settings.telegramChatId = "-1001234";
  NM_CHECK(f.store.SetSettings(settings));
  NM_CHECK(f.store.SetNotifySecret("telegram_token", "TOKEN-IN-THE-CLEAR"));
  NM_CHECK(f.store.SetNotifySecret("webhook_url", "http://example.invalid/HOOK-IN-THE-CLEAR"));
  NM_CHECK(!f.store.SetNotifySecret("something_else", "x"));
  NM_CHECK(f.store.SetNotifyState("{\"cursor\":7}"));
  f.store.SetNotifyError("Telegram: HTTP 401");
  f.store.Close();

  nm::NodeStore again{[] { return int64_t{2000}; }};
  std::string error;
  NM_CHECK(again.Open(f.dir.File("nodes.db"), f.key, error));
  settings = again.GetSettings();
  NM_CHECK(settings.notifyEnabled);
  NM_CHECK_EQ(settings.notifyAfterSec, 300);
  NM_CHECK(!settings.notifyOnOnline);
  NM_CHECK(settings.notifyOnLoginFailed);
  NM_CHECK_EQ(settings.telegramChatId, std::string("-1001234"));
  NM_CHECK_EQ(again.GetNotifySecret("telegram_token"), std::string("TOKEN-IN-THE-CLEAR"));
  NM_CHECK_EQ(again.NotifyState(), std::string("{\"cursor\":7}"));
  std::string text;
  int64_t at = 0;
  again.GetNotifyError(text, at);
  NM_CHECK_EQ(text, std::string("Telegram: HTTP 401"));
  NM_CHECK_EQ(at, int64_t{1000});
  NM_CHECK(again.SetNotifySecret("telegram_token", ""));
  NM_CHECK_EQ(again.GetNotifySecret("telegram_token"), std::string());
  again.Close();

  // Neither secret is readable in the database file.
  std::ifstream file(f.dir.File("nodes.db"), std::ios::binary);
  const std::string bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
  NM_CHECK(bytes.size() > 1000);
  NM_CHECK(bytes.find("TOKEN-IN-THE-CLEAR") == std::string::npos);
  NM_CHECK(bytes.find("HOOK-IN-THE-CLEAR") == std::string::npos);
}
