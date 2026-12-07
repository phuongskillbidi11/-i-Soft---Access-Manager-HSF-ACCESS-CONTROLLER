#include <nlohmann/json.hpp>

#include "FakeNode.h"
#include "HttpClient.h"
#include "Notifier.h"
#include "Secret.h"
#include "TempDir.h"
#include "check.h"

namespace {

// A store with its own clock, some nodes, and a stand-in for Telegram.
struct Fixture {
  nmtest::TempDir dir;
  std::string key;
  int64_t now = 100000;
  nm::NodeStore store{[this] { return now; }};
  nmtest::FakeNode channel;
  std::string base;

  explicit Fixture(int nodes = 1) {
    nm::HttpGlobalInit();
    std::string error;
    nm::LoadOrCreateKey(dir.File("secret.key"), key, error);
    NM_CHECK(store.Open(dir.File("nodes.db"), key, error));
    channel.Start();
    base = "http://127.0.0.1:" + std::to_string(channel.Port());
    for (int i = 1; i <= nodes; ++i) {
      nm::Node node;
      NM_CHECK(store.Add("10.0.0." + std::to_string(i), 8080, "Gate " + std::to_string(i), "1.2.5", node, error));
      store.RecordPoll(node.id, true, "1.2.5");
    }
    nm::Settings settings = store.GetSettings();
    settings.notifyEnabled = true;
    settings.telegramChatId = "-100";
    NM_CHECK(store.SetSettings(settings));
    NM_CHECK(store.SetNotifySecret("telegram_token", "T0KEN"));
  }

  void Down(int64_t id) {
    store.RecordPoll(id, false, "");
    store.RecordPoll(id, false, "");
  }
  void Up(int64_t id) { store.RecordPoll(id, true, "1.2.5"); }
  size_t Messages() { return channel.Received().size(); }
  std::string Last() { return channel.Received().empty() ? std::string() : channel.Received().back(); }
};

}  // namespace

NM_TEST(notifier_waits_before_telling) {
  Fixture f;
  nm::Notifier notifier(f.store, f.base);
  NM_CHECK_EQ(notifier.RunOnce(), size_t{0});   // switched on: starts from now
  f.Down(1);
  f.now += 60;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{0});
  NM_CHECK_EQ(f.Messages(), size_t{0});
  f.now += 61;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{1});
  NM_CHECK(f.Last().find("Gate 1 (10.0.0.1:8080) offline since") != std::string::npos);
  NM_CHECK(f.Last().find("\"chat_id\":\"-100\"") != std::string::npos);
  f.now += 600;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{0});   // told once, not again
  NM_CHECK_EQ(f.Messages(), size_t{1});
}

NM_TEST(notifier_stays_quiet_about_a_blip) {
  Fixture f;
  nm::Notifier notifier(f.store, f.base);
  notifier.RunOnce();
  f.Down(1);
  f.now += 30;
  notifier.RunOnce();
  f.Up(1);
  f.now += 500;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{0});
  NM_CHECK_EQ(f.Messages(), size_t{0});
}

NM_TEST(notifier_tells_recovery_only_after_telling_the_failure) {
  Fixture f;
  nm::Notifier notifier(f.store, f.base);
  notifier.RunOnce();
  f.Down(1);
  f.now += 200;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{1});
  f.now += 400;
  f.Up(1);
  NM_CHECK_EQ(notifier.RunOnce(), size_t{1});
  NM_CHECK(f.Last().find("Gate 1 (10.0.0.1:8080) back online after 10 min") != std::string::npos);

  // With "also tell when it is back" off, the failure is told and the recovery is not.
  nm::Settings settings = f.store.GetSettings();
  settings.notifyOnOnline = false;
  f.store.SetSettings(settings);
  f.Down(1);
  f.now += 200;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{1});
  f.Up(1);
  NM_CHECK_EQ(notifier.RunOnce(), size_t{0});
  NM_CHECK_EQ(f.Messages(), size_t{3});
}

NM_TEST(notifier_sums_up_a_site_outage) {
  Fixture f(8);
  nm::Notifier notifier(f.store, f.base);
  notifier.RunOnce();
  for (int id = 1; id <= 8; ++id) f.Down(id);
  f.now += 130;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{1});
  NM_CHECK(f.Last().find("8 nodes offline: Gate 1, Gate 2") != std::string::npos);
  for (int id = 1; id <= 8; ++id) f.Up(id);
  NM_CHECK_EQ(notifier.RunOnce(), size_t{1});
  NM_CHECK(f.Last().find("8 nodes back online") != std::string::npos);
  NM_CHECK_EQ(f.Messages(), size_t{2});
}

NM_TEST(notifier_does_not_repeat_or_forget_after_restart) {
  Fixture f(2);
  {
    nm::Notifier notifier(f.store, f.base);
    notifier.RunOnce();
    f.Down(1);
    f.now += 130;
    NM_CHECK_EQ(notifier.RunOnce(), size_t{1});
    f.Down(2);            // read by the first notifier, not yet due
    f.now += 30;
    NM_CHECK_EQ(notifier.RunOnce(), size_t{0});
  }
  nm::Notifier again(f.store, f.base);
  NM_CHECK_EQ(again.RunOnce(), size_t{0});     // node 1 is not told twice
  f.now += 100;
  NM_CHECK_EQ(again.RunOnce(), size_t{1});     // node 2 was not forgotten
  NM_CHECK(f.Last().find("Gate 2") != std::string::npos);
  f.Up(1);
  NM_CHECK_EQ(again.RunOnce(), size_t{1});     // and it knows node 1 had been reported
  NM_CHECK_EQ(f.Messages(), size_t{3});
}

NM_TEST(notifier_keeps_the_message_when_sending_fails) {
  Fixture f;
  nm::Notifier notifier(f.store, f.base);
  notifier.RunOnce();
  f.channel.notifyStatus = 500;
  f.Down(1);
  f.now += 130;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{0});
  std::string error;
  int64_t at = 0;
  f.store.GetNotifyError(error, at);
  NM_CHECK_EQ(error, std::string("Telegram: HTTP 500"));
  NM_CHECK_EQ(at, f.now);

  // It waits before trying again, then sends, and the error is cleared.
  f.channel.notifyStatus = 200;
  f.now += 10;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{0});
  f.now += 30;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{1});
  f.store.GetNotifyError(error, at);
  NM_CHECK_EQ(error, std::string());
  NM_CHECK_EQ(f.Messages(), size_t{1});
}

NM_TEST(notifier_starts_at_now_when_switched_on) {
  Fixture f(2);
  nm::Settings settings = f.store.GetSettings();
  settings.notifyEnabled = false;
  f.store.SetSettings(settings);
  nm::Notifier notifier(f.store, f.base);
  f.Down(1);
  f.now += 1000;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{0});
  settings.notifyEnabled = true;
  f.store.SetSettings(settings);
  f.now += 1000;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{0});   // what happened while it was off is not sent
  f.Down(2);
  f.now += 130;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{1});
  NM_CHECK(f.Last().find("Gate 2") != std::string::npos);
}

NM_TEST(notifier_tells_a_rejected_login_and_uses_the_webhook) {
  Fixture f;
  NM_CHECK(f.store.SetNotifySecret("telegram_token", ""));
  NM_CHECK(f.store.SetNotifySecret("webhook_url", f.base + "/hook"));
  nm::Notifier notifier(f.store, f.base);
  notifier.RunOnce();
  f.store.SetCredentials(1, "viewer", "pw");
  f.store.SetAuthState(1, "failed");
  NM_CHECK_EQ(notifier.RunOnce(), size_t{1});
  const nlohmann::json body = nlohmann::json::parse(f.Last(), nullptr, false);
  NM_CHECK_EQ(body.value("kind", ""), std::string("login_failed"));
  NM_CHECK_EQ(body["nodes"][0].value("name", ""), std::string("Gate 1"));
  NM_CHECK(body.value("text", "").find("Login rejected by Gate 1") != std::string::npos);

  // No channel at all: nothing is sent and the page can say why.
  NM_CHECK(f.store.SetNotifySecret("webhook_url", ""));
  f.Down(1);
  f.now += 130;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{0});
  std::string error;
  int64_t at = 0;
  f.store.GetNotifyError(error, at);
  NM_CHECK_EQ(error, std::string("No Telegram bot or webhook is set up"));
}

NM_TEST(notifier_holds_back_a_flood) {
  Fixture f(5);
  nm::Settings settings = f.store.GetSettings();
  settings.notifyAfterSec = 0;
  f.store.SetSettings(settings);
  nm::Notifier notifier(f.store, f.base);
  notifier.RunOnce();
  // Five nodes going down and up five times: 50 messages wanted in a few seconds.
  size_t sent = 0;
  for (int round = 0; round < 5; ++round) {
    for (int id = 1; id <= 5; ++id) f.Down(id);
    sent += notifier.RunOnce();
    for (int id = 1; id <= 5; ++id) f.Up(id);
    sent += notifier.RunOnce();
    f.now += 1;
  }
  NM_CHECK_EQ(sent, nm::Notifier::kMaxPerWindow);
  NM_CHECK_EQ(f.Messages(), nm::Notifier::kMaxPerWindow);
  // After the window one line says how many were not sent.
  f.now += nm::Notifier::kWindowSec;
  NM_CHECK_EQ(notifier.RunOnce(), size_t{1});
  NM_CHECK(f.Last().find("30 more notifications were held back") != std::string::npos);
}
