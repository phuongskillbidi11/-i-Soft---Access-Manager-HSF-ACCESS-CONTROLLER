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

}  // namespace

NM_TEST(nodestore_add_get_remove) {
  Fixture f;
  nm::Node node;
  std::string error;
  NM_CHECK(f.store.Add("10.0.0.5", 8080, "Gate 1", "1.2.5", node, error));
  NM_CHECK(node.id > 0);
  NM_CHECK_EQ(node.state, std::string("unknown"));
  NM_CHECK_EQ(node.createdAt, int64_t{1000});
  NM_CHECK(f.store.Exists("10.0.0.5", 8080));
  NM_CHECK(!f.store.Exists("10.0.0.5", 8081));

  nm::Node again;
  NM_CHECK(!f.store.Add("10.0.0.5", 8080, "copy", "", again, error));
  NM_CHECK_EQ(error, std::string("DUPLICATE"));

  nm::Node fetched;
  NM_CHECK(f.store.Get(node.id, fetched));
  NM_CHECK_EQ(fetched.name, std::string("Gate 1"));
  NM_CHECK(f.store.Remove(node.id));
  NM_CHECK(!f.store.Get(node.id, fetched));
  NM_CHECK(!f.store.Remove(node.id));
}

NM_TEST(nodestore_list_search_and_paging) {
  Fixture f;
  nm::Node node;
  std::string error;
  for (int i = 1; i <= 25; ++i) {
    f.store.Add("10.0.0." + std::to_string(i), 8080, i % 2 ? "Gate" : "Dock", "1.2.5", node, error);
  }
  size_t total = 0;
  auto page = f.store.List("", 0, 10, total);
  NM_CHECK_EQ(total, size_t{25});
  NM_CHECK_EQ(page.size(), size_t{10});
  NM_CHECK_EQ(page.front().ip, std::string("10.0.0.1"));

  page = f.store.List("", 20, 10, total);
  NM_CHECK_EQ(page.size(), size_t{5});

  page = f.store.List("dOcK", 0, 100, total);
  NM_CHECK_EQ(total, size_t{12});

  page = f.store.List("10.0.0.25", 0, 100, total);
  NM_CHECK_EQ(total, size_t{1});
}

NM_TEST(nodestore_credentials_round_trip_and_reopen) {
  nmtest::TempDir dir;
  std::string key, error;
  nm::LoadOrCreateKey(dir.File("secret.key"), key, error);
  int64_t id = 0;
  {
    nm::NodeStore store;
    NM_CHECK(store.Open(dir.File("nodes.db"), key, error));
    nm::Node node;
    NM_CHECK(store.Add("10.0.0.5", 8080, "Gate", "1.2.5", node, error));
    id = node.id;
    std::string user, pass;
    NM_CHECK(!store.GetCredentials(id, user, pass));
    NM_CHECK(store.SetAuthState(id, "failed"));
    NM_CHECK(store.SetCredentials(id, "viewer", "s3cret"));
    NM_CHECK(store.Get(id, node));
    NM_CHECK(node.hasCredentials);
    NM_CHECK_EQ(node.authState, std::string("none"));
    store.RecordPoll(id, true, "1.2.6");
  }
  nm::NodeStore store;
  NM_CHECK(store.Open(dir.File("nodes.db"), key, error));
  nm::Node node;
  NM_CHECK(store.Get(id, node));
  NM_CHECK_EQ(node.version, std::string("1.2.6"));
  NM_CHECK_EQ(node.state, std::string("unknown"));
  NM_CHECK(node.hasCredentials);
  std::string user, pass;
  NM_CHECK(store.GetCredentials(id, user, pass));
  NM_CHECK_EQ(user, std::string("viewer"));
  NM_CHECK_EQ(pass, std::string("s3cret"));
}

NM_TEST(nodestore_offline_after_two_misses) {
  Fixture f;
  nm::Node node;
  std::string error;
  f.store.Add("10.0.0.5", 8080, "Gate", "", node, error);
  f.now = 2000;
  f.store.RecordPoll(node.id, true, "1.2.5");
  f.store.Get(node.id, node);
  NM_CHECK_EQ(node.state, std::string("online"));
  NM_CHECK_EQ(node.lastSeenAt, int64_t{2000});
  NM_CHECK_EQ(node.version, std::string("1.2.5"));

  f.store.RecordPoll(node.id, false, "");
  f.store.Get(node.id, node);
  NM_CHECK_EQ(node.state, std::string("online"));
  f.store.RecordPoll(node.id, false, "");
  f.store.Get(node.id, node);
  NM_CHECK_EQ(node.state, std::string("offline"));
  NM_CHECK_EQ(node.lastSeenAt, int64_t{2000});

  f.store.RecordPoll(node.id, true, "");
  f.store.Get(node.id, node);
  NM_CHECK_EQ(node.state, std::string("online"));
  NM_CHECK_EQ(node.misses, 0);
  NM_CHECK_EQ(node.version, std::string("1.2.5"));
}

NM_TEST(nodestore_unchanged_polls_do_not_write) {
  Fixture f;
  nm::Node node;
  std::string error;
  f.store.Add("10.0.0.5", 8080, "Gate", "1.2.5", node, error);
  f.store.RecordPoll(node.id, true, "1.2.5");
  const uint64_t before = f.store.DbWrites();
  for (int i = 0; i < 100; ++i) {
    ++f.now;
    f.store.RecordPoll(node.id, true, "1.2.5");
  }
  NM_CHECK_EQ(f.store.DbWrites(), before);
  f.store.Get(node.id, node);
  NM_CHECK_EQ(node.lastSeenAt, int64_t{1100});
  f.store.RecordPoll(9999, true, "x");  // unknown id: ignored
}

NM_TEST(nodestore_list_sorts_the_whole_list) {
  Fixture f;
  nm::Node node;
  std::string error;
  f.store.Add("10.0.0.10", 8080, "b", "1.2.5", node, error);
  f.store.Add("10.0.0.9", 8080, "C", "1.2.5", node, error);
  f.store.Add("10.0.0.100", 8080, "a", "1.2.5", node, error);
  size_t total = 0;

  auto page = f.store.List("", 0, 2, total, "ip");
  NM_CHECK_EQ(total, size_t{3});
  NM_CHECK_EQ(page.size(), size_t{2});
  NM_CHECK_EQ(page[0].ip, std::string("10.0.0.9"));
  NM_CHECK_EQ(page[1].ip, std::string("10.0.0.10"));
  page = f.store.List("", 2, 2, total, "ip");
  NM_CHECK_EQ(page.size(), size_t{1});
  NM_CHECK_EQ(page[0].ip, std::string("10.0.0.100"));

  NM_CHECK_EQ(f.store.List("", 0, 1, total, "ip", true)[0].ip, std::string("10.0.0.100"));
  page = f.store.List("", 0, 3, total, "name");
  NM_CHECK_EQ(page[0].name + page[1].name + page[2].name, std::string("abC"));
  NM_CHECK_EQ(f.store.List("", 0, 1, total, "nonsense")[0].ip, std::string("10.0.0.10"));
}

// The history records real changes only: a node's first answer after it was
// added is not an event, going offline and coming back are.
NM_TEST(nodestore_events_record_real_changes) {
  Fixture f;
  nm::Node node;
  std::string error;
  NM_CHECK(f.store.Add("10.0.0.5", 8080, "Gate 5", "1.2.5", node, error));
  f.store.RecordPoll(node.id, true, "1.2.5");   // first answer: not news
  f.store.RecordPoll(node.id, true, "1.2.5");
  f.store.RecordPoll(node.id, false, "");       // one miss: still online
  f.store.RecordPoll(node.id, false, "");       // second miss: offline
  f.store.RecordPoll(node.id, false, "");       // still offline: nothing new
  f.store.RecordPoll(node.id, true, "1.2.6");   // back, on a new version
  NM_CHECK(f.store.Rename(node.id, "Gate North"));
  NM_CHECK(f.store.SetCredentials(node.id, "viewer", "pw"));
  NM_CHECK(f.store.SetAuthState(node.id, "failed"));
  NM_CHECK(f.store.Remove(node.id));

  size_t total = 0;
  const auto events = f.store.Events("", "", 0, 50, total);
  std::string kinds;
  for (auto it = events.rbegin(); it != events.rend(); ++it) kinds += it->kind + " ";
  NM_CHECK_EQ(kinds, std::string("node_added node_offline node_online version_changed node_renamed login_failed "
                                 "node_removed "));
  NM_CHECK_EQ(total, size_t{7});
  NM_CHECK_EQ(events.front().kind, std::string("node_removed"));   // newest first
  NM_CHECK_EQ(events.front().nodeName, std::string("Gate North")); // readable after removal
  NM_CHECK_EQ(events.front().nodeIp, std::string("10.0.0.5:8080"));

  NM_CHECK_EQ(f.store.Events("", "node_offline", 0, 50, total).size(), size_t{1});
  NM_CHECK_EQ(f.store.Events("1.2.6", "", 0, 50, total).size(), size_t{1});
  NM_CHECK_EQ(f.store.Events("no such thing", "", 0, 50, total).size(), size_t{0});
  NM_CHECK_EQ(f.store.Events("", "", 5, 50, total).size(), size_t{2});
  NM_CHECK_EQ(total, size_t{7});
}

NM_TEST(nodestore_summary_counts_states) {
  Fixture f;
  nm::Node a, b, c;
  std::string error;
  f.store.Add("10.0.0.1", 8080, "A", "1.2.5", a, error);
  f.store.Add("10.0.0.2", 8080, "B", "1.2.5", b, error);
  f.store.Add("10.0.0.3", 8080, "C", "1.2.4", c, error);
  f.store.RecordPoll(a.id, true, "1.2.5");
  f.store.RecordPoll(b.id, false, "");
  f.store.RecordPoll(b.id, false, "");
  const nm::Summary summary = f.store.Summarize();
  NM_CHECK_EQ(summary.total, size_t{3});
  NM_CHECK_EQ(summary.online, size_t{1});
  NM_CHECK_EQ(summary.offline, size_t{1});
  NM_CHECK_EQ(summary.unknown, size_t{1});
  NM_CHECK_EQ(summary.versions.at("1.2.5"), size_t{2});
  NM_CHECK_EQ(summary.versions.at("1.2.4"), size_t{1});
}
