// The nodes' own log entries: collected once each, from nodes that are online
// and have a login, and served newest first.
#include "Activity.h"
#include "FakeNode.h"
#include "HttpClient.h"
#include "Secret.h"
#include "TempDir.h"
#include "check.h"

namespace {

struct Fixture {
  nmtest::TempDir dir;
  nm::NodeStore store;
  nm::NodeClient client{2000};
  nmtest::FakeNode fake;
  nm::Node node;
  Fixture() {
    nm::HttpGlobalInit();
    std::string key, error;
    nm::LoadOrCreateKey(dir.File("secret.key"), key, error);
    NM_CHECK(store.Open(dir.File("nodes.db"), key, error));
    fake.Start();
    NM_CHECK(store.Add("127.0.0.1", fake.Port(), "Gate 1", "", node, error));
    store.RecordPoll(node.id, true, "1.2.5");   // online
  }
  size_t Count() {
    size_t total = 0;
    store.ActivityList("", "", 0, 0, 10, total);
    return total;
  }
};

}  // namespace

NM_TEST(activity_is_collected_once_and_newest_first) {
  Fixture f;
  nm::ActivityCollector collector(f.store, f.client, 10);

  // No login stored: the node is not asked at all.
  f.fake.AddLog("door", "door_opened");
  NM_CHECK_EQ(collector.CollectOnce(), size_t{0});
  NM_CHECK_EQ(f.fake.loginCount.load(), 0);

  NM_CHECK(f.store.SetCredentials(f.node.id, "viewer", "pw"));
  NM_CHECK_EQ(collector.CollectOnce(), size_t{1});
  NM_CHECK_EQ(collector.CollectOnce(), size_t{0});   // nothing new

  f.fake.AddLog("door", "door_closed");
  f.fake.AddLog("card", "card_read");
  NM_CHECK_EQ(collector.CollectOnce(), size_t{2});
  NM_CHECK_EQ(f.fake.loginCount.load(), 1);          // one sign-in for all of it

  size_t total = 0;
  auto list = f.store.ActivityList("", "", 0, 0, 10, total);
  NM_CHECK_EQ(total, size_t{3});
  NM_CHECK_EQ(list[0].type, std::string("card"));
  NM_CHECK_EQ(list[0].nodeName, std::string("Gate 1"));
  NM_CHECK(list[0].fields.find("card_read") != std::string::npos);
  NM_CHECK_EQ(list[2].remoteId, int64_t{1});

  // Filters: by type, by text in the fields, by node.
  f.store.ActivityList("", "door", 0, 0, 10, total);
  NM_CHECK_EQ(total, size_t{2});
  f.store.ActivityList("closed", "", 0, 0, 10, total);
  NM_CHECK_EQ(total, size_t{1});
  f.store.ActivityList("", "", f.node.id + 1, 0, 10, total);
  NM_CHECK_EQ(total, size_t{0});
  NM_CHECK_EQ(f.store.GetActivityFacets().types.size(), size_t{2});
  NM_CHECK_EQ(f.store.GetActivityFacets().events.size(), size_t{3});   // the three events seen

  // By event and by time (every stand-in entry is stamped 08:00:00).
  nm::ActivityFilter filter;
  filter.event = "door_closed";
  f.store.ActivityList(filter, 0, 10, total);
  NM_CHECK_EQ(total, size_t{1});
  filter = nm::ActivityFilter();
  filter.from = "2026-12-07 08:00";
  filter.to = "2026-12-07 08:00";          // the whole minute
  f.store.ActivityList(filter, 0, 10, total);
  NM_CHECK_EQ(total, size_t{3});
  filter.from = "2026-12-07 08:01";
  filter.to = "";
  f.store.ActivityList(filter, 0, 10, total);
  NM_CHECK_EQ(total, size_t{0});

  // The node's log was emptied and starts at 1 again: its entries are taken, not skipped.
  f.fake.ClearLogs();
  f.fake.AddLog("door", "door_opened");
  NM_CHECK_EQ(collector.CollectOnce(), size_t{1});

  // Removing the node removes what it logged.
  NM_CHECK(f.store.Remove(f.node.id));
  NM_CHECK_EQ(f.Count(), size_t{0});
}

NM_TEST(activity_leaves_a_node_alone_when_it_should) {
  Fixture f;
  nm::ActivityCollector collector(f.store, f.client, 10);
  f.fake.AddLog("door", "door_opened");

  // A wrong login is tried once, then never again.
  NM_CHECK(f.store.SetCredentials(f.node.id, "viewer", "wrong"));
  NM_CHECK_EQ(collector.CollectOnce(), size_t{0});
  NM_CHECK_EQ(collector.CollectOnce(), size_t{0});
  NM_CHECK_EQ(f.fake.loginCount.load(), 1);
  nm::Node node;
  f.store.Get(f.node.id, node);
  NM_CHECK_EQ(node.authState, std::string("failed"));

  // An account that may not read logs: asked once, then left alone for a while.
  NM_CHECK(f.store.SetCredentials(f.node.id, "viewer", "pw"));
  f.fake.logsForbidden = true;
  NM_CHECK_EQ(collector.CollectOnce(), size_t{0});
  const int logins = f.fake.loginCount.load();
  f.fake.logsForbidden = false;
  NM_CHECK_EQ(collector.CollectOnce(), size_t{0});   // still paused
  NM_CHECK_EQ(f.fake.loginCount.load(), logins);

  // A node that is offline is not asked.
  nm::ActivityCollector fresh(f.store, f.client, 10);
  f.store.RecordPoll(f.node.id, false, "");
  f.store.RecordPoll(f.node.id, false, "");
  const int authed = f.fake.authedCount.load();
  NM_CHECK_EQ(fresh.CollectOnce(), size_t{0});
  NM_CHECK_EQ(f.fake.authedCount.load(), authed);
}

NM_TEST(activity_keeps_a_limited_number_of_rows) {
  Fixture f;
  std::vector<nm::Activity> batch;
  for (int64_t i = 1; i <= nm::NodeStore::kMaxActivity + 50; ++i) {
    nm::Activity entry;
    entry.nodeId = f.node.id;
    entry.remoteId = i;
    entry.type = "door";
    entry.fields = "{}";
    batch.push_back(entry);
  }
  NM_CHECK_EQ(f.store.AddActivity(batch), batch.size());
  NM_CHECK_EQ(f.Count(), static_cast<size_t>(nm::NodeStore::kMaxActivity));
  NM_CHECK_EQ(f.store.ActivityCursor(f.node.id), nm::NodeStore::kMaxActivity + 50);
}

// ---- busy nodes: vehicles pass all the time -------------------------------

NM_TEST(activity_busy_node_loses_nothing_between_two_passes) {
  Fixture f;
  nm::ActivityCollector collector(f.store, f.client, 10);
  NM_CHECK(f.store.SetCredentials(f.node.id, "viewer", "pw"));
  f.fake.AddLog("uhf_access", "first");
  NM_CHECK_EQ(collector.CollectOnce(), size_t{1});

  // 450 entries arrive before the next pass: more than two full pages.
  for (int i = 0; i < 450; ++i) f.fake.AddLog("uhf_access", "vehicle");
  const int before = f.fake.logRequests.load();
  NM_CHECK_EQ(collector.CollectOnce(), size_t{450});
  NM_CHECK_EQ(f.fake.logRequests.load() - before, 3);   // 200 + 200 + 51, then it met what it had
  NM_CHECK_EQ(f.Count(), size_t{451});
  NM_CHECK_EQ(f.store.ActivityCursor(f.node.id), int64_t{451});

  // Stored in the node's order: every number once, newest on top.
  size_t total = 0;
  auto list = f.store.ActivityList("", "", 0, 0, 200, total);
  NM_CHECK_EQ(list[0].remoteId, int64_t{451});
  NM_CHECK_EQ(list[199].remoteId, int64_t{252});

  // A quiet pass costs one request and stores nothing.
  const int quiet = f.fake.logRequests.load();
  NM_CHECK_EQ(collector.CollectOnce(), size_t{0});
  NM_CHECK_EQ(f.fake.logRequests.load() - quiet, 1);
}

NM_TEST(activity_flood_beyond_the_limit_keeps_the_newest) {
  Fixture f;
  nm::ActivityCollector collector(f.store, f.client, 10);
  NM_CHECK(f.store.SetCredentials(f.node.id, "viewer", "pw"));
  f.fake.AddLog("uhf_access", "first");
  NM_CHECK_EQ(collector.CollectOnce(), size_t{1});

  const int limit = nm::ActivityCollector::kPageSize * nm::ActivityCollector::kMaxPages;
  for (int i = 0; i < limit + 100; ++i) f.fake.AddLog("uhf_access", "vehicle");
  NM_CHECK_EQ(collector.CollectOnce(), static_cast<size_t>(limit));   // the 100 oldest are skipped
  NM_CHECK_EQ(f.store.ActivityCursor(f.node.id), int64_t{limit + 101});
  NM_CHECK_EQ(collector.CollectOnce(), size_t{0});                    // and it does not go back for them
}

NM_TEST(activity_first_contact_takes_the_newest_page_only) {
  Fixture f;
  nm::ActivityCollector collector(f.store, f.client, 10);
  for (int i = 0; i < 450; ++i) f.fake.AddLog("uhf_access", "old");   // the node's past
  NM_CHECK(f.store.SetCredentials(f.node.id, "viewer", "pw"));
  NM_CHECK_EQ(collector.CollectOnce(), static_cast<size_t>(nm::ActivityCollector::kPageSize));
  NM_CHECK_EQ(f.fake.logRequests.load(), 1);
  f.fake.AddLog("uhf_access", "new");
  NM_CHECK_EQ(collector.CollectOnce(), size_t{1});
}

NM_TEST(activity_survives_node_restart_outage_and_manager_restart) {
  Fixture f;
  NM_CHECK(f.store.SetCredentials(f.node.id, "viewer", "pw"));
  {
    nm::ActivityCollector collector(f.store, f.client, 10);
    f.fake.AddLog("uhf_access", "a");
    NM_CHECK_EQ(collector.CollectOnce(), size_t{1});

    // The gateway restarted: its tokens are gone. One new sign-in, nothing lost.
    f.fake.RevokeTokens();
    f.fake.AddLog("uhf_access", "b");
    NM_CHECK_EQ(collector.CollectOnce(), size_t{1});
    NM_CHECK_EQ(f.fake.loginCount.load(), 2);

    // The node is offline for a while; vehicles keep passing. Back online, the
    // backlog comes in with the first pass.
    f.store.RecordPoll(f.node.id, false, "");
    f.store.RecordPoll(f.node.id, false, "");
    for (int i = 0; i < 30; ++i) f.fake.AddLog("uhf_access", "while offline");
    NM_CHECK_EQ(collector.CollectOnce(), size_t{0});
    f.store.RecordPoll(f.node.id, true, "1.2.5");
    NM_CHECK_EQ(collector.CollectOnce(), size_t{30});
  }
  // The manager restarted: a new collector goes on from what the database holds.
  nm::ActivityCollector again(f.store, f.client, 10);
  NM_CHECK_EQ(again.CollectOnce(), size_t{0});
  f.fake.AddLog("uhf_access", "after restart");
  NM_CHECK_EQ(again.CollectOnce(), size_t{1});
  NM_CHECK_EQ(f.Count(), size_t{33});
}

NM_TEST(activity_two_nodes_do_not_mix_and_sort_by_time) {
  Fixture f;
  nmtest::FakeNode second;
  second.Start();
  nm::Node other;
  std::string error;
  NM_CHECK(f.store.Add("127.0.0.1", second.Port(), "Gate 2", "", other, error));
  f.store.RecordPoll(other.id, true, "1.2.5");
  NM_CHECK(f.store.SetCredentials(f.node.id, "viewer", "pw"));
  NM_CHECK(f.store.SetCredentials(other.id, "viewer", "pw"));

  // Both nodes number their entries 1, 2, ...; the clocks interleave.
  f.fake.AddLog("uhf_access", "g1 early", "2026-12-07 08:00:01");
  f.fake.AddLog("uhf_access", "g1 late", "2026-12-07 08:00:05");
  second.AddLog("uhf_access", "g2 middle", "2026-12-07 08:00:03");
  second.AddLog("uhf_access", "g2 last", "2026-12-07 08:00:07");

  nm::ActivityCollector collector(f.store, f.client, 10);
  NM_CHECK_EQ(collector.CollectOnce(), size_t{4});
  size_t total = 0;
  auto list = f.store.ActivityList("", "", 0, 0, 10, total);
  NM_CHECK_EQ(total, size_t{4});
  NM_CHECK(list[0].fields.find("g2 last") != std::string::npos);
  NM_CHECK(list[1].fields.find("g1 late") != std::string::npos);
  NM_CHECK(list[2].fields.find("g2 middle") != std::string::npos);
  NM_CHECK(list[3].fields.find("g1 early") != std::string::npos);

  f.store.ActivityList("", "", other.id, 0, 10, total);
  NM_CHECK_EQ(total, size_t{2});

  // One node stops answering: the other is still read.
  second.Stop();
  f.fake.AddLog("uhf_access", "g1 more", "2026-12-07 08:00:09");
  NM_CHECK_EQ(collector.CollectOnce(), size_t{1});
}

NM_TEST(activity_empty_log_then_a_burst_is_taken_whole) {
  Fixture f;
  nm::ActivityCollector collector(f.store, f.client, 10);
  NM_CHECK(f.store.SetCredentials(f.node.id, "viewer", "pw"));
  NM_CHECK_EQ(collector.CollectOnce(), size_t{0});          // read once, nothing there yet
  for (int i = 0; i < 450; ++i) f.fake.AddLog("uhf_access", "vehicle");
  NM_CHECK_EQ(collector.CollectOnce(), size_t{450});        // not cut to one page
}
