#include <chrono>
#include <thread>

#include "FakeNode.h"
#include "HttpClient.h"
#include "Poller.h"
#include "Secret.h"
#include "TempDir.h"
#include "check.h"

namespace {

struct Fixture {
  nmtest::TempDir dir;
  nm::NodeStore store;
  Fixture() {
    nm::HttpGlobalInit();
    std::string key, error;
    nm::LoadOrCreateKey(dir.File("secret.key"), key, error);
    NM_CHECK(store.Open(dir.File("nodes.db"), key, error));
  }
};

std::string StateOf(nm::NodeStore& store, int64_t id) {
  nm::Node node;
  store.Get(id, node);
  return node.state;
}

}  // namespace

NM_TEST(poller_online_then_offline_after_two_misses) {
  Fixture f;
  nmtest::FakeNode fake;
  fake.Start();
  nm::Node node;
  std::string error;
  NM_CHECK(f.store.Add("127.0.0.1", fake.Port(), "n", "", node, error));

  nm::Poller poller(f.store, 10);
  poller.PollOnce();
  NM_CHECK_EQ(StateOf(f.store, node.id), std::string("online"));
  f.store.Get(node.id, node);
  NM_CHECK_EQ(node.version, std::string("1.2.5"));

  fake.Stop();
  poller.PollOnce();
  NM_CHECK_EQ(StateOf(f.store, node.id), std::string("online"));
  poller.PollOnce();
  NM_CHECK_EQ(StateOf(f.store, node.id), std::string("offline"));
  NM_CHECK_EQ(fake.loginCount.load(), 0);
}

NM_TEST(poller_background_thread_polls_and_stops) {
  Fixture f;
  nmtest::FakeNode fake;
  fake.Start();
  nm::Node node;
  std::string error;
  f.store.Add("127.0.0.1", fake.Port(), "n", "", node, error);

  nm::Poller poller(f.store, 3600);
  poller.Start();
  for (int i = 0; i < 100 && StateOf(f.store, node.id) != "online"; ++i) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  NM_CHECK_EQ(StateOf(f.store, node.id), std::string("online"));

  const auto start = std::chrono::steady_clock::now();
  poller.Stop();  // must not wait out the one-hour interval
  const auto ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
  NM_CHECK(ms < 2000);
}

NM_TEST(poller_500_nodes_in_one_cycle) {
  Fixture f;
  nmtest::FakeNode fake;
  fake.Start();
  nm::Node node;
  std::string error;
  // 500 distinct loopback addresses, all served by the one fake node.
  for (int i = 0; i < 500; ++i) {
    const std::string ip = "127.0." + std::to_string(1 + i / 250) + "." + std::to_string(1 + i % 250);
    NM_CHECK(f.store.Add(ip, fake.Port(), "n" + std::to_string(i), "", node, error));
  }

  nm::Poller poller(f.store, 10);
  const auto start = std::chrono::steady_clock::now();
  poller.PollOnce();
  const auto ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
  std::cout << "  500 nodes polled in " << ms << " ms\n";
  NM_CHECK(ms < 5000);

  int online = 0;
  for (const auto& n : f.store.All()) online += n.state == "online";
  NM_CHECK_EQ(online, 500);
  NM_CHECK_EQ(fake.healthCount.load(), 500);

  const uint64_t writes = f.store.DbWrites();
  poller.PollOnce();
  NM_CHECK_EQ(f.store.DbWrites(), writes);
}
