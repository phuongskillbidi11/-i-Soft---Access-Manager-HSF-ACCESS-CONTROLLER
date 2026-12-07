// Brings each node's own log entries (door opened, card read, ...) into the
// manager, so they can be read in one place.
//
// A gateway keeps structured log entries and serves them, newest first, at
// GET /api/logs/structured (it needs a signed-in account that may read logs).
// On an interval - the same one as the health checks - the collector asks every
// node that is online and has a stored login for its newest entries and stores
// the ones it has not seen yet. It only reads; nothing on a node is changed.
//
// It is careful with a node's account: a rejected login is recorded and not
// tried again (as on the detail page), and a node that refuses the log route
// (no permission, or a gateway too old to have it) is left alone for a while.
#pragma once

#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <thread>

#include "NodeClient.h"
#include "NodeStore.h"

namespace nm {

class ActivityCollector {
 public:
  // Entries per request, and requests per node and pass: up to 2000 new
  // entries of one node are taken in one pass. Beyond that the oldest are
  // skipped (the node still has them in its own log).
  static constexpr int kPageSize = 200;
  static constexpr int kMaxPages = 10;
  // Seconds a node is left alone after refusing the log route.
  static constexpr int64_t kRefusedPauseSec = 300;

  ActivityCollector(NodeStore& store, NodeClient& client, int intervalSec);
  ~ActivityCollector();
  ActivityCollector(const ActivityCollector&) = delete;
  ActivityCollector& operator=(const ActivityCollector&) = delete;

  // One pass over every node, one after the other. Returns the entries stored.
  size_t CollectOnce();

  void Start();
  void Stop();

 private:
  void Run();

  NodeStore& store_;
  NodeClient& client_;
  int intervalSec_;
  std::map<int64_t, int64_t> pausedUntil_;  // node id -> unix time
  std::set<int64_t> answered_;              // nodes whose log was read at least once since start
  std::thread thread_;
  std::mutex mutex_;
  std::condition_variable wake_;
  bool stopping_ = false;
};

}  // namespace nm
