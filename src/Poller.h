// Keeps every node's online/offline state current by asking each one for
// /api/health on an interval: the one saved on the Settings page, or the
// start-up value while none has been saved.
//
// It only ever calls the public health route: it never logs in to a node, so
// it cannot contribute to an account lockout.
#pragma once

#include <condition_variable>
#include <mutex>
#include <thread>

#include "NodeStore.h"

namespace nm {

class Poller {
 public:
  Poller(NodeStore& store, int intervalSec);
  ~Poller();
  Poller(const Poller&) = delete;
  Poller& operator=(const Poller&) = delete;

  // One pass over every node, all requests in flight together.
  void PollOnce();

  void Start();  // polls immediately, then every intervalSec
  void Stop();   // returns within one poll's duration

 private:
  void Run();

  NodeStore& store_;
  int intervalSec_;
  std::thread thread_;
  std::mutex mutex_;
  std::condition_variable wake_;
  bool stopping_ = false;
};

}  // namespace nm
