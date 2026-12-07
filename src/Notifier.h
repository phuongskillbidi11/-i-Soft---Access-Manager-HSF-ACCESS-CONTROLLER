// Tells people when a node fails, through a Telegram bot and/or a webhook.
//
// It does not watch the nodes itself. The health check already writes a line
// to the history when a node goes offline, comes back, or rejects its login;
// the notifier reads the lines it has not seen yet and decides what to send:
//
//   - a node must stay offline for a while (Settings::notifyAfterSec) before
//     anyone is told, so a blip of a few seconds stays quiet;
//   - "back online" is sent only for a node whose failure was sent;
//   - many nodes failing in one pass (a dead switch) become one message;
//   - a message that cannot be sent is kept and tried again, with a growing
//     pause; and there is a ceiling on messages per ten minutes.
//
// What it has to remember (how far it has read, which nodes are waiting, which
// were reported, what is still to send) is kept in the store, so a restart
// neither repeats nor loses a message.
#pragma once

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

#include "NodeStore.h"

namespace nm {

// One message. `nodes` is a list of {"name", "address"} for the webhook.
struct Notice {
  std::string kind;   // node_offline | node_online | login_failed | summary | test
  std::string text;
  nlohmann::json nodes = nlohmann::json::array();
};

constexpr const char* kTelegramApi = "https://api.telegram.org";

// Sends to every channel that is set up. True when at least one took it;
// otherwise `error` says why ("NO_CHANNEL" when none is set up).
bool SendNotice(const NodeStore& store, const std::string& telegramBase, const Notice& notice, std::string& error);

class Notifier {
 public:
  static constexpr size_t kSummaryAbove = 5;      // more nodes than this in one pass: one message
  static constexpr size_t kMaxPerWindow = 20;     // messages per kWindowSec
  static constexpr int64_t kWindowSec = 600;
  static constexpr int64_t kFirstRetrySec = 30;   // pause after a failed send; doubles up to kMaxRetrySec
  static constexpr int64_t kMaxRetrySec = 600;
  static constexpr size_t kMaxWaiting = 50;       // messages kept while none can be sent

  Notifier(NodeStore& store, std::string telegramBase = kTelegramApi, int intervalSec = 15);
  ~Notifier();
  Notifier(const Notifier&) = delete;
  Notifier& operator=(const Notifier&) = delete;

  // One pass: read new history, send what is due. Returns the messages sent.
  size_t RunOnce();

  void Start();
  void Stop();

 private:
  void Run();

  NodeStore& store_;
  std::string telegramBase_;
  int intervalSec_;
  std::deque<int64_t> sentAt_;   // times of the messages sent in the last window
  int64_t retryAt_ = 0;          // no send before this time
  int64_t retryPause_ = 0;
  std::thread thread_;
  std::mutex mutex_;
  std::condition_variable wake_;
  bool stopping_ = false;
};

}  // namespace nm
