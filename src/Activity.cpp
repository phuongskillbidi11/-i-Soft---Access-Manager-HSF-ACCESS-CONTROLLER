#include "Activity.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <string>
#include <vector>

namespace nm {

namespace {

int64_t Now() { return static_cast<int64_t>(std::time(nullptr)); }

std::string TextOf(const nlohmann::json& object, const char* key) {
  auto it = object.find(key);
  return it != object.end() && it->is_string() ? it->get<std::string>() : std::string();
}

}  // namespace

ActivityCollector::ActivityCollector(NodeStore& store, NodeClient& client, int intervalSec)
    : store_(store), client_(client), intervalSec_(intervalSec) {}

ActivityCollector::~ActivityCollector() { Stop(); }

size_t ActivityCollector::CollectOnce() {
  size_t stored = 0;
  const int64_t now = Now();
  for (const Node& node : store_.All()) {
    if (node.state != "online" || !node.hasCredentials || node.authState == "failed") continue;
    auto paused = pausedUntil_.find(node.id);
    if (paused != pausedUntil_.end() && paused->second > now) continue;

    std::string username, password;
    if (!store_.GetCredentials(node.id, username, password)) continue;

    // The node numbers its entries upwards and serves them newest first. Pages
    // are read until one reaches an entry already stored, so a busy node (many
    // vehicles between two passes) loses nothing short of kMaxPages pages.
    int64_t cursor = store_.ActivityCursor(node.id);
    int64_t lowest = 0;           // lowest number taken in this pass; 0 = none yet
    int pages = 0;
    bool more = true;
    std::vector<Activity> fresh;  // newest first while reading
    while (more) {
      const NodeClient::Result result = client_.GetAuthed(
          node, username, password,
          "/api/logs/structured?limit=" + std::to_string(kPageSize) + "&offset=" + std::to_string(pages * kPageSize));
      if (!result.ok) {
        if (result.code == "LOGIN_FAILED") {
          store_.SetAuthState(node.id, "failed");  // not tried again until the login is re-entered
        } else if (result.code != "UNREACHABLE") {
          pausedUntil_[node.id] = now + kRefusedPauseSec;  // FORBIDDEN, HTTP_404, ...
        }
        // Nothing of a half-read pass is stored: storing its newest pages would
        // move our mark past the older ones not read yet. The next pass reads again.
        fresh.clear();
        break;
      }
      auto entries = result.data.find("entries");
      if (entries == result.data.end() || !entries->is_array()) break;
      // A node with nothing stored, read for the first time, gives its newest
      // page only - not its whole past. From then on everything new is taken.
      const bool firstContact = cursor == 0 && answered_.count(node.id) == 0;
      if (pages == 0) answered_.insert(node.id);
      if (entries->empty()) break;

      if (pages == 0) {
        // A newest number below ours means the node's log was emptied and
        // started again: take what it has now.
        const int64_t newest = entries->front().is_object() ? entries->front().value("id", int64_t{0}) : 0;
        if (newest < cursor) cursor = 0;
      }
      for (const auto& entry : *entries) {
        if (!entry.is_object()) continue;
        Activity activity;
        activity.remoteId = entry.value("id", int64_t{0});
        if (activity.remoteId <= cursor) {
          more = false;  // from here on everything is already stored
          break;
        }
        // Entries written while we page move the pages along: skip the repeats.
        if (lowest != 0 && activity.remoteId >= lowest) continue;
        lowest = activity.remoteId;
        activity.nodeId = node.id;
        activity.at = TextOf(entry, "timestamp");
        activity.type = TextOf(entry, "log_type");
        activity.level = TextOf(entry, "level");
        auto fields = entry.find("fields");
        activity.fields = fields != entry.end() && fields->is_object() ? fields->dump() : std::string("{}");
        if (fields != entry.end() && fields->is_object()) {
          activity.result = TextOf(*fields, "result");
          activity.event = TextOf(*fields, "reason");
          if (activity.event.empty()) activity.event = TextOf(*fields, "event");
          activity.door = TextOf(*fields, "door");
          activity.side = TextOf(*fields, "side");
        }
        fresh.push_back(std::move(activity));
      }
      ++pages;
      if (static_cast<int>(entries->size()) < kPageSize) more = false;  // the node has no more
      if (pages >= (firstContact ? 1 : kMaxPages)) more = false;
    }
    std::reverse(fresh.begin(), fresh.end());  // oldest first, so ours are numbered in order
    stored += store_.AddActivity(fresh);
  }
  return stored;
}

void ActivityCollector::Start() {
  if (thread_.joinable()) return;
  stopping_ = false;
  thread_ = std::thread([this] { Run(); });
}

void ActivityCollector::Stop() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    stopping_ = true;
  }
  wake_.notify_all();
  if (thread_.joinable()) thread_.join();
}

void ActivityCollector::Run() {
  for (;;) {
    // After the health checks of the same second, so "online" is fresh.
    for (int waited = 0;; ++waited) {
      const int stored = store_.GetSettings().pollIntervalSec;
      if (waited >= (stored > 0 ? stored : intervalSec_)) break;
      std::unique_lock<std::mutex> lock(mutex_);
      if (wake_.wait_for(lock, std::chrono::seconds(1), [this] { return stopping_; })) return;
    }
    CollectOnce();
  }
}

}  // namespace nm
