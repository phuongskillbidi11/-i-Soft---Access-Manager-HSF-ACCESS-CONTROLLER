#include "Poller.h"

#include <chrono>

#include "HttpClient.h"
#include "NodeClient.h"

namespace nm {
namespace {
constexpr int kHealthTimeoutMs = 3000;
constexpr int kMaxParallel = 128;
}  // namespace

Poller::Poller(NodeStore& store, int intervalSec) : store_(store), intervalSec_(intervalSec < 1 ? 1 : intervalSec) {}

Poller::~Poller() { Stop(); }

void Poller::PollOnce() {
  const std::vector<Node> nodes = store_.All();
  if (nodes.empty()) return;

  std::vector<HttpRequest> requests;
  requests.reserve(nodes.size());
  for (const auto& node : nodes) {
    HttpRequest request;
    request.url = NodeClient::HealthUrl(node.ip, node.port);
    requests.push_back(std::move(request));
  }
  const std::vector<HttpResponse> responses = SendMany(requests, kHealthTimeoutMs, kMaxParallel);

  for (size_t i = 0; i < nodes.size(); ++i) {
    std::string version;
    const bool ok = NodeClient::ParseHealth(responses[i], version);
    store_.RecordPoll(nodes[i].id, ok, version);
  }
}

void Poller::Start() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (thread_.joinable()) return;
  stopping_ = false;
  thread_ = std::thread([this] { Run(); });
}

void Poller::Stop() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    stopping_ = true;
  }
  wake_.notify_all();
  if (thread_.joinable()) thread_.join();
}

void Poller::Run() {
  for (;;) {
    PollOnce();
    // Waits a second at a time and reads the interval again each time, so a
    // change made on the Settings page applies without waiting out the old one.
    for (int waited = 0;; ++waited) {
      const int stored = store_.GetSettings().pollIntervalSec;
      if (waited >= (stored > 0 ? stored : intervalSec_)) break;
      std::unique_lock<std::mutex> lock(mutex_);
      if (wake_.wait_for(lock, std::chrono::seconds(1), [this] { return stopping_; })) return;
    }
  }
}

}  // namespace nm
