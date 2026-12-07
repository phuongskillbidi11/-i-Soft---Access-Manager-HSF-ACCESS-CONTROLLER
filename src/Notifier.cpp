#include "Notifier.h"

#include <algorithm>
#include <chrono>
#include <ctime>

#include "HttpClient.h"
#include "hsf/Logger.h"

namespace nm {

using nlohmann::json;

namespace {

constexpr int kSendTimeoutMs = 10000;

std::string ClockText(int64_t at) {
  const std::time_t time = static_cast<std::time_t>(at);
  std::tm parts{};
#ifdef _WIN32
  localtime_s(&parts, &time);
#else
  localtime_r(&time, &parts);
#endif
  char text[8];
  std::strftime(text, sizeof(text), "%H:%M", &parts);
  return text;
}

json NodeOf(const std::string& name, const std::string& address) { return {{"name", name}, {"address", address}}; }

std::string Label(const json& node) {
  const std::string name = node.value("name", "");
  const std::string address = node.value("address", "");
  return name.empty() ? address : name + " (" + address + ")";
}

// "a, b, c and 4 more"
std::string Names(const json& nodes) {
  std::string text;
  size_t shown = 0;
  for (const auto& node : nodes) {
    if (shown == 10) break;
    if (shown > 0) text += ", ";
    const std::string name = node.value("name", "");
    text += name.empty() ? node.value("address", "") : name;
    ++shown;
  }
  if (nodes.size() > shown) text += " and " + std::to_string(nodes.size() - shown) + " more";
  return text;
}

json NoticeJson(const Notice& notice) { return {{"kind", notice.kind}, {"text", notice.text}, {"nodes", notice.nodes}}; }

bool Accepted(const HttpResponse& response, std::string& error, const char* channel) {
  if (response.status >= 200 && response.status < 300) return true;
  error = std::string(channel) + ": " +
          (response.status == 0 ? (response.error.empty() ? std::string("no answer") : response.error)
                                : "HTTP " + std::to_string(response.status));
  return false;
}

}  // namespace

bool SendNotice(const NodeStore& store, const std::string& telegramBase, const Notice& notice, std::string& error) {
  const std::string token = store.GetNotifySecret("telegram_token");
  const std::string chat = store.GetSettings().telegramChatId;
  const std::string hook = store.GetNotifySecret("webhook_url");
  error.clear();
  bool any = false;
  bool taken = false;

  if (!token.empty() && !chat.empty()) {
    any = true;
    HttpRequest request;
    request.method = "POST";
    request.url = telegramBase + "/bot" + token + "/sendMessage";
    request.headers.push_back("Content-Type: application/json");
    request.body = json({{"chat_id", chat}, {"text", notice.text}}).dump();
    std::string why;
    if (Accepted(Send(request, kSendTimeoutMs), why, "Telegram")) taken = true;
    else error = why;
  }
  if (!hook.empty()) {
    any = true;
    HttpRequest request;
    request.method = "POST";
    request.url = hook;
    request.headers.push_back("Content-Type: application/json");
    json body = NoticeJson(notice);
    body["at"] = store.Now();
    request.body = body.dump();
    std::string why;
    if (Accepted(Send(request, kSendTimeoutMs), why, "Webhook")) taken = true;
    else error = error.empty() ? why : error + "; " + why;
  }
  if (!any) error = "NO_CHANNEL";
  return taken;
}

Notifier::Notifier(NodeStore& store, std::string telegramBase, int intervalSec)
    : store_(store), telegramBase_(std::move(telegramBase)), intervalSec_(intervalSec) {}

Notifier::~Notifier() { Stop(); }

size_t Notifier::RunOnce() {
  const Settings settings = store_.GetSettings();
  const std::string before = store_.NotifyState();
  json state = json::parse(before, nullptr, false);
  if (!state.is_object()) state = json::object();
  for (const char* key : {"pending", "reported"}) {
    if (!state.contains(key) || !state[key].is_object()) state[key] = json::object();
  }
  if (!state.contains("waiting") || !state["waiting"].is_array()) state["waiting"] = json::array();

  auto save = [&] {
    const std::string after = state.dump();
    if (after != before) store_.SetNotifyState(after);
  };

  // Switched off, or switched on for the first time: start from now, so that
  // nothing that happened meanwhile is sent later.
  if (!settings.notifyEnabled || !state.contains("cursor") || !state["cursor"].is_number_integer()) {
    state["cursor"] = store_.NewestEventId();
    state["pending"] = json::object();
    state["reported"] = json::object();
    state["waiting"] = json::array();
    state["held_back"] = 0;
    save();
    return 0;
  }

  json& pending = state["pending"];
  json& reported = state["reported"];
  json& waiting = state["waiting"];
  const int64_t now = store_.Now();
  json recovered = json::array();

  for (const Event& event : store_.EventsAfter(state["cursor"].get<int64_t>(), 500)) {
    state["cursor"] = event.id;
    const std::string id = std::to_string(event.nodeId);
    if (event.kind == "node_offline") {
      pending[id] = {{"at", event.at}, {"name", event.nodeName}, {"address", event.nodeIp}};
    } else if (event.kind == "node_online") {
      if (pending.contains(id)) {
        pending.erase(id);   // back before anyone was told: a blip
      } else if (reported.contains(id)) {
        json node = NodeOf(event.nodeName, event.nodeIp);
        node["minutes"] = std::max<int64_t>(1, (event.at - reported[id].value("at", event.at)) / 60);
        reported.erase(id);
        if (settings.notifyOnOnline) recovered.push_back(node);
      }
    } else if (event.kind == "node_removed") {
      pending.erase(id);
      reported.erase(id);
    } else if (event.kind == "login_failed" && settings.notifyOnLoginFailed) {
      const json node = NodeOf(event.nodeName, event.nodeIp);
      waiting.push_back(NoticeJson({"login_failed", "\xF0\x9F\x94\x91 Login rejected by " + Label(node), json::array({node})}));
    }
  }

  // Nodes that have now been offline long enough.
  json due = json::array();
  for (auto it = pending.begin(); it != pending.end();) {
    if (now - it.value().value("at", now) < settings.notifyAfterSec) {
      ++it;
      continue;
    }
    json node = NodeOf(it.value().value("name", ""), it.value().value("address", ""));
    node["since"] = it.value().value("at", now);
    due.push_back(node);
    reported[it.key()] = it.value();
    it = pending.erase(it);
  }
  // By name, so a list of doors reads in order.
  auto byName = [](const json& a, const json& b) { return a.value("name", "") < b.value("name", ""); };
  std::sort(due.begin(), due.end(), byName);
  std::sort(recovered.begin(), recovered.end(), byName);
  if (due.size() > kSummaryAbove) {
    waiting.push_back(NoticeJson({"summary",
                                  "\xE2\x9A\xA0 " + std::to_string(due.size()) + " nodes offline: " + Names(due), due}));
  } else {
    for (const auto& node : due) {
      waiting.push_back(NoticeJson({"node_offline",
                                    "\xE2\x9A\xA0 " + Label(node) + " offline since " + ClockText(node.value("since", now)),
                                    json::array({node})}));
    }
  }
  if (recovered.size() > kSummaryAbove) {
    waiting.push_back(NoticeJson({"summary",
                                  "\xE2\x9C\x85 " + std::to_string(recovered.size()) + " nodes back online: " + Names(recovered),
                                  recovered}));
  } else {
    for (const auto& node : recovered) {
      waiting.push_back(NoticeJson({"node_online",
                                    "\xE2\x9C\x85 " + Label(node) + " back online after " +
                                        std::to_string(node.value("minutes", 1)) + " min",
                                    json::array({node})}));
    }
  }
  while (waiting.size() > kMaxWaiting) waiting.erase(waiting.begin());

  // Send what is waiting, oldest first.
  size_t sent = 0;
  while (!sentAt_.empty() && now - sentAt_.front() >= kWindowSec) sentAt_.pop_front();
  int64_t heldBack = state.value("held_back", int64_t{0});
  if (now >= retryAt_) {
    while (!waiting.empty() || heldBack > 0) {
      if (sentAt_.size() >= kMaxPerWindow) {
        // Too many in a short time: the rest is counted, not sent, and one
        // line says so once the window allows a message again.
        heldBack += static_cast<int64_t>(waiting.size());
        waiting = json::array();
        break;
      }
      Notice notice;
      const bool fromQueue = !waiting.empty();
      if (fromQueue) {
        notice.kind = waiting[0].value("kind", "");
        notice.text = waiting[0].value("text", "");
        notice.nodes = waiting[0].value("nodes", json::array());
      } else {
        notice.kind = "summary";
        notice.text = std::to_string(heldBack) + " more notifications were held back (too many in ten minutes)";
      }
      std::string error;
      if (!SendNotice(store_, telegramBase_, notice, error)) {
        store_.SetNotifyError(error == "NO_CHANNEL" ? "No Telegram bot or webhook is set up" : error);
        retryPause_ = retryPause_ == 0 ? kFirstRetrySec : std::min(retryPause_ * 2, kMaxRetrySec);
        retryAt_ = now + retryPause_;
        hsf::Logger::Instance().Warning(hsf::LogCategory::System, std::string("notifier: ") + "a notification could not be sent: " + error);
        break;
      }
      if (fromQueue) waiting.erase(waiting.begin());
      else heldBack = 0;
      sentAt_.push_back(now);
      ++sent;
      retryPause_ = 0;
      retryAt_ = 0;
      // One channel may have failed while the other took the message.
      store_.SetNotifyError(error);
    }
  }
  state["held_back"] = heldBack;
  save();
  return sent;
}

void Notifier::Start() {
  if (thread_.joinable()) return;
  stopping_ = false;
  thread_ = std::thread([this] { Run(); });
  hsf::Logger::Instance().Info(hsf::LogCategory::System, "notifier started");
}

void Notifier::Stop() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    stopping_ = true;
  }
  wake_.notify_all();
  if (thread_.joinable()) thread_.join();
}

void Notifier::Run() {
  for (;;) {
    {
      std::unique_lock<std::mutex> lock(mutex_);
      if (wake_.wait_for(lock, std::chrono::seconds(intervalSec_), [this] { return stopping_; })) return;
    }
    RunOnce();
  }
}

}  // namespace nm
