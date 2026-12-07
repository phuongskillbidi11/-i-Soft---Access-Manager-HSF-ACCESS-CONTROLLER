#include "FakeNode.h"

#include <future>
#include <mutex>
#include <cstdlib>
#include <set>
#include <vector>

#include <crow.h>
#include <nlohmann/json.hpp>

namespace nmtest {

using nlohmann::json;

struct FakeNode::Impl {
  crow::SimpleApp app;
  std::future<void> running;
  std::mutex mutex;
  std::vector<std::string> received;
  std::set<std::string> tokens;
  int nextToken = 1;
  std::vector<json> logs;  // oldest first
  int lastLog = 0;
  bool started = false;
};

namespace {

crow::response Json(int status, const json& body) {
  crow::response res(status, body.dump());
  res.set_header("Content-Type", "application/json");
  return res;
}

}  // namespace

FakeNode::FakeNode() : impl_(std::make_unique<Impl>()) {}

FakeNode::~FakeNode() { Stop(); }

void FakeNode::Start() {
  auto& app = impl_->app;
  app.loglevel(crow::LogLevel::Warning);

  CROW_ROUTE(app, "/api/health")([this] {
    ++healthCount;
    if (!healthEnabled) return crow::response(404);
    return Json(200, {{"status", "ok"}, {"version", version}, {"uptime_seconds", 5}});
  });

  CROW_ROUTE(app, "/js/device_id.js")([this] {
    if (deviceId.empty()) return crow::response(404);
    crow::response res(200, "window.HSF_DEVICE_ID = " + json(deviceId).dump() + ";\n");
    res.set_header("Content-Type", "application/javascript");
    return res;
  });

  CROW_ROUTE(app, "/api/auth/login").methods(crow::HTTPMethod::Post)([this](const crow::request& req) {
    ++loginCount;
    json body = json::parse(req.body, nullptr, false);
    if (!body.is_object() || body.value("username", "") != username || body.value("password", "") != password) {
      return Json(401, {{"success", false}, {"error", "INVALID_CREDENTIALS"}});
    }
    std::lock_guard<std::mutex> lock(impl_->mutex);
    const std::string token = "tok-" + std::to_string(impl_->nextToken++);
    impl_->tokens.insert(token);
    return Json(200, {{"success", true}, {"token", token}, {"token_type", "Bearer"}, {"expires_in", 1800}});
  });

  auto authed = [this](const crow::request& req, const json& payload) {
    const std::string header = req.get_header_value("Authorization");
    const std::string prefix = "Bearer ";
    bool ok = false;
    if (header.compare(0, prefix.size(), prefix) == 0) {
      std::lock_guard<std::mutex> lock(impl_->mutex);
      ok = impl_->tokens.count(header.substr(prefix.size())) > 0;
    }
    if (!ok) return Json(401, {{"error", "UNAUTHENTICATED"}});
    ++authedCount;
    return Json(200, payload);
  };

  CROW_ROUTE(app, "/api/status")([authed](const crow::request& req) {
    return authed(req, {{"cpu_percent", 12.5},
                        {"ram_used_mb", 812},
                        {"ram_total_mb", 1024},
                        {"uptime_seconds", 91820},
                        {"build", {{"version", "1.2.5"}, {"platform", "linux-arm64"}}}});
  });
  CROW_ROUTE(app, "/api/lua/runtimes")([authed](const crow::request& req) {
    return authed(req, {{"runtimes", json::array({{{"name", "uhf_scan_filter"}, {"state", "RUNNING"}}})},
                        {"running_count", 1}});
  });
  CROW_ROUTE(app, "/api/plugins")([authed](const crow::request& req) {
    return authed(req, {{"plugins", json::array({{{"id", "hsf.driver.uhf_r2000"}, {"state", "RUNNING"}}})}});
  });

  auto notify = [this](const crow::request& req) {
    if (notifyStatus != 200) return crow::response(notifyStatus.load());
    std::lock_guard<std::mutex> lock(impl_->mutex);
    impl_->received.push_back(req.body);
    return Json(200, {{"ok", true}});
  };
  CROW_ROUTE(app, "/<string>/sendMessage").methods(crow::HTTPMethod::Post)(
      [notify](const crow::request& req, const std::string&) { return notify(req); });
  CROW_ROUTE(app, "/hook").methods(crow::HTTPMethod::Post)([notify](const crow::request& req) { return notify(req); });

  CROW_ROUTE(app, "/api/logs/structured")([this, authed](const crow::request& req) {
    if (logsForbidden) return Json(403, {{"error", "FORBIDDEN"}});
    const char* limitText = req.url_params.get("limit");
    const size_t limit = limitText ? static_cast<size_t>(std::atoi(limitText)) : 50;
    json entries = json::array();
    {
      std::lock_guard<std::mutex> lock(impl_->mutex);
      const char* offsetText = req.url_params.get("offset");
      size_t skip = offsetText ? static_cast<size_t>(std::atoi(offsetText)) : 0;
      for (auto it = impl_->logs.rbegin(); it != impl_->logs.rend() && entries.size() < limit; ++it) {
        if (skip > 0) { --skip; continue; }
        entries.push_back(*it);
      }
      ++logRequests;
    }
    return authed(req, {{"total", entries.size()}, {"entries", entries}});
  });

  // 0.0.0.0 so tests can reach it on any 127.x.y.z address.
  impl_->running = app.bindaddr("0.0.0.0").port(0).signal_clear().run_async();
  app.wait_for_server_start();
  impl_->started = true;
}

void FakeNode::Stop() {
  if (!impl_->started) return;
  impl_->started = false;
  impl_->app.stop();
  if (impl_->running.valid()) impl_->running.wait();
}

int FakeNode::Port() const { return impl_->app.port(); }

std::vector<std::string> FakeNode::Received() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->received;
}

int FakeNode::AddLog(const std::string& type, const std::string& event, const std::string& timestamp) {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  const int id = ++impl_->lastLog;
  impl_->logs.push_back({{"id", id},
                         {"timestamp", timestamp},
                         {"log_type", type},
                         {"script_name", "door"},
                         {"level", "INFO"},
                         {"fields", {{"event", event}}}});
  return id;
}

void FakeNode::ClearLogs() {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->logs.clear();
  impl_->lastLog = 0;
}

void FakeNode::RevokeTokens() {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  impl_->tokens.clear();
}

}  // namespace nmtest
