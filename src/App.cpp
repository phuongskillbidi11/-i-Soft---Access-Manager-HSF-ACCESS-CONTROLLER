#include "App.h"

#include <map>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <future>

#include <crow.h>
#include <nlohmann/json.hpp>

#include "HttpClient.h"
#include "Scan.h"
#include "hsf/security/PasswordHash.h"

namespace nm {

using nlohmann::json;

namespace {

constexpr size_t kMaxBodyBytes = 64 * 1024;
constexpr const char* kCookieName = "nm_session";
constexpr int kDefaultNodePort = 8080;

// Fills the response without ending it.
void FillJson(crow::response& res, int status, const json& body) {
  res.code = status;
  res.set_header("Content-Type", "application/json");
  res.set_header("Cache-Control", "no-store");
  res.body = body.dump();
}

// For CROW_ROUTE handlers, which must end the response themselves.
void SendJson(crow::response& res, int status, const json& body) {
  FillJson(res, status, body);
  res.end();
}

void SendError(crow::response& res, int status, const char* code) { SendJson(res, status, {{"error", code}}); }

std::string CookieValue(const crow::request& req, const std::string& name) {
  const std::string header = req.get_header_value("Cookie");
  size_t pos = 0;
  while (pos < header.size()) {
    size_t end = header.find(';', pos);
    if (end == std::string::npos) end = header.size();
    size_t start = pos;
    while (start < end && header[start] == ' ') ++start;
    const size_t eq = header.find('=', start);
    if (eq != std::string::npos && eq < end && header.compare(start, eq - start, name) == 0) {
      return header.substr(eq + 1, end - eq - 1);
    }
    pos = end + 1;
  }
  return std::string();
}

bool IsJsonRequest(const crow::request& req) {
  return req.get_header_value("Content-Type").compare(0, 16, "application/json") == 0;
}

// The one place a node becomes JSON. nm::Node has no password member, so
// nothing here can leak one.
json NodeJson(const Node& node) {
  return {{"id", node.id},
          {"uid", node.uid},
          {"name", node.name},
          {"ip", node.ip},
          {"port", node.port},
          {"username", node.username},
          {"has_credentials", node.hasCredentials},
          {"version", node.version},
          {"state", node.state},
          {"auth_state", node.authState},
          {"last_seen_at", node.lastSeenAt},
          {"created_at", node.createdAt},
          {"group_id", node.groupId},
          {"map", node.map},
          {"slot", node.slot}};
}

json GroupJson(const Group& group) {
  return {{"id", group.id},     {"name", group.name},     {"note", group.note},
          {"total", group.total}, {"online", group.online}, {"offline", group.offline}};
}

// nm::Operator has no password member either.
json OperatorJson(const Operator& op) {
  return {{"id", op.id},           {"username", op.username},    {"role", op.role},
          {"enabled", op.enabled}, {"created_at", op.createdAt}, {"last_login_at", op.lastLoginAt}};
}

// Lower-case letters, digits, dot, dash and underscore; 3 to 32 of them.
bool ValidUsername(const std::string& name) {
  if (name.size() < 3 || name.size() > 32) return false;
  for (char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
    if (!ok) return false;
  }
  return true;
}

bool ValidPassword(const std::string& password) { return password.size() >= 8 && password.size() <= 128; }

// False when the field is present but not a whole number within the bounds.
// An absent field leaves value as it was.
bool IntField(const json& body, const char* name, int low, int high, int& value) {
  auto it = body.find(name);
  if (it == body.end()) return true;
  if (!it->is_number_integer()) return false;
  const int64_t given = it->get<int64_t>();
  if (given < low || given > high) return false;
  value = static_cast<int>(given);
  return true;
}

json PartJson(const NodeClient::Result& result) {
  if (result.ok) return {{"ok", true}, {"data", result.data}};
  return {{"ok", false}, {"code", result.code}};
}

json FailedPart(const char* code) { return {{"ok", false}, {"code", code}}; }

std::string StringField(const json& body, const char* name) {
  auto it = body.find(name);
  return it != body.end() && it->is_string() ? it->get<std::string>() : std::string();
}

// False when the field is present but not a valid port.
bool PortField(const json& body, int& port) {
  auto it = body.find("port");
  if (it == body.end() || it->is_null()) return true;
  if (!it->is_number_integer()) return false;
  const int64_t value = it->get<int64_t>();
  if (value < 1 || value > 65535) return false;
  port = static_cast<int>(value);
  return true;
}

size_t QueryNumber(const crow::request& req, const char* name, size_t fallback) {
  const char* text = req.url_params.get(name);
  if (!text || !*text) return fallback;
  size_t value = 0;
  for (const char* c = text; *c; ++c) {
    if (*c < '0' || *c > '9' || value > 100000000) return fallback;
    value = value * 10 + static_cast<size_t>(*c - '0');
  }
  return value;
}

// A moment in unix seconds (QueryNumber stops at numbers far below today's). 0 when absent or not a number.
int64_t QueryTime(const crow::request& req, const char* name) {
  const char* text = req.url_params.get(name);
  if (!text || !*text) return 0;
  int64_t value = 0;
  for (const char* c = text; *c; ++c) {
    if (*c < '0' || *c > '9' || value > 99999999999LL) return 0;
    value = value * 10 + (*c - '0');
  }
  return value;
}

bool PercentDecode(const std::string& in, std::string& out) {
  out.clear();
  for (size_t i = 0; i < in.size(); ++i) {
    if (in[i] != '%') {
      out.push_back(in[i]);
      continue;
    }
    if (i + 2 >= in.size()) return false;
    auto hex = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    const int hi = hex(in[i + 1]);
    const int lo = hex(in[i + 2]);
    if (hi < 0 || lo < 0) return false;
    out.push_back(static_cast<char>(hi * 16 + lo));
    i += 2;
  }
  return true;
}

const char* MimeType(const std::string& extension) {
  if (extension == ".html") return "text/html; charset=utf-8";
  if (extension == ".js") return "application/javascript; charset=utf-8";
  if (extension == ".css") return "text/css; charset=utf-8";
  if (extension == ".png") return "image/png";
  if (extension == ".svg") return "image/svg+xml";
  if (extension == ".woff2") return "font/woff2";
  if (extension == ".json") return "application/json; charset=utf-8";
  return "application/octet-stream";
}

}  // namespace

struct App::Impl {
  Impl(const Config& c, NodeStore& s, NodeClient& n, Auth& a) : config(c), store(s), client(n), auth(a) {}

  Config config;
  NodeStore& store;
  NodeClient& client;
  Auth& auth;
  crow::SimpleApp app;
  std::future<void> running;
  bool started = false;
  std::atomic<bool> scanning{false};

  // What a route asks of the caller.
  //   Auto   reading needs any signed-in operator, changing needs the operator role
  //   Any    any signed-in operator, also for a change (sign out, own password)
  //   Admin  administrators only, also for reading
  enum class Need { Auto, Any, Admin };

  // Checks that apply to every /api/ request, signed in or not.
  bool AllowBody(const crow::request& req, crow::response& res) {
    const bool writes = req.method != crow::HTTPMethod::Get && req.method != crow::HTTPMethod::Head;
    // Requiring a JSON content type on writes is the CSRF defence: a plain HTML
    // form on another site cannot send one, and the cookie is SameSite=Strict.
    if (writes && !IsJsonRequest(req)) {
      SendError(res, 415, "JSON_REQUIRED");
      return false;
    }
    if (req.body.size() > kMaxBodyBytes) {
      SendError(res, 413, "TOO_LARGE");
      return false;
    }
    return true;
  }

  // Gate applied to every /api/ route except login. Sends the refusal itself
  // and returns false when the request must not proceed.
  bool Allow(const crow::request& req, crow::response& res, Need need = Need::Auto, Operator* who = nullptr) {
    if (!AllowBody(req, res)) return false;
    Operator caller;
    if (!auth.Who(CookieValue(req, kCookieName), caller)) {
      SendError(res, 401, "UNAUTHENTICATED");
      return false;
    }
    const bool writes = req.method != crow::HTTPMethod::Get && req.method != crow::HTTPMethod::Head;
    const int needed = need == Need::Admin ? 3 : (need == Need::Auto && writes ? 2 : 1);
    if (Auth::Rank(caller.role) < needed) {
      SendError(res, 403, "FORBIDDEN");
      return false;
    }
    if (who) *who = caller;
    return true;
  }

  int EffectivePollSec() {
    const int stored = store.GetSettings().pollIntervalSec;
    return stored > 0 ? stored : config.pollIntervalSec;
  }

  json AlertsJson() {
    const std::vector<Node> nodes = store.All();
    // The version most nodes run; a node on anything else is worth a look.
    std::map<std::string, size_t> counts;
    for (const auto& node : nodes) {
      if (!node.version.empty()) ++counts[node.version];
    }
    std::string common;
    size_t best = 0;
    for (const auto& entry : counts) {
      if (entry.second > best) {
        best = entry.second;
        common = entry.first;
      }
    }
    json alerts = json::array();
    auto add = [&alerts](const char* severity, const char* kind, const Node& node, const std::string& detail) {
      alerts.push_back({{"severity", severity},
                        {"kind", kind},
                        {"node_id", node.id},
                        {"node_name", node.name},
                        {"address", node.ip + ":" + std::to_string(node.port)},
                        {"since", node.lastSeenAt},
                        {"detail", detail}});
    };
    for (const auto& node : nodes) {
      if (node.state == "offline") add("critical", "offline", node, "Not answering health checks");
    }
    for (const auto& node : nodes) {
      if (node.authState == "failed") add("warning", "login_failed", node, "The node rejected the stored login");
    }
    for (const auto& node : nodes) {
      if (counts.size() > 1 && !node.version.empty() && node.version != common) {
        add("info", "version_differs", node, "Runs " + node.version + "; most nodes run " + common);
      }
    }
    return alerts;
  }

  // Runs as Crow's catch-all handler. Crow ends the response itself after a
  // catch-all returns, so nothing in here may call res.end(): a second end()
  // writes a second response onto a kept-alive connection, and the browser
  // then pairs every later answer on that connection with the wrong request.
  void ServeStatic(const crow::request& req, crow::response& res) {
    std::string path;
    if (req.method != crow::HTTPMethod::Get || !PercentDecode(req.url, path) || path.empty() || path[0] != '/') {
      res.code = 404;
      return;
    }
    if (path.compare(0, 5, "/api/") == 0) {
      FillJson(res, 404, {{"error", "NOT_FOUND"}});
      return;
    }
    if (path == "/") path = "/index.html";

    // Refuse anything that could step outside the web folder before touching
    // the filesystem, then confirm with the resolved path as well.
    bool safe = path.find('\\') == std::string::npos && path.find(':') == std::string::npos &&
                path.find('\0') == std::string::npos && path.find("..") == std::string::npos;
    std::error_code ec;
    std::filesystem::path root;
    std::filesystem::path file;
    if (safe) {
      root = std::filesystem::weakly_canonical(std::filesystem::path(config.webDir), ec);
      file = std::filesystem::weakly_canonical(root / path.substr(1), ec);
      const std::string rootText = root.generic_string();
      const std::string fileText = file.generic_string();
      safe = !ec && fileText.size() > rootText.size() && fileText.compare(0, rootText.size(), rootText) == 0 &&
             fileText[rootText.size()] == '/' && std::filesystem::is_regular_file(file, ec);
    }
    if (!safe) {
      res.code = 404;
      return;
    }

    std::ifstream in(file, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    res.code = 200;
    res.set_header("Content-Type", MimeType(file.extension().string()));
    res.set_header("Cache-Control", "no-cache");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.body = std::move(content);
  }

  void RegisterRoutes();
};

void App::Impl::RegisterRoutes() {
  // ---- session ------------------------------------------------------------
  CROW_ROUTE(app, "/api/login").methods(crow::HTTPMethod::Post)([this](const crow::request& req, crow::response& res) {
    if (!AllowBody(req, res)) return;
    const json body = json::parse(req.body, nullptr, false);
    std::string session;
    if (body.is_object()) {
      session = auth.Login(StringField(body, "username"), StringField(body, "password"), req.remote_ip_address);
    }
    if (session.empty()) return SendError(res, 401, "INVALID_CREDENTIALS");
    res.set_header("Set-Cookie", std::string(kCookieName) + "=" + session + "; HttpOnly; SameSite=Strict; Path=/");
    SendJson(res, 200, {{"ok", true}});
  });

  CROW_ROUTE(app, "/api/logout").methods(crow::HTTPMethod::Post)([this](const crow::request& req, crow::response& res) {
    if (!Allow(req, res, Need::Any)) return;
    auth.Logout(CookieValue(req, kCookieName));
    res.set_header("Set-Cookie", std::string(kCookieName) + "=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    SendJson(res, 200, {{"ok", true}});
  });

  CROW_ROUTE(app, "/api/me")([this](const crow::request& req, crow::response& res) {
    Operator who;
    if (!Allow(req, res, Need::Any, &who)) return;
    SendJson(res, 200, {{"id", who.id}, {"username", who.username}, {"role", who.role}, {"version", NM_VERSION}});
  });

  // Changing the own password needs the current one, so a session left open on
  // a shared screen is not enough to take the account over.
  CROW_ROUTE(app, "/api/me/password")
      .methods(crow::HTTPMethod::Put)([this](const crow::request& req, crow::response& res) {
        Operator who;
        if (!Allow(req, res, Need::Any, &who)) return;
        const json body = json::parse(req.body, nullptr, false);
        if (!body.is_object()) return SendError(res, 400, "BAD_REQUEST");
        const std::string next = StringField(body, "new_password");
        if (!ValidPassword(next)) return SendError(res, 400, "WEAK_PASSWORD");
        Operator account;
        std::string hash;
        if (!store.FindOperator(who.username, account, hash) ||
            !hsf::PasswordHash::Verify(hash, StringField(body, "current_password"))) {
          return SendError(res, 403, "WRONG_PASSWORD");
        }
        if (!store.SetOperatorPassword(who.id, hsf::PasswordHash::Hash(next))) return SendError(res, 500, "STORE_FAILED");
        auth.DropSessions(who.id, CookieValue(req, kCookieName));
        SendJson(res, 200, {{"ok", true}});
      });

  // ---- groups -------------------------------------------------------------
  CROW_ROUTE(app, "/api/groups")
      .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)([this](const crow::request& req, crow::response& res) {
        if (!Allow(req, res)) return;
        if (req.method == crow::HTTPMethod::Get) {
          json list = json::array();
          for (const auto& group : store.Groups()) list.push_back(GroupJson(group));
          // Nodes in no group, so the page can show them as a line of their own.
          Group none;
          for (const auto& node : store.All()) {
            if (node.groupId != 0) continue;
            ++none.total;
            if (node.state == "online") ++none.online;
            else if (node.state == "offline") ++none.offline;
          }
          return SendJson(res, 200, {{"groups", list}, {"ungrouped", GroupJson(none)}});
        }
        const json body = json::parse(req.body, nullptr, false);
        if (!body.is_object()) return SendError(res, 400, "BAD_REQUEST");
        const std::string name = StringField(body, "name");
        const std::string note = StringField(body, "note");
        if (name.empty() || name.size() > 64 || note.size() > 200) return SendError(res, 400, "BAD_REQUEST");
        Group group;
        std::string error;
        if (!store.AddGroup(name, note, group, error)) {
          return SendError(res, error == "DUPLICATE" ? 409 : 500, error == "DUPLICATE" ? "DUPLICATE" : "STORE_FAILED");
        }
        SendJson(res, 201, GroupJson(group));
      });

  CROW_ROUTE(app, "/api/groups/<int>")
      .methods(crow::HTTPMethod::Put, crow::HTTPMethod::Delete)(
          [this](const crow::request& req, crow::response& res, int id) {
            if (!Allow(req, res)) return;
            if (req.method == crow::HTTPMethod::Delete) {
              if (!store.RemoveGroup(id)) return SendError(res, 404, "NOT_FOUND");
              return SendJson(res, 200, {{"ok", true}});
            }
            const json body = json::parse(req.body, nullptr, false);
            if (!body.is_object()) return SendError(res, 400, "BAD_REQUEST");
            const std::string name = StringField(body, "name");
            const std::string note = StringField(body, "note");
            if (name.empty() || name.size() > 64 || note.size() > 200) return SendError(res, 400, "BAD_REQUEST");
            std::string error;
            if (!store.UpdateGroup(id, name, note, error)) {
              if (error == "NOT_FOUND") return SendError(res, 404, "NOT_FOUND");
              return SendError(res, error == "DUPLICATE" ? 409 : 500, error == "DUPLICATE" ? "DUPLICATE" : "STORE_FAILED");
            }
            SendJson(res, 200, {{"ok", true}});
          });

  // Puts nodes in a group: {"group_id": 3, "node_ids": [1, 2]}. group_id 0
  // takes them out of any group.
  CROW_ROUTE(app, "/api/group-members")
      .methods(crow::HTTPMethod::Post)([this](const crow::request& req, crow::response& res) {
        if (!Allow(req, res)) return;
        const json body = json::parse(req.body, nullptr, false);
        if (!body.is_object()) return SendError(res, 400, "BAD_REQUEST");
        auto group = body.find("group_id");
        auto ids = body.find("node_ids");
        if (group == body.end() || !group->is_number_integer() || ids == body.end() || !ids->is_array()) {
          return SendError(res, 400, "BAD_REQUEST");
        }
        std::vector<int64_t> nodeIds;
        for (const auto& id : *ids) {
          if (!id.is_number_integer()) return SendError(res, 400, "BAD_REQUEST");
          nodeIds.push_back(id.get<int64_t>());
        }
        const int moved = store.SetGroup(nodeIds, group->get<int64_t>());
        if (moved < 0) return SendError(res, 404, "NOT_FOUND");
        SendJson(res, 200, {{"moved", moved}});
      });

  // ---- operators (administrators only) ------------------------------------
  CROW_ROUTE(app, "/api/operators")
      .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)([this](const crow::request& req, crow::response& res) {
        if (!Allow(req, res, Need::Admin)) return;
        if (req.method == crow::HTTPMethod::Get) {
          json list = json::array();
          for (const auto& op : store.Operators()) list.push_back(OperatorJson(op));
          return SendJson(res, 200, {{"operators", list}});
        }
        const json body = json::parse(req.body, nullptr, false);
        if (!body.is_object()) return SendError(res, 400, "BAD_REQUEST");
        const std::string username = StringField(body, "username");
        const std::string role = StringField(body, "role");
        const std::string password = StringField(body, "password");
        if (!ValidUsername(username) || Auth::Rank(role) == 0) return SendError(res, 400, "BAD_REQUEST");
        if (!ValidPassword(password)) return SendError(res, 400, "WEAK_PASSWORD");
        Operator created;
        std::string error;
        if (!store.AddOperator(username, hsf::PasswordHash::Hash(password), role, created, error)) {
          return SendError(res, error == "DUPLICATE" ? 409 : 500, error == "DUPLICATE" ? "DUPLICATE" : "STORE_FAILED");
        }
        SendJson(res, 201, OperatorJson(created));
      });

  CROW_ROUTE(app, "/api/operators/<int>")
      .methods(crow::HTTPMethod::Put, crow::HTTPMethod::Delete)(
          [this](const crow::request& req, crow::response& res, int id) {
            Operator who;
            if (!Allow(req, res, Need::Admin, &who)) return;
            // Nobody edits or removes the account they are signed in with here:
            // the own password is changed on the Settings page, and role and
            // access are for another administrator to decide.
            if (id == who.id) return SendError(res, 409, "SELF");
            Operator target;
            if (!store.GetOperator(id, target)) return SendError(res, 404, "NOT_FOUND");
            std::string error;

            if (req.method == crow::HTTPMethod::Delete) {
              if (!store.RemoveOperator(id, error)) {
                return SendError(res, error == "LAST_ADMIN" ? 409 : 500, error == "LAST_ADMIN" ? "LAST_ADMIN" : "STORE_FAILED");
              }
              auth.DropSessions(id);
              return SendJson(res, 200, {{"ok", true}});
            }

            const json body = json::parse(req.body, nullptr, false);
            if (!body.is_object()) return SendError(res, 400, "BAD_REQUEST");
            std::string role = target.role;
            bool enabled = target.enabled;
            if (body.contains("role")) role = StringField(body, "role");
            if (body.contains("enabled")) {
              if (!body["enabled"].is_boolean()) return SendError(res, 400, "BAD_REQUEST");
              enabled = body["enabled"].get<bool>();
            }
            if (Auth::Rank(role) == 0) return SendError(res, 400, "BAD_REQUEST");
            const std::string password = StringField(body, "password");
            if (body.contains("password") && !ValidPassword(password)) return SendError(res, 400, "WEAK_PASSWORD");

            if (!store.UpdateOperator(id, role, enabled, error)) {
              return SendError(res, error == "LAST_ADMIN" ? 409 : 500, error == "LAST_ADMIN" ? "LAST_ADMIN" : "STORE_FAILED");
            }
            if (!password.empty()) {
              if (!store.SetOperatorPassword(id, hsf::PasswordHash::Hash(password))) {
                return SendError(res, 500, "STORE_FAILED");
              }
              auth.DropSessions(id);  // a reset password signs the operator out
            }
            store.GetOperator(id, target);
            SendJson(res, 200, OperatorJson(target));
          });

  // ---- settings (administrators only) -------------------------------------
  CROW_ROUTE(app, "/api/settings")
      .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Put)([this](const crow::request& req, crow::response& res) {
        if (!Allow(req, res, Need::Admin)) return;
        if (req.method == crow::HTTPMethod::Put) {
          const json body = json::parse(req.body, nullptr, false);
          if (!body.is_object()) return SendError(res, 400, "BAD_REQUEST");
          Settings next = store.GetSettings();
          next.pollIntervalSec = EffectivePollSec();
          if (!IntField(body, "poll_interval_sec", 2, 3600, next.pollIntervalSec) ||
              !IntField(body, "misses_before_offline", 1, 10, next.missesBeforeOffline) ||
              !IntField(body, "session_minutes", 5, 1440, next.sessionMinutes) ||
              !IntField(body, "event_retention", 100, 100000, next.eventRetention)) {
            return SendError(res, 400, "BAD_REQUEST");
          }
          if (!store.SetSettings(next)) return SendError(res, 500, "STORE_FAILED");
        }
        const Settings now = store.GetSettings();
        SendJson(res, 200,
                 {{"poll_interval_sec", EffectivePollSec()},
                  {"misses_before_offline", now.missesBeforeOffline},
                  {"session_minutes", now.sessionMinutes},
                  {"event_retention", now.eventRetention},
                  {"server", {{"version", NM_VERSION}, {"bind", config.bind}, {"port", app.port()}}}});
      });

  // ---- nodes --------------------------------------------------------------
  CROW_ROUTE(app, "/api/nodes")
      .methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)([this](const crow::request& req, crow::response& res) {
        if (!Allow(req, res)) return;

        if (req.method == crow::HTTPMethod::Get) {
          const char* search = req.url_params.get("search");
          const size_t skip = QueryNumber(req, "skip", 0);
          size_t take = QueryNumber(req, "take", 50);
          if (take < 1) take = 1;
          if (take > 200) take = 200;
          size_t total = 0;
          json list = json::array();
          const char* sort = req.url_params.get("sort");
          const char* dir = req.url_params.get("dir");
          const bool descending = dir && std::string(dir) == "desc";
          // group=0 lists the nodes in no group; without it, every node.
          const char* groupText = req.url_params.get("group");
          const int64_t group = groupText && *groupText ? static_cast<int64_t>(QueryNumber(req, "group", 0)) : -1;
          for (const auto& node :
               store.List(search ? search : "", skip, take, total, sort ? sort : "", descending, group)) {
            list.push_back(NodeJson(node));
          }
          return SendJson(res, 200, {{"total", total}, {"nodes", list}});
        }

        const json body = json::parse(req.body, nullptr, false);
        if (!body.is_object()) return SendError(res, 400, "BAD_REQUEST");
        const std::string ip = StringField(body, "ip");
        std::string name = StringField(body, "name");
        int port = kDefaultNodePort;
        if (!IsIpv4(ip) || !PortField(body, port) || name.size() > 64) return SendError(res, 400, "BAD_REQUEST");
        if (store.Exists(ip, port)) return SendError(res, 409, "DUPLICATE");

        // Only something that answers like a gateway may be added.
        HttpRequest probe;
        probe.url = NodeClient::HealthUrl(ip, port);
        std::string version;
        if (!NodeClient::ParseHealth(Send(probe, 3000), version)) return SendError(res, 422, "NOT_A_NODE");
        // No name given: take the one the node publishes about itself.
        if (name.empty()) name = NodeClient::FetchName(ip, port);

        Node node;
        std::string error;
        if (!store.Add(ip, port, name, version, node, error)) {
          return SendError(res, error == "DUPLICATE" ? 409 : 500, error == "DUPLICATE" ? "DUPLICATE" : "STORE_FAILED");
        }
        const std::string username = StringField(body, "username");
        const std::string password = StringField(body, "password");
        if (!username.empty() && !password.empty()) store.SetCredentials(node.id, username, password);
        store.RecordPoll(node.id, true, version);
        store.Get(node.id, node);
        SendJson(res, 201, NodeJson(node));
      });

  CROW_ROUTE(app, "/api/nodes/<int>")
      .methods(crow::HTTPMethod::Delete, crow::HTTPMethod::Put)(
          [this](const crow::request& req, crow::response& res, int id) {
            if (!Allow(req, res)) return;
            if (req.method == crow::HTTPMethod::Delete) {
              if (!store.Remove(id)) return SendError(res, 404, "NOT_FOUND");
              client.Forget(id);
              return SendJson(res, 200, {{"ok", true}});
            }

            // Rename. An empty name means "use the node's own name again".
            const json body = json::parse(req.body, nullptr, false);
            if (!body.is_object()) return SendError(res, 400, "BAD_REQUEST");
            std::string name = StringField(body, "name");
            if (name.size() > 64) return SendError(res, 400, "BAD_REQUEST");
            Node node;
            if (!store.Get(id, node)) return SendError(res, 404, "NOT_FOUND");
            if (name.empty()) name = NodeClient::FetchName(node.ip, node.port);
            if (!store.Rename(id, name)) return SendError(res, 500, "STORE_FAILED");
            store.Get(id, node);
            SendJson(res, 200, NodeJson(node));
          });

  // Where the node sits on a site plan: {"map": "nm2", "slot": 5}. An empty
  // map takes it off the plans. The plans themselves (image, positions) are
  // files of the web UI (maps/maps.json); the server only keeps the pair.
  CROW_ROUTE(app, "/api/nodes/<int>/place")
      .methods(crow::HTTPMethod::Put)([this](const crow::request& req, crow::response& res, int id) {
        if (!Allow(req, res)) return;
        const json body = json::parse(req.body, nullptr, false);
        if (!body.is_object()) return SendError(res, 400, "BAD_REQUEST");
        const std::string map = StringField(body, "map");
        int slot = 0;
        bool valid = map.size() <= 16 && IntField(body, "slot", 1, 9999, slot) && (map.empty() || slot > 0);
        for (char c : map) valid = valid && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_');
        if (!valid) return SendError(res, 400, "BAD_REQUEST");
        if (!store.Place(id, map, slot)) return SendError(res, 404, "NOT_FOUND");
        Node node;
        store.Get(id, node);
        SendJson(res, 200, NodeJson(node));
      });

  CROW_ROUTE(app, "/api/nodes/<int>/credentials")
      .methods(crow::HTTPMethod::Put)([this](const crow::request& req, crow::response& res, int id) {
        if (!Allow(req, res)) return;
        const json body = json::parse(req.body, nullptr, false);
        if (!body.is_object()) return SendError(res, 400, "BAD_REQUEST");
        const std::string username = StringField(body, "username");
        const std::string password = StringField(body, "password");
        if (username.empty() || username.size() > 64 || password.empty() || password.size() > 256) {
          return SendError(res, 400, "BAD_REQUEST");
        }
        Node node;
        if (!store.Get(id, node)) return SendError(res, 404, "NOT_FOUND");
        if (!store.SetCredentials(id, username, password)) return SendError(res, 500, "STORE_FAILED");
        client.Forget(id);
        store.Get(id, node);
        SendJson(res, 200, NodeJson(node));
      });

  // ---- monitoring ---------------------------------------------------------
  CROW_ROUTE(app, "/api/summary")([this](const crow::request& req, crow::response& res) {
    if (!Allow(req, res)) return;
    const Summary summary = store.Summarize();
    json versions = json::array();
    for (const auto& entry : summary.versions) versions.push_back({{"version", entry.first}, {"count", entry.second}});
    SendJson(res, 200,
             {{"total", summary.total},
              {"online", summary.online},
              {"offline", summary.offline},
              {"unknown", summary.unknown},
              {"login_failed", summary.loginFailed},
              {"alerts", AlertsJson().size()},
              {"versions", versions}});
  });

  // Alerts are the conditions that are true right now, worked out from the
  // node list on every request: nothing to acknowledge, nothing to go stale.
  CROW_ROUTE(app, "/api/alerts")([this](const crow::request& req, crow::response& res) {
    if (!Allow(req, res)) return;
    SendJson(res, 200, {{"alerts", AlertsJson()}});
  });

  CROW_ROUTE(app, "/api/events")([this](const crow::request& req, crow::response& res) {
    if (!Allow(req, res)) return;
    const char* search = req.url_params.get("search");
    const char* kind = req.url_params.get("kind");
    const size_t skip = QueryNumber(req, "skip", 0);
    size_t take = QueryNumber(req, "take", 50);
    if (take < 1) take = 1;
    if (take > 200) take = 200;
    size_t total = 0;
    json list = json::array();
    for (const auto& event : store.Events(search ? search : "", kind ? kind : "", skip, take, total,
                                          QueryTime(req, "from"), QueryTime(req, "to"))) {
      list.push_back({{"id", event.id},
                      {"at", event.at},
                      {"kind", event.kind},
                      {"node_id", event.nodeId},
                      {"node_name", event.nodeName},
                      {"address", event.nodeIp},
                      {"detail", event.detail}});
    }
    SendJson(res, 200, {{"total", total}, {"events", list}});
  });

  // What the nodes themselves logged (doors, cards, ...), newest first.
  // Filters: search, type, result, event, node, from / to ("YYYY-MM-DDTHH:MM").
  // Order: sort = time | result | event | node | door | side, dir = asc | desc.
  CROW_ROUTE(app, "/api/activity")([this](const crow::request& req, crow::response& res) {
    if (!Allow(req, res)) return;
    auto text = [&req](const char* key) {
      const char* value = req.url_params.get(key);
      std::string out = value ? value : "";
      if (out.size() > 200) out.resize(200);
      return out;
    };
    // The date boxes of the page give "2026-12-07T15:16"; the nodes write a space.
    auto moment = [&text](const char* key) {
      std::string out = text(key);
      if (out.size() > 10 && out[10] == 'T') out[10] = ' ';
      return out;
    };
    ActivityFilter filter;
    filter.search = text("search");
    filter.type = text("type");
    filter.result = text("result");
    filter.event = text("event");
    filter.nodeId = static_cast<int64_t>(QueryNumber(req, "node", 0));
    filter.from = moment("from");
    filter.to = moment("to");
    filter.sort = text("sort");
    filter.descending = text("dir") != "asc";
    const size_t skip = QueryNumber(req, "skip", 0);
    size_t take = QueryNumber(req, "take", 50);
    if (take < 1) take = 1;
    if (take > 200) take = 200;
    size_t total = 0;
    json list = json::array();
    for (const auto& entry : store.ActivityList(filter, skip, take, total)) {
      json fields = json::parse(entry.fields, nullptr, false);
      list.push_back({{"id", entry.id},
                      {"node_id", entry.nodeId},
                      {"node_name", entry.nodeName},
                      {"at", entry.at},
                      {"type", entry.type},
                      {"level", entry.level},
                      {"result", entry.result},
                      {"event", entry.event},
                      {"door", entry.door},
                      {"side", entry.side},
                      {"fields", fields.is_object() ? fields : json::object()}});
    }
    const ActivityFacets facets = store.GetActivityFacets();
    SendJson(res, 200,
             {{"total", total},
              {"entries", list},
              {"types", facets.types},
              {"results", facets.results},
              {"events", facets.events}});
  });

  // ---- scan ---------------------------------------------------------------
  CROW_ROUTE(app, "/api/scan").methods(crow::HTTPMethod::Post)([this](const crow::request& req, crow::response& res) {
    if (!Allow(req, res)) return;
    const json body = json::parse(req.body, nullptr, false);
    std::vector<std::string> ips;
    std::string error;
    int port = kDefaultNodePort;
    if (!body.is_object() || !PortField(body, port) || !ParseRange(StringField(body, "range"), ips, error)) {
      return SendError(res, 400, "BAD_RANGE");
    }
    // One scan at a time: a scan is up to a thousand outgoing connections.
    if (scanning.exchange(true)) return SendError(res, 409, "SCAN_BUSY");
    const std::vector<Found> found = ScanRange(ips, port);
    scanning = false;

    json list = json::array();
    for (const auto& item : found) {
      list.push_back({{"ip", item.ip},
                      {"port", item.port},
                      {"version", item.version},
                      {"name", item.name},
                      {"already_added", store.Exists(item.ip, item.port)}});
    }
    SendJson(res, 200, {{"found", list}, {"scanned", ips.size()}});
  });

  // ---- detail -------------------------------------------------------------
  CROW_ROUTE(app, "/api/nodes/<int>/detail")([this](const crow::request& req, crow::response& res, int id) {
    if (!Allow(req, res)) return;
    Node node;
    if (!store.Get(id, node)) return SendError(res, 404, "NOT_FOUND");

    static const char* const kParts[] = {"status", "runtimes", "plugins"};
    static const char* const kPaths[] = {"/api/status", "/api/lua/runtimes", "/api/plugins"};
    json out;

    std::string username, password;
    const char* skipAll = nullptr;
    if (!node.hasCredentials || !store.GetCredentials(id, username, password)) {
      skipAll = "NO_CREDENTIALS";
    } else if (node.authState == "failed") {
      // A rejected login is not retried until the operator re-enters the
      // credentials: the gateway locks an account after repeated failures.
      skipAll = "LOGIN_FAILED";
    }

    bool anyOk = false;
    for (int i = 0; i < 3; ++i) {
      if (skipAll) {
        out[kParts[i]] = FailedPart(skipAll);
        continue;
      }
      const NodeClient::Result result = client.GetAuthed(node, username, password, kPaths[i]);
      out[kParts[i]] = PartJson(result);
      anyOk = anyOk || result.ok;
      if (result.code == "LOGIN_FAILED") {
        store.SetAuthState(id, "failed");
        skipAll = "LOGIN_FAILED";  // do not attempt a second login for the other parts
      } else if (result.code == "UNREACHABLE") {
        skipAll = "UNREACHABLE";  // no point waiting out two more timeouts
      }
    }
    if (anyOk) store.SetAuthState(id, "ok");

    store.Get(id, node);
    out["node"] = NodeJson(node);
    SendJson(res, 200, out);
  });

  // ---- everything else: the static UI --------------------------------------
  CROW_CATCHALL_ROUTE(app)([this](const crow::request& req, crow::response& res) { ServeStatic(req, res); });
}

App::App(const Config& config, NodeStore& store, NodeClient& client, Auth& auth)
    : impl_(std::make_unique<Impl>(config, store, client, auth)) {}

App::~App() { Stop(); }

bool App::Start() {
  auto& app = impl_->app;
  app.loglevel(crow::LogLevel::Warning);
  impl_->RegisterRoutes();
  impl_->running = app.bindaddr(impl_->config.bind)
                       .port(static_cast<std::uint16_t>(impl_->config.port))
                       .concurrency(8)
                       .signal_clear()
                       .run_async();
  if (app.wait_for_server_start(std::chrono::milliseconds(5000)) != std::cv_status::no_timeout) return false;
  impl_->started = true;
  return true;
}

void App::Stop() {
  if (!impl_->started) return;
  impl_->started = false;
  impl_->app.stop();
  if (impl_->running.valid()) impl_->running.wait();
}

int App::Port() const { return impl_->app.port(); }

}  // namespace nm
