#include <filesystem>
#include <fstream>

#include <nlohmann/json.hpp>

#include "App.h"
#include "FakeNode.h"
#include "HttpClient.h"
#include "Secret.h"
#include "TempDir.h"
#include "check.h"

using nlohmann::json;

namespace {

// A whole running server on a free port, with one admin and a small web folder.
struct Server {
  nmtest::TempDir dir;
  nm::Config config;
  nm::NodeStore store;
  nm::NodeClient client{2000};
  nm::Auth auth{store};
  std::unique_ptr<nm::App> app;
  std::string cookie;

  Server() {
    nm::HttpGlobalInit();
    std::string key, error;
    nm::LoadOrCreateKey(dir.File("secret.key"), key, error);
    NM_CHECK(store.Open(dir.File("nodes.db"), key, error));
    NM_CHECK(auth.Init("hunter2", error));

    std::filesystem::create_directories(dir.File("web"));
    std::ofstream(dir.File("web/index.html")) << "<h1>nodes</h1>";
    std::ofstream(dir.File("secret.txt")) << "TOP-SECRET";

    config.bind = "127.0.0.1";
    config.port = 0;
    config.webDir = dir.File("web");
    app = std::make_unique<nm::App>(config, store, client, auth);
    NM_CHECK(app->Start());
  }

  nm::HttpResponse Call(const std::string& method, const std::string& path, const std::string& body = "",
                        bool jsonType = true) {
    nm::HttpRequest request;
    request.method = method;
    request.url = "http://127.0.0.1:" + std::to_string(app->Port()) + path;
    request.body = body;
    if (jsonType && method != "GET") request.headers.push_back("Content-Type: application/json");
    if (!cookie.empty()) request.headers.push_back("Cookie: " + cookie);
    return nm::Send(request, 8000);
  }

  void Login() {
    nm::HttpResponse res = Call("POST", "/api/login", R"({"username":"admin","password":"hunter2"})");
    NM_CHECK_EQ(res.status, 200L);
    const std::string setCookie = res.Header("Set-Cookie");
    cookie = setCookie.substr(0, setCookie.find(';'));
    NM_CHECK(setCookie.find("HttpOnly") != std::string::npos);
    NM_CHECK(setCookie.find("SameSite=Strict") != std::string::npos);
  }
};

json Body(const nm::HttpResponse& res) { return json::parse(res.body, nullptr, false); }

std::string AddBody(const nmtest::FakeNode& fake, const std::string& extra = "") {
  return R"({"ip":"127.0.0.1","port":)" + std::to_string(fake.Port()) + R"(,"name":"Gate 1")" + extra + "}";
}

}  // namespace

NM_TEST(app_session_rules) {
  Server s;
  NM_CHECK_EQ(s.Call("GET", "/api/me").status, 401L);
  NM_CHECK_EQ(s.Call("GET", "/api/nodes").status, 401L);
  NM_CHECK_EQ(s.Call("POST", "/api/scan", R"({"range":"127.0.0.1"})").status, 401L);
  NM_CHECK_EQ(s.Call("POST", "/api/login", R"({"username":"admin","password":"nope"})").status, 401L);
  NM_CHECK_EQ(s.Call("POST", "/api/login", "not json").status, 401L);

  s.Login();
  nm::HttpResponse me = s.Call("GET", "/api/me");
  NM_CHECK_EQ(me.status, 200L);
  NM_CHECK_EQ(Body(me).value("username", ""), std::string("admin"));

  NM_CHECK_EQ(s.Call("POST", "/api/logout", "{}").status, 200L);
  NM_CHECK_EQ(s.Call("GET", "/api/me").status, 401L);
}

NM_TEST(app_write_requests_must_be_small_json) {
  Server s;
  s.Login();
  NM_CHECK_EQ(s.Call("POST", "/api/scan", R"({"range":"127.0.0.1"})", false).status, 415L);
  NM_CHECK_EQ(s.Call("DELETE", "/api/nodes/1", "", false).status, 415L);
  NM_CHECK_EQ(s.Call("POST", "/api/nodes", std::string(70 * 1024, 'x')).status, 413L);
  NM_CHECK_EQ(s.Call("GET", "/api/unknown").status, 404L);
}

NM_TEST(app_static_files_stay_inside_web_folder) {
  Server s;
  nm::HttpResponse index = s.Call("GET", "/");
  NM_CHECK_EQ(index.status, 200L);
  NM_CHECK_EQ(index.body, std::string("<h1>nodes</h1>"));
  NM_CHECK(index.Header("Content-Type").find("text/html") != std::string::npos);
  NM_CHECK_EQ(s.Call("GET", "/index.html").status, 200L);
  NM_CHECK_EQ(s.Call("GET", "/missing.html").status, 404L);

  for (const char* path : {"/../secret.txt", "/%2e%2e/secret.txt", "/..%2fsecret.txt", "/%2e%2e%5csecret.txt",
                           "/web/../../secret.txt", "//secret.txt"}) {
    nm::HttpResponse res = s.Call("GET", path);
    if (res.status != 404 || res.body.find("TOP-SECRET") != std::string::npos) {
      nmtest::Fail(__FILE__, __LINE__, std::string("served: ") + path);
    }
  }
}

NM_TEST(app_node_lifecycle) {
  Server s;
  s.Login();
  nmtest::FakeNode fake;
  fake.Start();

  nm::HttpResponse added = s.Call("POST", "/api/nodes", AddBody(fake, R"(,"username":"viewer","password":"pw")"));
  NM_CHECK_EQ(added.status, 201L);
  const json node = Body(added);
  const int64_t id = node.value("id", int64_t{0});
  NM_CHECK(id > 0);
  NM_CHECK_EQ(node.value("version", ""), std::string("1.2.5"));
  NM_CHECK_EQ(node.value("state", ""), std::string("online"));
  NM_CHECK(node.value("has_credentials", false));

  NM_CHECK_EQ(s.Call("POST", "/api/nodes", AddBody(fake)).status, 409L);
  NM_CHECK_EQ(s.Call("POST", "/api/nodes", R"({"ip":"127.0.0.1","port":1})").status, 422L);
  NM_CHECK_EQ(s.Call("POST", "/api/nodes", R"({"ip":"not-an-ip"})").status, 400L);
  NM_CHECK_EQ(s.Call("POST", "/api/nodes", R"({"ip":"127.0.0.1","port":70000})").status, 400L);
  NM_CHECK_EQ(s.Call("POST", "/api/nodes", R"({"ip":"127.0.0.1","port":"8080"})").status, 400L);

  nm::HttpResponse list = s.Call("GET", "/api/nodes");
  NM_CHECK_EQ(list.status, 200L);
  NM_CHECK_EQ(Body(list).value("total", 0), 1);
  // The stored password, and any field named like one, never leaves the server.
  NM_CHECK(list.body.find("password") == std::string::npos);
  NM_CHECK(list.body.find("\"pw\"") == std::string::npos);
  NM_CHECK(added.body.find("password") == std::string::npos);

  NM_CHECK_EQ(Body(s.Call("GET", "/api/nodes?search=gate")).value("total", 0), 1);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/nodes?search=zzz")).value("total", 0), 0);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/nodes?skip=1&take=10"))["nodes"].size(), size_t{0});

  const std::string base = "/api/nodes/" + std::to_string(id);
  NM_CHECK_EQ(s.Call("PUT", base + "/credentials", R"({"username":"viewer","password":"pw2"})").status, 200L);
  NM_CHECK_EQ(s.Call("PUT", base + "/credentials", R"({"username":"","password":"x"})").status, 400L);
  NM_CHECK_EQ(s.Call("PUT", "/api/nodes/999/credentials", R"({"username":"a","password":"b"})").status, 404L);

  NM_CHECK_EQ(s.Call("DELETE", base, "").status, 200L);
  NM_CHECK_EQ(s.Call("DELETE", base, "").status, 404L);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/nodes")).value("total", 1), 0);
}

NM_TEST(app_scan) {
  Server s;
  s.Login();
  nmtest::FakeNode fake;
  fake.Start();
  const std::string scan = R"({"range":"127.0.0.1","port":)" + std::to_string(fake.Port()) + "}";

  json found = Body(s.Call("POST", "/api/scan", scan));
  NM_CHECK_EQ(found["found"].size(), size_t{1});
  NM_CHECK(!found["found"][0].value("already_added", true));

  NM_CHECK_EQ(s.Call("POST", "/api/nodes", AddBody(fake)).status, 201L);
  found = Body(s.Call("POST", "/api/scan", scan));
  NM_CHECK(found["found"][0].value("already_added", false));

  NM_CHECK_EQ(s.Call("POST", "/api/scan", R"({"range":"1.2.3"})").status, 400L);
  NM_CHECK_EQ(s.Call("POST", "/api/scan", R"({"range":"10.0.0.0/16"})").status, 400L);
  NM_CHECK_EQ(Body(s.Call("POST", "/api/scan", R"({"range":"1.2.3"})")).value("error", ""), std::string("BAD_RANGE"));
}

NM_TEST(app_detail) {
  Server s;
  s.Login();
  nmtest::FakeNode fake;
  fake.Start();

  const int64_t id = Body(s.Call("POST", "/api/nodes", AddBody(fake))).value("id", int64_t{0});
  const std::string base = "/api/nodes/" + std::to_string(id);

  json detail = Body(s.Call("GET", base + "/detail"));
  NM_CHECK_EQ(detail["status"].value("code", ""), std::string("NO_CREDENTIALS"));
  NM_CHECK_EQ(fake.loginCount.load(), 0);

  s.Call("PUT", base + "/credentials", R"({"username":"viewer","password":"pw"})");
  detail = Body(s.Call("GET", base + "/detail"));
  NM_CHECK(detail["status"].value("ok", false));
  NM_CHECK(detail["runtimes"].value("ok", false));
  NM_CHECK(detail["plugins"].value("ok", false));
  NM_CHECK_EQ(detail["status"]["data"].value("uptime_seconds", 0), 91820);
  NM_CHECK_EQ(detail["node"].value("auth_state", ""), std::string("ok"));
  NM_CHECK_EQ(fake.loginCount.load(), 1);
  NM_CHECK_EQ(s.Call("GET", "/api/nodes/999/detail").status, 404L);
}

NM_TEST(app_detail_wrong_password_logs_in_exactly_once) {
  Server s;
  s.Login();
  nmtest::FakeNode fake;
  fake.Start();
  const int64_t id =
      Body(s.Call("POST", "/api/nodes", AddBody(fake, R"(,"username":"viewer","password":"wrong")")))
          .value("id", int64_t{0});
  const std::string base = "/api/nodes/" + std::to_string(id);

  json detail = Body(s.Call("GET", base + "/detail"));
  NM_CHECK_EQ(detail["status"].value("code", ""), std::string("LOGIN_FAILED"));
  NM_CHECK_EQ(detail["runtimes"].value("code", ""), std::string("LOGIN_FAILED"));
  NM_CHECK_EQ(detail["plugins"].value("code", ""), std::string("LOGIN_FAILED"));
  NM_CHECK_EQ(detail["node"].value("auth_state", ""), std::string("failed"));
  NM_CHECK_EQ(fake.loginCount.load(), 1);

  // Asking again must not contact the node at all.
  s.Call("GET", base + "/detail");
  s.Call("GET", base + "/detail");
  NM_CHECK_EQ(fake.loginCount.load(), 1);

  // Re-entering credentials clears the block.
  s.Call("PUT", base + "/credentials", R"({"username":"viewer","password":"pw"})");
  detail = Body(s.Call("GET", base + "/detail"));
  NM_CHECK(detail["status"].value("ok", false));
  NM_CHECK_EQ(fake.loginCount.load(), 2);
}

// A browser sends many requests down one kept-alive connection. Each answer
// must belong to its own request: this is what a double res.end() breaks.
NM_TEST(app_answers_stay_in_step_on_one_connection) {
  Server s;
  const std::string base = "http://127.0.0.1:" + std::to_string(s.app->Port());
  const std::vector<std::pair<std::string, long>> steps = {
      {"/", 200},          {"/index.html", 200}, {"/missing.css", 404}, {"/api/me", 401},
      {"/index.html", 200}, {"/api/nope", 404},   {"/api/me", 401},      {"/", 200},
  };
  std::vector<nm::HttpRequest> requests;
  for (const auto& step : steps) requests.push_back({"GET", base + step.first, "", {}});
  // maxParallel 1: libcurl reuses the single connection for every request.
  const auto results = nm::SendMany(requests, 5000, 1);
  for (size_t i = 0; i < steps.size(); ++i) {
    if (results[i].status != steps[i].second) {
      nmtest::Fail(__FILE__, __LINE__,
                   steps[i].first + " answered " + std::to_string(results[i].status) + ", expected " +
                       std::to_string(steps[i].second));
    }
  }
  NM_CHECK_EQ(results[0].body, std::string("<h1>nodes</h1>"));
  NM_CHECK(results[3].body.find("UNAUTHENTICATED") != std::string::npos);
}

// A node added without a name takes the name it publishes about itself; a
// typed name wins; renaming to nothing goes back to the node's own name.
NM_TEST(app_node_name_comes_from_the_node_and_can_be_changed) {
  Server s;
  s.Login();
  nmtest::FakeNode fake;
  fake.deviceId = "[GW001]-NM2-05";
  fake.Start();
  const std::string port = std::to_string(fake.Port());

  json found = Body(s.Call("POST", "/api/scan", R"({"range":"127.0.0.1","port":)" + port + "}"));
  NM_CHECK_EQ(found["found"].size(), size_t{1});
  NM_CHECK_EQ(found["found"][0].value("name", ""), std::string("[GW001]-NM2-05"));

  nm::HttpResponse added = s.Call("POST", "/api/nodes", R"({"ip":"127.0.0.1","port":)" + port + "}");
  NM_CHECK_EQ(added.status, 201L);
  NM_CHECK_EQ(Body(added).value("name", ""), std::string("[GW001]-NM2-05"));
  const std::string path = "/api/nodes/" + std::to_string(Body(added).value("id", 0));

  nm::HttpResponse renamed = s.Call("PUT", path, R"({"name":"Gate North"})");
  NM_CHECK_EQ(renamed.status, 200L);
  NM_CHECK_EQ(Body(renamed).value("name", ""), std::string("Gate North"));
  NM_CHECK_EQ(Body(s.Call("GET", "/api/nodes?search=north"))["total"].get<int>(), 1);

  NM_CHECK_EQ(Body(s.Call("PUT", path, R"({"name":""})")).value("name", ""), std::string("[GW001]-NM2-05"));

  NM_CHECK_EQ(s.Call("PUT", path, R"({"name":")" + std::string(65, 'x') + R"("})").status, 400L);
  NM_CHECK_EQ(s.Call("PUT", "/api/nodes/9999", R"({"name":"x"})").status, 404L);
  s.cookie.clear();
  NM_CHECK_EQ(s.Call("PUT", path, R"({"name":"x"})").status, 401L);
}

// A typed name is kept, and a node that publishes no name is added unnamed.
NM_TEST(app_node_name_typed_or_absent) {
  Server s;
  s.Login();
  nmtest::FakeNode named;
  named.deviceId = "GW-A";
  named.Start();
  NM_CHECK_EQ(Body(s.Call("POST", "/api/nodes", AddBody(named))).value("name", ""), std::string("Gate 1"));

  nmtest::FakeNode silent;
  silent.Start();
  nm::HttpResponse added =
      s.Call("POST", "/api/nodes", R"({"ip":"127.0.0.1","port":)" + std::to_string(silent.Port()) + "}");
  NM_CHECK_EQ(added.status, 201L);
  NM_CHECK_EQ(Body(added).value("name", "?"), std::string(""));
}

NM_TEST(app_summary_alerts_and_events) {
  Server s;
  for (const char* path : {"/api/summary", "/api/alerts", "/api/events"}) {
    NM_CHECK_EQ(s.Call("GET", path).status, 401L);
  }
  s.Login();
  nmtest::FakeNode fake;
  fake.Start();
  nm::HttpResponse added = s.Call("POST", "/api/nodes", AddBody(fake));
  NM_CHECK_EQ(added.status, 201L);
  const int id = Body(added).value("id", 0);

  json summary = Body(s.Call("GET", "/api/summary"));
  NM_CHECK_EQ(summary.value("total", 0), 1);
  NM_CHECK_EQ(summary.value("online", 0), 1);
  NM_CHECK_EQ(summary.value("alerts", -1), 0);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/alerts"))["alerts"].size(), size_t{0});

  // Two missed polls: the node is offline, and that is an alert and an event.
  s.store.RecordPoll(id, false, "");
  s.store.RecordPoll(id, false, "");
  summary = Body(s.Call("GET", "/api/summary"));
  NM_CHECK_EQ(summary.value("offline", 0), 1);
  NM_CHECK_EQ(summary.value("alerts", 0), 1);
  const json alerts = Body(s.Call("GET", "/api/alerts"))["alerts"];
  NM_CHECK_EQ(alerts.size(), size_t{1});
  NM_CHECK_EQ(alerts[0].value("kind", ""), std::string("offline"));
  NM_CHECK_EQ(alerts[0].value("severity", ""), std::string("critical"));
  NM_CHECK_EQ(alerts[0].value("node_name", ""), std::string("Gate 1"));

  json events = Body(s.Call("GET", "/api/events"));
  NM_CHECK_EQ(events.value("total", 0), 2);
  NM_CHECK_EQ(events["events"][0].value("kind", ""), std::string("node_offline"));
  NM_CHECK_EQ(events["events"][1].value("kind", ""), std::string("node_added"));
  events = Body(s.Call("GET", "/api/events?kind=node_added&search=gate"));
  NM_CHECK_EQ(events.value("total", 0), 1);
}

namespace {

// Signs in as someone else; the admin's cookie is replaced.
void LoginAs(Server& s, const std::string& username, const std::string& password) {
  s.cookie.clear();
  nm::HttpResponse res =
      s.Call("POST", "/api/login", json({{"username", username}, {"password", password}}).dump());
  NM_CHECK_EQ(res.status, 200L);
  const std::string setCookie = res.Header("Set-Cookie");
  s.cookie = setCookie.substr(0, setCookie.find(';'));
}

}  // namespace

NM_TEST(app_groups) {
  Server s;
  nmtest::FakeNode fake;
  fake.Start();
  s.Login();
  const int64_t nodeId = Body(s.Call("POST", "/api/nodes", AddBody(fake))).value("id", int64_t{0});
  NM_CHECK(nodeId > 0);

  NM_CHECK_EQ(s.Call("POST", "/api/groups", R"({"name":""})").status, 400L);
  nm::HttpResponse made = s.Call("POST", "/api/groups", R"({"name":"Plant 2","note":"north"})");
  NM_CHECK_EQ(made.status, 201L);
  const int64_t groupId = Body(made).value("id", int64_t{0});
  NM_CHECK_EQ(s.Call("POST", "/api/groups", R"({"name":"plant 2"})").status, 409L);

  json list = Body(s.Call("GET", "/api/groups"));
  NM_CHECK_EQ(list["groups"].size(), size_t{1});
  NM_CHECK_EQ(list["ungrouped"].value("total", 0), 1);

  const std::string move = json({{"group_id", groupId}, {"node_ids", {nodeId}}}).dump();
  NM_CHECK_EQ(Body(s.Call("POST", "/api/group-members", move)).value("moved", -1), 1);
  NM_CHECK_EQ(s.Call("POST", "/api/group-members", R"({"group_id":999,"node_ids":[1]})").status, 404L);
  NM_CHECK_EQ(s.Call("POST", "/api/group-members", R"({"group_id":1})").status, 400L);

  list = Body(s.Call("GET", "/api/groups"));
  NM_CHECK_EQ(list["groups"][0].value("total", 0), 1);
  NM_CHECK_EQ(list["groups"][0].value("online", 0), 1);
  NM_CHECK_EQ(list["ungrouped"].value("total", -1), 0);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/nodes?group=" + std::to_string(groupId))).value("total", 0), 1);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/nodes?group=0")).value("total", -1), 0);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/nodes"))["nodes"][0].value("group_id", int64_t{0}), groupId);

  const std::string path = "/api/groups/" + std::to_string(groupId);
  NM_CHECK_EQ(s.Call("PUT", path, R"({"name":"Plant 3","note":""})").status, 200L);
  NM_CHECK_EQ(s.Call("PUT", "/api/groups/999", R"({"name":"x"})").status, 404L);
  NM_CHECK_EQ(s.Call("DELETE", path, "{}").status, 200L);
  NM_CHECK_EQ(s.Call("DELETE", path, "{}").status, 404L);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/nodes?group=0")).value("total", 0), 1);
}

NM_TEST(app_operators_and_roles) {
  Server s;
  nmtest::FakeNode fake;
  fake.Start();
  s.Login();
  json me = Body(s.Call("GET", "/api/me"));
  NM_CHECK_EQ(me.value("role", ""), std::string("admin"));
  const int64_t adminId = me.value("id", int64_t{0});

  NM_CHECK_EQ(s.Call("POST", "/api/operators", R"({"username":"Bad Name","role":"viewer","password":"long-enough"})").status, 400L);
  NM_CHECK_EQ(s.Call("POST", "/api/operators", R"({"username":"guard","role":"boss","password":"long-enough"})").status, 400L);
  nm::HttpResponse weak = s.Call("POST", "/api/operators", R"({"username":"guard","role":"viewer","password":"short"})");
  NM_CHECK_EQ(weak.status, 400L);
  NM_CHECK_EQ(Body(weak).value("error", ""), std::string("WEAK_PASSWORD"));
  nm::HttpResponse made = s.Call("POST", "/api/operators", R"({"username":"guard","role":"viewer","password":"guard-pass-1"})");
  NM_CHECK_EQ(made.status, 201L);
  NM_CHECK(made.body.find("password") == std::string::npos);  // no hash, no password
  const int64_t guardId = Body(made).value("id", int64_t{0});
  NM_CHECK_EQ(s.Call("POST", "/api/operators", R"({"username":"guard","role":"viewer","password":"guard-pass-1"})").status, 409L);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/operators"))["operators"].size(), size_t{2});
  NM_CHECK(s.Call("GET", "/api/operators").body.find("argon") == std::string::npos);

  // The account signed in with is not edited or removed here.
  const std::string adminPath = "/api/operators/" + std::to_string(adminId);
  NM_CHECK_EQ(s.Call("PUT", adminPath, R"({"role":"viewer"})").status, 409L);
  NM_CHECK_EQ(s.Call("DELETE", adminPath, "{}").status, 409L);
  const std::string adminCookie = s.cookie;

  // A viewer reads, and changes nothing but the own password.
  LoginAs(s, "guard", "guard-pass-1");
  NM_CHECK_EQ(Body(s.Call("GET", "/api/me")).value("role", ""), std::string("viewer"));
  NM_CHECK_EQ(s.Call("GET", "/api/nodes").status, 200L);
  NM_CHECK_EQ(s.Call("GET", "/api/groups").status, 200L);
  NM_CHECK_EQ(s.Call("GET", "/api/events").status, 200L);
  NM_CHECK_EQ(s.Call("POST", "/api/nodes", AddBody(fake)).status, 403L);
  NM_CHECK_EQ(s.Call("POST", "/api/scan", R"({"range":"127.0.0.1"})").status, 403L);
  NM_CHECK_EQ(s.Call("POST", "/api/groups", R"({"name":"X"})").status, 403L);
  NM_CHECK_EQ(s.Call("GET", "/api/operators").status, 403L);
  NM_CHECK_EQ(s.Call("GET", "/api/settings").status, 403L);
  NM_CHECK_EQ(s.Call("PUT", "/api/settings", R"({"session_minutes":5})").status, 403L);
  NM_CHECK_EQ(s.Call("PUT", "/api/me/password", R"({"current_password":"wrong","new_password":"guard-pass-2"})").status, 403L);
  NM_CHECK_EQ(s.Call("PUT", "/api/me/password", R"({"current_password":"guard-pass-1","new_password":"short"})").status, 400L);
  NM_CHECK_EQ(s.Call("PUT", "/api/me/password", R"({"current_password":"guard-pass-1","new_password":"guard-pass-2"})").status, 200L);
  NM_CHECK_EQ(s.Call("GET", "/api/me").status, 200L);  // this session stays
  const std::string guardCookie = s.cookie;
  LoginAs(s, "guard", "guard-pass-2");

  // Promoted to operator: nodes and groups yes, operators and settings still no.
  s.cookie = adminCookie;
  const std::string guardPath = "/api/operators/" + std::to_string(guardId);
  NM_CHECK_EQ(s.Call("PUT", guardPath, R"({"role":"operator"})").status, 200L);
  s.cookie = guardCookie;
  NM_CHECK_EQ(s.Call("POST", "/api/nodes", AddBody(fake)).status, 201L);
  NM_CHECK_EQ(s.Call("POST", "/api/groups", R"({"name":"X"})").status, 201L);
  NM_CHECK_EQ(s.Call("GET", "/api/operators").status, 403L);
  NM_CHECK_EQ(s.Call("GET", "/api/settings").status, 403L);

  // A reset password signs the operator out; disabling and removing too.
  s.cookie = adminCookie;
  NM_CHECK_EQ(s.Call("PUT", guardPath, R"({"password":"short"})").status, 400L);
  NM_CHECK_EQ(s.Call("PUT", guardPath, R"({"password":"guard-pass-3"})").status, 200L);
  s.cookie = guardCookie;
  NM_CHECK_EQ(s.Call("GET", "/api/me").status, 401L);
  LoginAs(s, "guard", "guard-pass-3");
  const std::string third = s.cookie;
  s.cookie = adminCookie;
  NM_CHECK_EQ(s.Call("PUT", guardPath, R"({"enabled":false})").status, 200L);
  s.cookie = third;
  NM_CHECK_EQ(s.Call("GET", "/api/me").status, 401L);
  s.cookie = adminCookie;
  NM_CHECK_EQ(s.Call("DELETE", guardPath, "{}").status, 200L);
  NM_CHECK_EQ(s.Call("DELETE", guardPath, "{}").status, 404L);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/operators"))["operators"].size(), size_t{1});
}

NM_TEST(app_settings) {
  Server s;
  s.Login();
  json now = Body(s.Call("GET", "/api/settings"));
  NM_CHECK_EQ(now.value("poll_interval_sec", 0), 10);  // the start-up value while none is saved
  NM_CHECK_EQ(now.value("session_minutes", 0), 480);
  NM_CHECK_EQ(now["server"].value("port", 0), s.app->Port());

  NM_CHECK_EQ(s.Call("PUT", "/api/settings", R"({"poll_interval_sec":1})").status, 400L);
  NM_CHECK_EQ(s.Call("PUT", "/api/settings", R"({"session_minutes":"60"})").status, 400L);
  NM_CHECK_EQ(s.Call("PUT", "/api/settings", R"({"event_retention":50})").status, 400L);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/settings")).value("session_minutes", 0), 480);  // nothing was half saved

  nm::HttpResponse saved = s.Call("PUT", "/api/settings", R"({"poll_interval_sec":30,"misses_before_offline":3})");
  NM_CHECK_EQ(saved.status, 200L);
  NM_CHECK_EQ(Body(saved).value("poll_interval_sec", 0), 30);
  NM_CHECK_EQ(Body(saved).value("misses_before_offline", 0), 3);
  NM_CHECK_EQ(Body(saved).value("event_retention", 0), 5000);  // untouched
  NM_CHECK_EQ(s.store.GetSettings().pollIntervalSec, 30);
}

NM_TEST(app_place_a_node_on_a_plan) {
  Server s;
  nmtest::FakeNode fake;
  fake.Start();
  s.Login();
  const int64_t id = Body(s.Call("POST", "/api/nodes", AddBody(fake))).value("id", int64_t{0});
  const std::string path = "/api/nodes/" + std::to_string(id) + "/place";

  nm::HttpResponse placed = s.Call("PUT", path, R"({"map":"nm2","slot":5})");
  NM_CHECK_EQ(placed.status, 200L);
  NM_CHECK_EQ(Body(placed).value("map", ""), std::string("nm2"));
  NM_CHECK_EQ(Body(placed).value("slot", 0), 5);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/nodes"))["nodes"][0].value("slot", 0), 5);

  NM_CHECK_EQ(s.Call("PUT", path, R"({"map":"nm2"})").status, 400L);             // a plan needs a position
  NM_CHECK_EQ(s.Call("PUT", path, R"({"map":"../x","slot":1})").status, 400L);
  NM_CHECK_EQ(s.Call("PUT", path, R"({"map":"nm2","slot":0})").status, 400L);
  NM_CHECK_EQ(s.Call("PUT", "/api/nodes/999/place", R"({"map":"nm2","slot":1})").status, 404L);

  NM_CHECK_EQ(Body(s.Call("PUT", path, R"({"map":""})")).value("slot", -1), 0);

  // A viewer may look at the plan, not move nodes on it.
  NM_CHECK_EQ(s.Call("POST", "/api/operators", R"({"username":"guard","role":"viewer","password":"guard-pass-1"})").status, 201L);
  LoginAs(s, "guard", "guard-pass-1");
  NM_CHECK_EQ(s.Call("PUT", path, R"({"map":"nm2","slot":5})").status, 403L);
}

NM_TEST(app_activity_lists_what_the_nodes_logged) {
  Server s;
  nmtest::FakeNode fake;
  fake.Start();
  NM_CHECK_EQ(s.Call("GET", "/api/activity").status, 401L);
  s.Login();
  const int64_t id = Body(s.Call("POST", "/api/nodes", AddBody(fake))).value("id", int64_t{0});

  nm::Activity entry;
  entry.nodeId = id;
  entry.remoteId = 7;
  entry.at = "2026-12-07 08:00:00";
  entry.type = "door";
  entry.level = "INFO";
  entry.fields = R"({"event":"door_opened","door":"5"})";
  NM_CHECK_EQ(s.store.AddActivity({entry}), size_t{1});

  const json body = Body(s.Call("GET", "/api/activity?search=opened"));
  NM_CHECK_EQ(body.value("total", 0), 1);
  NM_CHECK_EQ(body["entries"][0].value("node_name", ""), std::string("Gate 1"));
  NM_CHECK_EQ(body["entries"][0]["fields"].value("door", ""), std::string("5"));
  NM_CHECK_EQ(body["types"][0].get<std::string>(), std::string("door"));
  NM_CHECK_EQ(Body(s.Call("GET", "/api/activity?type=card")).value("total", -1), 0);

  entry.remoteId = 8;
  entry.at = "2026-12-07 09:30:00";
  entry.result = "Denied";
  entry.event = "UNKNOWN_CARD";
  NM_CHECK_EQ(s.store.AddActivity({entry}), size_t{1});
  NM_CHECK_EQ(Body(s.Call("GET", "/api/activity?result=Denied")).value("total", -1), 1);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/activity?event=UNKNOWN_CARD")).value("total", -1), 1);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/activity?from=2026-12-07T09:00&to=2026-12-07T09:30")).value("total", -1), 1);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/activity?to=2026-12-07T08:59")).value("total", -1), 1);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/activity?node=" + std::to_string(id + 1))).value("total", -1), 0);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/activity"))["results"][0].get<std::string>(), std::string("Denied"));

  // Sorting: by a column, either way; anything else falls back to newest first.
  entry.remoteId = 9;
  entry.at = "2026-12-07 10:00:00";
  entry.result = "Granted";
  entry.event = "OK";
  entry.door = "GATE-02";
  entry.side = "exit";
  NM_CHECK_EQ(s.store.AddActivity({entry}), size_t{1});
  auto first = [&s](const std::string& query) {
    return Body(s.Call("GET", "/api/activity?" + query))["entries"][0].value("at", "");
  };
  NM_CHECK_EQ(first(""), std::string("2026-12-07 10:00:00"));
  NM_CHECK_EQ(first("sort=time&dir=asc"), std::string("2026-12-07 08:00:00"));
  NM_CHECK_EQ(first("sort=result&dir=desc"), std::string("2026-12-07 10:00:00"));   // Granted, Denied, ""
  NM_CHECK_EQ(first("sort=result&dir=asc"), std::string("2026-12-07 08:00:00"));
  NM_CHECK_EQ(first("sort=door&dir=desc"), std::string("2026-12-07 10:00:00"));
  NM_CHECK_EQ(first("sort=side&dir=desc"), std::string("2026-12-07 10:00:00"));
  NM_CHECK_EQ(first("sort=event&dir=desc"), std::string("2026-12-07 09:30:00"));    // UNKNOWN_CARD
  NM_CHECK_EQ(first("sort=id;DROP"), std::string("2026-12-07 10:00:00"));
  NM_CHECK_EQ(Body(s.Call("GET", "/api/activity?sort=door"))["entries"][0].value("door", ""), std::string("GATE-02"));

  // The manager's own log takes a time range too (unix seconds).
  NM_CHECK_EQ(Body(s.Call("GET", "/api/events?from=1")).value("total", -1), 1);       // "node added"
  NM_CHECK_EQ(Body(s.Call("GET", "/api/events?to=1000")).value("total", -1), 0);
  NM_CHECK_EQ(Body(s.Call("GET", "/api/events?from=4102444800")).value("total", -1), 0);   // the year 2100
  NM_CHECK_EQ(Body(s.Call("GET", "/api/events?from=1700000000&to=4102444800")).value("total", -1), 1);
}
