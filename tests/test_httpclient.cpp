#include <chrono>

#include "FakeNode.h"
#include "HttpClient.h"
#include "check.h"

namespace {
std::string Url(const nmtest::FakeNode& node, const std::string& path) {
  return "http://127.0.0.1:" + std::to_string(node.Port()) + path;
}
}  // namespace

NM_TEST(http_get_and_post) {
  nm::HttpGlobalInit();
  nmtest::FakeNode node;
  node.Start();
  NM_CHECK(node.Port() > 0);

  nm::HttpResponse health = nm::Send({"GET", Url(node, "/api/health"), "", {}}, 2000);
  NM_CHECK_EQ(health.status, 200L);
  NM_CHECK(health.body.find("\"version\":\"1.2.5\"") != std::string::npos);
  NM_CHECK(health.Header("content-type").find("application/json") != std::string::npos);

  nm::HttpResponse login = nm::Send(
      {"POST", Url(node, "/api/auth/login"), R"({"username":"viewer","password":"pw"})",
       {"Content-Type: application/json"}},
      2000);
  NM_CHECK_EQ(login.status, 200L);
  NM_CHECK(login.body.find("tok-1") != std::string::npos);

  nm::HttpResponse denied = nm::Send({"GET", Url(node, "/api/status"), "", {}}, 2000);
  NM_CHECK_EQ(denied.status, 401L);
}

NM_TEST(http_closed_port_fails_within_timeout) {
  nm::HttpGlobalInit();
  int port = 0;
  {
    nmtest::FakeNode node;
    node.Start();
    port = node.Port();
  }  // stopped: the port is now closed
  const auto start = std::chrono::steady_clock::now();
  nm::HttpResponse res = nm::Send({"GET", "http://127.0.0.1:" + std::to_string(port) + "/api/health", "", {}}, 1500);
  const auto ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
  NM_CHECK_EQ(res.status, 0L);
  NM_CHECK(!res.error.empty());
  NM_CHECK(ms < 3000);
}

NM_TEST(http_send_many_keeps_order) {
  nm::HttpGlobalInit();
  nmtest::FakeNode node;
  node.Start();

  std::vector<nm::HttpRequest> requests;
  for (int i = 0; i < 200; ++i) {
    // Every fifth request goes to a route that answers 404, so order is observable.
    requests.push_back({"GET", Url(node, i % 5 == 0 ? "/nope" : "/api/health"), "", {}});
  }
  auto results = nm::SendMany(requests, 3000, 32);
  NM_CHECK_EQ(results.size(), size_t{200});
  int wrong = 0;
  for (int i = 0; i < 200; ++i) {
    if (results[i].status != (i % 5 == 0 ? 404L : 200L)) ++wrong;
  }
  NM_CHECK_EQ(wrong, 0);
  NM_CHECK_EQ(node.healthCount.load(), 160);
  NM_CHECK(nm::SendMany({}, 1000, 8).empty());
}
