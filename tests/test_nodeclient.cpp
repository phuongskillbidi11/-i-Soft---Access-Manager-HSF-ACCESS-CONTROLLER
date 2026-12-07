#include "FakeNode.h"
#include "NodeClient.h"
#include "check.h"

namespace {
nm::Node NodeFor(const nmtest::FakeNode& fake, int64_t id = 1) {
  nm::Node node;
  node.id = id;
  node.ip = "127.0.0.1";
  node.port = fake.Port();
  return node;
}
}  // namespace

NM_TEST(nodeclient_parse_health) {
  std::string version;
  nm::HttpResponse good;
  good.status = 200;
  good.body = R"({"status":"ok","uptime_seconds":5,"version":"1.2.5"})";
  NM_CHECK(nm::NodeClient::ParseHealth(good, version));
  NM_CHECK_EQ(version, std::string("1.2.5"));

  nm::HttpResponse html = good;
  html.body = "<html>router</html>";
  NM_CHECK(!nm::NodeClient::ParseHealth(html, version));

  nm::HttpResponse noVersion = good;
  noVersion.body = R"({"status":"ok"})";
  NM_CHECK(!nm::NodeClient::ParseHealth(noVersion, version));

  nm::HttpResponse notOk = good;
  notOk.status = 503;
  NM_CHECK(!nm::NodeClient::ParseHealth(notOk, version));
}

NM_TEST(nodeclient_authed_read_and_relogin) {
  nm::HttpGlobalInit();
  nmtest::FakeNode fake;
  fake.Start();
  nm::NodeClient client;
  const nm::Node node = NodeFor(fake);

  auto status = client.GetAuthed(node, "viewer", "pw", "/api/status");
  NM_CHECK(status.ok);
  NM_CHECK_EQ(status.data.value("uptime_seconds", 0), 91820);
  NM_CHECK_EQ(fake.loginCount.load(), 1);

  // The cached token is reused.
  NM_CHECK(client.GetAuthed(node, "viewer", "pw", "/api/plugins").ok);
  NM_CHECK_EQ(fake.loginCount.load(), 1);

  // The node forgets its sessions (a restart): one silent re-login.
  fake.RevokeTokens();
  NM_CHECK(client.GetAuthed(node, "viewer", "pw", "/api/lua/runtimes").ok);
  NM_CHECK_EQ(fake.loginCount.load(), 2);

  auto missing = client.GetAuthed(node, "viewer", "pw", "/api/nope");
  NM_CHECK(!missing.ok);
  NM_CHECK_EQ(missing.code, std::string("HTTP_404"));
}

NM_TEST(nodeclient_wrong_password_is_tried_once) {
  nm::HttpGlobalInit();
  nmtest::FakeNode fake;
  fake.Start();
  nm::NodeClient client;
  auto result = client.GetAuthed(NodeFor(fake), "viewer", "wrong", "/api/status");
  NM_CHECK(!result.ok);
  NM_CHECK_EQ(result.code, std::string("LOGIN_FAILED"));
  NM_CHECK_EQ(fake.loginCount.load(), 1);
  NM_CHECK_EQ(fake.authedCount.load(), 0);
}

NM_TEST(nodeclient_no_credentials_contacts_nothing) {
  nm::HttpGlobalInit();
  nmtest::FakeNode fake;
  fake.Start();
  nm::NodeClient client;
  auto result = client.GetAuthed(NodeFor(fake), "", "", "/api/status");
  NM_CHECK_EQ(result.code, std::string("NO_CREDENTIALS"));
  NM_CHECK_EQ(fake.loginCount.load(), 0);
}

NM_TEST(nodeclient_unreachable) {
  nm::HttpGlobalInit();
  nm::NodeClient client(800);
  nm::Node node;
  node.id = 7;
  node.ip = "127.0.0.1";
  node.port = 1;  // nothing listens on port 1
  auto result = client.GetAuthed(node, "viewer", "pw", "/api/status");
  NM_CHECK_EQ(result.code, std::string("UNREACHABLE"));
}

NM_TEST(nodeclient_parse_device_id) {
  std::string name;
  nm::HttpResponse res;
  res.status = 200;
  res.body = "window.HSF_DEVICE_ID = \"[GW001]-NM2-05\";\n";
  NM_CHECK(nm::NodeClient::ParseDeviceId(res, name));
  NM_CHECK_EQ(name, std::string("[GW001]-NM2-05"));

  res.body = R"(window.HSF_DEVICE_ID="C\u1ed5ng \"A\"";)";
  NM_CHECK(nm::NodeClient::ParseDeviceId(res, name));
  NM_CHECK_EQ(name, std::string("C\xE1\xBB\x95ng \"A\""));

  name = "unchanged";
  for (const char* bad : {"", "<html>not found</html>", "window.HSF_DEVICE_ID = ;", "window.HSF_DEVICE_ID = \"\";",
                          "window.HSF_DEVICE_ID = \"never closed", "window.HSF_DEVICE_ID = \"a\\nb\";"}) {
    res.body = bad;
    NM_CHECK(!nm::NodeClient::ParseDeviceId(res, name));
  }
  res.body = "window.HSF_DEVICE_ID = \"" + std::string(65, 'x') + "\";";
  NM_CHECK(!nm::NodeClient::ParseDeviceId(res, name));
  res.status = 404;
  res.body = "window.HSF_DEVICE_ID = \"GW\";";
  NM_CHECK(!nm::NodeClient::ParseDeviceId(res, name));
  NM_CHECK_EQ(name, std::string("unchanged"));
}
