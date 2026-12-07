#include "FakeNode.h"
#include "HttpClient.h"
#include "Scan.h"
#include "check.h"

NM_TEST(scan_parse_range) {
  std::vector<std::string> ips;
  std::string error;

  NM_CHECK(nm::ParseRange("10.0.0.178", ips, error));
  NM_CHECK_EQ(ips.size(), size_t{1});

  NM_CHECK(nm::ParseRange("10.0.0.176/29", ips, error));
  NM_CHECK_EQ(ips.size(), size_t{6});
  NM_CHECK_EQ(ips.front(), std::string("10.0.0.177"));
  NM_CHECK_EQ(ips.back(), std::string("10.0.0.182"));

  // Any address inside the block names the same block.
  NM_CHECK(nm::ParseRange("10.0.0.178/29", ips, error));
  NM_CHECK_EQ(ips.front(), std::string("10.0.0.177"));

  NM_CHECK(nm::ParseRange("10.0.0.0/22", ips, error));
  NM_CHECK_EQ(ips.size(), size_t{1022});
  NM_CHECK(nm::ParseRange("10.0.0.4/31", ips, error));
  NM_CHECK_EQ(ips.size(), size_t{2});
  NM_CHECK(nm::ParseRange("10.0.0.4/32", ips, error));
  NM_CHECK_EQ(ips.size(), size_t{1});

  NM_CHECK(nm::ParseRange("10.0.0.10-12", ips, error));
  NM_CHECK_EQ(ips.size(), size_t{3});
  NM_CHECK_EQ(ips.back(), std::string("10.0.0.12"));
}

NM_TEST(scan_parse_range_rejects) {
  std::vector<std::string> ips;
  std::string error;
  for (const char* bad : {"", "1.2.3", "1.2.3.4.5", "256.0.0.1", "10.0.0.0/21", "10.0.0.0/33", "10.0.0.5-3",
                          "10.0.0.5-256", "a.b.c.d", "10.0.0.1/", "10.0.0.-1", "10.0.0.1 ", "+1.2.3.4"}) {
    error.clear();
    if (nm::ParseRange(bad, ips, error)) nmtest::Fail(__FILE__, __LINE__, std::string("accepted: ") + bad);
    NM_CHECK_EQ(error, std::string("BAD_RANGE"));
  }
  NM_CHECK(nm::IsIpv4("192.168.1.1"));
  NM_CHECK(!nm::IsIpv4("192.168.1"));
}

NM_TEST(scan_finds_only_gateways) {
  nm::HttpGlobalInit();
  nmtest::FakeNode fake;
  fake.Start();
  const int port = fake.Port();

  auto found = nm::ScanRange({"127.0.0.1"}, port);
  NM_CHECK_EQ(found.size(), size_t{1});
  if (!found.empty()) {
    NM_CHECK_EQ(found[0].version, std::string("1.2.5"));
    NM_CHECK_EQ(found[0].port, port);
  }

  // Something answers on the port, but it is not a gateway.
  fake.healthEnabled = false;
  NM_CHECK(nm::ScanRange({"127.0.0.1"}, port).empty());

  fake.Stop();
  NM_CHECK(nm::ScanRange({"127.0.0.1"}, port, 800).empty());
}
