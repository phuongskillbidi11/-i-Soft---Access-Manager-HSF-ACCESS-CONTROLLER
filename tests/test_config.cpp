#include <filesystem>

#include "Config.h"
#include "check.h"

NM_TEST(config_defaults) {
  nm::Config config;
  std::string error;
  NM_CHECK(nm::LoadConfig({}, "exe", config, error));
  NM_CHECK_EQ(config.port, 8200);
  NM_CHECK_EQ(config.bind, std::string("0.0.0.0"));
  NM_CHECK_EQ(config.pollIntervalSec, 10);
  NM_CHECK_EQ(config.dataDir, (std::filesystem::path("exe") / "node-manager-data").string());
  NM_CHECK_EQ(config.webDir, (std::filesystem::path("exe") / "node-manager-web").string());
  NM_CHECK(config.adminPassword.empty());
}

NM_TEST(config_overrides) {
  nm::Config config;
  std::string error;
  NM_CHECK(nm::LoadConfig({{"NM_PORT", "9000"},
                           {"NM_BIND", "127.0.0.1"},
                           {"NM_DATA", "d"},
                           {"NM_WEB", "w"},
                           {"NM_ADMIN_PASSWORD", "secret"},
                           {"NM_POLL_SEC", "30"}},
                          "exe", config, error));
  NM_CHECK_EQ(config.port, 9000);
  NM_CHECK_EQ(config.bind, std::string("127.0.0.1"));
  NM_CHECK_EQ(config.dataDir, std::string("d"));
  NM_CHECK_EQ(config.webDir, std::string("w"));
  NM_CHECK_EQ(config.adminPassword, std::string("secret"));
  NM_CHECK_EQ(config.pollIntervalSec, 30);
}

NM_TEST(config_rejects_bad_numbers) {
  nm::Config config;
  std::string error;
  NM_CHECK(!nm::LoadConfig({{"NM_PORT", "80x"}}, "exe", config, error));
  NM_CHECK(error.find("NM_PORT") != std::string::npos);
  NM_CHECK(!nm::LoadConfig({{"NM_PORT", "0"}}, "exe", config, error));
  NM_CHECK(!nm::LoadConfig({{"NM_PORT", "70000"}}, "exe", config, error));
  error.clear();
  NM_CHECK(!nm::LoadConfig({{"NM_POLL_SEC", "1"}}, "exe", config, error));
  NM_CHECK(error.find("NM_POLL_SEC") != std::string::npos);
}
