// Node Manager: a web server that lists eMaster gateways and shows their state.
// Settings come from NM_* environment variables; see Config.h and README.md.
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <map>
#include <thread>

#include "App.h"
#include "Auth.h"
#include "Config.h"
#include "HttpClient.h"
#include "NodeClient.h"
#include "NodeStore.h"
#include "Activity.h"
#include "Notifier.h"
#include "Poller.h"
#include "Secret.h"
#include "hsf/Logger.h"
#include "hsf/security/PasswordHash.h"

namespace {

std::atomic<bool> g_stop{false};

void OnSignal(int) { g_stop = true; }

std::map<std::string, std::string> ReadEnvironment() {
  std::map<std::string, std::string> env;
  for (const char* name : {"NM_PORT", "NM_BIND", "NM_DATA", "NM_WEB", "NM_ADMIN_PASSWORD", "NM_POLL_SEC", "NM_TELEGRAM_API"}) {
    if (const char* value = std::getenv(name)) env[name] = value;
  }
  return env;
}

std::string ExecutableDir(const char* argv0) {
  std::error_code ec;
  std::filesystem::path path = std::filesystem::absolute(argv0 ? argv0 : "", ec);
  if (ec || !path.has_parent_path()) return std::filesystem::current_path(ec).string();
  return path.parent_path().string();
}

int Fail(const std::string& message) {
  std::cerr << "Node Manager cannot start: " << message << std::endl;
  return 1;
}

}  // namespace

int main(int argc, char** argv) {
  nm::Config config;
  std::string error;
  if (!nm::LoadConfig(ReadEnvironment(), ExecutableDir(argc > 0 ? argv[0] : nullptr), config, error)) {
    return Fail(error);
  }

  std::error_code ec;
  std::filesystem::create_directories(config.dataDir, ec);
  if (ec) return Fail("cannot create data folder " + config.dataDir);
  const std::filesystem::path data(config.dataDir);

  hsf::Logger::Instance().Init((data / "logs").string());
  if (!hsf::PasswordHash::Initialise()) return Fail("libsodium failed to initialise");
  nm::HttpGlobalInit();

  std::string key;
  if (!nm::LoadOrCreateKey((data / "secret.key").string(), key, error)) return Fail(error);

  nm::NodeStore store;
  if (!store.Open((data / "nodes.db").string(), key, error)) return Fail(error);

  nm::Auth auth(store);
  if (!auth.Init(config.adminPassword, error)) {
    if (error == "NO_ADMIN") return Fail("Set NM_ADMIN_PASSWORD for the first start");
    return Fail(error);
  }

  nm::NodeClient client;
  nm::Poller poller(store, config.pollIntervalSec);
  nm::ActivityCollector collector(store, client, config.pollIntervalSec);
  nm::Notifier notifier(store, config.telegramBase);
  nm::App app(config, store, client, auth);

  std::signal(SIGINT, OnSignal);
  std::signal(SIGTERM, OnSignal);

  if (!app.Start()) return Fail("cannot listen on " + config.bind + ":" + std::to_string(config.port));
  poller.Start();
  collector.Start();
  notifier.Start();
  std::cout << "Node Manager " << NM_VERSION << " listening on " << config.bind << ":" << app.Port() << std::endl;

  while (!g_stop) std::this_thread::sleep_for(std::chrono::milliseconds(200));

  std::cout << "Node Manager stopping" << std::endl;
  notifier.Stop();
  collector.Stop();
  poller.Stop();
  app.Stop();
  store.Close();
  return 0;
}
