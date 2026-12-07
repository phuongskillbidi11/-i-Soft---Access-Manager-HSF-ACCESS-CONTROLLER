#include "Config.h"

#include <cstdlib>
#include <filesystem>

namespace nm {
namespace {

std::string Get(const std::map<std::string, std::string>& env, const char* name) {
  auto it = env.find(name);
  return it == env.end() ? std::string() : it->second;
}

// Whole-string integer parse; rejects "80x", "", " 80".
bool ParseInt(const std::string& text, int& value) {
  if (text.empty() || text.size() > 9) return false;
  for (char c : text) {
    if (c < '0' || c > '9') return false;
  }
  value = std::atoi(text.c_str());
  return true;
}

bool ReadIntVar(const std::map<std::string, std::string>& env, const char* name, int low, int high, int& out,
                std::string& error) {
  const std::string text = Get(env, name);
  if (text.empty()) return true;  // keep the default
  int value = 0;
  if (!ParseInt(text, value) || value < low || value > high) {
    error = std::string(name) + " must be a number from " + std::to_string(low) + " to " + std::to_string(high);
    return false;
  }
  out = value;
  return true;
}

}  // namespace

bool LoadConfig(const std::map<std::string, std::string>& env, const std::string& exeDir, Config& out,
                std::string& error) {
  Config config;
  if (!ReadIntVar(env, "NM_PORT", 1, 65535, config.port, error)) return false;
  if (!ReadIntVar(env, "NM_POLL_SEC", 2, 3600, config.pollIntervalSec, error)) return false;

  const std::filesystem::path base(exeDir);
  const std::string bind = Get(env, "NM_BIND");
  const std::string data = Get(env, "NM_DATA");
  const std::string web = Get(env, "NM_WEB");
  if (!bind.empty()) config.bind = bind;
  config.dataDir = data.empty() ? (base / "node-manager-data").string() : data;
  config.webDir = web.empty() ? (base / "node-manager-web").string() : web;
  config.adminPassword = Get(env, "NM_ADMIN_PASSWORD");
  const std::string telegram = Get(env, "NM_TELEGRAM_API");
  if (!telegram.empty()) config.telegramBase = telegram;

  out = config;
  return true;
}

}  // namespace nm
