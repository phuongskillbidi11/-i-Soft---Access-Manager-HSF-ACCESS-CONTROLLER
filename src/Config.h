// Server settings, read once at start-up from environment variables.
#pragma once

#include <map>
#include <string>

namespace nm {

struct Config {
  int port = 8200;
  std::string bind = "0.0.0.0";
  std::string dataDir;        // nodes.db, secret.key, logs/
  std::string webDir;         // static UI files
  std::string adminPassword;  // only used to create or reset the admin account
  int pollIntervalSec = 10;
  // Where Telegram's bot API is. Only tests and the demo tool point it elsewhere.
  std::string telegramBase = "https://api.telegram.org";
};

// `env` is the process environment as a map so tests can supply their own.
// `exeDir` is where the executable lives; data and web default to folders
// beside it. Returns false and names the offending variable in `error`.
bool LoadConfig(const std::map<std::string, std::string>& env, const std::string& exeDir, Config& out,
                std::string& error);

}  // namespace nm
