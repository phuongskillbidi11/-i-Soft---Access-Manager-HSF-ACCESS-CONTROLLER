// Talks to one gateway through its existing REST API.
#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <string>

#include <nlohmann/json.hpp>

#include "HttpClient.h"
#include "NodeStore.h"

namespace nm {

class NodeClient {
 public:
  struct Result {
    bool ok = false;
    nlohmann::json data;
    // NO_CREDENTIALS | LOGIN_FAILED | FORBIDDEN | UNREACHABLE | HTTP_<status>
    std::string code;
  };

  explicit NodeClient(int timeoutMs = 3000);

  static std::string BaseUrl(const std::string& ip, int port);
  static std::string HealthUrl(const std::string& ip, int port);
  // True only for a 200 whose JSON has string `version` and string `status`:
  // that is what tells a gateway apart from any other web server on the port.
  static bool ParseHealth(const HttpResponse& response, std::string& version);

  // The gateway publishes its own name in a public script, /js/device_id.js:
  //   window.HSF_DEVICE_ID = "[GW001]-NM2-05";
  // (the same value its sign-in page shows). False when the file is missing,
  // has no such assignment, or the name is empty, longer than 64 bytes or
  // holds control characters.
  static std::string DeviceIdUrl(const std::string& ip, int port);
  static bool ParseDeviceId(const HttpResponse& response, std::string& name);
  // Empty when the node does not publish a name.
  static std::string FetchName(const std::string& ip, int port, int timeoutMs = 3000);

  // Reads a protected route. Logs in when there is no cached token, and once
  // more if the node rejects the cached one (tokens die when a gateway
  // restarts). A rejected login is reported as LOGIN_FAILED and never repeated
  // here: the gateway locks an account after repeated failures.
  Result GetAuthed(const Node& node, const std::string& username, const std::string& password,
                   const std::string& path);

  void Forget(int64_t nodeId);

 private:
  // Empty string on failure, with `code` set.
  std::string Login(const Node& node, const std::string& username, const std::string& password, std::string& code);

  int timeoutMs_;
  std::mutex mutex_;
  std::map<int64_t, std::string> tokens_;
};

}  // namespace nm
