#include "NodeClient.h"

namespace nm {

using nlohmann::json;

NodeClient::NodeClient(int timeoutMs) : timeoutMs_(timeoutMs) {}

std::string NodeClient::BaseUrl(const std::string& ip, int port) {
  return "http://" + ip + ":" + std::to_string(port);
}

std::string NodeClient::HealthUrl(const std::string& ip, int port) { return BaseUrl(ip, port) + "/api/health"; }

bool NodeClient::ParseHealth(const HttpResponse& response, std::string& version) {
  if (response.status != 200) return false;
  json body = json::parse(response.body, nullptr, false);
  if (!body.is_object()) return false;
  auto v = body.find("version");
  auto s = body.find("status");
  if (v == body.end() || !v->is_string() || s == body.end() || !s->is_string()) return false;
  version = v->get<std::string>();
  return true;
}

std::string NodeClient::DeviceIdUrl(const std::string& ip, int port) { return BaseUrl(ip, port) + "/js/device_id.js"; }

bool NodeClient::ParseDeviceId(const HttpResponse& response, std::string& name) {
  if (response.status != 200) return false;
  const std::string& text = response.body;
  const size_t key = text.find("HSF_DEVICE_ID");
  if (key == std::string::npos) return false;
  const size_t open = text.find('"', key);
  if (open == std::string::npos) return false;
  size_t close = open + 1;
  while (close < text.size() && text[close] != '"') close += (text[close] == '\\') ? 2 : 1;
  if (close >= text.size()) return false;
  // A JavaScript double-quoted string of this kind is also a JSON string.
  const json value = json::parse(text.substr(open, close - open + 1), nullptr, false);
  if (!value.is_string()) return false;
  const std::string parsed = value.get<std::string>();
  if (parsed.empty() || parsed.size() > 64) return false;
  for (unsigned char c : parsed) {
    if (c < 0x20 || c == 0x7f) return false;
  }
  name = parsed;
  return true;
}

std::string NodeClient::FetchName(const std::string& ip, int port, int timeoutMs) {
  HttpRequest request;
  request.url = DeviceIdUrl(ip, port);
  std::string name;
  ParseDeviceId(Send(request, timeoutMs), name);
  return name;
}

std::string NodeClient::Login(const Node& node, const std::string& username, const std::string& password,
                              std::string& code) {
  HttpRequest request;
  request.method = "POST";
  request.url = BaseUrl(node.ip, node.port) + "/api/auth/login";
  request.body = json{{"username", username}, {"password", password}}.dump();
  request.headers = {"Content-Type: application/json"};
  HttpResponse response = Send(request, timeoutMs_);

  if (response.status == 0) {
    code = "UNREACHABLE";
    return std::string();
  }
  if (response.status == 401 || response.status == 423) {
    code = "LOGIN_FAILED";
    return std::string();
  }
  if (response.status != 200) {
    code = "HTTP_" + std::to_string(response.status);
    return std::string();
  }
  json body = json::parse(response.body, nullptr, false);
  if (!body.is_object() || !body.contains("token") || !body["token"].is_string()) {
    code = "LOGIN_FAILED";
    return std::string();
  }
  return body["token"].get<std::string>();
}

NodeClient::Result NodeClient::GetAuthed(const Node& node, const std::string& username, const std::string& password,
                                         const std::string& path) {
  Result result;
  if (username.empty()) {
    result.code = "NO_CREDENTIALS";
    return result;
  }

  std::string token;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = tokens_.find(node.id);
    if (it != tokens_.end()) token = it->second;
  }
  bool freshLogin = false;

  // At most two rounds: the second only after a cached token was rejected.
  for (int round = 0; round < 2; ++round) {
    if (token.empty()) {
      token = Login(node, username, password, result.code);
      if (token.empty()) return result;
      freshLogin = true;
      std::lock_guard<std::mutex> lock(mutex_);
      tokens_[node.id] = token;
    }

    HttpRequest request;
    request.url = BaseUrl(node.ip, node.port) + path;
    request.headers = {"Authorization: Bearer " + token};
    HttpResponse response = Send(request, timeoutMs_);

    if (response.status == 401 && !freshLogin) {
      Forget(node.id);
      token.clear();
      continue;
    }
    if (response.status == 0) {
      result.code = "UNREACHABLE";
    } else if (response.status == 403) {
      result.code = "FORBIDDEN";
    } else if (response.status != 200) {
      result.code = "HTTP_" + std::to_string(response.status);
    } else {
      result.data = json::parse(response.body, nullptr, false);
      if (result.data.is_discarded()) {
        result.data = nullptr;
        result.code = "HTTP_200_NOT_JSON";
      } else {
        result.ok = true;
      }
    }
    return result;
  }
  result.code = "LOGIN_FAILED";
  return result;
}

void NodeClient::Forget(int64_t nodeId) {
  std::lock_guard<std::mutex> lock(mutex_);
  tokens_.erase(nodeId);
}

}  // namespace nm
