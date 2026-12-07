#include "Scan.h"

#include <cstdint>

#include "HttpClient.h"
#include "NodeClient.h"

namespace nm {
namespace {

// Digits only, no sign, no leading "+", at most three characters, value <= max.
bool ParseNumber(const std::string& text, int max, int& value) {
  if (text.empty() || text.size() > 3) return false;
  int result = 0;
  for (char c : text) {
    if (c < '0' || c > '9') return false;
    result = result * 10 + (c - '0');
  }
  if (result > max) return false;
  value = result;
  return true;
}

bool ParseIpv4(const std::string& text, uint32_t& address) {
  uint32_t result = 0;
  size_t start = 0;
  for (int part = 0; part < 4; ++part) {
    const size_t dot = part < 3 ? text.find('.', start) : text.size();
    if (dot == std::string::npos) return false;
    int octet = 0;
    if (!ParseNumber(text.substr(start, dot - start), 255, octet)) return false;
    result = (result << 8) | static_cast<uint32_t>(octet);
    start = dot + 1;
  }
  address = result;
  return true;
}

std::string FormatIpv4(uint32_t address) {
  return std::to_string((address >> 24) & 0xFF) + "." + std::to_string((address >> 16) & 0xFF) + "." +
         std::to_string((address >> 8) & 0xFF) + "." + std::to_string(address & 0xFF);
}

}  // namespace

bool IsIpv4(const std::string& text) {
  uint32_t ignored = 0;
  return ParseIpv4(text, ignored);
}

bool ParseRange(const std::string& text, std::vector<std::string>& ips, std::string& error) {
  ips.clear();
  error = "BAD_RANGE";
  uint32_t first = 0;
  uint32_t last = 0;

  const size_t slash = text.find('/');
  const size_t dash = text.find('-');
  if (slash != std::string::npos) {
    uint32_t base = 0;
    int bits = 0;
    if (!ParseIpv4(text.substr(0, slash), base) || !ParseNumber(text.substr(slash + 1), 32, bits)) return false;
    if (bits < 22) return false;
    const uint32_t mask = bits == 32 ? 0xFFFFFFFFu : ~((1u << (32 - bits)) - 1);
    first = base & mask;
    last = first | ~mask;
    if (bits <= 30) {
      ++first;  // network address
      --last;   // broadcast address
    }
  } else if (dash != std::string::npos) {
    int end = 0;
    if (!ParseIpv4(text.substr(0, dash), first) || !ParseNumber(text.substr(dash + 1), 255, end)) return false;
    if (static_cast<uint32_t>(end) < (first & 0xFF)) return false;
    last = (first & 0xFFFFFF00u) | static_cast<uint32_t>(end);
  } else {
    if (!ParseIpv4(text, first)) return false;
    last = first;
  }

  if (last - first + 1 > kMaxScanAddresses) return false;
  for (uint32_t address = first;; ++address) {
    ips.push_back(FormatIpv4(address));
    if (address == last) break;
  }
  error.clear();
  return true;
}

std::vector<Found> ScanRange(const std::vector<std::string>& ips, int port, int timeoutMs, int maxParallel) {
  std::vector<HttpRequest> requests;
  requests.reserve(ips.size());
  for (const auto& ip : ips) {
    HttpRequest request;
    request.url = NodeClient::HealthUrl(ip, port);
    requests.push_back(std::move(request));
  }
  const std::vector<HttpResponse> responses = SendMany(requests, timeoutMs, maxParallel);

  std::vector<Found> found;
  for (size_t i = 0; i < responses.size(); ++i) {
    std::string version;
    if (NodeClient::ParseHealth(responses[i], version)) found.push_back({ips[i], port, version, std::string()});
  }

  std::vector<HttpRequest> nameRequests;
  nameRequests.reserve(found.size());
  for (const auto& item : found) {
    HttpRequest request;
    request.url = NodeClient::DeviceIdUrl(item.ip, port);
    nameRequests.push_back(std::move(request));
  }
  const std::vector<HttpResponse> names = SendMany(nameRequests, timeoutMs, maxParallel);
  for (size_t i = 0; i < names.size(); ++i) NodeClient::ParseDeviceId(names[i], found[i].name);
  return found;
}

}  // namespace nm
