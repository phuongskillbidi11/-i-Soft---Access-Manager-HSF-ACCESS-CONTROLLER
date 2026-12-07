// Finding gateways by probing a range of addresses over TCP.
// This is the fallback for networks a UDP broadcast cannot reach.
#pragma once

#include <string>
#include <vector>

namespace nm {

constexpr size_t kMaxScanAddresses = 1024;

// Accepts "a.b.c.d", "a.b.c.d/nn" (nn 22..32; network and broadcast addresses
// are left out when nn <= 30) and "a.b.c.d-e" (last octet from d to e).
// Anything else, or more than kMaxScanAddresses, fails with error "BAD_RANGE".
bool ParseRange(const std::string& text, std::vector<std::string>& ips, std::string& error);

bool IsIpv4(const std::string& text);

struct Found {
  std::string ip;
  int port = 0;
  std::string version;
  std::string name;  // the node's own name, empty when it publishes none
};

// Probes GET /api/health on every address at once and keeps the ones that
// answer like a gateway, in address order. The gateways found are then asked
// for their name (one more request each).
std::vector<Found> ScanRange(const std::vector<std::string>& ips, int port, int timeoutMs = 1500,
                             int maxParallel = 64);

}  // namespace nm
