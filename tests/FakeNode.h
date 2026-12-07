// A stand-in gateway for tests: the handful of routes the manager calls, with
// counters so a test can assert how many times a node was actually contacted.
#pragma once

#include <atomic>
#include <memory>
#include <string>
#include <vector>

namespace nmtest {

class FakeNode {
 public:
  FakeNode();
  ~FakeNode();
  FakeNode(const FakeNode&) = delete;
  FakeNode& operator=(const FakeNode&) = delete;

  void Start();  // returns once the server is accepting connections
  void Stop();
  int Port() const;
  void RevokeTokens();  // every token issued so far stops working
  // Adds one entry to the log served at /api/logs/structured; returns its number.
  int AddLog(const std::string& type, const std::string& event,
             const std::string& timestamp = "2026-12-07 08:00:00");
  void ClearLogs();     // as when a gateway's log is emptied: numbering starts again
  std::atomic<bool> logsForbidden{false};  // answer the log route with 403
  std::atomic<int> logRequests{0};         // requests the log route answered

  // It also stands in for Telegram (POST /bot<token>/sendMessage) and for a
  // webhook (POST /hook): the bodies received, and the status to answer with.
  std::vector<std::string> Received() const;
  std::atomic<int> notifyStatus{200};

  std::string version = "1.2.5";
  std::string username = "viewer";
  std::string password = "pw";
  std::atomic<bool> healthEnabled{true};
  // Served as /js/device_id.js when not empty. Set before Start().
  std::string deviceId;

  std::atomic<int> healthCount{0};
  std::atomic<int> loginCount{0};
  std::atomic<int> authedCount{0};

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace nmtest
