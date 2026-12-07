// The manager's own sign-in: operators with a role, and their sessions. The
// sessions are also kept in the database (as a hash of the id), so restarting
// the server signs nobody out.
//
// Roles, each including the one before:
//   viewer    sees everything, changes nothing (except the own password)
//   operator  also adds, removes, renames and groups nodes, and runs Discover
//   admin     also manages operators and settings
#pragma once

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>

#include "NodeStore.h"

namespace nm {

class Auth {
 public:
  using Clock = std::function<int64_t()>;

  explicit Auth(NodeStore& store, Clock clock = nullptr);

  // A non-empty password creates the "admin" operator, or resets it: password
  // set, role admin, enabled -- the way back in when every administrator is
  // locked out. With an empty one an enabled administrator must already exist,
  // otherwise error is "NO_ADMIN": the server must not come up with nobody
  // able to manage it, nor with a default password.
  // Also takes up the sign-ins that were still good when the server stopped.
  bool Init(const std::string& adminPassword, std::string& error);

  // Session id, or empty on failure. After 5 failures from one address within
  // 5 minutes further attempts are refused without looking at the password.
  std::string Login(const std::string& username, const std::string& password, const std::string& clientIp);
  bool Check(const std::string& sessionId);
  // Who the session belongs to. False when the session is unknown or expired,
  // or the operator was removed or disabled since signing in.
  bool Who(const std::string& sessionId, Operator& out);
  void Logout(const std::string& sessionId);
  // Signs the operator out everywhere, except in the session given.
  void DropSessions(int64_t operatorId, const std::string& keepSessionId = std::string());

  // 0 for anything that is not a role; viewer 1, operator 2, admin 3.
  static int Rank(const std::string& role);

  static constexpr const char* kAdminName = "admin";

 private:
  struct Session {
    int64_t expiry = 0;
    int64_t operatorId = 0;
  };

  NodeStore& store_;
  Clock clock_;
  std::mutex mutex_;
  std::map<std::string, Session> sessions_;              // hash of the session id -> session
  std::map<std::string, std::deque<int64_t>> failures_;  // client ip -> failure times
};

}  // namespace nm
