#include "Auth.h"

#include <ctime>

#include "hsf/security/PasswordHash.h"

namespace nm {
namespace {
constexpr int64_t kFailureWindowSeconds = 5 * 60;
constexpr size_t kMaxFailures = 5;
}  // namespace

Auth::Auth(NodeStore& store, Clock clock) : store_(store), clock_(std::move(clock)) {
  if (!clock_) clock_ = [] { return static_cast<int64_t>(std::time(nullptr)); };
}

int Auth::Rank(const std::string& role) {
  if (role == "admin") return 3;
  if (role == "operator") return 2;
  if (role == "viewer") return 1;
  return 0;
}

bool Auth::Init(const std::string& adminPassword, std::string& error) {
  if (!hsf::PasswordHash::Initialise()) {
    error = "password hashing is unavailable";
    return false;
  }
  if (!adminPassword.empty()) {
    const std::string hash = hsf::PasswordHash::Hash(adminPassword);
    Operator account;
    std::string oldHash, ignored;
    bool ok = !hash.empty();
    if (ok && store_.FindOperator(kAdminName, account, oldHash)) {
      ok = store_.SetOperatorPassword(account.id, hash) && store_.UpdateOperator(account.id, "admin", true, ignored);
    } else if (ok) {
      ok = store_.AddOperator(kAdminName, hash, "admin", account, ignored);
    }
    if (!ok) {
      error = "cannot store the admin account";
      return false;
    }
    return true;
  }
  if (!store_.HasAdmin()) {
    error = "NO_ADMIN";
    return false;
  }
  return true;
}

std::string Auth::Login(const std::string& username, const std::string& password, const std::string& clientIp) {
  const int64_t now = clock_();
  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& recent = failures_[clientIp];
    while (!recent.empty() && recent.front() <= now - kFailureWindowSeconds) recent.pop_front();
    if (recent.size() >= kMaxFailures) return std::string();
  }

  // Hashing runs outside the lock: Argon2id is deliberately slow.
  Operator account;
  std::string storedHash;
  const bool ok = store_.FindOperator(username, account, storedHash) && account.enabled &&
                  hsf::PasswordHash::Verify(storedHash, password);
  const int64_t sessionSeconds = static_cast<int64_t>(store_.GetSettings().sessionMinutes) * 60;

  std::string id;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!ok) {
      failures_[clientIp].push_back(now);
      return std::string();
    }
    failures_.erase(clientIp);
    for (auto it = sessions_.begin(); it != sessions_.end();) {
      it = it->second.expiry <= now ? sessions_.erase(it) : std::next(it);
    }
    id = hsf::PasswordHash::RandomHex(32);
    sessions_[id] = Session{now + sessionSeconds, account.id};
  }
  store_.RecordLogin(account.id);
  return id;
}

bool Auth::Check(const std::string& sessionId) {
  Operator ignored;
  return Who(sessionId, ignored);
}

bool Auth::Who(const std::string& sessionId, Operator& out) {
  if (sessionId.empty()) return false;
  int64_t operatorId = 0;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = sessions_.find(sessionId);
    if (it == sessions_.end()) return false;
    if (it->second.expiry <= clock_()) {
      sessions_.erase(it);
      return false;
    }
    operatorId = it->second.operatorId;
  }
  // Read on every request, so removing or disabling an operator, or changing
  // the role, applies to the sessions that are already open.
  return store_.GetOperator(operatorId, out) && out.enabled;
}

void Auth::Logout(const std::string& sessionId) {
  std::lock_guard<std::mutex> lock(mutex_);
  sessions_.erase(sessionId);
}

void Auth::DropSessions(int64_t operatorId, const std::string& keepSessionId) {
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto it = sessions_.begin(); it != sessions_.end();) {
    it = it->second.operatorId == operatorId && it->first != keepSessionId ? sessions_.erase(it) : std::next(it);
  }
}

}  // namespace nm
