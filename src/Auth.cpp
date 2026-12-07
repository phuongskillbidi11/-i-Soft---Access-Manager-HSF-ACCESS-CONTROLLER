#include "Auth.h"

#include <ctime>
#include <vector>

#include <sodium.h>

#include "hsf/security/PasswordHash.h"

namespace nm {
namespace {
constexpr int64_t kFailureWindowSeconds = 5 * 60;
constexpr size_t kMaxFailures = 5;

// What a session is filed under, in memory and in the database: the id itself
// stays in the browser only.
std::string KeyOf(const std::string& sessionId) {
  unsigned char hash[crypto_generichash_BYTES];
  crypto_generichash(hash, sizeof hash, reinterpret_cast<const unsigned char*>(sessionId.data()), sessionId.size(),
                     nullptr, 0);
  std::string hex(sizeof hash * 2 + 1, '\0');
  sodium_bin2hex(hex.data(), hex.size(), hash, sizeof hash);
  hex.pop_back();
  return hex;
}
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
  } else if (!store_.HasAdmin()) {
    error = "NO_ADMIN";
    return false;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  for (const StoredSession& session : store_.LiveSessions(clock_())) {
    sessions_[session.key] = Session{session.expiry, session.operatorId};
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
  StoredSession stored;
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
    stored.key = KeyOf(id);
    stored.operatorId = account.id;
    stored.expiry = now + sessionSeconds;
    sessions_[stored.key] = Session{stored.expiry, stored.operatorId};
  }
  store_.LiveSessions(now);      // clears the ended ones out of the database too
  store_.SaveSession(stored);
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
    auto it = sessions_.find(KeyOf(sessionId));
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
  const std::string key = KeyOf(sessionId);
  {
    std::lock_guard<std::mutex> lock(mutex_);
    sessions_.erase(key);
  }
  store_.RemoveSession(key);
}

void Auth::DropSessions(int64_t operatorId, const std::string& keepSessionId) {
  const std::string keep = keepSessionId.empty() ? std::string() : KeyOf(keepSessionId);
  std::vector<std::string> dropped;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto it = sessions_.begin(); it != sessions_.end();) {
      if (it->second.operatorId == operatorId && it->first != keep) {
        dropped.push_back(it->first);
        it = sessions_.erase(it);
      } else {
        ++it;
      }
    }
  }
  for (const std::string& key : dropped) store_.RemoveSession(key);
}

}  // namespace nm
