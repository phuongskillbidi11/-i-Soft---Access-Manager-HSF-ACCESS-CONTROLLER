// The list of managed nodes.
//
// Identity (address, name, credentials) is persisted in SQLite. Live state
// (online/offline, miss count, last seen) is held in memory and written to the
// database only when a node's state or version actually changes: with many
// nodes polled every few seconds, a write per poll would be hundreds of disk
// writes a second for data nobody reads back.
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "hsf/SqlDatabase.h"

namespace nm {

// Deliberately has no password field: a Node can be serialised to a client
// without any risk of leaking a credential.
struct Node {
  int64_t id = 0;
  std::string uid;  // stable device id; empty until UDP discovery exists
  std::string name;
  std::string ip;
  int port = 0;
  std::string username;
  std::string version;
  std::string state = "unknown";   // unknown | online | offline
  std::string authState = "none";  // none | ok | failed
  bool hasCredentials = false;
  int misses = 0;  // consecutive failed polls; memory only
  int64_t lastSeenAt = 0;
  int64_t createdAt = 0;
  int64_t groupId = 0;  // 0 = not in a group
  // Where the node sits on a site plan: the plan's id and the numbered
  // position on it. Empty and 0 = not placed.
  std::string map;
  int slot = 0;
};

// A named set of nodes (a site, a building, a line). The counts are worked out
// from the node list when the groups are listed.
struct Group {
  int64_t id = 0;
  std::string name;
  std::string note;
  size_t total = 0;
  size_t online = 0;
  size_t offline = 0;
};

// Someone who may sign in to this server. Like Node, it has no password
// member, so it can be serialised without leaking one.
struct Operator {
  int64_t id = 0;
  std::string username;
  std::string role = "viewer";  // admin | operator | viewer
  bool enabled = true;
  int64_t createdAt = 0;
  int64_t lastLoginAt = 0;
};

// What an administrator can change while the server runs.
struct Settings {
  int pollIntervalSec = 0;      // 0 = not set: the start-up value (NM_POLL_SEC) applies
  int missesBeforeOffline = 2;  // failed health checks in a row before a node is Offline
  int sessionMinutes = 480;     // how long a sign-in lasts
  int eventRetention = 5000;    // lines of history kept
  // Telling people when a node fails (see Notifier). The bot token and the
  // webhook address are secrets and are kept apart: Get/SetNotifySecret.
  bool notifyEnabled = false;
  int notifyAfterSec = 120;     // a node must stay offline this long before anyone is told
  bool notifyOnOnline = true;   // also tell when such a node is back
  bool notifyOnLoginFailed = true;
  std::string telegramChatId;
};

// One line of the operator log: a change someone made, or a sign-in.
struct AuditEntry {
  int64_t id = 0;
  int64_t at = 0;
  std::string op;       // the operator's name; the name typed, for a failed sign-in
  std::string action;   // e.g. "node_renamed", "login", "export"
  std::string target;   // what it was done to, e.g. a node's name
  std::string detail;
  std::string address;  // where the request came from
};

// A sign-in that is still good. `key` is a hash of the browser's session id,
// so reading the database does not give anyone a session.
struct StoredSession {
  std::string key;
  int64_t operatorId = 0;
  int64_t expiry = 0;
};

// "Someone is on it": an operator's mark on an alert that is true right now.
struct AlertAck {
  std::string key;      // "<kind>:<node id>", e.g. "offline:12"
  std::string op;
  int64_t at = 0;
  std::string note;
};

// One line of the history: something that happened to a node. The node's name
// and address are copied in, so the line still reads right after the node is
// renamed or removed.
struct Event {
  int64_t id = 0;
  int64_t at = 0;
  // node_added | node_removed | node_renamed | node_online | node_offline |
  // version_changed | login_failed
  std::string kind;
  int64_t nodeId = 0;
  std::string nodeName;
  std::string nodeIp;
  std::string detail;
};

// One log entry of a node (a door opened, a card was read, ...), copied from
// the node's own log by the ActivityCollector.
struct Activity {
  int64_t id = 0;         // ours; newest has the highest
  int64_t nodeId = 0;
  int64_t remoteId = 0;   // the entry's number on the node
  std::string at;         // the node's own clock, "YYYY-MM-DD HH:MM:SS"
  std::string type;       // the node's log type, e.g. "locker_door"
  std::string level;
  std::string fields;     // JSON object of the entry's fields
  // Two of the fields, kept apart so the list can be filtered by them:
  std::string result;     // fields.result, e.g. "Granted", "Denied", "Info"
  std::string event;      // fields.reason, else fields.event, e.g. "UNKNOWN_CARD"
  std::string door;       // fields.door
  std::string side;       // fields.side, e.g. "entry"
  std::string nodeName;   // filled when listing
};

// Which entries to list. Empty / 0 means "any".
struct ActivityFilter {
  std::string search;     // substring of the node name, type, event or fields
  std::string type;
  std::string result;
  std::string event;
  int64_t nodeId = 0;
  std::string from;       // "YYYY-MM-DD HH:MM[:SS]" on the nodes' clock, inclusive
  std::string to;
  // Order: time (default) | result | event | node | door | side. Lines that are
  // equal in it stay newest first.
  std::string sort;
  bool descending = true;
};

// The values present, for the filter lists.
struct ActivityFacets {
  std::vector<std::string> types, results, events;
};

struct Summary {
  size_t total = 0;
  size_t online = 0;
  size_t offline = 0;
  size_t unknown = 0;
  size_t loginFailed = 0;
  std::map<std::string, size_t> versions;  // version -> number of nodes
};

class NodeStore {
 public:
  using Clock = std::function<int64_t()>;

  explicit NodeStore(Clock clock = nullptr);
  ~NodeStore();
  NodeStore(const NodeStore&) = delete;
  NodeStore& operator=(const NodeStore&) = delete;

  // `key` is the 32-byte secret from LoadOrCreateKey.
  bool Open(const std::string& path, const std::string& key, std::string& error);
  // Flushes last-seen times, then closes.
  void Close();

  // Case-insensitive substring match on name, ip and version; ordered by id.
  // sort: "name" | "ip" | "port" | "version" | "state"; anything else keeps the
  // order the nodes were added in. The sort covers the whole list, not one page.
  std::vector<Node> List(const std::string& search, size_t skip, size_t take, size_t& total,
                         const std::string& sort = std::string(), bool descending = false,
                         int64_t group = -1) const;  // group: -1 every node, 0 nodes in no group
  std::vector<Node> All() const;
  bool Get(int64_t id, Node& out) const;
  bool Exists(const std::string& ip, int port) const;

  // error is "DUPLICATE" when ip:port is already present.
  bool Add(const std::string& ip, int port, const std::string& name, const std::string& version, Node& out,
           std::string& error);
  bool Remove(int64_t id);
  bool Rename(int64_t id, const std::string& name);

  // Stores the pair (password encrypted) and resets authState to "none".
  bool SetCredentials(int64_t id, const std::string& username, const std::string& password);
  // False when the node is unknown, has no credentials, or they cannot be decrypted.
  bool GetCredentials(int64_t id, std::string& username, std::string& password) const;
  bool SetAuthState(int64_t id, const std::string& value);

  // Result of one health poll. See the file comment for what reaches the disk.
  void RecordPoll(int64_t id, bool ok, const std::string& version);

  Summary Summarize() const;

  // Newest first. `kind` empty means every kind; `search` is a
  // case-insensitive substring of the node name, address or detail.
  // `from` / `to` are unix seconds, inclusive; 0 means open.
  std::vector<Event> Events(const std::string& search, const std::string& kind, size_t skip, size_t take,
                            size_t& total, int64_t from = 0, int64_t to = 0) const;

  // ---- activity (the nodes' own log entries) ----
  // Rows kept; the oldest go first.
  static constexpr int64_t kMaxActivity = 20000;
  // The highest entry number already stored for the node; 0 for none.
  int64_t ActivityCursor(int64_t nodeId) const;
  // Stores entries (oldest first). An entry already stored is written again
  // rather than doubled. Returns how many were stored.
  size_t AddActivity(const std::vector<Activity>& entries);
  // Newest first. `type` empty means every type, `nodeId` 0 every node;
  // `search` is a substring of the node name, the type or the fields.
  std::vector<Activity> ActivityList(const ActivityFilter& filter, size_t skip, size_t take, size_t& total) const;
  std::vector<Activity> ActivityList(const std::string& search, const std::string& type, int64_t nodeId,
                                     size_t skip, size_t take, size_t& total) const;
  ActivityFacets GetActivityFacets() const;

  // ---- groups ----
  std::vector<Group> Groups() const;  // ordered by name
  // error: "DUPLICATE" when another group has the name (case ignored).
  bool AddGroup(const std::string& name, const std::string& note, Group& out, std::string& error);
  // error: "NOT_FOUND" | "DUPLICATE".
  bool UpdateGroup(int64_t id, const std::string& name, const std::string& note, std::string& error);
  // The group's nodes stay in the list, in no group.
  bool RemoveGroup(int64_t id);
  // Puts the nodes in the group (0 = in no group). Returns how many nodes
  // changed group, or -1 when the group does not exist. Unknown ids are skipped.
  int SetGroup(const std::vector<int64_t>& nodeIds, int64_t groupId);

  // Puts the node on position `slot` of plan `map`; an empty map takes it off
  // the plans. A node that was on that position is taken off: one position,
  // one node. False when the node is unknown.
  bool Place(int64_t id, const std::string& map, int slot);

  // ---- operators ----
  std::vector<Operator> Operators() const;  // ordered by username
  bool GetOperator(int64_t id, Operator& out) const;
  bool FindOperator(const std::string& username, Operator& out, std::string& passwordHash) const;
  // error: "DUPLICATE" when the username is taken.
  bool AddOperator(const std::string& username, const std::string& passwordHash, const std::string& role,
                   Operator& out, std::string& error);
  // error: "NOT_FOUND", or "LAST_ADMIN" when the change would leave no enabled
  // administrator -- nobody could manage operators again.
  bool UpdateOperator(int64_t id, const std::string& role, bool enabled, std::string& error);
  bool SetOperatorPassword(int64_t id, const std::string& passwordHash);
  bool RemoveOperator(int64_t id, std::string& error);  // "NOT_FOUND" | "LAST_ADMIN"
  void RecordLogin(int64_t id);
  bool HasAdmin() const;  // an enabled administrator exists

  // History lines with an id above `id`, oldest first. For the Notifier.
  std::vector<Event> EventsAfter(int64_t id, size_t limit) const;
  int64_t NewestEventId() const;
  int64_t Now() const { return clock_(); }

  // ---- operator log ----
  void AddAudit(const AuditEntry& entry);  // `at` and `id` are set here
  // Newest first; `search` is a substring of operator, action, target or detail.
  std::vector<AuditEntry> AuditList(const std::string& search, size_t skip, size_t take, size_t& total) const;

  // ---- sign-ins, kept so a restart signs nobody out ----
  bool SaveSession(const StoredSession& session);
  void RemoveSession(const std::string& key);
  // Deletes the ones that ended at or before `now`, returns the rest.
  std::vector<StoredSession> LiveSessions(int64_t now);

  // ---- alert acknowledgements ----
  bool AckAlert(const std::string& key, const std::string& op, const std::string& note);
  bool UnackAlert(const std::string& key);  // false when it was not acknowledged
  std::map<std::string, AlertAck> Acks() const;
  // Forgets the marks of alerts that are no longer true, so the same trouble
  // tomorrow is a new alert. `keys` are the alerts true now.
  void ClearAcksExcept(const std::vector<std::string>& keys);

  // ---- settings ----
  Settings GetSettings() const;
  bool SetSettings(const Settings& settings);

  // ---- notifications ----
  // name: "telegram_token" | "webhook_url". Stored encrypted; an empty value removes it.
  bool SetNotifySecret(const std::string& name, const std::string& plain);
  std::string GetNotifySecret(const std::string& name) const;  // empty when none
  // What the Notifier has to remember across a restart (a JSON text of its own).
  std::string NotifyState() const;
  bool SetNotifyState(const std::string& state);
  // The last failed send; an empty text clears it.
  void SetNotifyError(const std::string& text);
  void GetNotifyError(std::string& text, int64_t& at) const;

  // Number of INSERT/UPDATE/DELETE statements issued. For tests.
  uint64_t DbWrites() const;

 private:
  bool Write(const std::string& sql, const std::vector<hsf::SqlValue>& params, hsf::SqlResult* result = nullptr);
  void PersistLive(const Node& node);
  void LogEvent(const std::string& kind, const Node& node, const std::string& detail = std::string());
  bool Migrate(std::string& error);
  bool InsertOperator(const std::string& username, const std::string& passwordHash, const std::string& role,
                      Operator& out, std::string& error);
  size_t OtherAdmins(int64_t exceptId) const;
  std::string ReadText(const std::string& key) const;
  bool WriteText(const std::string& key, const std::string& value);

  struct OperatorRow {
    Operator op;
    std::string passwordHash;
  };

  Clock clock_;
  mutable std::mutex mutex_;
  mutable hsf::SqlDatabase db_;
  std::string key_;
  std::map<int64_t, Node> nodes_;
  std::map<int64_t, Group> groups_;  // counts unused here
  std::map<int64_t, OperatorRow> operators_;
  Settings settings_;
  std::map<std::string, AlertAck> acks_;
  uint64_t dbWrites_ = 0;
};

}  // namespace nm
