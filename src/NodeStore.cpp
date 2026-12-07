#include "NodeStore.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <ctime>

#include "Secret.h"

namespace nm {
namespace {

const char* kSchema =
    "CREATE TABLE IF NOT EXISTS nodes ("
    "  id INTEGER PRIMARY KEY,"
    "  uid TEXT NOT NULL DEFAULT '',"
    "  name TEXT NOT NULL DEFAULT '',"
    "  ip TEXT NOT NULL,"
    "  port INTEGER NOT NULL,"
    "  username TEXT NOT NULL DEFAULT '',"
    "  password_enc TEXT NOT NULL DEFAULT '',"
    "  version TEXT NOT NULL DEFAULT '',"
    "  state TEXT NOT NULL DEFAULT 'unknown',"
    "  auth_state TEXT NOT NULL DEFAULT 'none',"
    "  last_seen_at INTEGER NOT NULL DEFAULT 0,"
    "  created_at INTEGER NOT NULL,"
    "  group_id INTEGER NOT NULL DEFAULT 0,"
    "  map TEXT NOT NULL DEFAULT '',"
    "  slot INTEGER NOT NULL DEFAULT 0,"
    "  UNIQUE (ip, port)"
    ");"
    "CREATE TABLE IF NOT EXISTS events ("
    "  id INTEGER PRIMARY KEY,"
    "  at INTEGER NOT NULL,"
    "  kind TEXT NOT NULL,"
    "  node_id INTEGER NOT NULL,"
    "  node_name TEXT NOT NULL DEFAULT '',"
    "  node_ip TEXT NOT NULL DEFAULT '',"
    "  detail TEXT NOT NULL DEFAULT ''"
    ");"
    // The first form of this table had no result / event columns. Its rows are
    // only copies of what the nodes still hold, so it is dropped, not converted.
    "DROP TABLE IF EXISTS activity;"
    "CREATE TABLE IF NOT EXISTS node_activity ("
    "  id INTEGER PRIMARY KEY,"
    "  node_id INTEGER NOT NULL,"
    "  remote_id INTEGER NOT NULL,"
    "  at TEXT NOT NULL DEFAULT '',"
    "  type TEXT NOT NULL DEFAULT '',"
    "  level TEXT NOT NULL DEFAULT '',"
    "  result TEXT NOT NULL DEFAULT '',"
    "  event TEXT NOT NULL DEFAULT '',"
    "  door TEXT NOT NULL DEFAULT '',"
    "  side TEXT NOT NULL DEFAULT '',"
    "  fields TEXT NOT NULL DEFAULT '{}',"
    "  UNIQUE (node_id, remote_id)"
    ");"
    "CREATE INDEX IF NOT EXISTS node_activity_at ON node_activity (at);"
    "CREATE TABLE IF NOT EXISTS groups ("
    "  id INTEGER PRIMARY KEY,"
    "  name TEXT NOT NULL,"
    "  note TEXT NOT NULL DEFAULT ''"
    ");"
    "CREATE TABLE IF NOT EXISTS operators ("
    "  id INTEGER PRIMARY KEY,"
    "  username TEXT NOT NULL UNIQUE,"
    "  password_hash TEXT NOT NULL,"
    "  role TEXT NOT NULL,"
    "  enabled INTEGER NOT NULL DEFAULT 1,"
    "  created_at INTEGER NOT NULL DEFAULT 0,"
    "  last_login_at INTEGER NOT NULL DEFAULT 0"
    ");"
    "CREATE TABLE IF NOT EXISTS settings ("
    "  key TEXT PRIMARY KEY,"
    "  value TEXT NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS audit ("
    "  id INTEGER PRIMARY KEY,"
    "  at INTEGER NOT NULL,"
    "  operator TEXT NOT NULL DEFAULT '',"
    "  action TEXT NOT NULL,"
    "  target TEXT NOT NULL DEFAULT '',"
    "  detail TEXT NOT NULL DEFAULT '',"
    "  address TEXT NOT NULL DEFAULT ''"
    ");"
    "CREATE TABLE IF NOT EXISTS sessions ("
    "  key TEXT PRIMARY KEY,"
    "  operator_id INTEGER NOT NULL,"
    "  expiry INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS alert_acks ("
    "  alert_key TEXT PRIMARY KEY,"
    "  operator TEXT NOT NULL DEFAULT '',"
    "  at INTEGER NOT NULL,"
    "  note TEXT NOT NULL DEFAULT ''"
    ");";

std::string Lower(std::string text) {
  std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return std::tolower(c); });
  return text;
}

bool Matches(const Node& node, const std::string& needleLower) {
  if (needleLower.empty()) return true;
  return Lower(node.name).find(needleLower) != std::string::npos ||
         Lower(node.ip).find(needleLower) != std::string::npos ||
         Lower(node.version).find(needleLower) != std::string::npos;
}

std::string Text(const nlohmann::json& row, const char* column) {
  auto it = row.find(column);
  return it != row.end() && it->is_string() ? it->get<std::string>() : std::string();
}

int64_t Int(const nlohmann::json& row, const char* column) {
  auto it = row.find(column);
  return it != row.end() && it->is_number() ? it->get<int64_t>() : 0;
}

}  // namespace

NodeStore::NodeStore(Clock clock) : clock_(std::move(clock)) {
  if (!clock_) clock_ = [] { return static_cast<int64_t>(std::time(nullptr)); };
}

NodeStore::~NodeStore() { Close(); }

bool NodeStore::Open(const std::string& path, const std::string& key, std::string& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!db_.Open(path, false, error)) return false;
  hsf::SqlResult schema = db_.Execute(kSchema, {});
  if (!schema.ok) {
    error = schema.error;
    db_.Close();
    return false;
  }
  key_ = key;
  nodes_.clear();
  groups_.clear();
  operators_.clear();
  settings_ = Settings();
  if (!Migrate(error)) {
    db_.Close();
    return false;
  }

  for (const auto& row : db_.Query("SELECT id, name, note FROM groups", {}).rows) {
    Group group;
    group.id = Int(row, "id");
    group.name = Text(row, "name");
    group.note = Text(row, "note");
    groups_[group.id] = group;
  }
  for (const auto& row :
       db_.Query("SELECT id, username, password_hash, role, enabled, created_at, last_login_at FROM operators", {})
           .rows) {
    OperatorRow entry;
    entry.op.id = Int(row, "id");
    entry.op.username = Text(row, "username");
    entry.op.role = Text(row, "role");
    entry.op.enabled = Int(row, "enabled") != 0;
    entry.op.createdAt = Int(row, "created_at");
    entry.op.lastLoginAt = Int(row, "last_login_at");
    entry.passwordHash = Text(row, "password_hash");
    operators_[entry.op.id] = entry;
  }
  for (const auto& row : db_.Query("SELECT key, value FROM settings", {}).rows) {
    const std::string name = Text(row, "key");
    const int value = std::atoi(Text(row, "value").c_str());
    if (name == "poll_interval_sec") settings_.pollIntervalSec = value;
    else if (name == "misses_before_offline") settings_.missesBeforeOffline = value;
    else if (name == "session_minutes") settings_.sessionMinutes = value;
    else if (name == "event_retention") settings_.eventRetention = value;
    else if (name == "notify_enabled") settings_.notifyEnabled = value != 0;
    else if (name == "notify_after_sec") settings_.notifyAfterSec = value;
    else if (name == "notify_on_online") settings_.notifyOnOnline = value != 0;
    else if (name == "notify_on_login_failed") settings_.notifyOnLoginFailed = value != 0;
    else if (name == "telegram_chat_id") settings_.telegramChatId = Text(row, "value");
  }
  acks_.clear();
  for (const auto& row : db_.Query("SELECT alert_key, operator, at, note FROM alert_acks", {}).rows) {
    AlertAck ack;
    ack.key = Text(row, "alert_key");
    ack.op = Text(row, "operator");
    ack.at = Int(row, "at");
    ack.note = Text(row, "note");
    acks_[ack.key] = ack;
  }

  hsf::SqlResult rows = db_.Query(
      "SELECT id, uid, name, ip, port, username, password_enc, version, state, auth_state, last_seen_at, created_at, "
      "group_id, map, slot FROM nodes ORDER BY id",
      {});
  if (!rows.ok) {
    error = rows.error;
    db_.Close();
    return false;
  }
  for (const auto& row : rows.rows) {
    Node node;
    node.id = Int(row, "id");
    node.uid = Text(row, "uid");
    node.name = Text(row, "name");
    node.ip = Text(row, "ip");
    node.port = static_cast<int>(Int(row, "port"));
    node.username = Text(row, "username");
    node.hasCredentials = !node.username.empty() && !Text(row, "password_enc").empty();
    node.version = Text(row, "version");
    // Whatever was true before the restart is not known to be true now.
    node.state = "unknown";
    node.authState = Text(row, "auth_state");
    node.lastSeenAt = Int(row, "last_seen_at");
    node.createdAt = Int(row, "created_at");
    node.groupId = Int(row, "group_id");
    if (groups_.find(node.groupId) == groups_.end()) node.groupId = 0;
    node.map = Text(row, "map");
    node.slot = static_cast<int>(Int(row, "slot"));
    nodes_[node.id] = node;
  }
  return true;
}

// Brings a database written by an earlier version up to this one. Called with
// the schema already created, before anything is read.
bool NodeStore::Migrate(std::string& error) {
  // 0. Activity had no door / side columns. Its rows are copies of what the
  //    nodes still hold: they are dropped and read again rather than converted.
  hsf::SqlResult doors =
      db_.Query("SELECT COUNT(*) AS n FROM pragma_table_info('node_activity') WHERE name = 'door'", {});
  if (doors.ok && !doors.rows.empty() && Int(doors.rows[0], "n") == 0) {
    hsf::SqlResult alter = db_.Execute(
        "ALTER TABLE node_activity ADD COLUMN door TEXT NOT NULL DEFAULT '';"
        "ALTER TABLE node_activity ADD COLUMN side TEXT NOT NULL DEFAULT '';"
        "DELETE FROM node_activity;",
        {});
    if (!alter.ok) {
      error = alter.error;
      return false;
    }
  }

  // 1. Nodes had no group.
  hsf::SqlResult column =
      db_.Query("SELECT COUNT(*) AS n FROM pragma_table_info('nodes') WHERE name = 'group_id'", {});
  if (column.ok && !column.rows.empty() && Int(column.rows[0], "n") == 0) {
    hsf::SqlResult alter = db_.Execute("ALTER TABLE nodes ADD COLUMN group_id INTEGER NOT NULL DEFAULT 0", {});
    if (!alter.ok) {
      error = alter.error;
      return false;
    }
  }

  // 1b. Nodes had no place on a site plan.
  hsf::SqlResult placed = db_.Query("SELECT COUNT(*) AS n FROM pragma_table_info('nodes') WHERE name = 'map'", {});
  if (placed.ok && !placed.rows.empty() && Int(placed.rows[0], "n") == 0) {
    hsf::SqlResult alter = db_.Execute(
        "ALTER TABLE nodes ADD COLUMN map TEXT NOT NULL DEFAULT '';"
        "ALTER TABLE nodes ADD COLUMN slot INTEGER NOT NULL DEFAULT 0;",
        {});
    if (!alter.ok) {
      error = alter.error;
      return false;
    }
  }

  // 2. There was a single account in its own table; it becomes the first
  //    administrator, with the same password.
  hsf::SqlResult legacy =
      db_.Query("SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name = 'admin'", {});
  if (legacy.ok && !legacy.rows.empty() && Int(legacy.rows[0], "n") > 0) {
    hsf::SqlResult account = db_.Query("SELECT username, password_hash FROM admin WHERE id = 1", {});
    hsf::SqlResult existing = db_.Query("SELECT COUNT(*) AS n FROM operators", {});
    const bool empty = existing.ok && !existing.rows.empty() && Int(existing.rows[0], "n") == 0;
    if (account.ok && !account.rows.empty() && empty) {
      hsf::SqlResult insert = db_.Execute(
          "INSERT INTO operators (username, password_hash, role, enabled, created_at) VALUES (?, ?, 'admin', 1, ?)",
          {hsf::SqlValue::Text(Text(account.rows[0], "username")),
           hsf::SqlValue::Text(Text(account.rows[0], "password_hash")), hsf::SqlValue::Int(clock_())});
      if (!insert.ok) {
        error = insert.error;
        return false;
      }
    }
    db_.Execute("DROP TABLE admin", {});
  }
  return true;
}

void NodeStore::Close() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!db_.IsOpen()) return;
  std::string ignored;
  db_.Begin(ignored);
  for (const auto& entry : nodes_) PersistLive(entry.second);
  db_.Commit(ignored);
  db_.Close();
}

bool NodeStore::Write(const std::string& sql, const std::vector<hsf::SqlValue>& params, hsf::SqlResult* result) {
  hsf::SqlResult local = db_.Execute(sql, params);
  ++dbWrites_;
  if (result) *result = local;
  return local.ok;
}

void NodeStore::LogEvent(const std::string& kind, const Node& node, const std::string& detail) {
  hsf::SqlResult result;
  if (!Write("INSERT INTO events (at, kind, node_id, node_name, node_ip, detail) VALUES (?, ?, ?, ?, ?, ?)",
             {hsf::SqlValue::Int(clock_()), hsf::SqlValue::Text(kind), hsf::SqlValue::Int(node.id),
              hsf::SqlValue::Text(node.name), hsf::SqlValue::Text(node.ip + ":" + std::to_string(node.port)),
              hsf::SqlValue::Text(detail)},
             &result)) {
    return;
  }
  // Trim in batches, so a busy log costs one extra statement per hundred lines.
  const int64_t keep = settings_.eventRetention;
  if (result.last_insert_id > keep && result.last_insert_id % 100 == 0) {
    Write("DELETE FROM events WHERE id <= ?", {hsf::SqlValue::Int(result.last_insert_id - keep)});
  }
}

Summary NodeStore::Summarize() const {
  std::lock_guard<std::mutex> lock(mutex_);
  Summary summary;
  for (const auto& entry : nodes_) {
    const Node& node = entry.second;
    ++summary.total;
    if (node.state == "online") ++summary.online;
    else if (node.state == "offline") ++summary.offline;
    else ++summary.unknown;
    if (node.authState == "failed") ++summary.loginFailed;
    if (!node.version.empty()) ++summary.versions[node.version];
  }
  return summary;
}

std::vector<Event> NodeStore::Events(const std::string& search, const std::string& kind, size_t skip, size_t take,
                                     size_t& total, int64_t from, int64_t to) const {
  std::lock_guard<std::mutex> lock(mutex_);
  total = 0;
  std::vector<Event> events;
  const std::string where =
      " WHERE (?1 = '' OR kind = ?1)"
      " AND (?2 = '' OR node_name LIKE ?3 OR node_ip LIKE ?3 OR detail LIKE ?3)"
      " AND (?4 = 0 OR at >= ?4) AND (?5 = 0 OR at <= ?5)";
  const std::vector<hsf::SqlValue> filter = {hsf::SqlValue::Text(kind), hsf::SqlValue::Text(search),
                                             hsf::SqlValue::Text("%" + search + "%"), hsf::SqlValue::Int(from),
                                             hsf::SqlValue::Int(to)};

  hsf::SqlResult count = db_.Query("SELECT COUNT(*) AS n FROM events" + where, filter);
  if (!count.ok || count.rows.empty()) return events;
  total = static_cast<size_t>(Int(count.rows[0], "n"));

  std::vector<hsf::SqlValue> params = filter;
  params.push_back(hsf::SqlValue::Int(static_cast<int64_t>(take)));
  params.push_back(hsf::SqlValue::Int(static_cast<int64_t>(skip)));
  hsf::SqlResult rows = db_.Query(
      "SELECT id, at, kind, node_id, node_name, node_ip, detail FROM events" + where +
          " ORDER BY id DESC LIMIT ?6 OFFSET ?7",
      params);
  if (!rows.ok) return events;
  for (const auto& row : rows.rows) {
    Event event;
    event.id = Int(row, "id");
    event.at = Int(row, "at");
    event.kind = Text(row, "kind");
    event.nodeId = Int(row, "node_id");
    event.nodeName = Text(row, "node_name");
    event.nodeIp = Text(row, "node_ip");
    event.detail = Text(row, "detail");
    events.push_back(std::move(event));
  }
  return events;
}

int64_t NodeStore::ActivityCursor(int64_t nodeId) const {
  std::lock_guard<std::mutex> lock(mutex_);
  hsf::SqlResult rows = db_.Query("SELECT COALESCE(MAX(remote_id), 0) AS n FROM node_activity WHERE node_id = ?",
                                  {hsf::SqlValue::Int(nodeId)});
  return rows.ok && !rows.rows.empty() ? Int(rows.rows[0], "n") : 0;
}

size_t NodeStore::AddActivity(const std::vector<Activity>& entries) {
  if (entries.empty()) return 0;
  std::lock_guard<std::mutex> lock(mutex_);
  size_t stored = 0;
  int64_t last = 0;
  std::string ignored;
  db_.Begin(ignored);
  for (const Activity& entry : entries) {
    hsf::SqlResult result;
    if (Write("INSERT OR REPLACE INTO node_activity"
              " (node_id, remote_id, at, type, level, result, event, door, side, fields)"
              " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
              {hsf::SqlValue::Int(entry.nodeId), hsf::SqlValue::Int(entry.remoteId), hsf::SqlValue::Text(entry.at),
               hsf::SqlValue::Text(entry.type), hsf::SqlValue::Text(entry.level), hsf::SqlValue::Text(entry.result),
               hsf::SqlValue::Text(entry.event), hsf::SqlValue::Text(entry.door), hsf::SqlValue::Text(entry.side),
               hsf::SqlValue::Text(entry.fields.size() > 4000 ? std::string("{}") : entry.fields)},
              &result)) {
      ++stored;
      last = result.last_insert_id;
    }
  }
  if (last > kMaxActivity) Write("DELETE FROM node_activity WHERE id <= ?", {hsf::SqlValue::Int(last - kMaxActivity)});
  db_.Commit(ignored);
  return stored;
}

std::vector<Activity> NodeStore::ActivityList(const std::string& search, const std::string& type, int64_t nodeId,
                                              size_t skip, size_t take, size_t& total) const {
  ActivityFilter filter;
  filter.search = search;
  filter.type = type;
  filter.nodeId = nodeId;
  return ActivityList(filter, skip, take, total);
}

std::vector<Activity> NodeStore::ActivityList(const ActivityFilter& filter, size_t skip, size_t take,
                                              size_t& total) const {
  std::lock_guard<std::mutex> lock(mutex_);
  total = 0;
  std::vector<Activity> list;
  const std::string from =
      " FROM node_activity a LEFT JOIN nodes n ON n.id = a.node_id"
      " WHERE (?1 = '' OR a.type = ?1) AND (?2 = 0 OR a.node_id = ?2)"
      " AND (?3 = '' OR n.name LIKE ?4 OR a.type LIKE ?4 OR a.event LIKE ?4 OR a.fields LIKE ?4)"
      " AND (?5 = '' OR a.result = ?5) AND (?6 = '' OR a.event = ?6)"
      " AND (?7 = '' OR a.at >= ?7) AND (?8 = '' OR a.at <= ?8)";
  // "2026-12-07 15:16" as the upper end means the whole of that minute.
  const std::string to = filter.to.size() == 16 ? filter.to + ":59" : filter.to;
  const std::vector<hsf::SqlValue> where = {
      hsf::SqlValue::Text(filter.type),   hsf::SqlValue::Int(filter.nodeId), hsf::SqlValue::Text(filter.search),
      hsf::SqlValue::Text("%" + filter.search + "%"), hsf::SqlValue::Text(filter.result),
      hsf::SqlValue::Text(filter.event),  hsf::SqlValue::Text(filter.from),  hsf::SqlValue::Text(to)};
  hsf::SqlResult count = db_.Query("SELECT COUNT(*) AS n" + from, where);
  if (!count.ok || count.rows.empty()) return list;
  total = static_cast<size_t>(Int(count.rows[0], "n"));

  std::vector<hsf::SqlValue> params = where;
  params.push_back(hsf::SqlValue::Int(static_cast<int64_t>(take)));
  params.push_back(hsf::SqlValue::Int(static_cast<int64_t>(skip)));
  // The column comes from this list only, never from the caller's text.
  std::string order;
  const char* direction = filter.descending ? " DESC" : " ASC";
  if (filter.sort == "result") order = std::string("a.result COLLATE NOCASE") + direction + ", ";
  else if (filter.sort == "event") order = std::string("a.event COLLATE NOCASE") + direction + ", ";
  else if (filter.sort == "node") order = std::string("node_name COLLATE NOCASE") + direction + ", ";
  else if (filter.sort == "door") order = std::string("a.door COLLATE NOCASE") + direction + ", ";
  else if (filter.sort == "side") order = std::string("a.side COLLATE NOCASE") + direction + ", ";
  const bool oldestFirst = (filter.sort.empty() || filter.sort == "time") && !filter.descending;
  order += oldestFirst ? "a.at ASC, a.id ASC" : "a.at DESC, a.id DESC";
  hsf::SqlResult rows = db_.Query(
      "SELECT a.id, a.node_id, a.remote_id, a.at, a.type, a.level, a.result, a.event, a.door, a.side, a.fields,"
      " COALESCE(n.name, '') AS node_name" +
          from + " ORDER BY " + order + " LIMIT ?9 OFFSET ?10",
      params);
  if (!rows.ok) return list;
  for (const auto& row : rows.rows) {
    Activity entry;
    entry.id = Int(row, "id");
    entry.nodeId = Int(row, "node_id");
    entry.remoteId = Int(row, "remote_id");
    entry.at = Text(row, "at");
    entry.type = Text(row, "type");
    entry.level = Text(row, "level");
    entry.result = Text(row, "result");
    entry.event = Text(row, "event");
    entry.door = Text(row, "door");
    entry.side = Text(row, "side");
    entry.fields = Text(row, "fields");
    entry.nodeName = Text(row, "node_name");
    list.push_back(std::move(entry));
  }
  return list;
}

ActivityFacets NodeStore::GetActivityFacets() const {
  std::lock_guard<std::mutex> lock(mutex_);
  ActivityFacets facets;
  auto values = [this](const char* column, std::vector<std::string>& out) {
    const std::string name = column;
    hsf::SqlResult rows = db_.Query(
        "SELECT DISTINCT " + name + " AS v FROM node_activity WHERE " + name + " <> '' ORDER BY v LIMIT 200", {});
    if (rows.ok) {
      for (const auto& row : rows.rows) out.push_back(Text(row, "v"));
    }
  };
  values("type", facets.types);
  values("result", facets.results);
  values("event", facets.events);
  return facets;
}

void NodeStore::PersistLive(const Node& node) {
  Write("UPDATE nodes SET state = ?, version = ?, last_seen_at = ? WHERE id = ?",
        {hsf::SqlValue::Text(node.state), hsf::SqlValue::Text(node.version), hsf::SqlValue::Int(node.lastSeenAt),
         hsf::SqlValue::Int(node.id)});
}

namespace {

// 10.0.0.9 sorts before 10.0.0.10, which plain text order gets wrong.
uint32_t IpNumber(const std::string& ip) {
  uint32_t value = 0, octet = 0;
  for (char c : ip) {
    if (c == '.') {
      value = (value << 8) | (octet & 0xff);
      octet = 0;
    } else if (c >= '0' && c <= '9') {
      octet = octet * 10 + static_cast<uint32_t>(c - '0');
    }
  }
  return (value << 8) | (octet & 0xff);
}

bool Before(const Node& a, const Node& b, const std::string& sort) {
  if (sort == "name") return Lower(a.name) < Lower(b.name);
  if (sort == "ip") return IpNumber(a.ip) < IpNumber(b.ip);
  if (sort == "port") return a.port < b.port;
  if (sort == "version") return a.version < b.version;
  return a.state < b.state;
}

}  // namespace

std::vector<Node> NodeStore::List(const std::string& search, size_t skip, size_t take, size_t& total,
                                  const std::string& sort, bool descending, int64_t group) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string needle = Lower(search);
  std::vector<const Node*> matching;
  for (const auto& entry : nodes_) {
    if (group >= 0 && entry.second.groupId != group) continue;
    if (Matches(entry.second, needle)) matching.push_back(&entry.second);
  }
  total = matching.size();
  if (sort == "name" || sort == "ip" || sort == "port" || sort == "version" || sort == "state") {
    std::stable_sort(matching.begin(), matching.end(), [&](const Node* a, const Node* b) {
      return descending ? Before(*b, *a, sort) : Before(*a, *b, sort);
    });
  }
  std::vector<Node> page;
  for (size_t i = skip; i < matching.size() && page.size() < take; ++i) page.push_back(*matching[i]);
  return page;
}

std::vector<Node> NodeStore::All() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<Node> all;
  all.reserve(nodes_.size());
  for (const auto& entry : nodes_) all.push_back(entry.second);
  return all;
}

bool NodeStore::Get(int64_t id, Node& out) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = nodes_.find(id);
  if (it == nodes_.end()) return false;
  out = it->second;
  return true;
}

bool NodeStore::Exists(const std::string& ip, int port) const {
  std::lock_guard<std::mutex> lock(mutex_);
  for (const auto& entry : nodes_) {
    if (entry.second.ip == ip && entry.second.port == port) return true;
  }
  return false;
}

bool NodeStore::Add(const std::string& ip, int port, const std::string& name, const std::string& version, Node& out,
                    std::string& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  for (const auto& entry : nodes_) {
    if (entry.second.ip == ip && entry.second.port == port) {
      error = "DUPLICATE";
      return false;
    }
  }
  Node node;
  node.ip = ip;
  node.port = port;
  node.name = name;
  node.version = version;
  node.createdAt = clock_();

  hsf::SqlResult result;
  if (!Write("INSERT INTO nodes (name, ip, port, version, created_at) VALUES (?, ?, ?, ?, ?)",
             {hsf::SqlValue::Text(name), hsf::SqlValue::Text(ip), hsf::SqlValue::Int(port),
              hsf::SqlValue::Text(version), hsf::SqlValue::Int(node.createdAt)},
             &result)) {
    error = result.error.find("UNIQUE") != std::string::npos ? "DUPLICATE" : result.error;
    return false;
  }
  node.id = result.last_insert_id;
  nodes_[node.id] = node;
  out = node;
  LogEvent("node_added", node, version.empty() ? std::string() : "version " + version);
  return true;
}

bool NodeStore::Remove(int64_t id) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = nodes_.find(id);
  if (it == nodes_.end()) return false;
  const Node removed = it->second;
  nodes_.erase(it);
  if (!Write("DELETE FROM nodes WHERE id = ?", {hsf::SqlValue::Int(id)})) return false;
  Write("DELETE FROM node_activity WHERE node_id = ?", {hsf::SqlValue::Int(id)});
  LogEvent("node_removed", removed);
  return true;
}

bool NodeStore::SetCredentials(int64_t id, const std::string& username, const std::string& password) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = nodes_.find(id);
  if (it == nodes_.end()) return false;
  const std::string encrypted = Encrypt(key_, password);
  if (encrypted.empty()) return false;
  if (!Write("UPDATE nodes SET username = ?, password_enc = ?, auth_state = 'none' WHERE id = ?",
             {hsf::SqlValue::Text(username), hsf::SqlValue::Text(encrypted), hsf::SqlValue::Int(id)})) {
    return false;
  }
  it->second.username = username;
  it->second.hasCredentials = !username.empty();
  it->second.authState = "none";
  return true;
}

bool NodeStore::GetCredentials(int64_t id, std::string& username, std::string& password) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = nodes_.find(id);
  if (it == nodes_.end() || !it->second.hasCredentials) return false;
  hsf::SqlResult rows =
      db_.Query("SELECT username, password_enc FROM nodes WHERE id = ?", {hsf::SqlValue::Int(id)});
  if (!rows.ok || rows.rows.empty()) return false;
  username = Text(rows.rows[0], "username");
  return Decrypt(key_, Text(rows.rows[0], "password_enc"), password);
}

bool NodeStore::Rename(int64_t id, const std::string& name) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = nodes_.find(id);
  if (it == nodes_.end()) return false;
  if (it->second.name == name) return true;
  if (!Write("UPDATE nodes SET name = ? WHERE id = ?", {hsf::SqlValue::Text(name), hsf::SqlValue::Int(id)})) return false;
  const std::string before = it->second.name;
  it->second.name = name;
  LogEvent("node_renamed", it->second, "was \"" + before + "\"");
  return true;
}

bool NodeStore::SetAuthState(int64_t id, const std::string& value) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = nodes_.find(id);
  if (it == nodes_.end()) return false;
  if (it->second.authState == value) return true;
  it->second.authState = value;
  if (value == "failed") LogEvent("login_failed", it->second, "user \"" + it->second.username + "\"");
  return Write("UPDATE nodes SET auth_state = ? WHERE id = ?", {hsf::SqlValue::Text(value), hsf::SqlValue::Int(id)});
}

void NodeStore::RecordPoll(int64_t id, bool ok, const std::string& version) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = nodes_.find(id);
  if (it == nodes_.end()) return;  // removed while the poll was in flight
  Node& node = it->second;
  const std::string stateBefore = node.state;
  const std::string versionBefore = node.version;

  if (ok) {
    node.state = "online";
    node.misses = 0;
    node.lastSeenAt = clock_();
    if (!version.empty()) node.version = version;
  } else {
    ++node.misses;
    if (node.misses >= settings_.missesBeforeOffline) node.state = "offline";
  }

  if (node.state != stateBefore || node.version != versionBefore) PersistLive(node);

  // History. A node seen for the first time after it was added, or after this
  // server started, is not news: only a real change of state is logged.
  if (node.state == "offline" && stateBefore != "offline") LogEvent("node_offline", node);
  if (node.state == "online" && stateBefore == "offline") LogEvent("node_online", node);
  if (!versionBefore.empty() && node.version != versionBefore) {
    LogEvent("version_changed", node, versionBefore + " -> " + node.version);
  }
}

// ---- groups -------------------------------------------------------------------

std::vector<Group> NodeStore::Groups() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::map<int64_t, Group> counted = groups_;
  for (const auto& entry : nodes_) {
    auto it = counted.find(entry.second.groupId);
    if (it == counted.end()) continue;
    ++it->second.total;
    if (entry.second.state == "online") ++it->second.online;
    else if (entry.second.state == "offline") ++it->second.offline;
  }
  std::vector<Group> list;
  for (const auto& entry : counted) list.push_back(entry.second);
  std::stable_sort(list.begin(), list.end(),
                   [](const Group& a, const Group& b) { return Lower(a.name) < Lower(b.name); });
  return list;
}

bool NodeStore::AddGroup(const std::string& name, const std::string& note, Group& out, std::string& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  for (const auto& entry : groups_) {
    if (Lower(entry.second.name) == Lower(name)) {
      error = "DUPLICATE";
      return false;
    }
  }
  hsf::SqlResult result;
  if (!Write("INSERT INTO groups (name, note) VALUES (?, ?)", {hsf::SqlValue::Text(name), hsf::SqlValue::Text(note)},
             &result)) {
    error = result.error;
    return false;
  }
  Group group;
  group.id = result.last_insert_id;
  group.name = name;
  group.note = note;
  groups_[group.id] = group;
  out = group;
  return true;
}

bool NodeStore::UpdateGroup(int64_t id, const std::string& name, const std::string& note, std::string& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = groups_.find(id);
  if (it == groups_.end()) {
    error = "NOT_FOUND";
    return false;
  }
  for (const auto& entry : groups_) {
    if (entry.first != id && Lower(entry.second.name) == Lower(name)) {
      error = "DUPLICATE";
      return false;
    }
  }
  hsf::SqlResult result;
  if (!Write("UPDATE groups SET name = ?, note = ? WHERE id = ?",
             {hsf::SqlValue::Text(name), hsf::SqlValue::Text(note), hsf::SqlValue::Int(id)}, &result)) {
    error = result.error;
    return false;
  }
  it->second.name = name;
  it->second.note = note;
  return true;
}

bool NodeStore::RemoveGroup(int64_t id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (groups_.erase(id) == 0) return false;
  Write("UPDATE nodes SET group_id = 0 WHERE group_id = ?", {hsf::SqlValue::Int(id)});
  for (auto& entry : nodes_) {
    if (entry.second.groupId == id) entry.second.groupId = 0;
  }
  return Write("DELETE FROM groups WHERE id = ?", {hsf::SqlValue::Int(id)});
}

int NodeStore::SetGroup(const std::vector<int64_t>& nodeIds, int64_t groupId) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (groupId != 0 && groups_.find(groupId) == groups_.end()) return -1;
  int moved = 0;
  for (int64_t id : nodeIds) {
    auto it = nodes_.find(id);
    if (it == nodes_.end() || it->second.groupId == groupId) continue;
    if (!Write("UPDATE nodes SET group_id = ? WHERE id = ?", {hsf::SqlValue::Int(groupId), hsf::SqlValue::Int(id)})) {
      continue;
    }
    it->second.groupId = groupId;
    ++moved;
  }
  return moved;
}

bool NodeStore::Place(int64_t id, const std::string& map, int slot) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = nodes_.find(id);
  if (it == nodes_.end()) return false;
  const int position = map.empty() ? 0 : slot;
  if (it->second.map == map && it->second.slot == position) return true;
  if (!map.empty()) {
    for (auto& entry : nodes_) {
      Node& other = entry.second;
      if (other.id == id || other.map != map || other.slot != position) continue;
      if (!Write("UPDATE nodes SET map = '', slot = 0 WHERE id = ?", {hsf::SqlValue::Int(other.id)})) return false;
      other.map.clear();
      other.slot = 0;
    }
  }
  if (!Write("UPDATE nodes SET map = ?, slot = ? WHERE id = ?",
             {hsf::SqlValue::Text(map), hsf::SqlValue::Int(position), hsf::SqlValue::Int(id)})) {
    return false;
  }
  it->second.map = map;
  it->second.slot = position;
  return true;
}

// ---- operators ----------------------------------------------------------------

std::vector<Operator> NodeStore::Operators() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<Operator> list;
  for (const auto& entry : operators_) list.push_back(entry.second.op);
  std::stable_sort(list.begin(), list.end(),
                   [](const Operator& a, const Operator& b) { return a.username < b.username; });
  return list;
}

bool NodeStore::GetOperator(int64_t id, Operator& out) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = operators_.find(id);
  if (it == operators_.end()) return false;
  out = it->second.op;
  return true;
}

bool NodeStore::FindOperator(const std::string& username, Operator& out, std::string& passwordHash) const {
  std::lock_guard<std::mutex> lock(mutex_);
  for (const auto& entry : operators_) {
    if (entry.second.op.username == username) {
      out = entry.second.op;
      passwordHash = entry.second.passwordHash;
      return true;
    }
  }
  return false;
}

bool NodeStore::InsertOperator(const std::string& username, const std::string& passwordHash, const std::string& role,
                               Operator& out, std::string& error) {
  for (const auto& entry : operators_) {
    if (entry.second.op.username == username) {
      error = "DUPLICATE";
      return false;
    }
  }
  OperatorRow row;
  row.op.username = username;
  row.op.role = role;
  row.op.createdAt = clock_();
  row.passwordHash = passwordHash;
  hsf::SqlResult result;
  if (!Write("INSERT INTO operators (username, password_hash, role, enabled, created_at) VALUES (?, ?, ?, 1, ?)",
             {hsf::SqlValue::Text(username), hsf::SqlValue::Text(passwordHash), hsf::SqlValue::Text(role),
              hsf::SqlValue::Int(row.op.createdAt)},
             &result)) {
    error = result.error.find("UNIQUE") != std::string::npos ? "DUPLICATE" : result.error;
    return false;
  }
  row.op.id = result.last_insert_id;
  operators_[row.op.id] = row;
  out = row.op;
  return true;
}

bool NodeStore::AddOperator(const std::string& username, const std::string& passwordHash, const std::string& role,
                            Operator& out, std::string& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  return InsertOperator(username, passwordHash, role, out, error);
}

size_t NodeStore::OtherAdmins(int64_t exceptId) const {
  size_t count = 0;
  for (const auto& entry : operators_) {
    if (entry.first != exceptId && entry.second.op.enabled && entry.second.op.role == "admin") ++count;
  }
  return count;
}

bool NodeStore::UpdateOperator(int64_t id, const std::string& role, bool enabled, std::string& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = operators_.find(id);
  if (it == operators_.end()) {
    error = "NOT_FOUND";
    return false;
  }
  if (!(enabled && role == "admin") && OtherAdmins(id) == 0) {
    error = "LAST_ADMIN";
    return false;
  }
  hsf::SqlResult result;
  if (!Write("UPDATE operators SET role = ?, enabled = ? WHERE id = ?",
             {hsf::SqlValue::Text(role), hsf::SqlValue::Int(enabled ? 1 : 0), hsf::SqlValue::Int(id)}, &result)) {
    error = result.error;
    return false;
  }
  it->second.op.role = role;
  it->second.op.enabled = enabled;
  return true;
}

bool NodeStore::SetOperatorPassword(int64_t id, const std::string& passwordHash) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = operators_.find(id);
  if (it == operators_.end() || passwordHash.empty()) return false;
  if (!Write("UPDATE operators SET password_hash = ? WHERE id = ?",
             {hsf::SqlValue::Text(passwordHash), hsf::SqlValue::Int(id)})) {
    return false;
  }
  it->second.passwordHash = passwordHash;
  return true;
}

bool NodeStore::RemoveOperator(int64_t id, std::string& error) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = operators_.find(id);
  if (it == operators_.end()) {
    error = "NOT_FOUND";
    return false;
  }
  if (OtherAdmins(id) == 0) {
    error = "LAST_ADMIN";
    return false;
  }
  hsf::SqlResult result;
  if (!Write("DELETE FROM operators WHERE id = ?", {hsf::SqlValue::Int(id)}, &result)) {
    error = result.error;
    return false;
  }
  operators_.erase(it);
  return true;
}

void NodeStore::RecordLogin(int64_t id) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = operators_.find(id);
  if (it == operators_.end()) return;
  it->second.op.lastLoginAt = clock_();
  Write("UPDATE operators SET last_login_at = ? WHERE id = ?",
        {hsf::SqlValue::Int(it->second.op.lastLoginAt), hsf::SqlValue::Int(id)});
}

bool NodeStore::HasAdmin() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return OtherAdmins(0) > 0;
}

// ---- settings -----------------------------------------------------------------

Settings NodeStore::GetSettings() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return settings_;
}

bool NodeStore::SetSettings(const Settings& settings) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::pair<const char*, int> values[] = {{"poll_interval_sec", settings.pollIntervalSec},
                                                {"misses_before_offline", settings.missesBeforeOffline},
                                                {"session_minutes", settings.sessionMinutes},
                                                {"event_retention", settings.eventRetention},
                                                {"notify_enabled", settings.notifyEnabled ? 1 : 0},
                                                {"notify_after_sec", settings.notifyAfterSec},
                                                {"notify_on_online", settings.notifyOnOnline ? 1 : 0},
                                                {"notify_on_login_failed", settings.notifyOnLoginFailed ? 1 : 0}};
  std::string ignored;
  db_.Begin(ignored);
  bool ok = true;
  for (const auto& value : values) {
    ok = Write("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
               {hsf::SqlValue::Text(value.first), hsf::SqlValue::Text(std::to_string(value.second))}) &&
         ok;
  }
  ok = WriteText("telegram_chat_id", settings.telegramChatId) && ok;
  db_.Commit(ignored);
  if (!ok) return false;
  // A shorter history takes effect now, not at the next hundredth event.
  if (settings.eventRetention < settings_.eventRetention) {
    Write("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?",
          {hsf::SqlValue::Int(settings.eventRetention)});
    Write("DELETE FROM audit WHERE id <= (SELECT MAX(id) FROM audit) - ?",
          {hsf::SqlValue::Int(settings.eventRetention)});
  }
  settings_ = settings;
  return true;
}

// Callers hold the lock.
std::string NodeStore::ReadText(const std::string& key) const {
  hsf::SqlResult row = db_.Query("SELECT value FROM settings WHERE key = ?", {hsf::SqlValue::Text(key)});
  return row.ok && !row.rows.empty() ? Text(row.rows[0], "value") : std::string();
}

bool NodeStore::WriteText(const std::string& key, const std::string& value) {
  return Write("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
               {hsf::SqlValue::Text(key), hsf::SqlValue::Text(value)});
}

// ---- notifications ------------------------------------------------------------

bool NodeStore::SetNotifySecret(const std::string& name, const std::string& plain) {
  if (name != "telegram_token" && name != "webhook_url") return false;
  std::lock_guard<std::mutex> lock(mutex_);
  return WriteText("secret_" + name, plain.empty() ? std::string() : Encrypt(key_, plain));
}

std::string NodeStore::GetNotifySecret(const std::string& name) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string stored = ReadText("secret_" + name);
  std::string plain;
  if (stored.empty() || !Decrypt(key_, stored, plain)) return std::string();
  return plain;
}

std::string NodeStore::NotifyState() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return ReadText("notify_state");
}

bool NodeStore::SetNotifyState(const std::string& state) {
  std::lock_guard<std::mutex> lock(mutex_);
  return WriteText("notify_state", state);
}

void NodeStore::SetNotifyError(const std::string& text) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (ReadText("notify_error") == text) return;   // the same failure again: keep its first time
  WriteText("notify_error", text);
  WriteText("notify_error_at", text.empty() ? "0" : std::to_string(clock_()));
}

void NodeStore::GetNotifyError(std::string& text, int64_t& at) const {
  std::lock_guard<std::mutex> lock(mutex_);
  text = ReadText("notify_error");
  at = std::atoll(ReadText("notify_error_at").c_str());
}

std::vector<Event> NodeStore::EventsAfter(int64_t id, size_t limit) const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<Event> events;
  hsf::SqlResult rows = db_.Query(
      "SELECT id, at, kind, node_id, node_name, node_ip, detail FROM events WHERE id > ? ORDER BY id LIMIT ?",
      {hsf::SqlValue::Int(id), hsf::SqlValue::Int(static_cast<int64_t>(limit))});
  if (!rows.ok) return events;
  for (const auto& row : rows.rows) {
    Event event;
    event.id = Int(row, "id");
    event.at = Int(row, "at");
    event.kind = Text(row, "kind");
    event.nodeId = Int(row, "node_id");
    event.nodeName = Text(row, "node_name");
    event.nodeIp = Text(row, "node_ip");
    event.detail = Text(row, "detail");
    events.push_back(std::move(event));
  }
  return events;
}

int64_t NodeStore::NewestEventId() const {
  std::lock_guard<std::mutex> lock(mutex_);
  hsf::SqlResult row = db_.Query("SELECT COALESCE(MAX(id), 0) AS n FROM events", {});
  return row.ok && !row.rows.empty() ? Int(row.rows[0], "n") : 0;
}

// ---- operator log -------------------------------------------------------------

void NodeStore::AddAudit(const AuditEntry& entry) {
  std::lock_guard<std::mutex> lock(mutex_);
  hsf::SqlResult result;
  if (!Write("INSERT INTO audit (at, operator, action, target, detail, address) VALUES (?, ?, ?, ?, ?, ?)",
             {hsf::SqlValue::Int(clock_()), hsf::SqlValue::Text(entry.op), hsf::SqlValue::Text(entry.action),
              hsf::SqlValue::Text(entry.target), hsf::SqlValue::Text(entry.detail),
              hsf::SqlValue::Text(entry.address)},
             &result)) {
    return;
  }
  // Changes by people are rare next to node events: trimmed at every line.
  const int64_t keep = settings_.eventRetention;
  if (result.last_insert_id > keep) {
    Write("DELETE FROM audit WHERE id <= ?", {hsf::SqlValue::Int(result.last_insert_id - keep)});
  }
}

std::vector<AuditEntry> NodeStore::AuditList(const std::string& search, size_t skip, size_t take,
                                             size_t& total) const {
  std::lock_guard<std::mutex> lock(mutex_);
  total = 0;
  std::vector<AuditEntry> entries;
  const std::string where =
      " WHERE (?1 = '' OR operator LIKE ?2 OR action LIKE ?2 OR target LIKE ?2 OR detail LIKE ?2)";
  const std::vector<hsf::SqlValue> filter = {hsf::SqlValue::Text(search), hsf::SqlValue::Text("%" + search + "%")};
  hsf::SqlResult count = db_.Query("SELECT COUNT(*) AS n FROM audit" + where, filter);
  if (!count.ok || count.rows.empty()) return entries;
  total = static_cast<size_t>(Int(count.rows[0], "n"));

  std::vector<hsf::SqlValue> params = filter;
  params.push_back(hsf::SqlValue::Int(static_cast<int64_t>(take)));
  params.push_back(hsf::SqlValue::Int(static_cast<int64_t>(skip)));
  hsf::SqlResult rows = db_.Query(
      "SELECT id, at, operator, action, target, detail, address FROM audit" + where +
          " ORDER BY id DESC LIMIT ?3 OFFSET ?4",
      params);
  if (!rows.ok) return entries;
  for (const auto& row : rows.rows) {
    AuditEntry entry;
    entry.id = Int(row, "id");
    entry.at = Int(row, "at");
    entry.op = Text(row, "operator");
    entry.action = Text(row, "action");
    entry.target = Text(row, "target");
    entry.detail = Text(row, "detail");
    entry.address = Text(row, "address");
    entries.push_back(std::move(entry));
  }
  return entries;
}

// ---- alert acknowledgements ---------------------------------------------------

bool NodeStore::SaveSession(const StoredSession& session) {
  std::lock_guard<std::mutex> lock(mutex_);
  return Write("INSERT OR REPLACE INTO sessions (key, operator_id, expiry) VALUES (?, ?, ?)",
               {hsf::SqlValue::Text(session.key), hsf::SqlValue::Int(session.operatorId),
                hsf::SqlValue::Int(session.expiry)});
}

void NodeStore::RemoveSession(const std::string& key) {
  std::lock_guard<std::mutex> lock(mutex_);
  Write("DELETE FROM sessions WHERE key = ?", {hsf::SqlValue::Text(key)});
}

std::vector<StoredSession> NodeStore::LiveSessions(int64_t now) {
  std::lock_guard<std::mutex> lock(mutex_);
  Write("DELETE FROM sessions WHERE expiry <= ?", {hsf::SqlValue::Int(now)});
  std::vector<StoredSession> out;
  for (const auto& row : db_.Query("SELECT key, operator_id, expiry FROM sessions", {}).rows) {
    StoredSession session;
    session.key = Text(row, "key");
    session.operatorId = Int(row, "operator_id");
    session.expiry = Int(row, "expiry");
    out.push_back(session);
  }
  return out;
}

bool NodeStore::AckAlert(const std::string& key, const std::string& op, const std::string& note) {
  std::lock_guard<std::mutex> lock(mutex_);
  AlertAck ack;
  ack.key = key;
  ack.op = op;
  ack.at = clock_();
  ack.note = note;
  if (!Write("INSERT INTO alert_acks (alert_key, operator, at, note) VALUES (?, ?, ?, ?)"
             " ON CONFLICT(alert_key) DO UPDATE SET operator = excluded.operator, at = excluded.at, note = excluded.note",
             {hsf::SqlValue::Text(key), hsf::SqlValue::Text(op), hsf::SqlValue::Int(ack.at),
              hsf::SqlValue::Text(note)})) {
    return false;
  }
  acks_[key] = ack;
  return true;
}

bool NodeStore::UnackAlert(const std::string& key) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (acks_.erase(key) == 0) return false;
  Write("DELETE FROM alert_acks WHERE alert_key = ?", {hsf::SqlValue::Text(key)});
  return true;
}

std::map<std::string, AlertAck> NodeStore::Acks() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return acks_;
}

void NodeStore::ClearAcksExcept(const std::vector<std::string>& keys) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (acks_.empty()) return;   // the usual case, on every request: nothing to do
  for (auto it = acks_.begin(); it != acks_.end();) {
    if (std::find(keys.begin(), keys.end(), it->first) != keys.end()) {
      ++it;
      continue;
    }
    Write("DELETE FROM alert_acks WHERE alert_key = ?", {hsf::SqlValue::Text(it->first)});
    it = acks_.erase(it);
  }
}

uint64_t NodeStore::DbWrites() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return dbWrites_;
}

}  // namespace nm
