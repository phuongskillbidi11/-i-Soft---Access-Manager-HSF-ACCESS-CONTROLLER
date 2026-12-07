// Outgoing HTTP: one request, or many at once.
//
// SendMany is what lets one poll cycle cover hundreds of nodes: all transfers
// run on the calling thread through libcurl's multi interface, so cost grows
// with sockets, not threads.
#pragma once

#include <string>
#include <vector>

namespace nm {

struct HttpRequest {
  std::string method = "GET";
  std::string url;
  std::string body;
  std::vector<std::string> headers;  // "Name: value"
};

struct HttpResponse {
  long status = 0;  // 0 means the request never got an HTTP answer; see `error`
  std::string body;
  std::vector<std::string> headers;  // raw "Name: value" lines
  std::string error;

  // First header with this name (case-insensitive), or empty.
  std::string Header(const std::string& name) const;
};

// Call once before any request, from the main thread.
void HttpGlobalInit();

// Never throws. `timeoutMs` bounds the connect and the whole transfer.
HttpResponse Send(const HttpRequest& request, int timeoutMs);

// Results are in the same order as `requests`. At most `maxParallel` transfers
// are in flight at a time.
std::vector<HttpResponse> SendMany(const std::vector<HttpRequest>& requests, int timeoutMs, int maxParallel);

}  // namespace nm
