#include "HttpClient.h"

#include <algorithm>
#include <cctype>
#include <mutex>

#include <curl/curl.h>

namespace nm {
namespace {

constexpr size_t kMaxBodyBytes = 1024 * 1024;

// Everything one transfer owns. Heap-allocated per request so the pointers
// handed to libcurl stay valid while the vector of transfers grows.
struct Transfer {
  CURL* easy = nullptr;
  curl_slist* headerList = nullptr;
  HttpResponse response;
  bool tooLarge = false;
  char errorBuffer[CURL_ERROR_SIZE] = {0};
  size_t index = 0;
};

size_t OnBody(char* data, size_t size, size_t count, void* user) {
  auto* transfer = static_cast<Transfer*>(user);
  const size_t bytes = size * count;
  if (transfer->response.body.size() + bytes > kMaxBodyBytes) {
    transfer->tooLarge = true;
    return 0;  // aborts the transfer
  }
  transfer->response.body.append(data, bytes);
  return bytes;
}

size_t OnHeader(char* data, size_t size, size_t count, void* user) {
  auto* transfer = static_cast<Transfer*>(user);
  std::string line(data, size * count);
  while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
  if (line.find(':') != std::string::npos) transfer->response.headers.push_back(line);
  return size * count;
}

bool Prepare(Transfer& transfer, const HttpRequest& request, int timeoutMs) {
  transfer.easy = curl_easy_init();
  if (!transfer.easy) {
    transfer.response.error = "curl_easy_init failed";
    return false;
  }
  CURL* easy = transfer.easy;
  curl_easy_setopt(easy, CURLOPT_URL, request.url.c_str());
  curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(timeoutMs));
  curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, static_cast<long>(timeoutMs));
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, OnBody);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &transfer);
  curl_easy_setopt(easy, CURLOPT_HEADERFUNCTION, OnHeader);
  curl_easy_setopt(easy, CURLOPT_HEADERDATA, &transfer);
  curl_easy_setopt(easy, CURLOPT_ERRORBUFFER, transfer.errorBuffer);
  curl_easy_setopt(easy, CURLOPT_PRIVATE, &transfer);
  // The manager talks to devices on its own network; a system proxy must not
  // be picked up from the environment and put in between.
  curl_easy_setopt(easy, CURLOPT_PROXY, "");
  // Send the path exactly as given; libcurl would otherwise collapse "/../".
  curl_easy_setopt(easy, CURLOPT_PATH_AS_IS, 1L);

  if (request.method == "POST") {
    curl_easy_setopt(easy, CURLOPT_POST, 1L);
    curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE, static_cast<long>(request.body.size()));
    curl_easy_setopt(easy, CURLOPT_COPYPOSTFIELDS, request.body.c_str());
  } else if (request.method != "GET") {
    curl_easy_setopt(easy, CURLOPT_CUSTOMREQUEST, request.method.c_str());
    if (!request.body.empty()) {
      curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE, static_cast<long>(request.body.size()));
      curl_easy_setopt(easy, CURLOPT_COPYPOSTFIELDS, request.body.c_str());
    }
  }

  for (const auto& header : request.headers) transfer.headerList = curl_slist_append(transfer.headerList, header.c_str());
  // Stops libcurl adding "Expect: 100-continue" to larger bodies.
  transfer.headerList = curl_slist_append(transfer.headerList, "Expect:");
  curl_easy_setopt(easy, CURLOPT_HTTPHEADER, transfer.headerList);
  return true;
}

void Finish(Transfer& transfer, CURLcode code) {
  if (code == CURLE_OK) {
    curl_easy_getinfo(transfer.easy, CURLINFO_RESPONSE_CODE, &transfer.response.status);
  } else if (transfer.tooLarge) {
    transfer.response.status = 0;
    transfer.response.body.clear();
    transfer.response.error = "TOO_LARGE";
  } else {
    transfer.response.status = 0;
    transfer.response.error = transfer.errorBuffer[0] ? transfer.errorBuffer : curl_easy_strerror(code);
  }
}

void Release(Transfer& transfer) {
  if (transfer.headerList) curl_slist_free_all(transfer.headerList);
  if (transfer.easy) curl_easy_cleanup(transfer.easy);
  transfer.headerList = nullptr;
  transfer.easy = nullptr;
}

}  // namespace

std::string HttpResponse::Header(const std::string& name) const {
  for (const auto& line : headers) {
    const size_t colon = line.find(':');
    if (colon != name.size()) continue;
    bool same = true;
    for (size_t i = 0; i < colon && same; ++i) {
      same = std::tolower(static_cast<unsigned char>(line[i])) == std::tolower(static_cast<unsigned char>(name[i]));
    }
    if (!same) continue;
    size_t start = colon + 1;
    while (start < line.size() && line[start] == ' ') ++start;
    return line.substr(start);
  }
  return std::string();
}

void HttpGlobalInit() {
  static std::once_flag once;
  std::call_once(once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

HttpResponse Send(const HttpRequest& request, int timeoutMs) {
  Transfer transfer;
  if (Prepare(transfer, request, timeoutMs)) Finish(transfer, curl_easy_perform(transfer.easy));
  Release(transfer);
  return std::move(transfer.response);
}

std::vector<HttpResponse> SendMany(const std::vector<HttpRequest>& requests, int timeoutMs, int maxParallel) {
  std::vector<HttpResponse> results(requests.size());
  if (requests.empty()) return results;
  maxParallel = std::max(1, maxParallel);

  CURLM* multi = curl_multi_init();
  if (!multi) {
    for (auto& result : results) result.error = "curl_multi_init failed";
    return results;
  }

  size_t next = 0;
  int active = 0;
  auto startMore = [&] {
    while (active < maxParallel && next < requests.size()) {
      auto* transfer = new Transfer();
      transfer->index = next;
      if (!Prepare(*transfer, requests[next], timeoutMs) ||
          curl_multi_add_handle(multi, transfer->easy) != CURLM_OK) {
        if (transfer->response.error.empty()) transfer->response.error = "curl_multi_add_handle failed";
        results[next] = std::move(transfer->response);
        Release(*transfer);
        delete transfer;
      } else {
        ++active;
      }
      ++next;
    }
  };

  startMore();
  while (active > 0) {
    int running = 0;
    if (curl_multi_perform(multi, &running) != CURLM_OK) break;

    int pending = 0;
    while (CURLMsg* message = curl_multi_info_read(multi, &pending)) {
      if (message->msg != CURLMSG_DONE) continue;
      Transfer* transfer = nullptr;
      curl_easy_getinfo(message->easy_handle, CURLINFO_PRIVATE, &transfer);
      Finish(*transfer, message->data.result);
      results[transfer->index] = std::move(transfer->response);
      curl_multi_remove_handle(multi, transfer->easy);
      Release(*transfer);
      delete transfer;
      --active;
    }
    startMore();
    if (active > 0) curl_multi_poll(multi, nullptr, 0, 100, nullptr);
  }

  curl_multi_cleanup(multi);
  return results;
}

}  // namespace nm
