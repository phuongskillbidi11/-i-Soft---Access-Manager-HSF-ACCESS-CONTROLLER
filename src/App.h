// The manager's HTTP surface: JSON API under /api/, static UI for everything else.
#pragma once

#include <memory>

#include "Auth.h"
#include "Config.h"
#include "NodeClient.h"
#include "NodeStore.h"

namespace nm {

class App {
 public:
  App(const Config& config, NodeStore& store, NodeClient& client, Auth& auth);
  ~App();
  App(const App&) = delete;
  App& operator=(const App&) = delete;

  // Returns once the server is accepting connections; false if it could not
  // start listening.
  bool Start();
  void Stop();
  int Port() const;  // the real port, also when config.port was 0

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace nm
