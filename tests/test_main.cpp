// Runs every NM_TEST registered in this executable.
// Usage: hsf_node_manager_tests [substring]   -- run only tests whose name contains it.
#include <cstring>
#include <exception>
#include <iostream>

#include "check.h"

NM_TEST(harness_runs) { NM_CHECK_EQ(1 + 1, 2); }

int main(int argc, char** argv) {
  const char* filter = argc > 1 ? argv[1] : "";
  int ran = 0;
  int failedTests = 0;
  for (const auto& test : nmtest::Registry()) {
    if (*filter && test.name.find(filter) == std::string::npos) continue;
    const int before = nmtest::FailureCount();
    std::cout << "[ RUN  ] " << test.name << std::endl;
    // An exception is a failed test, not the end of the run.
    try {
      test.run();
    } catch (const std::exception& e) {
      nmtest::Fail(__FILE__, __LINE__, std::string("exception: ") + e.what());
    }
    ++ran;
    if (nmtest::FailureCount() != before) {
      ++failedTests;
      std::cout << "[ FAIL ] " << test.name << "\n";
    }
  }
  std::cout << ran << " tests, " << failedTests << " failed\n";
  return failedTests == 0 ? 0 : 1;
}
