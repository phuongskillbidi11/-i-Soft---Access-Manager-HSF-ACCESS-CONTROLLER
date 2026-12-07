// Minimal test harness: no framework dependency.
//
//   NM_TEST(name) { NM_CHECK(cond); NM_CHECK_EQ(a, b); }
//
// A failed check is recorded and the test keeps running, so one run reports
// every failure instead of only the first.
#pragma once

#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace nmtest {

struct TestCase {
  std::string name;
  std::function<void()> run;
};

inline std::vector<TestCase>& Registry() {
  static std::vector<TestCase> tests;
  return tests;
}

inline int& FailureCount() {
  static int failures = 0;
  return failures;
}

struct Registrar {
  Registrar(const char* name, std::function<void()> run) { Registry().push_back({name, std::move(run)}); }
};

inline void Fail(const char* file, int line, const std::string& what) {
  ++FailureCount();
  std::cout << "  FAILED " << file << ":" << line << "  " << what << "\n";
}

template <typename A, typename B>
void CheckEq(const A& a, const B& b, const char* exprA, const char* exprB, const char* file, int line) {
  if (a == b) return;
  std::ostringstream out;
  out << exprA << " == " << exprB << "  (left: " << a << ", right: " << b << ")";
  Fail(file, line, out.str());
}

}  // namespace nmtest

#define NM_TEST(name)                                                     \
  static void nm_test_##name();                                           \
  static ::nmtest::Registrar nm_registrar_##name(#name, nm_test_##name);  \
  static void nm_test_##name()

#define NM_CHECK(cond)                                         \
  do {                                                         \
    if (!(cond)) ::nmtest::Fail(__FILE__, __LINE__, #cond);    \
  } while (0)

#define NM_CHECK_EQ(a, b) ::nmtest::CheckEq((a), (b), #a, #b, __FILE__, __LINE__)
