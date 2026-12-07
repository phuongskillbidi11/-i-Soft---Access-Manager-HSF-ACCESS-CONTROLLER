#include "Csv.h"
#include "check.h"

NM_TEST(csv_quotes_and_defuses) {
  NM_CHECK_EQ(nm::CsvCell("plain text"), std::string("plain text"));
  NM_CHECK_EQ(nm::CsvCell(""), std::string(""));
  NM_CHECK_EQ(nm::CsvCell("a,b"), std::string("\"a,b\""));
  NM_CHECK_EQ(nm::CsvCell("say \"hi\""), std::string("\"say \"\"hi\"\"\""));
  NM_CHECK_EQ(nm::CsvCell("two\nlines"), std::string("\"two\nlines\""));
  // A spreadsheet must not run these.
  NM_CHECK_EQ(nm::CsvCell("=1+1"), std::string("'=1+1"));
  NM_CHECK_EQ(nm::CsvCell("+84 90"), std::string("'+84 90"));
  NM_CHECK_EQ(nm::CsvCell("-5"), std::string("'-5"));
  NM_CHECK_EQ(nm::CsvCell("@SUM(A1)"), std::string("'@SUM(A1)"));
  NM_CHECK_EQ(nm::CsvCell("=a,b"), std::string("\"'=a,b\""));
  NM_CHECK_EQ(nm::CsvLine({"a", "b,c", ""}), std::string("a,\"b,c\",\r\n"));
}
