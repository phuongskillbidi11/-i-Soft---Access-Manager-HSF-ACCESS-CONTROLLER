// Comma-separated text for the exports: quoting, and cells that a spreadsheet
// must not run as a formula.
#pragma once

#include <string>
#include <vector>

namespace nm {

// One cell. Quoted when it holds a quote, a comma or a line break. A cell that
// begins with = + - or @ gets a ' in front: a name read from a card must not
// be taken for a formula by the spreadsheet that opens the file.
std::string CsvCell(const std::string& text);

// The cells joined with commas, ending in CRLF.
std::string CsvLine(const std::vector<std::string>& cells);

}  // namespace nm
