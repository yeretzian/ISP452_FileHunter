/*
logger.cpp, logger.h: writes timestamped log entries to a ".log" file

*/

// logger.cpp
// this handles all the logging for filehunter
// every time we find something (or finish a scan), we write it to a log file
// the log records who ran the tool, when, and what was found

#include "logger.h"
#include <iostream>
#include <iomanip>
#include <sstream>

// constructor , opens the log file and writes the session header
Logger::Logger(const std::string& logPath, const std::string& uname) : username(uname) {

    // open the log file in append mode so we don't overwrite old logs
    logFile.open(logPath, std::ios::app);
    if (!logFile.is_open()) {
        std::cerr << "[WARNING] Could not open log file: " << logPath << std::endl;
    }

    // write the session header so we know when this run started and who ran it
    log("--- FileHunter Session Start!! ---");
    log("User: " + username);
}

// destructor , writes a closing line and closes the file when the program ends
Logger::~Logger() {
    log("--- FileHunter Session End!! ---\n");
    if (logFile.is_open()) logFile.close();
}

// builds a timestamp string for the current date and time (e.g. "2026-05-12 10:30:45")
std::string Logger::timestamp() {
    std::time_t now = std::time(nullptr);
    std::tm* tm_info = std::localtime(&now);
    std::ostringstream oss;
    oss << std::put_time(tm_info, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

// writes a single line to the log file with a timestamp in front of it
void Logger::log(const std::string& message) {
    std::string entry = "[" + timestamp() + "] " + message;
    if (logFile.is_open()) logFile << entry << std::endl;
}

// logs a mismatch finding , called whenever a suspicious file is detected
void Logger::logFinding(const std::string& filepath, const std::string& actualExt,
                         const std::string& detectedType, const std::string& expectedExt) {
    // build a descriptive message with all the details about the mismatch
    std::string msg = "MISMATCH FOUND: " + filepath +
                      " | Extension: ." + actualExt +
                      " | Detected as: " + detectedType +
                      " (expected ." + expectedExt + ")";
    log(msg);
}

// logs the final summary at the end of a scan
void Logger::logSummary(int totalScanned, int totalFlagged) {
    log("--- Scan Summary ---");
    log("Files scanned: " + std::to_string(totalScanned));
    log("Mismatches flagged: " + std::to_string(totalFlagged));
}

