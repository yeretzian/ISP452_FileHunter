/*
logger.cpp, logger.h: writes timestamped log entries to a ".log" file

*/

#pragma once
#include <string>
#include <fstream>
#include <ctime>

class Logger {
public:
    Logger(const std::string& logPath, const std::string& username);
    ~Logger();

    void log(const std::string& message);
    void logFinding(const std::string& filepath, const std::string& actualExt,
                    const std::string& detectedType, const std::string& expectedExt);
    void logSummary(int totalScanned, int totalFlagged);

private:
    std::ofstream logFile;
    std::string username;
    std::string timestamp();
};

