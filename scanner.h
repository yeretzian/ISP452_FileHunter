/*
scanner.cpp, scanner.h:
    - walks through your directory
    - reads magic bytes
    - compares them to file extension
    
*/

#pragma once
#include <string>
#include <vector>
#include "logger.h"

struct ScanResult {
    std::string filepath;
    std::string actualExtension;
    std::string detectedType;
    std::string expectedExtension;
    bool mismatch;
};

class Scanner {
public:
    Scanner(Logger& logger);

    // Scan all files in a directory (recursive)
    std::vector<ScanResult> scanDirectory(const std::string& dirPath);

    // Scan a single file
    ScanResult scanFile(const std::string& filepath);

private:
    Logger& logger;

    // Read magic bytes from a file
    std::vector<unsigned char> readMagicBytes(const std::string& filepath, size_t numBytes = 8);

    // Match magic bytes against known signatures
    // Returns {fileType, expectedExtension} or {"", ""} if unknown
    std::pair<std::string, std::string> matchSignature(const std::vector<unsigned char>& bytes);
};

