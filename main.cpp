/*
main.cpp: entry point for filehunter
    - handles command line arguments
    - sets up the logger and scanner
    - runs the scan and prints results
*/

/*
main.cpp: entry point for filehunter
    - handles command line arguments
    - sets up the logger and scanner
    - runs the scan and prints results
*/

#include <iostream>
#include <string>
#include <vector>
#include <cstdlib>
#include <ctime>
#include <iomanip>
#include "scanner.h"
#include "logger.h"

int main(int argc, char* argv[]) {

    // make sure the user gave us a directory to scan
    if (argc < 2) {
        std::cout << "FileHunter, a forensic file signature scanner\n";
        std::cout << "usage: ./filehunter <directory> [username]\n";
        std::cout << "example: ./filehunter test_evidence Lauren\n";
        return 1;
    }

    // grab the target directory from the first argument
    std::string targetDir = argv[1];

    // get the investigator name, either from the argument or the system
    std::string username;
    if (argc >= 3) {
        username = argv[2];
    } else {
        const char* envUser = std::getenv("USER");
        if (!envUser) envUser = std::getenv("USERNAME"); // fallback for windows
        username = envUser ? envUser : "unknown";
    }

    // build a unique log filename using the current date and time
    // example: filehunter_20260512_103045.log
    std::time_t now = std::time(nullptr);
    std::tm* tm_info = std::localtime(&now);
    char timebuf[32];
    std::strftime(timebuf, sizeof(timebuf), "%Y%m%d_%H%M%S", tm_info);
    std::string logPath = "filehunter_" + std::string(timebuf) + ".log";

    // print a simple header
    std::cout << "FileHunter, a forensic file signature scanner\n";
    std::cout << "Investigator: " << username << "\n";
    std::cout << "Target folder: " << targetDir << "\n";
    std::cout << "Log file: " << logPath << "\n\n";

    // set up the logger and scanner
    Logger logger(logPath, username);
    logger.log("Target directory: " + targetDir);
    Scanner scanner(logger);

    // run the scan
    std::cout << "Starting scan...\n\n";
    std::vector<ScanResult> results = scanner.scanDirectory(targetDir);

    // print column headers using fixed widths
    std::cout << std::left
              << std::setw(12) << "Status"
              << std::setw(40) << "File Name"
              << std::setw(12) << "Extension"
              << std::setw(30) << "Detected As Actually"
              << "\n";
    std::cout << std::left
              << std::setw(12) << "------"
              << std::setw(40) << "---------"
              << std::setw(12) << "---------"
              << std::setw(30) << "--------------------"
              << "\n";

    int totalScanned = results.size();
    int totalFlagged = 0;

    // loop through every file and print its result
    for (int i = 0; i < results.size(); i++) {
        ScanResult r = results[i];

        std::string extDisplay = r.actualExtension.empty() ? "(none)" : "." + r.actualExtension;
        std::string detectedAs = r.detectedType + " (." + r.expectedExtension + ")";

        if (r.mismatch) {
            totalFlagged++;
            std::cout << std::left
                      << std::setw(12) << "MISMATCH"
                      << std::setw(40) << r.filepath
                      << std::setw(12) << extDisplay
                      << std::setw(30) << detectedAs
                      << "\n";
        } else {
            std::cout << std::left
                      << std::setw(12) << "OK"
                      << std::setw(40) << r.filepath
                      << std::setw(12) << extDisplay
                      << std::setw(30) << detectedAs
                      << "\n";
        }
    }

    // print the summary
    std::cout << "\nScan complete!!\n\n";
    std::cout << "Files scanned: " << totalScanned << "\n";
    std::cout << "Mismatches found: " << totalFlagged << "\n";
    std::cout << "Log saved to: " << logPath << "\n";

    // write the summary to the log file
    logger.logSummary(totalScanned, totalFlagged);

    return 0;
}

