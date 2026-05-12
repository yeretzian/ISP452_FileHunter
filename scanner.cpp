/*
scanner.cpp, scanner.h:
    - walks through your directory
    - reads magic bytes
    - compares them to file extension

*/

/*
scanner.cpp, scanner.h:
    - walks through a directory
    - reads magic bytes from each file
    - compares them to known file signatures
*/

#include "scanner.h"
#include <fstream>
#include <iostream>
#include <dirent.h>      // for opendir, readdir, closedir
#include <sys/stat.h>    // for stat(), which tells us if a path is a file or folder

// a signature entry holds the magic bytes for a file type,
// the extension we would expect, and a human readable name
struct Signature {
    std::vector<unsigned char> magic;   // the raw bytes at the start of the file
    std::string expectedExtension;       // the extension this file type should have
    std::string fileType;                // human readable name, e.g. "JPEG Image"
};

// the list of known file signatures we check against
// reference: https://en.wikipedia.org/wiki/List_of_file_signatures
const std::vector<Signature> SIGNATURES = {

    // images
    { {0xFF, 0xD8, 0xFF},             "jpg",  "JPEG Image"         },  // jpeg starts with FF D8 FF
    { {0x89, 0x50, 0x4E, 0x47},       "png",  "PNG Image"          },  // png starts with 89 50 4E 47
    { {0x47, 0x49, 0x46, 0x38},       "gif",  "GIF Image"          },  // gif starts with "GIF8"
    { {0x42, 0x4D},                   "bmp",  "BMP Image"          },  // bmp starts with "BM"
    { {0x49, 0x49, 0x2A, 0x00},       "tif",  "TIFF Image"         },  // tiff little-endian
    { {0x4D, 0x4D, 0x00, 0x2A},       "tif",  "TIFF Image"         },  // tiff big-endian
    { {0x52, 0x49, 0x46, 0x46},       "webp", "WebP Image"         },  // webp starts with "RIFF"

    // documents
    { {0x25, 0x50, 0x44, 0x46},       "pdf",  "PDF Document"       },  // pdf starts with "%PDF"
    { {0xD0, 0xCF, 0x11, 0xE0},       "doc",  "MS Office Document" },  // old .doc/.xls/.ppt format
    { {0x50, 0x4B, 0x03, 0x04},       "zip",  "ZIP / Office XML"   },  // zip, also docx/xlsx/pptx

    // executables
    { {0x4D, 0x5A},                   "exe",  "Windows Executable" },  // exe starts with "MZ"
    { {0x7F, 0x45, 0x4C, 0x46},       "elf",  "ELF Executable"     },  // linux executables start with .ELF

    // archives
    { {0x1F, 0x8B},                   "gz",   "GZIP Archive"       },  // gzip starts with 1F 8B
    { {0x42, 0x5A, 0x68},             "bz2",  "BZip2 Archive"      },  // bzip2 starts with "BZh"
    { {0x52, 0x61, 0x72, 0x21},       "rar",  "RAR Archive"        },  // rar starts with "Rar!"
    { {0x37, 0x7A, 0xBC, 0xAF},       "7z",   "7-Zip Archive"      },  // 7zip starts with 37 7A BC AF

    // media
    { {0x49, 0x44, 0x33},             "mp3",  "MP3 Audio"          },  // mp3 starts with "ID3"
    { {0x66, 0x74, 0x79, 0x70},       "mp4",  "MP4 Video"          },  // mp4 starts with "ftyp"
    { {0x1A, 0x45, 0xDF, 0xA3},       "mkv",  "MKV Video"          },  // mkv starts with 1A 45 DF A3

    // other
    { {0x53, 0x51, 0x4C, 0x69},       "db",   "SQLite Database"    },  // sqlite starts with "SQLi"
    { {0x50, 0x4B, 0x05, 0x06},       "zip",  "Empty ZIP"          },  // empty zip file
};

// pulls the file extension out of a filename and lowercases it
// example: "report.PDF" returns "pdf", "image.jpg" returns "jpg"
std::string getExtension(const std::string& filename) {
    size_t dot = filename.rfind('.');           // find the last dot in the filename
    if (dot == std::string::npos) return "";    // no dot means no extension
    std::string ext = filename.substr(dot + 1); // grab everything after the dot
    for (char& c : ext) c = tolower(c);        // lowercase it for easy comparison
    return ext;
}

// stores the logger so we can use it throughout the scanner
Scanner::Scanner(Logger& logger) : logger(logger) {}

// opens a file in binary mode and reads the first few bytes
// these are the "magic bytes" that identify what the file really is
std::vector<unsigned char> Scanner::readMagicBytes(const std::string& filepath, size_t numBytes) {
    std::vector<unsigned char> bytes;

    std::ifstream file(filepath, std::ios::binary);
    if (!file.is_open()) return bytes; // return empty if we can't open it

    unsigned char byte;
    for (size_t i = 0; i < numBytes && file.read(reinterpret_cast<char*>(&byte), 1); ++i) {
        bytes.push_back(byte);
    }
    return bytes;
}

// compares a set of bytes against our signatures list
// returns the file type and expected extension if we find a match, or empty strings if not
std::pair<std::string, std::string> Scanner::matchSignature(const std::vector<unsigned char>& bytes) {

    for (const auto& sig : SIGNATURES) {

        if (bytes.size() < sig.magic.size()) continue; // file too short to match this signature

        // compare byte by byte
        bool match = true;
        for (size_t i = 0; i < sig.magic.size(); ++i) {
            if (bytes[i] != sig.magic[i]) { match = false; break; }
        }

        if (match) return {sig.fileType, sig.expectedExtension};
    }

    return {"", ""}; // no match found
}

// scans one file, reads its magic bytes, and checks if the extension matches
ScanResult Scanner::scanFile(const std::string& filepath) {
    ScanResult result;
    result.filepath = filepath;
    result.mismatch = false;

    result.actualExtension = getExtension(filepath);

    std::vector<unsigned char> magicBytes = readMagicBytes(filepath);
    std::pair<std::string, std::string> sigMatch = matchSignature(magicBytes);
    std::string fileType = sigMatch.first;     // e.g. "JPEG Image"
    std::string expectedExt = sigMatch.second; // e.g. "jpg"

    result.detectedType = fileType.empty() ? "Unknown" : fileType;
    result.expectedExtension = expectedExt;

    // only check for a mismatch if we actually recognized the file type
    if (!fileType.empty() && !expectedExt.empty()) {

        bool extMatch = (result.actualExtension == expectedExt);

        // docx, xlsx, pptx, jar, and apk are all zip files internally, so we don't flag those
        bool isOfficeXML = (expectedExt == "zip" &&
            (result.actualExtension == "docx" ||
             result.actualExtension == "xlsx" ||
             result.actualExtension == "pptx" ||
             result.actualExtension == "jar"  ||
             result.actualExtension == "apk"));

        // .tif and .tiff are the same format
        bool isTiff = (expectedExt == "tif" && result.actualExtension == "tiff");

        // .jpg and .jpeg are the same format
        bool isJpeg = (expectedExt == "jpg" && result.actualExtension == "jpeg");

        if (!extMatch && !isOfficeXML && !isTiff && !isJpeg) {
            result.mismatch = true;
        }
    }

    return result;
}

// returns true if the path is a directory
bool isDirectory(const std::string& path) {
    struct stat info;
    if (stat(path.c_str(), &info) != 0) return false;
    return S_ISDIR(info.st_mode);
}

// returns true if the path is a regular file
bool isRegularFile(const std::string& path) {
    struct stat info;
    if (stat(path.c_str(), &info) != 0) return false;
    return S_ISREG(info.st_mode);
}

// recursively walks a directory and adds every file path it finds to the list
void collectFiles(const std::string& dirPath, std::vector<std::string>& filePaths) {

    DIR* dir = opendir(dirPath.c_str());
    if (dir == NULL) {
        std::cerr << "error: could not open directory: " << dirPath << std::endl;
        return;
    }

    struct dirent* entry;
    while ((entry = readdir(dir)) != NULL) {
        std::string name = entry->d_name;

        if (name == "." || name == "..") continue; // skip the current and parent directory entries

        std::string fullPath = dirPath + "/" + name;

        if (isDirectory(fullPath)) {
            collectFiles(fullPath, filePaths); // recurse into subfolders
        } else if (isRegularFile(fullPath)) {
            filePaths.push_back(fullPath);
        }
    }

    closedir(dir);
}

// scans every file in a directory and returns the results
std::vector<ScanResult> Scanner::scanDirectory(const std::string& dirPath) {
    std::vector<ScanResult> results;

    if (!isDirectory(dirPath)) {
        std::cerr << "error: invalid directory: " << dirPath << std::endl;
        logger.log("error: invalid directory provided: " + dirPath);
        return results;
    }

    logger.log("scanning directory: " + dirPath);

    std::vector<std::string> filePaths;
    collectFiles(dirPath, filePaths);

    for (int i = 0; i < filePaths.size(); i++) {
        ScanResult result = scanFile(filePaths[i]);
        results.push_back(result);

        if (result.mismatch) {
            logger.logFinding(result.filepath, result.actualExtension,
                              result.detectedType, result.expectedExtension);
        }
    }

    return results;
}

