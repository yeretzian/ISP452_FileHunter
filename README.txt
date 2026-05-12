FileHunter: Forensic File Signature (File Extension) Scanner
Semester Project

ISP-452-01: Digital Forensics
Lauren Yeretzian
------------------------------------------------------------


WHAT IT DOES
------------
FileHunter is a command line tool that scans a folder for files whose
extension does not match their actual file type. 

FileHunter works by reading the "magic bytes" at the start of each file and comparing them to a list of
known file signatures. if a mismatch is found, it gets flagged and logged!


WHY IS THIS IMPORTANT FOR FORENSICS?
------------------------------------
This is useful in forensic investigations because suspects often rename
files to hide them, for example renaming an .exe to a .pdf to avoid
detection. FileHunter automates the process of catching those.


HOW TO COMPILE AND RUN
-----------------------
compile:
    g++ -std=c++17 -o filehunter main.cpp scanner.cpp logger.cpp

run:
    ./filehunter <folder> <your name>
        - example: ./filehunter test_evidence Lauren


FILES IN THIS PROJECT
---------------------
main.cpp        (entry point, handles arguments, prints results to terminal)
scanner.cpp     (core logic, reads magic bytes and checks for mismatches)
scanner.h       (header for scanner, defines the Scanner class and ScanResult struct)
logger.cpp      (handles writing timestamped log entries to a .log file)
logger.h        (header for logger, defines the Logger class)
makeTestFiles.py (python script to generate sample test files for testing)
README.txt      (this file)


MAIN FUNCTIONS AND WHY WE HAVE THEM
-------------------------------------
- main() in main.cpp
    - the entry point of the program!!
    - handles command line arguments, sets up the logger and scanner, runs the scan, and prints the results

- Scanner::scanDirectory() in scanner.cpp
    - takes a folder path and scans every file inside it, including subfolders.
    - calls scanFile() on each one and collects the results

- Scanner::scanFile() in scanner.cpp
    - scans a single file. reads its magic bytes, identifies the real file type, and checks if the extension matches what we would expect.

- Scanner::readMagicBytes() in scanner.cpp
    - opens a file in binary mode and reads the first few bytes.
        - these bytes are the "magic bytes" that identify what the file really is, regardless of what the extension says.

- Scanner::matchSignature() in scanner.cpp
    - compares a set of magic bytes against our known signatures list.
    - returns the file type and expected extension if a match is found.

- getExtension() in scanner.cpp
    - pulls the file extension out of a filename and lowercases it.
        - used to compare against what the magic bytes tell us.

- collectFiles() in scanner.cpp
    - recursively walks through a directory and collects every file path.
    - uses opendir/readdir from the C standard library

- isDirectory() and isRegularFile() in scanner.cpp
    - elper functions that use stat() to check whether a path is a folder or a regular file.

- Logger::log() in logger.cpp
    - writes a single timestamped line to the log file.

- Logger::logFinding() in logger.cpp
    - called whenever a mismatch is found, logs the file path, actual extension, detected type, and expected extension.

- Logger::logSummary() in logger.cpp
    - writes the final scan summary to the log file at the end of a run.


GENERATING TEST FILES (makeTestFiles.py)
-----------------------------------------
The makeTestFiles.py script was written with the help of Claude (claude.ai)
to generate sample binary files for testing. Claude also explained what the
script is doing and why.

the script writes raw binary magic bytes directly into files using Python's
open() in binary write mode ('wb'). This lets us create fake files that have
the wrong extension on purpose, so we can verify that FileHunter catches them.

For example, a file named "invoice.pdf" can be given the magic bytes of a
Windows executable (4D 5A), so FileHunter will flag it as a mismatch.

References used to understand binary file writing in python:
    - https://www.geeksforgeeks.org/read-and-write-binary-files-using-python/
    - https://docs.python.org/3/library/functions.html#open


REFERENCES AND ACKNOWLEDGEMENTS
---------------------------------
magic byte signatures reference:
    - https://en.wikipedia.org/wiki/List_of_file_signatures

help with directory walking using dirent.h:
    - https://www.geeksforgeeks.org/c-program-list-files-sub-directories-directory/

help understanding stat() for checking file types:
    - https://stackoverflow.com/questions/4553012/checking-if-a-file-is-a-directory-or-just-a-file

help with fixed width column formatting using setw:
    - https://www.geeksforgeeks.org/setw-in-cpp/

Claude (claude.ai) was used to help with:
    - debugging and overall code cleanup throughout the project
    - generating the makeTestFiles.py script and explaining how it works
    - explaining what magic bytes are and how file signatures work
    note: code was written by me, Claude assisted with debugging and cleanup




