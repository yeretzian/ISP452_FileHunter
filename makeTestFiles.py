# makeTestFiles.py
# run this script once to generate a folder of sample test files
# it creates both normal files (correct extensions) and suspicious ones (wrong extensions)
# use it to test filehunter before your demo!
#
# to run: python3 makeTestFiles.py

import os

# create the test folder if it doesn't already exist
folder = "test_evidence"
os.makedirs(folder, exist_ok=True)

# each entry is: filename, and the actual bytes to write into it
files = {

    # normal files, the extension matches what's actually inside
    "image.jpg":   bytes([0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46]),  # real jpeg
    "photo.png":   bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),  # real png
    "report.pdf":  bytes([0x25, 0x50, 0x44, 0x46, 0x2D, 0x31, 0x2E, 0x34]),  # real pdf
    "records.db":  bytes([0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66]),  # real sqlite

    # suspicious files, the extension does NOT match what's actually inside
    # these are the ones filehunter should catch and flag!
    "totally_a_doc.txt":  bytes([0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46]),  # jpeg disguised as .txt
    "notes.docx":         bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),  # png disguised as .docx
    "invoice.pdf":        bytes([0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]),  # exe disguised as .pdf
    "photo_backup.jpg":   bytes([0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]),  # gzip disguised as .jpg
    "image.png":          bytes([0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66]),  # sqlite disguised as .png
}

# write each file to the test folder
for filename, data in files.items():
    path = os.path.join(folder, filename)
    with open(path, 'wb') as f:  # 'wb' means write in binary mode
        f.write(data)
    print(f"created: {path}")

print(f"\ndone! {len(files)} test files created in '{folder}/'")
print("4 should pass, 5 should be flagged as mismatches!")

