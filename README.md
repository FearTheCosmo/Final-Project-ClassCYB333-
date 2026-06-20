## Auto-Suspicious-File-Hash-Checker
#This is a repo for my final project in class CYB333.

Auto Suspicious File Hash Checker is a very simple Python File Integrity Monitoring, or FIM,  script.  This project aims to facilitate the process of obtaining file hashes in the SHA-256 algorithm and compare them to a baseline, to detect new, modified and missing files in a specified monitored directory.

This project can be considered to support basic security automation as file integrity monitoring is widely used for detecting illegal modifications,  abnormal file activity, malware activity and system compromises.  It automates the file checking process which otherwise would need manually verifying files table by table.

## Features

* Scans a selected directory and all subdirectories.
* Generates SHA-256 hashes for files.
* Creates a baseline text file.
* Compares current file hashes against the saved baseline.
* Reports new files.
* Reports modified files.
* Reports missing files.
* Supports daily baseline creation.
* Supports saving scan results to a report file.
* Uses only Python built-in libraries.

## Tools Used

* Python
* Visual Studio Code
* Anaconda
* GitHub
* GitHub Copilot

## Dependencies and Prerequisites

This project does not require any third-party Python libraries.

Required:

* Python 3.x
* A terminal or command prompt
* Visual Studio Code or another code editor

Optional:

* Anaconda environment
* GitHub repository for version control
* GitHub Copilot for code suggestions

## Project Files

Suggested repository structure:

```text
auto-suspicious-file-hash-checker/
│
├── fim_hash_checker.py
├── baseline_hashes.txt
├── README.md
└── reports/
```

## How to Run the Program

### 1. Open the Project Folder

Open the project folder in Visual Studio Code.

### 2. Open a Terminal

In Visual Studio Code, open the terminal by selecting:

```text
Terminal > New Terminal
```

### 3. Create the First Baseline

Before checking for changes, create a baseline. The baseline is the trusted record of the original file hashes.

```bash
python fim_hash_checker.py --directory "C:\Users\YourName\Documents\TestFolder" --create-baseline
```

This creates a file called:

```text
baseline_hashes.txt
```

### 4. Run a File Integrity Check

After the baseline is created, run the script again without the `--create-baseline` option.

```bash
python fim_hash_checker.py --directory "C:\Users\YourName\Documents\TestFolder"
```

The program will compare the current files against the saved baseline and report any changes.

### 5. Save a Report

To save the scan results as a text report, use:

```bash
python fim_hash_checker.py --directory "C:\Users\YourName\Documents\TestFolder" --save-report
```

### 6. Create a Daily Baseline

To create a date-stamped baseline file, use:

```bash
python fim_hash_checker.py --directory "C:\Users\YourName\Documents\TestFolder" --daily-baseline
```

Example output file:

```text
baseline_hashes_2026-06-20.txt
```

## Example Output

```text
============================================================
File Integrity Monitoring Report
Scan Time: 2026-06-20T10:30:15
============================================================
New files: 1
Modified files: 1
Missing files: 1
Unchanged files: 5

[NEW FILES]
  + new_file.txt

[MODIFIED FILES]
  * config/settings.txt

[MISSING FILES]
  - old_notes.txt

[NOTE]
Review all detected changes before updating the baseline.
```

## Security Purpose

File integrity monitoring is often employed because the intruder, malware or other untrusted user may alter the file once they have gained access to the system.  It can compare file hashes to recognized good hashes,  helping to spot suspicious changes.

This tool does not generate an indication of malware property of the file.  Rather, it reports change that needs to be examined. In a real security context, this sort of automation process could help auditing, incident response, malware detection and compliance enforcement.

## Limitations

* This tool only detects file changes compared to the baseline.
* It does not scan files for viruses.
* It does not automatically remove suspicious files.
* The baseline file should be protected because attackers could modify it to hide changes.
* The tool should only be used on directories and systems that the user is authorized to monitor.

## Future Improvements

Possible future improvements include:

* Adding email alerts.
* Exporting reports as CSV files.
* Adding a configuration file.
* Ignoring selected folders or file types.
* Scheduling automatic daily scans.
* Storing baselines in a more secure format.
* Adding digital signatures for baseline protection.

## Author

Raul Ramirez

## Course Relevance

This project relates directly to security automation because it uses Python to automate a repetitive cybersecurity task. File integrity monitoring helps detect unauthorized changes and supports defensive security operations. This project also demonstrates the use of scripting, hashing, file walking, reporting, and version control through GitHub.
