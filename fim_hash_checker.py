"""
Auto Suspicious File Hash Checker
File Integrity Monitoring Tool

Project Goal:
This script monitors a directory by creating SHA-256 hashes for every file.
It can create a baseline file, then compare future scans against that baseline.

The script will report:
1. New files
2. Modified files
3. Missing files

This is a simple File Integrity Monitoring, or FIM, tool for security automation.
"""

import argparse
import hashlib
import os
from datetime import datetime
from pathlib import Path


def calculate_sha256(file_path):
    """
    Creates a SHA-256 hash for one file.

    SHA-256 is useful because even a small file change creates a very different hash.
    This helps detect if a file was changed, replaced, or possibly tampered with.
    """

    sha256_hash = hashlib.sha256()

    try:
        # Open the file in binary mode so all file types can be hashed.
        with open(file_path, "rb") as file:
            # Read the file in chunks instead of loading the whole file into memory.
            for block in iter(lambda: file.read(4096), b""):
                sha256_hash.update(block)

        return sha256_hash.hexdigest()

    except PermissionError:
        print(f"[WARNING] Permission denied: {file_path}")
        return None

    except OSError as error:
        print(f"[WARNING] Could not read file: {file_path} | Error: {error}")
        return None


def scan_directory(directory_path, baseline_path):
    """
    Walks through the selected directory and creates hashes for each file.

    The function returns a dictionary:
    {
        "relative/file/path.txt": "sha256hashvalue"
    }

    Relative paths are used so the baseline is easier to read and compare.
    """

    file_hashes = {}

    directory_path = Path(directory_path).resolve()
    baseline_path = Path(baseline_path).resolve()

    # os.walk goes through the main folder and all subfolders.
    for root, directories, files in os.walk(directory_path):
        for file_name in files:
            full_file_path = Path(root) / file_name

            try:
                full_file_path = full_file_path.resolve()

                # Skip the baseline file if it is inside the monitored folder.
                # Without this, the baseline would keep changing every time it is saved.
                if full_file_path == baseline_path:
                    continue

                # Store the file path relative to the monitored directory.
                relative_file_path = full_file_path.relative_to(directory_path)

                file_hash = calculate_sha256(full_file_path)

                # Only add the file if the hash was created successfully.
                if file_hash:
                    file_hashes[str(relative_file_path)] = file_hash

            except OSError as error:
                print(f"[WARNING] Error scanning file: {full_file_path} | Error: {error}")

    return file_hashes


def save_baseline(file_hashes, baseline_path):
    """
    Saves the file hashes to a baseline text file.

    Format:
    SHA256_HASH|relative_file_path

    The baseline is the trusted snapshot of the directory.
    Future scans are compared against this file.
    """

    baseline_path = Path(baseline_path)

    with open(baseline_path, "w", encoding="utf-8") as baseline_file:
        baseline_file.write("# File Integrity Monitoring Baseline\n")
        baseline_file.write(f"# Created: {datetime.now().isoformat(timespec='seconds')}\n")
        baseline_file.write("# Format: SHA256_HASH|relative_file_path\n\n")

        for relative_path, file_hash in sorted(file_hashes.items()):
            baseline_file.write(f"{file_hash}|{relative_path}\n")

    print(f"[+] Baseline saved to: {baseline_path}")


def load_baseline(baseline_path):
    """
    Loads the saved baseline file into a dictionary.

    Lines that start with # are ignored because they are comments.
    """

    baseline_hashes = {}
    baseline_path = Path(baseline_path)

    if not baseline_path.exists():
        print(f"[ERROR] Baseline file not found: {baseline_path}")
        print("[TIP] Run the script with --create-baseline first.")
        return None

    with open(baseline_path, "r", encoding="utf-8") as baseline_file:
        for line in baseline_file:
            line = line.strip()

            # Skip blank lines and comment lines.
            if not line or line.startswith("#"):
                continue

            try:
                file_hash, relative_path = line.split("|", 1)
                baseline_hashes[relative_path] = file_hash

            except ValueError:
                print(f"[WARNING] Skipping invalid baseline line: {line}")

    return baseline_hashes


def compare_hashes(baseline_hashes, current_hashes):
    """
    Compares the saved baseline hashes with the current scan results.

    New files:
    Files that exist now but were not in the baseline.

    Missing files:
    Files that were in the baseline but are now gone.

    Modified files:
    Files that exist in both scans but have different hash values.
    """

    baseline_files = set(baseline_hashes.keys())
    current_files = set(current_hashes.keys())

    new_files = sorted(current_files - baseline_files)
    missing_files = sorted(baseline_files - current_files)

    modified_files = []

    for file_path in sorted(baseline_files & current_files):
        if baseline_hashes[file_path] != current_hashes[file_path]:
            modified_files.append(file_path)

    unchanged_files = sorted(
        file_path
        for file_path in baseline_files & current_files
        if baseline_hashes[file_path] == current_hashes[file_path]
    )

    return {
        "new": new_files,
        "missing": missing_files,
        "modified": modified_files,
        "unchanged_count": len(unchanged_files),
    }


def create_report(results):
    """
    Creates a simple report that can be printed to the screen
    or saved to a text file.
    """

    report_lines = []

    report_lines.append("=" * 60)
    report_lines.append("File Integrity Monitoring Report")
    report_lines.append(f"Scan Time: {datetime.now().isoformat(timespec='seconds')}")
    report_lines.append("=" * 60)

    report_lines.append(f"New files: {len(results['new'])}")
    report_lines.append(f"Modified files: {len(results['modified'])}")
    report_lines.append(f"Missing files: {len(results['missing'])}")
    report_lines.append(f"Unchanged files: {results['unchanged_count']}")
    report_lines.append("")

    if not results["new"] and not results["modified"] and not results["missing"]:
        report_lines.append("[OK] No file integrity changes detected.")
        report_lines.append("The directory matches the saved baseline.")
        return report_lines

    if results["new"]:
        report_lines.append("[NEW FILES]")
        for file_path in results["new"]:
            report_lines.append(f"  + {file_path}")
        report_lines.append("")

    if results["modified"]:
        report_lines.append("[MODIFIED FILES]")
        for file_path in results["modified"]:
            report_lines.append(f"  * {file_path}")
        report_lines.append("")

    if results["missing"]:
        report_lines.append("[MISSING FILES]")
        for file_path in results["missing"]:
            report_lines.append(f"  - {file_path}")
        report_lines.append("")

    report_lines.append("[NOTE]")
    report_lines.append("Review all detected changes before updating the baseline.")

    return report_lines


def save_report(report_lines):
    """
    Saves the report as a timestamped text file.
    """

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    report_file_name = f"fim_report_{timestamp}.txt"

    with open(report_file_name, "w", encoding="utf-8") as report_file:
        report_file.write("\n".join(report_lines))

    print(f"[+] Report saved to: {report_file_name}")


def get_daily_baseline_name(baseline_path):
    """
    Creates a date-stamped baseline file name.

    Example:
    baseline_hashes.txt becomes baseline_hashes_2026-06-20.txt

    This supports daily baseline creation.
    """

    baseline_path = Path(baseline_path)
    date_stamp = datetime.now().strftime("%Y-%m-%d")

    return baseline_path.with_name(
        f"{baseline_path.stem}_{date_stamp}{baseline_path.suffix}"
    )


def main():
    """
    Main function that controls the program flow.
    """

    parser = argparse.ArgumentParser(
        description="Auto Suspicious File Hash Checker / File Integrity Monitoring Tool"
    )

    parser.add_argument(
        "-d",
        "--directory",
        required=True,
        help="Directory to monitor and scan.",
    )

    parser.add_argument(
        "-b",
        "--baseline",
        default="baseline_hashes.txt",
        help="Baseline file name. Default is baseline_hashes.txt.",
    )

    parser.add_argument(
        "--create-baseline",
        action="store_true",
        help="Create or overwrite the baseline file.",
    )

    parser.add_argument(
        "--daily-baseline",
        action="store_true",
        help="Create a daily baseline file with the current date in the file name.",
    )

    parser.add_argument(
        "--save-report",
        action="store_true",
        help="Save the scan results to a report text file.",
    )

    args = parser.parse_args()

    directory_path = Path(args.directory)

    if not directory_path.exists() or not directory_path.is_dir():
        print(f"[ERROR] Directory does not exist: {directory_path}")
        return

    baseline_path = Path(args.baseline)

    print("[+] Starting File Integrity Monitoring scan...")
    print(f"[+] Directory: {directory_path}")

    current_hashes = scan_directory(directory_path, baseline_path)

    if args.daily_baseline:
        daily_baseline_path = get_daily_baseline_name(baseline_path)
        save_baseline(current_hashes, daily_baseline_path)
        print("[+] Daily baseline creation complete.")
        return

    if args.create_baseline:
        save_baseline(current_hashes, baseline_path)
        print("[+] Baseline creation complete.")
        return

    baseline_hashes = load_baseline(baseline_path)

    if baseline_hashes is None:
        return

    results = compare_hashes(baseline_hashes, current_hashes)
    report_lines = create_report(results)

    print()
    print("\n".join(report_lines))

    if args.save_report:
        save_report(report_lines)


if __name__ == "__main__":
    main()