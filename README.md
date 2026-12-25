
# Cybersecurity Log Analyzer

A command-line cybersecurity log analysis tool built in C.

## Features

- Load and validate security events from a log file.
- Count successful and failed login attempts.
- Detect repeated failed login attempts from IP addresses.
- Classify IP activity as LOW, MEDIUM, or HIGH risk.
- Search security events by IP address.
- Analyze failed login attempts by username.
- Display a security dashboard.
- Generate a security report.

## Technologies

- C
- GCC
- Standard C Library
- File Handling

## Project Files

- `main.c` — application source code.
- `security.log` — sample security event data.
- `security_report.txt` — generated security analysis report.
- `main.exe` — compiled Windows executable.

## Log File Format

Each log entry contains four fields separated by vertical bars:

`timestamp|IP|username|status`

Example:

`2026-10-22 09:00:01|192.168.1.10|admin|SUCCESS`

Supported statuses:

- `SUCCESS`
- `FAILED`

## Compile

```bash
gcc -std=c11 -Wall -Wextra main.c -o main.exe
```

## Run on Windows

```powershell
.\main.exe
```

Run the application from the project directory so it can find `security.log`.

## Risk Classification

- **LOW:** Fewer than 3 failed attempts.
- **MEDIUM:** 3–4 failed attempts.
- **HIGH:** 5 or more failed attempts.

These thresholds are demonstration rules. A high-risk classification indicates activity that may need further investigation; it does not prove an attack occurred.

## Limitations

- Analyzes local log files rather than live network traffic.
- Uses a fixed in-memory event limit.
- Does not independently verify whether an IP address is malicious.

## Future Improvements

- Support additional log formats.
- Add date and time filtering.
- Add automated tests.
- Separate the application into multiple C source and header files.

## Author

Developed as a C programming portfolio project.
