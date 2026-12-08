# Ransomware Detection and Response System (RDRS)

A defensive cybersecurity project built with Python to detect ransomware-like file modifications in real time, monitor active processes, isolate suspicious files through a quarantine workflow, persist incident telemetry using SQLAlchemy and SQLite, and generate structured reports for SOC investigation.

## Overview

RDRS is designed to demonstrate practical host-based detection and incident response engineering for Security Operations Center (SOC) workflows. It combines file system monitoring, entropy analysis, process telemetry, automated response actions, simulated attack scenarios, and automated testing in a modular codebase.

## Key Capabilities

- **Real-Time File System Monitoring:** Watches target directories for rapid file creation, modification, renaming, and deletion using `watchdog`.
- **Entropy & Behavioral Heuristics:** Evaluates file content randomness (Shannon entropy) and activity patterns to flag potential encryption behavior.
- **Process Telemetry:** Inspects running system processes and resource usage via `psutil` to correlate file changes with active processes.
- **Quarantine & Response Pipeline:** Moves flagged artifacts into an isolated quarantine path and records response actions without impacting system stability.
- **Database & Reporting:** Stores events and response records via SQLAlchemy/SQLite and generates structured reports (`config.yaml` driven).
- **Attack Simulation & Test Suite:** Includes `simulate_attack.py` for controlled behavior simulation and `pytest` unit/integration test scripts (`test_phase1.py`, `test_phase3.py`, `test_phase4.py`, `test_phase5.py`).

## Tech Stack

- **Language:** Python (`.venv` virtual environment)
- **File Monitoring:** `watchdog`
- **Process Monitoring:** `psutil`
- **Database ORM & Storage:** `SQLAlchemy`, SQLite
- **Configuration:** YAML (`config.yaml`)
- **Testing:** `pytest`

## Project Structure

```text
rdrs/
├── app/                  # Core application modules (detection, monitoring, response, DB, reporting)
├── data/                 # Runtime data (sandbox, quarantine, database artifacts)
├── logs/                 # Application and detection logs
├── reports/              # Generated investigation/incident reports
├── tests/                # Test suite files
├── config.yaml           # Project configuration settings
├── requirements.txt      # Python dependencies
├── simulate_attack.py    # Controlled ransomware behavior simulation script
├── setup_phase1.py ... setup_phase6.py
└── test_phase1.py ... test_phase5.py
