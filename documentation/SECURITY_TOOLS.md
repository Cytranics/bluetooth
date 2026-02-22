# BLE Security Research Tools

## Overview

The BLE Scanner application includes a comprehensive suite of security research tools designed for bug bounty research and exploitation testing of Bluetooth Low Energy devices. These tools are accessible via the **Security Tools** button in the device detail window.

## Architecture

```
BleScanner/
├── Security/
│   ├── SecurityModels.cs          # Shared data models, enums, and interfaces
│   ├── FuzzingEngine.cs           # Fuzzing logic and payload generators
│   ├── CharacteristicEnumerator.cs # Hidden handle discovery
│   ├── ReplayModule.cs            # Capture and replay functionality
│   ├── SecurityAnalyzer.cs        # Security mode detection
│   ├── VulnerabilityScanner.cs    # CVE database and vulnerability checks
│   └── SessionManager.cs          # Session persistence and export
└── SecurityToolsPanel.xaml/.cs    # UI for security tools
```

## Features

### 1. Fuzzing Engine

**Purpose**: Send malformed or boundary data to GATT characteristics to discover vulnerabilities.

**Payload Types**:
- **Buffer Overflow**: Progressively larger payloads (A*16 to A*4096)
- **Format String**: %s, %n, %x sequences
- **Integer Bounds**: 0x00, 0x7F, 0x80, 0xFF, and multi-byte boundaries
- **Null Bytes**: Null injection patterns
- **Unicode**: Invalid UTF-8/UTF-16 sequences
- **Bit Flip**: Single-bit mutations of original values
- **Custom**: User-defined payloads

**Configuration**:
- Delay between writes (ms)
- Maximum iterations
- Auto-reconnect on disconnect

**Usage**:
1. Connect to a device
2. Select target characteristic from dropdown
3. Choose payload type
4. Configure parameters
5. Click "Start Fuzzing"

### 2. Hidden Characteristic Enumeration

**Purpose**: Discover unadvertised or hidden GATT handles that may contain undocumented features.

**Scan Modes**:
- **Quick**: Handles 0x0001-0x00FF (fast scan)
- **Full**: Handles 0x0001-0xFFFF (comprehensive)
- **Custom Range**: User-defined handle range

**Results Display**:
- Handle address
- UUID (if discoverable)
- Properties (Read, Write, Notify, etc.)
- Status (Advertised vs Hidden)

### 3. Replay Module

**Purpose**: Capture and replay BLE communication for testing and attack simulation.

**Capture Mode**:
1. Select characteristics to monitor
2. Start capture
3. All notifications and writes are recorded
4. Save session to JSON

**Replay Mode**:
- Load saved sessions
- Replay to same or different device
- Speed control: 0.5x, 1x, 2x, Instant
- Packet mutation options

**Mutation Types**:
- Bit Flip
- Byte Flip
- Increment/Decrement
- Randomize
- Truncate/Extend

### 4. Security Mode Detection

**Purpose**: Analyze BLE security configuration and identify weaknesses.

**Analysis Results**:
- **Pairing Mode**: None, Just Works, Passkey, OOB, Numeric Comparison
- **Encryption**: Enabled/Disabled
- **MITM Protection**: Protected/Vulnerable
- **LE Secure Connections**: Yes/Legacy
- **Bonded**: Yes/No
- **Key Size**: 16 bytes (secure) or less (vulnerable to KNOB)

**Color Coding**:
- Green: Secure
- Yellow: Warning
- Red: Vulnerable
- Gray: Unknown

### 5. Vulnerability Scanner

**Purpose**: Check for known BLE vulnerabilities and CVEs.

**Vulnerability Database**:

| CVE | Name | Severity | Description |
|-----|------|----------|-------------|
| CVE-2019-9506 | KNOB Attack | High | Key Negotiation of Bluetooth |
| CVE-2020-15802 | BLURtooth | Medium | Cross-Transport Key Derivation |
| CVE-2020-10135 | BIAS Attack | High | Bluetooth Impersonation |
| CVE-2020-26555 | Improper Auth | High | Legacy pairing bypass |
| CVE-2020-26558 | Passkey Bypass | Medium | Passkey entry MITM |
| CVE-2019-19194 | SweynTooth | Critical | Invalid connection request |
| CVE-2019-19193 | SweynTooth | Critical | LL Length Overflow |
| CVE-2020-13593 | InjectaBLE | High | BLE injection attack |
| CVE-2020-9770 | BLESA | Medium | BLE Spoofing Attack |

**Implementation Checks**:
- Missing Authentication
- Weak Encryption
- Just Works Pairing
- No Bonding
- Fixed Passkey

**Report Export**:
- HTML (formatted report)
- JSON (machine-readable)
- CSV (spreadsheet-compatible)

## Session Persistence

All security tool sessions are stored in:
```
%APPDATA%/BleScopePro/SecuritySessions/
```

File formats:
- `fuzz_*.json` - Fuzzing sessions
- `replay_*.json` - Replay captures
- `enum_*.json` - Enumeration results
- `session_history.json` - Session history

## Usage Guidelines

### For Bug Bounty Research

1. **Start with Security Analysis**: Understand the target's security posture
2. **Run Vulnerability Scan**: Quick check for known CVEs
3. **Enumerate Hidden Characteristics**: Find undocumented features
4. **Capture Normal Operation**: Use Replay to understand protocol
5. **Fuzz Critical Characteristics**: Focus on writable characteristics

### Best Practices

- Always have permission to test the target device
- Start with non-destructive scans (Security Analysis, Enumeration)
- Document findings with session exports
- Test on non-production devices when possible

## Error Handling

All security operations:
- Handle device disconnection gracefully
- Support configurable timeouts (default 5s)
- Log all operations for review
- Isolate errors to prevent application crashes

## UI Integration

The Security Tools panel is accessed via the red "Security Tools" button in the device detail header. When active:
- Panel expands to 400px on the right side
- Button glows red to indicate active state
- Panel updates when device connects/disconnects
