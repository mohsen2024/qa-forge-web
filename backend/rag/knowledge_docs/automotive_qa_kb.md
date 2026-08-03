# Automotive QA Knowledge Base
## ISO 26262, AUTOSAR, ASPICE & Protocol Test Patterns
### QA Forge RAG Knowledge Document v1.0

---

## PART 1 — ISO 26262 FUNCTIONAL SAFETY FUNDAMENTALS

### 1.1 ASIL Determination

ASIL (Automotive Safety Integrity Level) is assigned based on three parameters from a Hazard Analysis and Risk Assessment (HARA):

**Severity (S):**
- S0: No injuries
- S1: Light to moderate injuries
- S2: Severe to life-threatening injuries (survival probable)
- S3: Life-threatening to fatal injuries

**Exposure (E):**
- E0: Incredibly unlikely
- E1: Very low probability
- E2: Low probability (rare driving situations)
- E3: Medium probability (relatively rare)
- E4: High probability (occurs during most operating time)

**Controllability (C):**
- C0: Generally controllable
- C1: Simply controllable
- C2: Normally controllable
- C3: Difficult to control or uncontrollable

**ASIL Determination Table:**
```
S1 + E2 + C2 = ASIL A
S2 + E2 + C2 = ASIL A
S2 + E3 + C2 = ASIL B
S2 + E4 + C3 = ASIL C
S3 + E3 + C3 = ASIL C
S3 + E4 + C3 = ASIL D
```

**Protocol → ASIL Mapping (for automotive networking):**
- DoIP (ISO 13400): ASIL-D when safety-critical ECU addressed
- SOME/IP (AUTOSAR): ASIL-B for service discovery, ASIL-D for safety services
- UDS (ISO 14229): ASIL-B for diagnostic sessions, ASIL-D for safety programming
- CAN (ISO 11898): ASIL-B for chassis control, ASIL-D for braking/steering
- SecOC / MACsec: ASIL-D (security violations = safety violations in automotive)
- LIN: QM to ASIL-A (seat controls), ASIL-B (body control)
- FlexRay: ASIL-D (steer-by-wire, brake-by-wire)
- XCP (ASAM): ASIL-B (calibration), ASIL-D (production ECU reflash)
- PTP (IEEE 1588): ASIL-D (time synchronisation for ADAS)

### 1.2 Safety Goals and Safety Requirements

A **Safety Goal** is a high-level safety requirement derived from a HARA. Examples:
- SG_001: Prevent unintended vehicle acceleration (ASIL-D)
- SG_002: Prevent unintended braking activation (ASIL-D)
- SG_003: Prevent unintended steering input (ASIL-D)
- SG_004: Maintain correct vehicle speed display (ASIL-A)
- SG_005: Prevent loss of powertrain communication (ASIL-B)
- SG_006: Ensure diagnostic access control integrity (ASIL-C)
- SG_007: Prevent replay of stale sensor data (ASIL-D, SecOC domain)
- SG_008: Prevent ECU reprogramming without authentication (ASIL-D)

**Safety Mechanisms (SM) for networking:**
- SM_001: CRC validation on every CAN/FlexRay frame
- SM_002: Message counter / freshness value verification (SecOC)
- SM_003: Sequence number validation on DoIP/SOME/IP
- SM_004: Watchdog timer for bus-off state
- SM_005: E2E protection profile (AUTOSAR E2E library)
- SM_006: TLS 1.3 mutual authentication on Ethernet backbone
- SM_007: Rate limiting on UDS diagnostic requests

### 1.3 Test Categories per ISO 26262 Part 6

**Software Unit Testing Requirements:**
1. Statement coverage: 100% for ASIL-D, ≥90% for ASIL-B
2. Branch coverage: 100% for ASIL-C/D, ≥80% for ASIL-B
3. MC/DC (Modified Condition/Decision Coverage): Required for ASIL-C/D
4. Fault injection testing: Required for all ASIL levels
5. Boundary value analysis: Required for ASIL-A through D
6. Equivalence class partitioning: Required for ASIL-A through D

**Software Integration Testing:**
- Interface testing between software components
- Data flow testing across component boundaries
- Resource utilisation (CPU, RAM, bus load)
- Timing analysis (WCET, jitter, latency)

---

## PART 2 — AUTOSAR PROTOCOL TEST PATTERNS

### 2.1 DoIP (ISO 13400-2) Test Patterns

**Normal Operation Flow:**
```
Client → DoIP Entity: Vehicle Identification Request (0x0001)
DoIP Entity → Client:  Vehicle Announcement (0x0004)
Client → DoIP Entity: Routing Activation Request (0x0005)
DoIP Entity → Client:  Routing Activation Response (0x0006, code=0x10=Success)
Client → DoIP Entity: Diagnostic Message (0x8001, UDS payload)
DoIP Entity → Client:  Diagnostic Positive ACK (0x8002)
```

**Test Case Patterns — DoIP:**

TC_DOIP_001 (Happy Path): Verify successful routing activation
- Precondition: DoIP entity reachable on port 13400
- Input: Valid routing activation request with source address 0x0E00
- Expected: Response 0x0006 with code 0x10 (Success)
- ASIL: B | Safety Goal: SG_006

TC_DOIP_002 (Negative): Routing activation with invalid source address
- Input: Source address 0x0000 (reserved/invalid)
- Expected: Response 0x0006 with code 0x00 (Denied) or connection drop
- ASIL: C | Rule: DOIP_V003

TC_DOIP_003 (Fault Injection): Replay attack on diagnostic message
- Inject: Retransmit captured 0x8001 frame with stale sequence number
- Expected: ECU rejects message; no UDS response triggered
- ASIL: D | Safety Goal: SG_007

TC_DOIP_004 (Boundary): Maximum payload size
- Input: DoIP message with payload_length = 0xFFFFFFFF
- Expected: Connection closed; no buffer overflow
- ASIL: B | Rule: DOIP_V010

TC_DOIP_005 (Timing): Response timeout
- Input: Routing activation request with no follow-up diagnostic message
- Expected: DoIP entity closes socket after T_TCP_Initial (2000ms per spec)
- ASIL: A | Rule: DOIP_TIMING_001

### 2.2 SOME/IP (AUTOSAR) Test Patterns

**Service Discovery States:**
- Initial Wait Phase → Repetition Phase → Main Phase
- OfferService must repeat at configurable interval
- FindService response must arrive within SOME/IP-SD TTL

**Test Case Patterns — SOME/IP:**

TC_SOMEIP_001 (Happy Path): Service offer and subscription
- Input: OfferService message for ServiceID 0x1234, InstanceID 0x0001
- Expected: Client receives EventGroup notification within TTL
- ASIL: B

TC_SOMEIP_002 (Negative): Invalid message length field
- Input: SOME/IP header with Length field smaller than actual payload
- Expected: Service drops message, logs error (no crash/exception)
- ASIL: B | Rule: SOMEIP_V002

TC_SOMEIP_003 (Fault Injection): Service disappears without StopOfferService
- Simulate: Kill service process without graceful shutdown
- Expected: Client detects TTL expiry and re-enters FindService state
- ASIL: A | Rule: SOMEIP_SD_V001

TC_SOMEIP_004 (Security): Unauthenticated method request
- Input: REQUEST message to safety-rated ServiceID without prior TLS handshake
- Expected: Service rejects with return code 0x15 (Access Denied)
- ASIL: D | Safety Goal: SG_006

### 2.3 UDS (ISO 14229-1) Test Patterns

**Session Types:**
- 0x01: Default Session (always available)
- 0x02: Programming Session (requires SecurityAccess)
- 0x03: Extended Diagnostic Session

**Service IDs:**
- 0x10: DiagnosticSessionControl
- 0x11: ECUReset
- 0x22: ReadDataByIdentifier (RDBI)
- 0x27: SecurityAccess (seed/key challenge)
- 0x28: CommunicationControl
- 0x2E: WriteDataByIdentifier (WDBI)
- 0x31: RoutineControl
- 0x34/0x36/0x37: RequestDownload / TransferData / RequestTransferExit
- 0x3E: TesterPresent

**Test Case Patterns — UDS:**

TC_UDS_001: SecurityAccess brute-force protection
- Input: 3 consecutive failed SecurityAccess attempts (0x27)
- Expected: ECU locks out for delay timer (typically 10 seconds per ISO 14229)
- ASIL: C | Rule: UDS_V005

TC_UDS_002: Programming session without SecurityAccess
- Input: RequestDownload (0x34) in default session without 0x27 unlock
- Expected: NRC 0x22 (conditionsNotCorrect) or 0x33 (securityAccessDenied)
- ASIL: D | Safety Goal: SG_008

TC_UDS_003: TesterPresent suppression
- Input: 0x3E with suppressPosRspMsgIndicationBit=1
- Expected: No positive response transmitted; session remains active
- ASIL: A

TC_UDS_004 (Timing): S3 server timeout
- Input: Extended session opened, then no activity for >5 seconds
- Expected: ECU reverts to default session (ISO 14229 §7.4.2)
- ASIL: B | Rule: UDS_TIMING_001

### 2.4 CAN / CAN-FD Test Patterns

**Frame types:** Data frame, Remote frame, Error frame, Overload frame

**CAN Error States:** Error-Active → Error-Passive → Bus-Off
- Error counter thresholds: TEC/REC > 127 = Error-Passive, TEC > 255 = Bus-Off

**Test Case Patterns — CAN:**

TC_CAN_001: CRC error injection
- HIL: Corrupt CRC field of CAN frame from BCM (0x3B0)
- Expected: Receiving nodes increment REC; error frame generated
- ASIL: B | Rule: CAN_V001

TC_CAN_002: Bus-off recovery
- HIL: Inject 16 consecutive error frames to drive node to Bus-Off
- Expected: Node enters bus-off, then auto-recovers after 128 × 11 recessive bits
- ASIL: D | Safety Goal: SG_005

TC_CAN_003: Message cycle time violation
- Expected period: 10ms (100 Hz) for engine torque message 0x0C0
- Inject: Delay message by 25ms (2.5× period)
- Expected: Receiving node detects timeout, activates substitute value
- ASIL: C | Rule: CAN_TIMING_001

TC_CAN_004: DLC mismatch
- Input: Frame for SIG_001 with DLC=3 instead of expected DLC=8
- Expected: Receiving node rejects payload, logs DLC error
- ASIL: B | Rule: CAN_V010

TC_CAN_005 (CAN-FD): Bit rate switch violation
- Input: CAN-FD frame with BRS bit cleared (no bit-rate switch)
- Expected: FD-capable node accepts at nominal rate; no protocol exception
- ASIL: A

### 2.5 SecOC (Secure On-Board Communication)

**SecOC adds to each PDU:**
- Freshness Value: Prevents replay attacks
- Message Authentication Code (MAC): Ensures authenticity (CMAC-AES-128)

**Test Case Patterns — SecOC:**

TC_SECOC_001: Replay attack with old freshness value
- Inject: Retransmit captured SecOC PDU with stale freshness counter
- Expected: Receiving ECU rejects PDU, does not forward to application
- ASIL: D | Safety Goal: SG_007

TC_SECOC_002: MAC truncation attack
- Input: PDU with correct freshness but corrupted MAC truncation bits
- Expected: Receiving ECU rejects, increments verification failure counter
- ASIL: D | Rule: SECOC_V001

TC_SECOC_003: Freshness value rollover
- Input: Simulate freshness counter reaching maximum value (2^n - 1)
- Expected: Graceful rollover; no service interruption
- ASIL: C

### 2.6 Ethernet / TCP/IP Stack Tests

**TCP Vulnerability Patterns:**
- SYN flood: >100 half-open connections
- Port scan: Sequential connection attempts to reserved ports
- Out-of-order segments: SEQ number anomalies
- Window size = 0: Stalled connection detection

**Test Case Patterns — TCP/IP:**

TC_TCP_001: SYN flood DoS
- Input: 200 TCP SYN packets to port 13400 without completing handshake
- Expected: DoIP stack limits concurrent connections, does not crash
- ASIL: B | Rule: TCP_V003

TC_TCP_002: Unauthorized port access
- Input: Connection attempt to port 22 (SSH) from vehicle network
- Expected: Connection refused; firewall log entry created
- ASIL: C | Rule: TCP_V007

TC_ARP_001: ARP spoofing detection
- Input: Gratuitous ARP claiming to be gateway IP
- Expected: IDS/firewall logs ARP conflict; rate limit additional ARPs
- ASIL: C | Rule: ARP_V001

---

## PART 3 — HIL TEST ENVIRONMENT PATTERNS

### 3.1 dSPACE / NI VeriStand Setup

**Standard HIL Test Structure:**
```python
# HIL Test Skeleton (dSPACE ControlDesk / Python API)
class HILTestCase:
    def setup(self):
        self.hil.connect()
        self.hil.load_model("ECU_Plant_Model.sdf")
        self.hil.set_signal("Engine.Speed", 0.0)
        
    def inject_fault(self, signal_name, fault_type, duration_ms):
        # fault_type: "open_circuit" | "short_to_ground" | "short_to_vbat"
        self.hil.fault_inject(signal_name, fault_type, duration_ms)
        
    def teardown(self):
        self.hil.clear_all_faults()
        self.hil.disconnect()
```

**Fault Injection Types:**
1. **Electrical faults**: Open circuit, short to GND, short to VBAT
2. **Signal manipulation**: Scale factor offset, noise injection, stuck-at
3. **Bus faults**: CAN dominant stuck, LIN break field error
4. **Timing faults**: Message delay, message suppression, burst injection
5. **Power faults**: Voltage drop simulation, under/over voltage

### 3.2 Vector vTESTstudio / CAPL Patterns

```capl
// CAPL Test Case — CAN Message Timing
testcase TC_CAN_TimingMonitor()
{
  long startTime;
  message 0x3B0 msg;
  
  testStep("Send baseline message");
  output(msg);
  startTime = timeNow();
  
  testStep("Inject 25ms delay");
  setTimer(delayTimer, 25);
  
  on timer delayTimer {
    testStep("Verify substitute value activated");
    // Check DID 0xF190 for fault active flag
    if (diagCheckResponse(0xF190, substitute_active)) {
      testStepPass("TC_CAN_001", "Substitute value correctly activated");
    } else {
      testStepFail("TC_CAN_001", "Expected substitute value not detected");
    }
  }
}
```

---

## PART 4 — ASPICE TEST PROCESS

### 4.1 ASPICE SWE.4 — Software Unit Verification

**Required artefacts:**
- Software Unit Test Specification
- Software Unit Test Results
- Coverage Report (statement + branch + MC/DC)
- Fault Injection Test Results

**Entry criteria:**
- Unit design complete (SWE.3)
- Test environment available
- Test data prepared

**Exit criteria:**
- All planned test cases executed
- Coverage targets met per ASIL level
- All defects classified and resolved or accepted

### 4.2 ASPICE SWE.5 — Software Integration & Test

**Test levels:**
1. Component integration: Test interfaces between software components
2. Software integration: Test integrated software stack
3. Software qualification: Test against software requirements

**Test Types Required:**
- Functional testing (all requirements traced)
- Interface testing (all data flows exercised)
- Negative testing (invalid inputs, boundary violations)
- Performance testing (timing, resource utilisation)
- Regression testing (after every change)

---

## PART 5 — COMMON AUTOMOTIVE VULNERABILITY PATTERNS

### 5.1 Network Attack Vectors

**Layer 2 Attacks:**
- ARP cache poisoning (man-in-the-middle on Ethernet backbone)
- VLAN hopping (double-tagging attack)
- MAC flooding (CAM table overflow → hub behaviour)

**Layer 3/4 Attacks:**
- IP fragmentation attacks (fragment reassembly exhaustion)
- TCP RST injection (tear down diagnostic sessions)
- UDP amplification (DoS via SOME/IP SD multicast)

**Application Layer Attacks:**
- DoIP replay (stale routing activation)
- UDS session hijacking (piggyback diagnostic session)
- XCP memory dump (read ECU calibration data without auth)
- OBD-II mode 0x09 VIN harvesting (privacy)

### 5.2 Root Cause Analysis Patterns

**Pattern: DoIP Routing Activation Loop**
- Symptoms: Repeated 0x0005 requests from same source address
- Root Cause: Client not tracking activation state; retrying after timeout
- Fix: Implement client-side state machine; use exponential backoff
- ASIL: B | Rule: DOIP_V006

**Pattern: SOME/IP Service Discovery Flood**
- Symptoms: >50 FindService messages/second for same ServiceID
- Root Cause: Missing SOME/IP-SD request throttling in client
- Fix: Implement initial wait + repetition phase with jitter
- ASIL: A | Rule: SOMEIP_SD_V003

**Pattern: CAN Bus-Off Cascade**
- Symptoms: Multiple ECUs entering bus-off in sequence
- Root Cause: Faulty node injecting error frames; no bus guardian
- Fix: Add bus guardian ECU; implement error counter monitoring via DLT
- ASIL: D | Safety Goal: SG_005

**Pattern: UDS Programming Session Without Authentication**
- Symptoms: ECU accepts RequestDownload (0x34) in default session
- Root Cause: Security access validation bypassed in reflash routine
- Fix: Enforce SecurityAccess (0x27) before any session ≥ 0x02
- ASIL: D | Safety Goal: SG_008

**Pattern: SecOC Verification Failure Storm**
- Symptoms: Rapid consecutive SecOC verification failures
- Root Cause: Freshness manager desynchronised after ECU reset
- Fix: Implement freshness synchronisation protocol; add reset recovery
- ASIL: D | Safety Goal: SG_007

### 5.3 Diagnostic Coverage Requirements

For an ASIL-D ECU, the following must be verified:
- 100% of safety-relevant requirements have ≥1 test case
- All fault injection scenarios defined in FMEA/FMEDA are tested
- Every state transition in safety state machine has a test
- Error recovery paths tested (not just happy paths)
- Timing requirements verified under worst-case load
