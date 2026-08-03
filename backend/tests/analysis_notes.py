"""
Rule Activation Fix — Full Diagnostic Summary
=============================================

FINDINGS:
1. LOGIC_HANDLERS has duplicate keys (field_match, field_validation appear twice at lines 129-130 and 149-150)
   → Python silently keeps the LAST value, meaning the duplicates are harmless but messy.

2. _eval_field uses _get_field_value — but _get_field_value derives 'field' from:
     params.get("field") or rule.get("field") or rule.get("input") or rule.get("metric")
   Several KB rules store it in "params.metric" (CAN_V005/V006/V007) or params.field without
   a top-level "field" — this is fine. But some rules like PTP_V001 have params={} entirely
   → _get_field_value returns None → returns False always.

3. _eval_field: when expected is None, result = v_norm == None → TypeError → caught →
   falls back to str(val) == str(None) = "None" — this always fails for real values.
   Rules with expected=None that should fire on ANY non-None value fail silently.

4. _eval_timeout / _eval_timing_violation: These are STATEFUL arrival-clearing handlers —
   they NEVER return True from a single call. Only check_timeouts() at the START of the
   next evaluate() call can raise timeout findings (when a pending request goes stale).
   The audit tool sends a burst of 5 packets with 50ms spacing but the state key uses
   (protocol, rule_id, stream_id). The audit re-creates a fresh AutomotiveRuleInterpreter
   per protocol — so timeout state never accumulates across rules in the audit. FIX: share
   interpreter across all rules in audit, or pre-warm the state and call check_timeouts.

5. CAN_SEQ_001: logic=cyclic_window → _eval_threshold → _get_field_value → field resolved
   from metric... but "from_default_cycle_times" is the metric value, not a valid field name.
   Also expected_interval_ms = "from_default_cycle_times" → _eval_threshold limit="dynamic"
   → tries threshold_field from params → fails. Needs special handling in _eval_threshold.

6. CAN_V003: logic=state_change → _eval_field_change. params has from_state/to_state,
   not "field". _eval_field_change calls params.get("field") → None → returns False always.
   Fix: _eval_field_change should check from_state→to_state style params.

7. ETH_ARP_SEQ_001: logic=request_response, params has request_op/response_op, but
   _eval_request_response reads "request"/"response" from params. Also "actual" comes from
   data.get("action"/"operation"/"payload_type") — none of which are "op" or "request_op".
   Fix: also check "request_op"/"response_op" in _eval_request_response, and "op" in data.

8. ETH_V008: logic=duplicate_detection (→ _eval_simple_duplicate), params has field=ip_address.
   The audit generates data = {ip_address: "1.1.1.1", mac_address: "AA:BB"} for conflict_detection.
   But ETH_V008 uses duplicate_detection → _eval_simple_duplicate, which reads data.get("ip_address")
   and adds to set. Second packet with same values → fires. The audit sends only 1-2 packets per rule.
   We need the SECOND packet to have the same ip_address to trigger the duplicate. Fixed in burst mode.

9. ETH_V011: logic=conflict_detection (→ _eval_duplicate), field=ip_address. _eval_duplicate calls
   _get_field_value (→ data[ip_address]) and conflicting_val from data.mac_address. Works if audit
   sends 2 packets with same IP but different MAC. Audit doesn't do this today.

10. GLOBAL rules with protocols= filter: e.g. GLOBAL_V021 has protocols=["LIN"]. When the audit
    evaluates under registry key "GLOBAL" with evaluate(proto_key="GLOBAL"), p_up="GLOBAL",
    the filter check at line 373 does:
      if rule_protocols and p_up != "GLOBAL" and p_up not in [...]:
    Since p_up == "GLOBAL" the second condition is False → filter is SKIPPED → rules gets included.
    BUT: _get_field_value fetches "field" which is params.field=sync_byte → returns val from data.
    The audit doesn't inject sync_byte in data → None → returns False.

11. _eval_mac_verification: SECOC rules require _is_secoc_pdu context OR bad payload patterns.
    Audit doesn't inject these for mac_verification logic.

12. timeout + check_timeouts interaction: The audit calls interpreter.evaluate() which calls
    check_timeouts() FIRST. But state is populated by _eval_timeout returning False (updating state),
    then check_timeouts on the next call detects staleness. The audit uses fresh interpreter per rule
    (actually: same interpreter across rules, but key = (protocol, rule_id, stream_id)).
    The burst sends 5 packets — packet 0 sets state (ts=100.0), packets 1-4 check timeouts with
    increasing timestamps.  With timeout_s = timeout_ms/1000, and spacing=0.05s:
      - For timeout_s=5.0: we need 100 packets to elapse 5s. Not enough.
      - For timeout_ms=100 → timeout_s=0.1: need 2 packets at 0.05s each... still not enough
        since check_timeouts fires when current_ts - start_ts > timeout_s = 0.1s.
        Packet 0 at ts=100.0 sets state, packet 2 at ts=100.10 → 100.10-100.0=0.10 > 0.1 → fires!
    BUT: _eval_timeout only sets state when actual == req_id. The audit data doesn't have
    "action"/"sid"/"service" matching req_id. So state is never set → check_timeouts never fires.

FIXES NEEDED:
A) _eval_field_change: support from_state/to_state style rules.
B) _eval_request_response: also read request_op/response_op and op from data.
C) Audit tool: for stateful rules, send protocol-specific data matching req_id/resp_id.
D) Audit tool: for duplicate detection rules, send 2 packets with same key field.
E) Audit tool: for timeout rules, properly pre-warm state and then advance check_timeouts.
F) Remove duplicate LOGIC_HANDLERS entries (cosmetic).
G) _eval_field: when expected is None but rule logic expects "any non-None = trigger" — handle.
H) CAN_SEQ_001: cyclic_window with dynamic params needs special handling.
I) DOIP_V003_LEN: logic=field_mismatch, params has field+reference but field is at top level.
J) CANFD_V001: field_validation with field=brs at TOP level, expected=consistent_with_data_phase.
   The _eval_field handles this case already. Audit must inject brs/is_fd data correctly.
K) FLEXRAY/FR: audit call uses proto_key="FLEXRAY" but rules may only be indexed under "FR".
L) PTP_V001: params={} means no field and no threshold → _eval_threshold returns False always.
   Need to look at the full PTP_V001 rule definition.
"""
print("Analysis complete — see docstring for findings.")
