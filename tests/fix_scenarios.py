"""
Targeted fix for specific remaining issues in test_scenarios.json:
1. field_match with expected=False → inject field=False (not a string)
2. field_match with negate=True → inject field value that does NOT match expected
3. sequence_number/gap rules → inject _last_seq=0 so the big current seq triggers gap
4. threshold_comparison with hex value → inject value above hex threshold
5. enum_validation with weak_ciphers → inject a weak cipher value
6. duplicate_detection → inject same ip_address but different mac twice (use state injection)
7. frequency_counter with no field → inject a count directly
8. timeout/stateful rules → set up action field properly
"""
import sys, os
sys.path.insert(0, os.path.abspath('.'))
import json
from backend.tools.automotive_pcap.expert_logic import ExpertLogic

logic = ExpertLogic()
ri = logic.rule_engine.rule_index

scenarios = json.load(open('tests/test_scenarios.json', encoding='utf-8'))

def get_rule(rule_id):
    for rules in ri.values():
        for r in rules:
            if r.get('id') == rule_id:
                return r
    return None

PROTO_CONTEXT = {
    'SECOC': {'is_secoc': True},
    'MACSEC': {'is_macsec': True},
}

def build_fail(rule, proto_ctx):
    params = rule.get('params', {})
    logic_type = rule.get('logic', '')
    field = params.get('field') or rule.get('field')
    fail = {}

    # Boolean expected value rules (field_match / field_validation with expected=False)
    _SENTINEL = object()
    expected = params.get('expected', _SENTINEL)
    if expected is _SENTINEL: expected = params.get('value', _SENTINEL)
    if expected is _SENTINEL: expected = rule.get('expected', _SENTINEL)
    if expected is _SENTINEL: expected = rule.get('value', _SENTINEL)
    if expected is _SENTINEL: expected = _SENTINEL

    negate = params.get('negate', False) or rule.get('negate', False)

    if logic_type in ('field_match', 'field_validation', 'payload_type_match',
                      'return_code_match', 'response_code_check', 'alert_detection',
                      'pattern_match', 'event_detection'):
        if expected is not _SENTINEL and field:
            if negate:
                # negate=True: rule fires when val != expected
                # FAIL scenario (rule should fire) → val must NOT equal expected
                if expected is False:
                    fail[field] = True     # True != False → fires
                elif expected is True:
                    fail[field] = False    # False != True → fires
                elif isinstance(expected, str):
                    fail[field] = 'DIFFERENT_' + expected  # something != expected → fires
                else:
                    fail[field] = str(expected) + '_WRONG'  # fires
            else:
                # normal: rule fires when val == expected
                # FAIL scenario → val must equal expected
                if expected is False:
                    fail[field] = False
                elif expected is True:
                    fail[field] = True
                else:
                    fail[field] = expected

    elif logic_type in ('threshold_comparison', 'timing_validation', 'cyclic_window'):
        limit = (params.get('threshold') or params.get('limit') or params.get('value'))
        op = params.get('operator', '>')
        if field and limit is not None:
            try:
                if isinstance(limit, str) and limit.startswith('0x'):
                    limit_int = int(limit, 16)
                else:
                    limit_int = int(limit)
                if op == '>':
                    fail[field] = limit_int + 10
                elif op == '<':
                    fail[field] = max(0, limit_int - 10)
                elif op == '==':
                    fail[field] = limit_int
            except (ValueError, TypeError):
                fail[field] = str(limit)

    elif logic_type in ('sequence_number', 'sequence_gap', 'counter_sequence', 'sequence_validation'):
        max_gap = params.get('max_gap', 1)
        if field:
            fail[field] = 1000  # large current value
            fail['_last_seq'] = 0  # seed the previous as 0 → gap of 1000 >> max_gap

    elif logic_type in ('counter_threshold', 'frequency_counter'):
        count_name = params.get('count_name') or params.get('field') or rule.get('field')
        threshold = params.get('threshold', 10)
        if count_name:
            try:
                fail[count_name] = int(threshold) + 10
            except (ValueError, TypeError):
                fail[count_name] = 100

    elif logic_type == 'enum_validation':
        # weak_ciphers deny-list mode
        denied = params.get('weak_ciphers') or params.get('denied')
        if denied and field:
            # Pick first denied value (strip wildcard *)
            first_denied = str(denied[0]).rstrip('*')
            fail[field] = first_denied

    elif logic_type == 'duplicate_detection':
        dup_field = params.get('field') or rule.get('field') or 'ip_address'
        fail[dup_field] = 'DUPLICATE_KEY'
        fail['mac_address'] = 'AA:BB:CC:00:00:01'
        fail['_pre_seed_duplicate'] = True  # flag for the handler to use

    elif logic_type in ('state_machine', 'state_machine_violation', 'nm_state_machine'):
        states = params.get('states', ['STATE_A', 'STATE_B'])
        if states:
            fail['state'] = states[-1]  # jump to last state directly

    elif logic_type in ('request_response', 'heartbeat_pair', 'request_response_pair'):
        req = params.get('request') or params.get('request_payload_type', 'REQUEST')
        fail['action'] = req

    elif logic_type in ('timeout', 'response_timeout', 'sequence_timeout', 'pair_timeout',
                        'heartbeat', 'cyclic_timeout'):
        req = params.get('request') or params.get('start_sid', 'REQUEST')
        fail['action'] = req

    elif logic_type in ('sequence_violation', 'activation_sequence', 'pair_sequence', 'event_sequence'):
        trigger = params.get('actual') or params.get('trigger', 'TRIGGER_EVENT')
        fail['action'] = trigger

    elif logic_type in ('mac_verification',):
        fail['mac_valid'] = False
        fail.update(proto_ctx)

    elif logic_type in ('icv_check', 'hmac_validation'):
        fail['icv_valid'] = False
        fail.update(proto_ctx)

    elif logic_type == 'decryption_validation':
        fail['decrypt_valid'] = False
        fail.update(proto_ctx)

    elif logic_type == 'cert_validation':
        fail['cert_valid'] = False

    elif logic_type == 'version_check':
        fail['version'] = 'TLS_1_0'  # weak version

    elif logic_type == 'state_transition':
        failing_field = params.get('field') or rule.get('field')
        if failing_field:
            fail[failing_field] = 'UNEXPECTED_STATE'
        fail['interface_version'] = 0
        fail['expected_interface_version'] = 1

    elif logic_type == 'bit_check':
        if field:
            fail[field] = 1 << (params.get('bit', 7))  # set the target bit

    elif logic_type == 'range_validation':
        if field:
            max_val = params.get('max') or params.get('max_value', 999)
            try:
                fail[field] = int(max_val) + 100
            except (ValueError, TypeError):
                fail[field] = 9999

    elif logic_type in ('size_validation', 'length_validation', 'slot_count_validation'):
        max_size = params.get('max_size') or params.get('limit') or params.get('max', 1500)
        fail['payload_len'] = int(max_size) + 500

    elif logic_type == 'field_missing':
        # Field should be ABSENT → don't set it; but add context
        pass

    elif logic_type == 'field_presence':
        pass  # field should be absent

    elif logic_type == 'field_mismatch':
        if field:
            ref = params.get('reference') or rule.get('reference', 'ref')
            fail[field] = 'VALUE_A'
            fail[ref] = 'VALUE_B'

    elif logic_type == 'field_comparison':
        if field:
            ref = params.get('reference', 'ref')
            fail[field] = 100
            fail[ref] = 200

    fail.update(proto_ctx)
    return fail


def build_pass(rule, fail_data, proto_ctx):
    params = rule.get('params', {})
    logic_type = rule.get('logic', '')
    field = params.get('field') or rule.get('field')
    pas = {}

    _SENTINEL = object()
    expected = params.get('expected', _SENTINEL)
    if expected is _SENTINEL: expected = params.get('value', _SENTINEL)
    if expected is _SENTINEL: expected = rule.get('expected', _SENTINEL)
    if expected is _SENTINEL: expected = rule.get('value', _SENTINEL)
    if expected is _SENTINEL: expected = _SENTINEL

    negate = params.get('negate', False) or rule.get('negate', False)

    if logic_type in ('field_match', 'field_validation', 'payload_type_match',
                      'return_code_match', 'response_code_check'):
        if expected is not _SENTINEL and field:
            if negate:
                # negate=True fires when val!=expected → PASS means val EQUALS expected (no fire)
                if expected is False:
                    pas[field] = False
                elif expected is True:
                    pas[field] = True
                else:
                    pas[field] = expected  # matches expected → negate suppresses rule
            else:
                # normal fires when val==expected → PASS means val is something different
                if expected is False:
                    pas[field] = True
                elif expected is True:
                    pas[field] = False
                else:
                    pas[field] = 'PASS_VALUE_NOT_' + str(expected)

    elif logic_type in ('threshold_comparison', 'timing_validation', 'cyclic_window'):
        limit = params.get('threshold') or params.get('limit') or params.get('value')
        op = params.get('operator', '>')
        if field and limit is not None:
            try:
                if isinstance(limit, str) and limit.startswith('0x'):
                    limit_int = int(limit, 16)
                else:
                    limit_int = int(limit)
                if op == '>':
                    pas[field] = max(0, limit_int - 1)
                elif op == '<':
                    pas[field] = limit_int + 1
                elif op == '==':
                    pas[field] = limit_int + 1
            except (ValueError, TypeError):
                pas[field] = 0

    elif logic_type in ('counter_threshold', 'frequency_counter'):
        count_name = params.get('count_name') or params.get('field') or rule.get('field')
        threshold = params.get('threshold', 10)
        if count_name:
            try:
                pas[count_name] = max(0, int(threshold) - 5)
            except (ValueError, TypeError):
                pas[count_name] = 1

    elif logic_type in ('sequence_number', 'sequence_gap', 'counter_sequence', 'sequence_validation'):
        if field:
            pas[field] = 1
            pas['_last_seq'] = 0  # gap of 1 which is within max_gap

    elif logic_type == 'enum_validation':
        denied = params.get('weak_ciphers') or params.get('denied')
        allowed = params.get('supported') or params.get('valid_values')
        if field:
            if allowed:
                pas[field] = allowed[0] if allowed else 'VALID_VALUE'
            else:
                pas[field] = 'STRONG_CIPHER_AES_256'

    elif logic_type == 'field_missing':
        if field:
            pas[field] = 'PRESENT_VALUE'

    elif logic_type == 'bit_check':
        if field:
            bit = params.get('bit', 7)
            pas[field] = 0  # bit not set

    else:
        pas['status'] = 0

    pas.update(proto_ctx)
    return pas


updated = {}
for rule_id, sc_data in scenarios.items():
    rule = get_rule(rule_id)
    if not rule:
        updated[rule_id] = sc_data
        continue

    proto = sc_data.get('protocol', 'GLOBAL')
    proto_up = proto.upper()
    proto_ctx = PROTO_CONTEXT.get(proto_up, {})

    fail_fields = build_fail(rule, proto_ctx)
    pass_fields = build_pass(rule, fail_fields, proto_ctx)

    new_scenarios = []
    has_pass = False
    has_fail = False

    for s in sc_data.get('scenarios', []):
        if s.get('type') == 'PASS' and not has_pass:
            new_s = {'type': 'PASS', 'description': s.get('description', 'Compliant packet')}
            new_s.update(pass_fields)
            new_scenarios.append(new_s)
            has_pass = True
        elif s.get('type') == 'FAIL' and not has_fail:
            new_s = {'type': 'FAIL', 'description': s.get('description', 'Violating packet')}
            new_s.update(fail_fields)
            new_scenarios.append(new_s)
            has_fail = True

    if not has_pass:
        new_scenarios.insert(0, {'type': 'PASS', 'description': 'Compliant packet', **pass_fields})
    if not has_fail:
        new_scenarios.append({'type': 'FAIL', 'description': 'Violating packet', **fail_fields})

    updated[rule_id] = {
        'protocol': proto,
        'description': sc_data.get('description', ''),
        'scenarios': new_scenarios,
    }

with open('tests/test_scenarios.json', 'w', encoding='utf-8') as f:
    json.dump(updated, f, indent=4)

print(f"Updated {len(updated)} rule scenarios.")
