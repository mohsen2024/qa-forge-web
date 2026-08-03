import json

with open('tests/coverage_report.json') as f:
    r = json.load(f)

details = r['details']
passed = [d for d in details if d['status'] == 'PASS']
failed = [d for d in details if d['status'] == 'FAIL']
errors = [d for d in details if d['status'] == 'ERROR']

print(f"TOTAL : {len(details)}")
print(f"PASSED: {len(passed)}")
print(f"FAILED: {len(failed)}")
print(f"ERRORS: {len(errors)}")

fail_type_failed = [d for d in failed if d.get('expected_type') == 'FAIL']
pass_type_failed = [d for d in failed if d.get('expected_type') == 'PASS']

print(f"\nFailed FAIL-scenarios (rule NOT triggered when it should be): {len(fail_type_failed)}")
print(f"Failed PASS-scenarios (false positive — rule fired when it shouldn't): {len(pass_type_failed)}")

print("\n--- Rules NOT triggering (FAIL scenarios) ---")
for d in sorted(fail_type_failed, key=lambda x: x.get('rule_id','')):
    found = d.get('triggered_rules', [])
    print(f"  {d.get('rule_id','?')}: found_instead={found}")

if pass_type_failed:
    print("\n--- False Positives (PASS scenarios where rule fired) ---")
    for d in sorted(pass_type_failed, key=lambda x: x.get('rule_id','')):
        print(f"  {d.get('rule_id','?')}")
