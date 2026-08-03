import json
try:
    with open('tests/coverage_report.json', 'r') as f:
        rep = json.load(f)
    print(f"Passed: {rep.get('passed')}, Failed: {rep.get('failed')}")
    if rep.get('failed') > 0:
        for d in rep.get('details', []):
            if d.get('status') == 'FAIL':
                print('- ' + d.get('message'))
except Exception as e:
    print('Error:', e)
