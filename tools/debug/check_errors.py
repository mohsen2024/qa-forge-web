import json
with open('tests/coverage_report.json') as f:
    d = json.load(f)
c = 0
for det in d['details']:
    if det['status'] == 'ERROR':
        print(f"{det['pcap']}: {det['message']}")
        c += 1
        if c >= 20: break
