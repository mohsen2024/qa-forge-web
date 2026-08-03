import sys, json
sys.path.insert(0, '.')
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer

try:
    res = PcapAnalyzer.analyze_pcap('tests/pcaps/master_test_suite.pcap')
    output = {
        'findings': [],
        'conversations': res.get('conversations', [])
    }
    for f in res['findings']:
        output['findings'].append({
            'protocol': f.get('protocol', 'UNK'),
            'rule_id': f.get('rule_id', 'UNK'),
            'message': f.get('message', '')[:60],
            'severity': f.get('severity', '')
        })
    with open('json_debug_out.json', 'w') as f:
        json.dump(output, f, indent=2)
except Exception as e:
    with open('json_debug_out.json', 'w') as f:
        json.dump({'error': str(e)}, f)
