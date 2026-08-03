import sys, json
sys.path.insert(0, '.')
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
import backend.tools.automotive_pcap.rule_interpreter as ri

# We will monkey-patch 'evaluate' to print its inputs
old_eval = ri.AutomotiveRuleInterpreter.evaluate

def debug_eval(self, protocol, data, timestamp=0):
    if protocol in ['DoIP', 'SOMEIP', 'PTP', 'TSN', 'SecOC']:
        print(f"\nEvaluating {protocol}")
        print(f"  Data: {data}")
    res = old_eval(self, protocol, data, timestamp)
    if res and protocol in ['DoIP', 'SOMEIP', 'PTP', 'TSN', 'SecOC']:
        print(f"  Result: {len(res)} findings")
    return res

ri.AutomotiveRuleInterpreter.evaluate = debug_eval

PcapAnalyzer.analyze_pcap('tests/pcaps/master_test_suite.pcap')
