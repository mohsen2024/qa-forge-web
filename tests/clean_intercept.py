import sys, json
sys.path.insert(0, '.')
from backend.tools.automotive_pcap.pcap_reader import PcapAnalyzer
import backend.tools.automotive_pcap.rule_interpreter as ri

with open('clean_intercept.txt', 'w', encoding='utf-8') as f:
    old_eval = ri.AutomotiveRuleInterpreter.evaluate

    def debug_eval(self, protocol, data, timestamp=0):
        if protocol in ['DoIP', 'SOMEIP', 'PTP', 'TSN', 'SecOC']:
            f.write(f"\nEvaluating {protocol}\n")
            f.write(f"  Data: {data}\n")
        res = old_eval(self, protocol, data, timestamp)
        if res and protocol in ['DoIP', 'SOMEIP', 'PTP', 'TSN', 'SecOC']:
            f.write(f"  Result: {len(res)} findings\n")
        return res

    ri.AutomotiveRuleInterpreter.evaluate = debug_eval

    # Mock logger to prevent it flooding stdout/stderr
    import logging
    logging.getLogger().setLevel(logging.CRITICAL)

    PcapAnalyzer.analyze_pcap('tests/pcaps/master_test_suite.pcap')
