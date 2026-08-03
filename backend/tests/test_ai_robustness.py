import sys
import os

# Add project root to sys.path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from backend.core.ai_utils import SafeParser

def test_json_extraction():
    print("Testing JSON Extraction...")
    
    # 1. Standard Markdown
    raw_md = "Here is the JSON:\n```json\n{\"test_cases\": []}\n```\nHope it helps!"
    print(f"  Test 1: Standard Markdown")
    data, err = SafeParser.extract_json(raw_md)
    print(f"    Result: {data}, Error: {err}")
    assert data == {"test_cases": []}
    assert err is None
    print("  [PASS] Test 1\n")

    # 2. Mixed Content with text before/after
    raw_mixed = "Sure! {\"id\": 123} is the result."
    print(f"  Test 2: Mixed Content")
    data, err = SafeParser.extract_json(raw_mixed)
    print(f"    Result: {data}, Error: {err}")
    assert data == {"id": 123}
    assert err is None
    print("  [PASS] Test 2\n")

    # 3. Trailing Comma Repair
    raw_comma = '{"items": [1, 2, 3, ]}'
    print(f"  Test 3: Trailing Comma Repair")
    data, err = SafeParser.extract_json(raw_comma)
    print(f"    Result: {data}, Error: {err}")
    assert data == {"items": [1, 2, 3]}
    assert err is None
    print("  [PASS] Test 3\n")

    # 4. Refusal Pattern
    raw_refusal = "I apologize, but I cannot generate code for this as an AI model."
    print(f"  Test 4: Refusal Pattern Detection")
    data, err = SafeParser.extract_json(raw_refusal)
    print(f"    Result: {data}, Error: {err}")
    assert data is None
    assert err is not None
    assert "Model Refusal" in err
    print("  [PASS] Test 4\n")

    # 5. Broken JSON No Recovery
    raw_broken = '{"unclosed": "brace"'
    print(f"  Test 5: Broken JSON (No Recovery)")
    data, err = SafeParser.extract_json(raw_broken)
    print(f"    Result: {data}, Error: {err}")
    assert data is None
    assert err is not None
    assert "JSON Parse Error" in err
    print("  [PASS] Test 5\n")

if __name__ == "__main__":
    try:
        test_json_extraction()
        print("\nAll Robustness Tests Passed!")
    except AssertionError as e:
        print(f"\n[FAIL] Test Failure")
        sys.exit(1)
    except Exception as e:
        print(f"\n[ERROR] {str(e)}")
        sys.exit(1)
