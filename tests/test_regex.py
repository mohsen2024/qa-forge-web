import json, re

def extract_json(raw):
    cleaned = raw.strip()
    match = re.search(r'(\{.*\})', cleaned, re.DOTALL)
    if match:
        cleaned = match.group(1)
    return cleaned

# Test Cases
test_1 = "Sure! Here is the JSON: {\"key\": \"value\"} hope it helps!"
test_2 = "```json\n{\"key\": \"value\"}\n```"
test_3 = "   {\"key\": \"value\"}   "

print(f"Test 1: {extract_json(test_1)}")
print(f"Test 2: {extract_json(test_2)}")
print(f"Test 3: {extract_json(test_3)}")

assert json.loads(extract_json(test_1))["key"] == "value"
assert json.loads(extract_json(test_2))["key"] == "value"
assert json.loads(extract_json(test_3))["key"] == "value"
print("\n[SUCCESS] Extraction logic is robust.")
