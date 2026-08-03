import re
import json
from typing import Optional, Any, Dict, Tuple

class SafeParser:
    """
    Robust utility to extract and repair JSON from LLM responses.
    Handles markdown blocks, trailing commas, and model refusals.
    """
    
    REFUSAL_PATTERNS = [
        r"i apologize",
        r"i cannot",
        r"i'm sorry",
        r"as an ai",
        r"against my safety",
        r"policy",
    ]

    @staticmethod
    def is_refusal(text: str) -> bool:
        lower_text = text.lower()
        for pattern in SafeParser.REFUSAL_PATTERNS:
            if re.search(pattern, lower_text):
                return True
        return False

    @staticmethod
    def extract_json(text: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """
        Extracts JSON from text, handling markdown blocks and mixed content.
        Returns (parsed_json, error_message).
        """
        if not text:
            return None, "Empty response from AI"

        cleaned = text.strip()
        
        # 1. Check for refusal early if there are no braces at all
        if '{' not in cleaned and '}' not in cleaned:
            if SafeParser.is_refusal(text):
                return None, f"Model Refusal: The AI declined to generate the requested content."
            return None, "Response does not contain a JSON object."

        # 2. Handle Markdown Code Blocks
        if "```" in cleaned:
            # Try to find content between ```json and ``` or just ``` and ```
            # We use non-greedy .*? for the content
            match = re.search(r'```(?:json)?\s*(\{.*?\})\s*```', cleaned, re.DOTALL | re.IGNORECASE)
            if match:
                cleaned = match.group(1)
            else:
                # Fallback: just strip the code block markers if they are at start/end
                lines = cleaned.splitlines()
                if lines and lines[0].strip().startswith("```"):
                    lines = lines[1:]
                if lines and lines[-1].strip().startswith("```"):
                    lines = lines[:-1]
                cleaned = "\n".join(lines).strip()

        # 3. Heuristic: Find first { and last }
        start = cleaned.find('{')
        end = cleaned.rfind('}')
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start:end+1]

        # 4. Try to parse
        try:
            return json.loads(cleaned), None
        except json.JSONDecodeError:
            # 5. Attempt Repair: Remove trailing commas
            repaired = re.sub(r',\s*([\]}])', r'\1', cleaned)
            try:
                return json.loads(repaired), None
            except json.JSONDecodeError as e:
                # 6. Check for refusal if parsing failed completely
                if SafeParser.is_refusal(text):
                    return None, f"Model Refusal: The AI declined to generate the requested content. Context: {text[:100]}..."
                
                return None, f"JSON Parse Error: {str(e)}"
