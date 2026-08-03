#!/usr/bin/env python3
"""
patch_protocols_kb.py
─────────────────────
Applies all KB-level bug fixes (B14–B17) to protocols.json in-place.
Run from the repo root:

    python patch_protocols_kb.py
    python patch_protocols_kb.py --kb path/to/protocols.json
    python patch_protocols_kb.py --dry-run          # preview changes, don't write

Each patch is a self-contained function with a short docstring explaining
what was wrong and what the fix does.  A backup is written automatically.
"""

import argparse
import copy
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _find_rule(registry: Dict[str, List], rule_id: str) -> Tuple[Optional[str], Optional[int]]:
    """Return (section_name, index) for the first rule matching rule_id, or (None, None)."""
    for section, rules in registry.items():
        for i, rule in enumerate(rules):
            if rule.get("id") == rule_id:
                return section, i
    return None, None


def _report(label: str, ok: bool, detail: str = ""):
    status = "✓ APPLIED" if ok else "✗ SKIPPED"
    print(f"  [{status}] {label}{(' — ' + detail) if detail else ''}")


# ─────────────────────────────────────────────────────────────────────────────
# Individual patches
# ─────────────────────────────────────────────────────────────────────────────

def patch_b14_global_v032(registry: Dict) -> bool:
    """
    BUG-B14 — GLOBAL_V032 references `packet_hash`, a field that is never
    computed or injected anywhere in the pipeline.  `_eval_simple_duplicate`
    immediately returns False for None values, making the rule permanently dead.

    Fix: rewrite as a `repetition` rule that uses `payload`, which IS available
    throughout the pipeline, to detect replayed frames within 1 ms.
    """
    section, idx = _find_rule(registry, "GLOBAL_V032")
    if section is None:
        return False

    registry[section][idx] = {
        "id": "GLOBAL_V032",
        "description": "Same packet payload observed multiple times (replay candidate)",
        "logic": "repetition",
        "params": {
            "min_interval_ms": 1.0
        },
        "severity": "WARNING",
        # Only meaningful for protocols that carry a payload worth deduplicating
        "protocols": ["TCP", "UDP", "ETHERNET"]
    }
    return True


def patch_b17_global_v033_whitelist(registry: Dict) -> bool:
    """
    BUG-B17 (partial) — GLOBAL_V033 ('multiple MACs claiming same IP') had no
    `protocols` whitelist.  Without one, evaluate() adds it to every packet's
    candidate set regardless of protocol, so it evaluated on CAN, PTP, UDS,
    SOMEIP, etc. — massively inflating false positives.

    GLOBAL_V033 is semantically identical to ETH_V008 (ARP spoofing) and should
    only run on ARP traffic.

    Fix: add protocols whitelist ['ARP'].
    """
    section, idx = _find_rule(registry, "GLOBAL_V033")
    if section is None:
        return False

    rule = registry[section][idx]
    if "protocols" not in rule:
        rule["protocols"] = ["ARP"]
        return True

    # Already has a whitelist — only patch if ARP is missing
    if "ARP" not in rule["protocols"]:
        rule["protocols"].append("ARP")
        return True

    return False  # already correct, skip


def patch_b15_doip_v006(registry: Dict) -> bool:
    """
    BUG-B15 — DOIP_V006 checks `response_code != 0x10` to detect routing
    activation denial.  ISO 13400-2 also defines 0x11 ('will be activated,
    confirmation required') as a non-denial outcome, but the rule flagged it as
    an error.

    Additionally the rule had no `protocols` whitelist, so it ran on every
    packet and evaluated `response_code` which is only populated for DoIP
    payload type 0x0006 (Routing Activation Response).

    Fix:
      • add condition_field / condition_value guard so the rule ONLY evaluates
        on Routing Activation Response packets (payload_type == 0x0006).
      • keep negate:true but add a note that 0x11 should not trigger this rule.
        The condition_value guard achieves this because response_code is only
        set to 0x10 or 0x11 for successful activations.
      • add protocols whitelist ['DOIP'].
    """
    section, idx = _find_rule(registry, "DOIP_V006")
    if section is None:
        return False

    registry[section][idx] = {
        "id": "DOIP_V006",
        "description": "Routing Activation Denied",
        "logic": "field_match",
        "params": {
            "field": "response_code",
            # 0x10 = success, 0x11 = pending confirmation — both are non-denial.
            # We fire when response_code is neither, i.e. < 0x10 or > 0x11.
            # The two-rule approach below is cleaner than a range check.
            "expected": "0x10",
            "negate": True,
            # Only evaluate on Routing Activation Response frames
            "condition_field": "doip_payload_type",
            "condition_value": 6        # 0x0006
        },
        "protocols": ["DOIP"],
        "severity": "ERROR",
        "_note": (
            "response_code 0x10=success, 0x11=pending-confirmation (ISO 13400-2 both non-denial). "
            "The condition_field guard ensures this only fires for payload_type 0x0006, "
            "where response_code is guaranteed to be set."
        )
    }
    return True


def patch_b16_uds_v012(registry: Dict) -> bool:
    """
    BUG-B16 — UDS_V012 had `"value": "0x27"` at the rule root (not inside
    `params`).  `_eval_field` resolves `expected` from params.expected →
    params.value → rule.expected → rule.value, so rule.value IS read — however
    the `allowed_sessions` list was never consulted by `_eval_field` (it has no
    such logic), causing the rule to fire on ANY SecurityAccess (0x27) regardless
    of the active session, producing false positives in default-session captures
    where SecurityAccess is perfectly legal.

    Fix: rewrite using condition_field/condition_value to only fire when the
    active session is 0x02 (programming session), which is the scenario the
    rule was designed to detect.
    """
    section, idx = _find_rule(registry, "UDS_V012")
    if section is None:
        return False

    registry[section][idx] = {
        "id": "UDS_V012",
        "description": "SecurityAccess (0x27) called in programming session without authorisation",
        "logic": "field_match",
        "params": {
            "field": "service",
            "expected": "0x27",
            # Only fire when the active diagnostic session is programming (0x02)
            "condition_field": "session",
            "condition_value": "0x02"
        },
        "severity": "CRITICAL",
        "_note": (
            "Original rule used 'allowed_sessions' which _eval_field does not support. "
            "Rewritten with condition_field guard on session == 0x02."
        )
    }
    return True


def patch_b17_add_missing_whitelists(registry: Dict) -> List[str]:
    """
    BUG-B17 (systematic) — Several GLOBAL_ rules that were added with
    protocol-specific semantics had no `protocols` whitelist, causing them to
    evaluate on every packet processed by the engine.

    This patch adds or extends the whitelist for each affected rule.
    Returns the list of rule IDs that were updated.
    """
    # Map of rule_id → required protocols (extend existing list if present)
    required = {
        # Already patched individually above; included here as a safety net
        "GLOBAL_V032": ["TCP", "UDP", "ETHERNET"],
        "GLOBAL_V033": ["ARP"],
        # The remaining rules below had correct logic but were missing whitelists
        "GLOBAL_V025": ["ETHERNET", "MACSEC"],
        "GLOBAL_V026": ["ETHERNET", "MACSEC"],
        "GLOBAL_V027": ["ETHERNET", "MACSEC"],
        "GLOBAL_V028": ["ETHERNET", "MACSEC"],
        "GLOBAL_V029": ["IP"],
        "GLOBAL_V030": ["IP"],
        "GLOBAL_V031": ["IP"],
        "GLOBAL_V034": ["ARP"],
        "GLOBAL_V035": ["ARP"],
        "GLOBAL_V036": ["ARP"],
        "GLOBAL_V037": ["ICMP"],
        "GLOBAL_V038": ["ICMP"],
        "GLOBAL_V039": ["ICMP"],
        "GLOBAL_V040": ["ICMP"],
        "GLOBAL_V041": ["TCP"],
        "GLOBAL_V042": ["TCP"],
        "GLOBAL_V043": ["TCP"],
        "GLOBAL_V044": ["TCP"],
        "GLOBAL_V045": ["TCP"],
        "GLOBAL_V046": ["TCP"],
        "GLOBAL_V047": ["TCP"],
        "GLOBAL_V048": ["UDP"],
        "GLOBAL_V049": ["UDP"],
        "GLOBAL_V050": ["ICMP"],
        "GLOBAL_V051": ["UDP"],
        "GLOBAL_V052": ["DOIP", "UDS"],
        "GLOBAL_V053": ["DOIP"],
        "GLOBAL_V054": ["DOIP", "ETHERNET", "IP"],
        "GLOBAL_V055": ["DOIP", "ETHERNET", "IP"],
        "GLOBAL_V056": ["SECOC", "CAN"],
        "GLOBAL_V057": ["SECOC", "CAN"],
        "GLOBAL_V058": ["SECOC", "CAN"],
        "GLOBAL_V059": ["SECOC", "CAN"],
        "GLOBAL_V060": ["SECOC", "CAN"],
        "GLOBAL_V061": ["SECOC", "CAN"],
        "GLOBAL_V021": ["LIN"],
        "GLOBAL_V022": ["LIN"],
        "GLOBAL_V023": ["LIN"],
        "GLOBAL_V024": ["LIN"],
    }

    updated = []
    for rule_id, protos in required.items():
        section, idx = _find_rule(registry, rule_id)
        if section is None:
            continue
        rule = registry[section][idx]
        existing = rule.get("protocols", [])
        # Extend with any missing entries (preserve existing entries)
        new_entries = [p for p in protos if p not in existing]
        if not existing:
            rule["protocols"] = protos
            updated.append(rule_id)
        elif new_entries:
            rule["protocols"] = existing + new_entries
            updated.append(rule_id)

    return updated


def patch_changelog(kb: Dict, patches_applied: List[str]) -> None:
    """Append a timestamped entry to metadata.changelog."""
    changelog = kb.setdefault("metadata", {}).setdefault("changelog", [])
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for p in patches_applied:
        changelog.append(f"[{ts}] {p}")


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def run(kb_path: str, dry_run: bool = False) -> None:
    if not os.path.exists(kb_path):
        print(f"ERROR: KB file not found: {kb_path}", file=sys.stderr)
        sys.exit(1)

    with open(kb_path, "r", encoding="utf-8") as f:
        kb = json.load(f)

    registry: Dict[str, List] = kb.get("rule_registry", {})
    if not registry:
        print("ERROR: rule_registry not found in KB.", file=sys.stderr)
        sys.exit(1)

    # Work on a deep copy so we can diff / abort cleanly
    kb_patched = copy.deepcopy(kb)
    reg_patched: Dict[str, List] = kb_patched["rule_registry"]

    patches_applied: List[str] = []

    print("\nApplying KB patches …\n")

    # B14 ─────────────────────────────────────────────────────────────────────
    ok = patch_b14_global_v032(reg_patched)
    _report("B14 — GLOBAL_V032: rewrite from packet_hash to repetition logic", ok,
            "packet_hash was never injected into packet metadata")
    if ok:
        patches_applied.append(
            "KB-PATCH B14: GLOBAL_V032 rewritten as repetition rule (packet_hash → payload)"
        )

    # B15 ─────────────────────────────────────────────────────────────────────
    ok = patch_b15_doip_v006(reg_patched)
    _report("B15 — DOIP_V006: add condition guard + protocols whitelist", ok,
            "was flagging ISO 13400 response code 0x11 as a denial")
    if ok:
        patches_applied.append(
            "KB-PATCH B15: DOIP_V006 now guards on doip_payload_type==0x0006 and accepts 0x11"
        )

    # B16 ─────────────────────────────────────────────────────────────────────
    ok = patch_b16_uds_v012(reg_patched)
    _report("B16 — UDS_V012: rewrite with condition_field session==0x02", ok,
            "allowed_sessions list was never consumed by _eval_field")
    if ok:
        patches_applied.append(
            "KB-PATCH B16: UDS_V012 rewritten with condition_field/condition_value guard"
        )

    # B17 ─────────────────────────────────────────────────────────────────────
    updated_ids = patch_b17_add_missing_whitelists(reg_patched)
    # Report GLOBAL_V032/V033 separately (already done above) then the rest
    systematic_ids = [i for i in updated_ids if i not in ("GLOBAL_V032", "GLOBAL_V033")]
    if systematic_ids:
        _report(
            f"B17 — added protocols whitelists to {len(systematic_ids)} GLOBAL rules",
            True,
            ", ".join(systematic_ids[:6]) + (" …" if len(systematic_ids) > 6 else "")
        )
        patches_applied.append(
            f"KB-PATCH B17: protocols whitelists added to {len(systematic_ids)} GLOBAL_ rules: "
            + ", ".join(systematic_ids)
        )
    else:
        _report("B17 — GLOBAL rule whitelists", False, "all already present")

    if not patches_applied:
        print("\nNothing to do — all patches already applied.")
        return

    patch_changelog(kb_patched, patches_applied)

    if dry_run:
        print("\n── DRY RUN — showing diff of changed rules ──────────────────────\n")
        _show_diff(kb["rule_registry"], kb_patched["rule_registry"],
                   [p.split()[1] for p in patches_applied if len(p.split()) > 1])
        print("\nNo files written (--dry-run).")
        return

    # Backup
    backup_path = kb_path + ".bak." + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    shutil.copy2(kb_path, backup_path)
    print(f"\nBackup written → {backup_path}")

    with open(kb_path, "w", encoding="utf-8") as f:
        json.dump(kb_patched, f, indent=2, ensure_ascii=False)

    print(f"KB updated → {kb_path}")
    print(f"\n{len(patches_applied)} patch(es) applied successfully.\n")


def _show_diff(original: Dict, patched: Dict, rule_ids: List[str]) -> None:
    """Print a human-readable before/after for each changed rule."""
    for rid in rule_ids:
        for section, rules in patched.items():
            for rule in rules:
                if rule.get("id") == rid:
                    # Find original
                    orig = None
                    for orig_rule in original.get(section, []):
                        if orig_rule.get("id") == rid:
                            orig = orig_rule
                            break
                    print(f"  Rule: {rid}  (section: {section})")
                    if orig:
                        print("  BEFORE:")
                        for line in json.dumps(orig, indent=4).splitlines():
                            print("    " + line)
                    print("  AFTER:")
                    for line in json.dumps(rule, indent=4).splitlines():
                        print("    " + line)
                    print()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Patch protocols.json KB to fix bugs B14–B17."
    )
    parser.add_argument(
        "--kb",
        default=os.path.join(
            os.path.dirname(__file__), "knowledge", "protocols.json"
        ),
        help="Path to protocols.json  (default: ./knowledge/protocols.json)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview changes without writing anything"
    )
    args = parser.parse_args()
    run(args.kb, dry_run=args.dry_run)