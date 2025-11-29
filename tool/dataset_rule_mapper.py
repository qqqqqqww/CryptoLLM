"""
Annotate dataset entries with CryptoLLM rule violations.

This utility reads a JSONL dataset where each line contains a ``code`` field and
an optional ``label`` (``1`` for misuse, ``0`` for benign). It detects which of
the five CryptoLLM rules are violated within the snippet using lightweight
heuristics aligned with the extraction logic used in ``extract_crypto_line``.

Example:
    python tool/dataset_rule_mapper.py \
        --input train/dataset/train_mutated_dataset.jsonl \
        --output train/dataset/train_mutated_dataset_rules.jsonl
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Iterable, List, Set


_CIPHER_PATTERN = re.compile(r"Cipher\.getInstance\s*\(\s*\"([^\"]+)\"")
_SECRET_KEY_PATTERN = re.compile(r"new\s+SecretKeySpec\s*\(")
_HARDCODED_BYTES = re.compile(r"new\s+byte\s*\[\s*]\s*\{")
_HARDCODED_STRING = re.compile(r"\"[^\"]+\"\.getBytes\s*\(")
_KEYSTORE_DECL = re.compile(r"KeyStore\s+(\w+)\s*[;=]")
_KEYSTORE_PREDICTABLE_PASS = re.compile(
    r"\.toCharArray\s*\(\s*\)|new\s+char\s*\[\s*]\s*\{"
)
_KPG_INSTANCE = re.compile(
    r"KeyPairGenerator\s+(\w+)\s*=\s*KeyPairGenerator\.getInstance\s*\(\s*\"([^\"]+)\""
)
_KPG_INIT = re.compile(r"(\w+)\.initialize\s*\(\s*(\d+)")
_IV_SPEC_PATTERN = re.compile(r"new\s+IvParameterSpec\s*\(")


def _detect_rule1(code: str) -> bool:
    """Rule-1: weak symmetric algorithm or mode (DES/ECB)."""
    for match in _CIPHER_PATTERN.finditer(code):
        cipher_spec = match.group(1).lower()
        if "des" in cipher_spec or "ecb" in cipher_spec:
            return True
    return False


def _detect_rule2(code: str) -> bool:
    """Rule-2: predictable hardcoded key via SecretKeySpec."""
    if not _SECRET_KEY_PATTERN.search(code):
        return False
    return bool(_HARDCODED_BYTES.search(code) or _HARDCODED_STRING.search(code))


def _detect_rule3(code: str) -> bool:
    """Rule-3: predictable hardcoded keystore password."""
    vars_found: Set[str] = set(filter(None, _KEYSTORE_DECL.findall(code)))
    for var in vars_found:
        pattern = re.compile(
            rf"{var}\.(load|store|getKey)\s*\([^\)]*\b({var})?[^\)]*\)",
            re.MULTILINE,
        )
        for call in pattern.finditer(code):
            # Look within the call body for inline char arrays or string literals
            call_body_start = call.start()
            closing = code.find(";", call_body_start)
            call_body = code[call_body_start : closing + 1] if closing != -1 else code
            if _KEYSTORE_PREDICTABLE_PASS.search(call_body):
                return True
    return False


def _detect_rule4(code: str) -> bool:
    """Rule-4: RSA key length under 2048 bits when initializing KeyPairGenerator."""
    algo_by_var = {var: algo for var, algo in _KPG_INSTANCE.findall(code)}
    for var, size_str in _KPG_INIT.findall(code):
        if var in algo_by_var and algo_by_var[var].lower() == "rsa":
            try:
                size = int(size_str)
            except ValueError:
                continue
            if size < 2048:
                return True
    return False


def _detect_rule5(code: str) -> bool:
    """Rule-5: predictable IV via hardcoded IvParameterSpec."""
    if not _IV_SPEC_PATTERN.search(code):
        return False
    return bool(_HARDCODED_BYTES.search(code) or _HARDCODED_STRING.search(code))


def detect_rules(code: str) -> List[int]:
    """Return sorted rule numbers violated by the snippet."""
    rules = set()
    if _detect_rule1(code):
        rules.add(1)
    if _detect_rule2(code):
        rules.add(2)
    if _detect_rule3(code):
        rules.add(3)
    if _detect_rule4(code):
        rules.add(4)
    if _detect_rule5(code):
        rules.add(5)
    return sorted(rules)


def annotate_dataset(lines: Iterable[str], require_label: bool = False) -> List[str]:
    """Annotate JSONL lines with ``violated_rules`` derived from code snippets."""
    output_lines: List[str] = []
    for raw_line in lines:
        if not raw_line.strip():
            continue
        item = json.loads(raw_line)
        code = item.get("code", "")
        violated = detect_rules(code)
        if require_label and item.get("label") == 0:
            item["violated_rules"] = []
        else:
            item["violated_rules"] = violated
        output_lines.append(json.dumps(item, ensure_ascii=False))
    return output_lines


def main() -> None:
    parser = argparse.ArgumentParser(description="Annotate CryptoLLM datasets with rule violations.")
    parser.add_argument("--input", required=True, type=Path, help="Path to input JSONL dataset")
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional output path. Defaults to adding _rules suffix next to the input file.",
    )
    parser.add_argument(
        "--respect-label",
        action="store_true",
        help="If set, keep violated_rules empty for benign (label=0) entries.",
    )
    args = parser.parse_args()

    output_path = args.output
    if output_path is None:
        output_path = args.input.with_name(f"{args.input.stem}_rules{args.input.suffix}")

    with args.input.open("r", encoding="utf-8") as src:
        output_lines = annotate_dataset(src, require_label=args.respect_label)

    with output_path.open("w", encoding="utf-8") as dst:
        dst.write("\n".join(output_lines) + "\n")

    print(f"Wrote {len(output_lines)} records to {output_path}")


if __name__ == "__main__":
    main()
