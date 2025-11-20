#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re
import csv
import sys
from pathlib import Path
from typing import Optional, Dict, List, Tuple

# -----------------------------
# CONFIGURATION
# -----------------------------
# Categories are checked in this order. The first match wins.
CATEGORY_ORDER: List[str] = [
    "Alm SP Change",
    "Alarm Ack",
    "Alarm Clear",
    "Alarming",
    "Alarm",
    "COMM",
    "Command",
    "Connection Failover",
    "Enhanced Failover",
    "iFix Shutdown",
    "IGS",
    "Login",
    "Node Connection",
    "PDB",
    "PDB Mod",
    "SAC",
    "SCADASYNC",
    "Scanning",
    "SCF Audit Trail",
    "Security",
    "Tag Edit",
    "Unknown Field Value",
]

# Keyword groups for classification.
# Notes:
# - If you include padding spaces like " HI ", we'll treat them as whole-word tokens.
# - Mixed cases are fine; matching is case-insensitive.
CATEGORY_KEYWORDS: Dict[str, List[str]] = {
    "Alarm": [" CFN ", " HI ", " HIHI ", " LO ", " LOLO "],
    "Alarm Clear": [" OK "],
    "Alarm Ack": [" acknowledged ", " ALARM is removed "],
    "Alarming": [" alarming "],
    "Alm SP Change": ["F_HI set to", "F_HIHI set to", "F_LO set to", "F_LOLO set to"],
    "Command": ["_CV set to"],
    "COMM": ["COMM          ???????"],
    "Connection Failover": ["Connection Failover"],
    "Enhanced Failover": [" set the SCADA "],
    "iFix Shutdown": [" Shutdown attempt ", "shutdown on node "],
    "IGS": [" IGS -"],
    "Login": [" Logged in as ", " Logged out as "],
    "Node Connection": ["Connection is ", "Connection NOT "],
    "PDB": ["database was saved", "saving process database"],
    "PDB Mod": ["Process database modified"],
    "SAC": [" SAC "],
    "SCADASYNC": ["SCADASYNC"],
    "Scanning": [" placed ON scan"],
    "SCF Audit Trail": ["scf_audit_trail"],
    "Security": ["SECURITY"],
    "Tag Edit": [" set to "],  # be careful: very generic
    "Unknown Field Value": ["value not known"],
}

# Categories that require SCADA Node extraction
NODE_REQUIRED = {
    "Alarm", "Alarm Clear", "Alarm Ack", "Alm SP Change", "Command", "SCADASYNC", "COMM"
}

# Categories that require Setpoint extraction
SETPOINT_REQUIRED = {
    "Alm SP Change", "Command", "Tag Edit"
}

# Categories that require SCADA Server extraction
SERVER_REQUIRED = {
    "PDB", "PDB Mod", "Scanning", "Tag Edit", "SAC", "Alarming", "Enhanced Failover", "Unknown Field Value"
}

# Categories that require View_Node extraction
VIEW_NODE_REQUIRED = {
    "Login", "Security", "Tag Edit", "PDB", "PDB Mod", "Scanning", "Alarm Ack", "Alm SP Change", "Command", "Node Connection"
}

# Output columns
CSV_FIELDS = ["Timestamp", "Category", "SCADA_Node", "SCADA_Server", "View_Node", "Setpoint", "RawLine"]

# -----------------------------
# PRECOMPILED PATTERNS
# -----------------------------
# Timestamp patterns (match the beginning of the line)
TS_PATTERNS = [
    re.compile(r"^\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2}[.,]\d+"),  # MM/DD/YYYY HH:MM:SS.mmm
    re.compile(r"^\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2}"),         # no fractional seconds
]

# SCADA node inside [ ... ]
NODE_PATTERN = re.compile(r"\[(.*?)\]")

# Setpoint phrases (expandable)
SETPOINT_PHRASES = [
    r"F_HI\s+set\s+to",
    r"F_HIHI\s+set\s+to",
    r"F_LO\s+set\s+to",
    r"F_LOLO\s+set\s+to",
    r"set\s+to",  # fallback, but beware it's generic
]
SETP_BASE = re.compile(r"(?:" + "|".join(SETPOINT_PHRASES) + r")\s+([^\s]+)", re.IGNORECASE)

# Build category matchers:
# - For tokens with obvious padding (" HI "), use a word-boundary-ish regex.
# - Otherwise use simple substring case-insensitive search.
def build_category_matchers() -> Dict[str, List[Tuple[Optional[re.Pattern], Optional[str]]]]:
    """
    Returns a dict: {category: [(regex, None) or (None, needle_lower), ...]}
    If regex is present, use regex search; else use 'needle_lower in lower_line'.
    """
    out: Dict[str, List[Tuple[Optional[re.Pattern], Optional[str]]]] = {}
    for cat, needles in CATEGORY_KEYWORDS.items():
        entries: List[Tuple[Optional[re.Pattern], Optional[str]]] = []
        for kw in needles:
            kw_stripped = kw.strip()
            # Decide whether to use boundary-aware regex
            if kw.startswith(" ") or kw.endswith(" "):
                # Treat as standalone token (collapse multiple spaces)
                # Build a flexible boundary regex: allow tabs or multiple spaces around
                # Example: " HI " -> r"(^|\s)HI(\s|$)"
                token = re.escape(kw_stripped)
                pat = re.compile(r"(?i)(^|\s)" + token + r"(\s|$)")
                entries.append((pat, None))
            else:
                # Simple substring match
                entries.append((None, kw.lower()))
        out[cat] = entries
    return out

CATEGORY_MATCHERS = build_category_matchers()

# -----------------------------
# FUNCTIONS
# -----------------------------
def classify_line(line: str) -> str:
    """
    Return category name based on keyword match, honoring CATEGORY_ORDER.
    The first matching category wins.
    """
    lower_line = line.lower()
    for category in CATEGORY_ORDER:
        for pat, needle in CATEGORY_MATCHERS.get(category, []):
            if pat is not None:
                if pat.search(line):
                    return category
            else:
                if needle and needle in lower_line:
                    return category
    return "Unknown"

def extract_view_node_by_category(line: str, category: str) -> Optional[str]:
    """
    Extract View_Node based on category-specific rules:
    - Login or Security:
        Extract between the 2nd and 3rd space (second token in the line)
    - Tag Edit, PDB, PDB Mod, Scanning, Alarm Ack, Alm SP Change, Command:
        Extract text between ' by ' and the next colon ':'
    - Node Connection:
        Extract the word following 'node'
    Returns None if not found.
    """
    category = category.strip()

    # Case 1: Login or Security
    if category in {"Login", "Security"}:
        parts = line.split()
        if len(parts) >= 3:
            return parts[2]  # second token
        return None

    # Case 2: Tag Edit, PDB, PDB Mod, Scanning, Alarm Ack, Alm SP Change, Command
    if category in {"Tag Edit", "PDB", "PDB Mod", "Scanning", "Alarm Ack", "Alm SP Change", "Command"}:
        m = re.search(r"\bby\s+([^:]+):", line)
        if m:
            return m.group(1).strip()
        return None

    # Case 3: Node Connection
    if category == "Node Connection":
        m = re.search(r"\bnode\s+(\S+)", line, re.IGNORECASE)
        if m:
            return m.group(1).strip()
        return None

    return None
    
def extract_scada_node(line: str) -> Optional[str]:
    """Extract text inside first [ ... ] block, trimmed and collapsed."""
    m = NODE_PATTERN.search(line)
    if not m:
        return None
    raw = m.group(1)
    # Trim and collapse internal spaces
    cleaned = " ".join(raw.split())
    return cleaned if cleaned else None

def extract_setpoint(line: str) -> Optional[float]:
    """
    Extract numeric value token following any recognized '... set to ...' phrase.
    Handles thousands separators, units following the number, and signs.
    """
    m = SETP_BASE.search(line)
    if not m:
        return None
    token = m.group(1).strip()

    # Strip trailing punctuation and units after the leading numeric run
    token = token.replace(",", "")  # remove thousands separators
    # Keep leading +/- digits and one decimal point
    num = []
    seen_dot = False
    seen_digit = False
    i = 0
    # leading sign
    if token and token[0] in "+-":
        num.append(token[0])
        i += 1
    # digits/decimal
    while i < len(token):
        ch = token[i]
        if ch.isdigit():
            num.append(ch)
            seen_digit = True
        elif ch == "." and not seen_dot:
            num.append(ch)
            seen_dot = True
        else:
            break
        i += 1
    numeric_str = "".join(num).strip()
    if not numeric_str or not seen_digit:
        return None
    try:
        return float(numeric_str)
    except ValueError:
        return None

def extract_timestamp(line: str) -> str:
    """Return the timestamp string found at the beginning; empty if not found."""
    for pat in TS_PATTERNS:
        m = pat.match(line)
        if m:
            return m.group(0)
    return ""

def parse_file(input_path: Path, output_path: Path) -> None:
    """Parse .alm file and write CSV."""
    with input_path.open("r", encoding="utf-8", errors="replace") as infile, \
         output_path.open("w", newline="", encoding="utf-8") as outfile:

        writer = csv.DictWriter(outfile, fieldnames=CSV_FIELDS)
        writer.writeheader()

        for raw in infile:
            line = raw.rstrip("\r\n")
            if not line:
                continue

            ts = extract_timestamp(line)
            category = classify_line(line)
            node = extract_scada_node(line) if category in NODE_REQUIRED else None
            sp = extract_setpoint(line) if category in SETPOINT_REQUIRED else None
            server = extract_scada_node(line) if category in SERVER_REQUIRED else None
            vnode = extract_view_node_by_category(line, category) if category in VIEW_NODE_REQUIRED else None

            writer.writerow({
                "Timestamp": ts,
                "Category": category,
                "SCADA_Node": node or "",
                "SCADA_Server": server or "",
                "View_Node": vnode or "",
                "Setpoint": ("" if sp is None else f"{sp}"),
                "RawLine": line
            })

# -----------------------------
# MAIN
# -----------------------------
def main(argv: List[str]) -> int:
    if len(argv) < 3:
        print("Usage: python parse_ifix_alm.py <input.alm> <output.csv>")
        return 1

    input_file = Path(argv[1])
    output_file = Path(argv[2])

    if not input_file.exists():
        print(f"Error: Input file {input_file} not found.")
        return 1

    parse_file(input_file, output_file)
    print(f"Parsing complete. Output saved to {output_file}")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
    "Alarm Clear",
    "Alarm Ack",
    "Alarming",
    "Alm SP Change",
