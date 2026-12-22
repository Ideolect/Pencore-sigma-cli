#!/usr/bin/env python3
"""Securenetes' sigma-cli adapter.

Reads a folder of Sigma rules and converts each one with the real sigma-cli for the requested backends
(Splunk SPL, Elasticsearch Lucene, Microsoft Sentinel KQL). One JSON object per (rule, backend) is written
to --out: the query is sigma-cli's own standard output, never re-implemented here.

Bounded: at most 2000 candidate files, 500 rules, 1 MiB per rule, 8 MiB of output, 20 s per conversion.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import uuid

BACKENDS = {
    "splunk": ["sigma", "convert", "-t", "splunk", "--without-pipeline"],
    "elastic": ["sigma", "convert", "-t", "lucene", "--without-pipeline"],
    "sentinel": ["sigma", "convert", "-t", "kusto"],
}
MAX_FILES = 2000
MAX_RULES = 500
MAX_RULE_BYTES = 1 << 20
MAX_OUT_BYTES = 8 << 20
TIMEOUT = 20
TECH = re.compile(r"^attack\.t(\d{4}(?:\.\d{3})?)$", re.I)
SN_TECH = re.compile(r"^attack\.(sn-[a-z0-9-]+)$", re.I)


def rule_files(root):
    found = []
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(files):
            if name.lower().endswith((".yml", ".yaml")):
                found.append(os.path.join(base, name))
                if len(found) > MAX_FILES:
                    raise SystemExit("too many candidate files (max %d)" % MAX_FILES)
    return found


def is_rule(path):
    """A candidate is a mapping with the three required Sigma keys; anything else is not a rule."""
    if os.path.getsize(path) > MAX_RULE_BYTES:
        raise SystemExit("rule file too large: %s" % path)
    try:
        import yaml
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
    except Exception:
        return None
    if not isinstance(doc, dict) or not all(k in doc for k in ("title", "logsource", "detection")):
        return None
    return doc


def techniques(doc, meta):
    out = []
    for tid in meta.get("techniques") or []:
        if tid not in out:
            out.append(str(tid))
    for tag in doc.get("tags") or []:
        m = TECH.match(str(tag))
        if m:
            tid = "T" + m.group(1)
            if tid not in out:
                out.append(tid)
            continue
        m = SN_TECH.match(str(tag))
        if m:
            tid = m.group(1).upper()
            if tid not in out:
                out.append(tid)
    return out


def sidecar(path):
    """Securenetes' metadata for the rule (techniques, data source, provenance). Never sent to a SIEM."""
    base = os.path.splitext(path)[0] + ".meta.json"
    if not os.path.exists(base):
        return {}
    try:
        with open(base, encoding="utf-8") as fh:
            doc = json.load(fh)
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def convert(rule_path, backend):
    cmd = BACKENDS[backend] + [rule_path]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        raise SystemExit("sigma-cli timed out on %s for %s" % (rule_path, backend))
    if p.returncode != 0:
        raise SystemExit("sigma-cli failed on %s for %s: %s" % (rule_path, backend, p.stderr.strip()[:400]))
    query = p.stdout.strip()
    if not query:
        raise SystemExit("sigma-cli produced no query for %s on %s" % (rule_path, backend))
    return query


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--backends", default="splunk,elastic,sentinel")
    args = ap.parse_args()
    wanted = [b.strip() for b in args.backends.split(",") if b.strip()]
    for b in wanted:
        if b not in BACKENDS:
            raise SystemExit("unknown backend %s (use splunk, elastic, sentinel)" % b)
    root = os.path.abspath(args.rules)
    if not os.path.isdir(root):
        raise SystemExit("rules folder not found: %s" % args.rules)
    records = []
    for path in rule_files(root):
        doc = is_rule(path)
        if doc is None:
            continue
        if len(records) >= MAX_RULES * max(1, len(wanted)):
            raise SystemExit("too many rules (max %d)" % MAX_RULES)
        rid = str(doc.get("id") or uuid.uuid5(uuid.NAMESPACE_URL, "securenetes:" + os.path.relpath(path, root)))
        meta = sidecar(path)
        level = str(doc.get("level") or "informational")
        title = str(doc.get("title") or os.path.basename(path))
        techs = techniques(doc, meta)
        rel = os.path.relpath(path, root)
        for backend in wanted:
            records.append({
                "backend": backend,
                "rule": rid,
                "title": title,
                "level": level,
                "technique": techs[0] if techs else "",
                "techniques": techs,
                "query": convert(path, backend),
                "source": rel,
                "data_source": str(meta.get("data_source") or ""),
                "author": str(meta.get("author") or doc.get("author") or ""),
            })
    out = "\n".join(json.dumps(r, sort_keys=True) for r in records)
    if out:
        out += "\n"
    if len(out.encode()) > MAX_OUT_BYTES:
        raise SystemExit("conversion output too large (max %d bytes)" % MAX_OUT_BYTES)
    if args.out == "-":
        sys.stdout.write(out)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(out)


if __name__ == "__main__":
    main()
