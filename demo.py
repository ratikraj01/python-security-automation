# AI-assisted educational portfolio demo; independently review before operational use.
"""Offline IOC normalization and deduplication utility.
Run: python demo.py [--self-test] [--input FILE]
Input: one IP address, domain, or SHA-256 digest per line. No network lookups.
"""
import argparse
import ipaddress
import json
import re
import unittest
from pathlib import Path

LABEL=re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
HEX=re.compile(r"^[a-f0-9]{64}$")
def classify(raw):
    value=raw.strip().lower()
    if not value or value.startswith("#"):
        return None
    try:
        return ("ip",str(ipaddress.ip_address(value)))
    except ValueError:
        pass
    if HEX.fullmatch(value):
        return ("sha256",value)
    value=value.rstrip(".")
    labels=value.split(".")
    if (2<=len(labels) and len(value)<=253 and all(LABEL.fullmatch(x) for x in labels)
            and re.search(r"[a-z]",labels[-1])):
        return ("domain",value)
    return ("invalid",raw.strip())

def normalize(lines):
    valid, invalid=set(),set()
    for line in lines:
        result=classify(line)
        if result:
            (invalid if result[0]=="invalid" else valid).add(result)
    return {"indicators":[{"type":t,"value":v} for t,v in sorted(valid)],
            "rejected":[v for _,v in sorted(invalid)],
            "note":"Syntax normalization only; no maliciousness assessment."}

class Tests(unittest.TestCase):
    def test_dedup(self):
        self.assertEqual(normalize(["Example.TEST.","example.test"])["indicators"],[{"type":"domain","value":"example.test"}])
    def test_ip(self):
        self.assertEqual(classify("2001:0db8::1"),("ip","2001:db8::1"))
    def test_hash(self):
        self.assertEqual(classify("A"*64),("sha256","a"*64))
    def test_invalid(self):
        self.assertEqual(normalize(["http://example.test","999.1.1.1","# comment"])["rejected"],["999.1.1.1","http://example.test"])

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--input",type=Path)
    a=p.parse_args()
    if a.self_test:
        unittest.main(argv=["demo"],verbosity=2)
    else:
        data=a.input.read_text(encoding="utf-8").splitlines() if a.input else ["Example.TEST.","example.test","192.0.2.8","a"*64,"invalid entry"]
        print(json.dumps(normalize(data),indent=2))
