#!/usr/bin/env python3
"""Load every Sigma rule in this folder (and windows/) as one collection, so
correlation references resolve, convert to Splunk SPL with pySigma, and write
splunk/sigma_converted.spl. Fails loudly if a rule does not convert."""
from pathlib import Path

from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection

here = Path(__file__).parent
col = SigmaCollection.load_ruleset([str(here)])
col.resolve_rule_references()
# Rules nothing else references are the detections; referenced ones are building blocks.
generated = [r for r in col if not r._backreferences]
queries = SplunkBackend().convert(col)
assert len(queries) == len(generated), (len(queries), len(generated))

out = ["``` Auto-converted by pySigma (sigma/convert.py) -- regenerate, do not hand-edit. ```",
       "``` Prepend the index/sourcetype (the Sigma logsources have no Splunk mapping here). ```",
       "``` CAVEAT: pySigma's Splunk 'stats' method uses FIXED bins (bin _time span=...), not rolling windows. ```",
       "``` detection/fixed_bin_check.py measures what that costs. The validated searches are in detections.spl. ```", ""]
for rule, q in zip(generated, queries):
    out += [f"``` {rule.title} [{rule.level}] ```", q.strip(), ""]
    print("converted:", rule.title)
(here.parent / "splunk" / "sigma_converted.spl").write_text("\n".join(out))
