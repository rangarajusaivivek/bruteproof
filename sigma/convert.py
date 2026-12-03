#!/usr/bin/env python3
"""Load every Sigma rule in this folder as one collection (so correlation
references resolve), convert to Splunk SPL with pySigma, and write
splunk/sigma_converted.spl. Fails loudly if any rule does not convert."""
from pathlib import Path

from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule

here = Path(__file__).parent
col = SigmaCollection.load_ruleset([str(here)])
queries = SplunkBackend().convert(col)  # one query per generated correlation
assert len(queries) == len([r for r in col if isinstance(r, SigmaCorrelationRule)]) - 1, queries

out = ["``` Auto-converted by pySigma (sigma/convert.py) -- regenerate, do not hand-edit. ```",
       "``` Prepend: index=linux sourcetype=linux_secure  (the Sigma logsource has no Splunk mapping here). ```",
       "``` CAVEAT: pySigma's Splunk 'stats' method uses FIXED bins (bin _time span=...), not rolling windows. ```",
       "``` See detection/fixed_bin_check.py for what that costs on the test data. ```", ""]
names = [r.title for r in col if isinstance(r, SigmaCorrelationRule) and r.name != "ssh_three_failures_60m"]
for title, q in zip(names, queries):
    out += [f"``` {title} ```", q.strip(), ""]
    print("converted:", title)
(here.parent / "splunk" / "sigma_converted.spl").write_text("\n".join(out))
