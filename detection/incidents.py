"""Group alerts into incidents, so an analyst triages campaigns, not alerts.

Two paging alerts belong to the same incident when either
  * they share a source IP, or a target user (other than '*'), within `link_s`, or
  * they come from the same rule within `same_rule_s` of each other
    (a botnet that trips the dictionary rule from 25 IPs is one incident).
Union-find over those links; the incident takes the highest severity.
"""
from __future__ import annotations

from dataclasses import dataclass

SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Incident:
    alerts: list
    start: object
    end: object
    severity: str
    rules: list
    source_ips: int
    users: list


def correlate(alerts, link_s: int = 3600, same_rule_s: int = 1800, min_severity: str = "medium") -> list[Incident]:
    al = sorted([a for a in alerts if SEV_ORDER[a.severity] >= SEV_ORDER[min_severity]],
                key=lambda a: a.first_ts)
    parent = list(range(len(al)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def users(a):
        return {a.key[1]} if len(a.key) > 1 and a.key[1] != "*" else set()

    for i, a in enumerate(al):
        for j in range(i + 1, len(al)):
            b = al[j]
            gap = (b.first_ts - a.first_ts).total_seconds()
            if gap > max(link_s, same_rule_s):
                break
            linked = gap <= link_s and (a.ips & b.ips or users(a) & users(b))
            linked = linked or (a.rule == b.rule and gap <= same_rule_s)
            if linked:
                parent[find(j)] = find(i)

    groups: dict[int, list] = {}
    for i, a in enumerate(al):
        groups.setdefault(find(i), []).append(a)
    out = []
    for g in groups.values():
        out.append(Incident(
            alerts=g, start=min(a.first_ts for a in g), end=max(a.first_ts for a in g),
            severity=max((a.severity for a in g), key=SEV_ORDER.get),
            rules=sorted({a.rule for a in g}),
            source_ips=len(set().union(*(a.ips for a in g))),
            users=sorted(set().union(*(users(a) for a in g)))))
    return sorted(out, key=lambda x: x.start)
