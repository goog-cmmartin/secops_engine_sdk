"""Prune a YARA-L rule's outcome section to the custom-rule limit (20 outcome variables).

Curated rules may have more outcome variables than custom rules allow ("There cannot be more
than 20 outcome variables in the outcome section"): 2,958 of 5,897 Content Hub rules with visible
logic on gus-sdl (2027-01-02). Copying one into a custom rule needs a reliable prune:

1. Parse the outcome section into assignments (multi-line aware: brackets and strings tracked).
2. Build the dependency graph between outcome variables (``$result`` uses ``$tmp1``).
3. Required: variables the condition uses, ``$suppression_key`` when options set
   ``suppression_window``, ``$risk_score``, anything the caller names, and their dependencies.
4. Fill the remaining slots in a fixed priority: identity (victim, adversary, principal and target
   user and host), then ``$result``/``$result_time``/``$event_count``, then process command lines
   and paths, then the rest in original order. A variable goes in only with all its dependencies.
5. Record what was dropped in a comment; if the required set alone exceeds the limit, refuse.

Pure text processing: no API calls. Verify the result with ``rule.verify``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

CUSTOM_OUTCOME_LIMIT = 20
_SECTIONS = ("meta", "events", "match", "outcome", "condition", "options")
_SECTION_RE = re.compile(r"^\s*(meta|events|match|outcome|condition|options)\s*:\s*$")
_ASSIGN_RE = re.compile(r"^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)")
_VAR_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")

# Priority groups after the required set (regexes on the variable name, matched in order).
PRIORITY_GROUPS: Tuple[Tuple[str, ...], ...] = (
    (r"^victim_", r"^adversary_", r"^principal_(hostname|user|ip)", r"^target_(hostname|user|ip)"),
    (r"^result$", r"^result_time$", r"^event_count$"),
    (r"command_line", r"full_path", r"process"),
)


@dataclass
class OutcomeAssignment:
    name: str
    start: int  # line index in the rule text (inclusive)
    end: int  # line index (exclusive)
    expression: str
    deps: Set[str] = field(default_factory=set)


@dataclass
class PruneResult:
    changed: bool
    prunable: bool
    text: str
    total: int = 0
    kept: List[str] = field(default_factory=list)
    dropped: List[str] = field(default_factory=list)
    required: List[str] = field(default_factory=list)
    reason: str = ""


def _strip_comment(line: str) -> str:
    """Drops a // comment that is not inside a string literal."""
    out, quote = [], None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < len(line):
                out.append(line[i + 1])
                i += 1
            elif ch == quote:
                quote = None
        elif ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
        elif ch == "/" and line[i:i + 2] == "//":
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _depth_delta(line: str) -> int:
    depth, quote = 0, None
    code = _strip_comment(line)
    i = 0
    while i < len(code):
        ch = code[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in ("'", '"', "`"):
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        i += 1
    return depth


def section_bounds(lines: List[str]) -> Dict[str, Tuple[int, int]]:
    """Section name -> (first body line, end line exclusive), by top-level section headers."""
    heads = [(i, m.group(1)) for i, ln in enumerate(lines) if (m := _SECTION_RE.match(ln))]
    bounds: Dict[str, Tuple[int, int]] = {}
    for n, (i, name) in enumerate(heads):
        end = heads[n + 1][0] if n + 1 < len(heads) else len(lines)
        if name == "options" or n + 1 == len(heads):
            # the rule's closing brace ends the last section
            for j in range(end - 1, i, -1):
                if lines[j].strip() == "}":
                    end = j
                    break
        bounds[name] = (i + 1, end)
    return bounds


def parse_outcome(text: str) -> Tuple[List[str], Dict[str, Tuple[int, int]], List[OutcomeAssignment]]:
    lines = text.split("\n")
    bounds = section_bounds(lines)
    if "outcome" not in bounds:
        return lines, bounds, []
    start, end = bounds["outcome"]
    assigns: List[OutcomeAssignment] = []
    depth = 0
    cur: Optional[OutcomeAssignment] = None
    for i in range(start, end):
        line = lines[i]
        m = _ASSIGN_RE.match(line) if depth == 0 else None
        if m:
            if cur:
                cur.end = i
            cur = OutcomeAssignment(name=m.group(1), start=i, end=i + 1, expression="")
            assigns.append(cur)
        elif cur and depth == 0 and not line.strip():
            cur.end = i  # a blank line at depth 0 closes the assignment (kept as spacing)
            cur = None
        depth = max(0, depth + _depth_delta(line))
    if cur:
        cur.end = end
        while cur.end > cur.start + 1 and not lines[cur.end - 1].strip():
            cur.end -= 1
    names = {a.name for a in assigns}
    for a in assigns:
        body = "\n".join(_strip_comment(ln) for ln in lines[a.start:a.end])
        a.expression = body.split("=", 1)[1] if "=" in body else ""
        a.deps = {v for v in _VAR_RE.findall(a.expression) if v in names and v != a.name}
    return lines, bounds, assigns


def _closure(names: Iterable[str], graph: Dict[str, Set[str]]) -> Set[str]:
    seen: Set[str] = set()
    stack = list(names)
    while stack:
        n = stack.pop()
        if n in seen or n not in graph:
            continue
        seen.add(n)
        stack.extend(graph[n])
    return seen


def prune_outcomes(text: str, limit: int = CUSTOM_OUTCOME_LIMIT, keep: Iterable[str] = ()) -> PruneResult:
    """Prunes the outcome section to ``limit`` variables; ``keep`` names are always kept."""
    lines, bounds, assigns = parse_outcome(text)
    total = len(assigns)
    if total <= limit:
        return PruneResult(changed=False, prunable=True, text=text, total=total, kept=[a.name for a in assigns])
    graph = {a.name: a.deps for a in assigns}
    order = [a.name for a in assigns]
    roots: Set[str] = set()
    if "condition" in bounds:
        s, e = bounds["condition"]
        cond = "\n".join(_strip_comment(ln) for ln in lines[s:e])
        roots |= {v for v in _VAR_RE.findall(cond) if v in graph}
    if "options" in bounds:
        s, e = bounds["options"]
        if "suppression_window" in "\n".join(lines[s:e]) and "suppression_key" in graph:
            roots.add("suppression_key")
    roots |= {n for n in ("risk_score",) if n in graph}
    roots |= {k.lstrip("$") for k in keep if k.lstrip("$") in graph}
    required = _closure(roots, graph)
    if len(required) > limit:
        return PruneResult(changed=False, prunable=False, text=text, total=total, required=sorted(required),
                           reason=f"{len(required)} outcome variables are required (condition, risk score, "
                                  f"suppression, requested, and their dependencies); the limit is {limit}.")
    kept = set(required)

    def try_add(name: str) -> None:
        need = _closure([name], graph) - kept
        if len(kept) + len(need) <= limit:
            kept.update(need)

    for group in PRIORITY_GROUPS:
        for pattern in group:
            for name in order:
                if name not in kept and re.search(pattern, name):
                    try_add(name)
    for name in order:
        if name not in kept:
            try_add(name)
    dropped = [n for n in order if n not in kept]
    drop_lines: Set[int] = set()
    for a in assigns:
        if a.name in dropped:
            drop_lines.update(range(a.start, a.end))
    out: List[str] = []
    o_start = bounds["outcome"][0]
    indent = re.match(r"^(\s*)", lines[assigns[0].start]).group(1)  # type: ignore[union-attr]
    for i, line in enumerate(lines):
        if i == o_start:
            out.append(f"{indent}// curated_copy: dropped {len(dropped)} of {total} outcome variables "
                       f"(custom rules allow {limit}): " + ", ".join(f"${d}" for d in dropped))
        if i not in drop_lines:
            out.append(line)
    return PruneResult(changed=True, prunable=True, text="\n".join(out), total=total,
                       kept=[n for n in order if n in kept], dropped=dropped, required=sorted(required))
