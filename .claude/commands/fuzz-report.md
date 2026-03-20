---
description: "Parse the latest fuzz run output and print a summary"
argument-hint: "[output-dir]"
allowed-tools: ["Bash", "Read", "Glob"]
---

Parse the latest fuzzing run log and print a markdown summary.

**Output directory (optional):** `$ARGUMENTS` — defaults to searching for the most recently modified `fuzz_events.jsonl` under the workspace.

## Steps

1. **Locate the log file:**
   - If `$ARGUMENTS` is given, use `$ARGUMENTS/fuzz_events.jsonl`.
   - Otherwise find the most recently modified `fuzz_events.jsonl`:
     ```bash
     find /home/martink/Source/repos/pycardano_workspace -name "fuzz_events.jsonl" \
       -printf "%T@ %p\n" | sort -n | tail -1 | awk '{print $2}'
     ```

2. **Parse and summarise** with Python:
   ```bash
   .venv/bin/python3 - <<'EOF'
   import json, sys, collections
   path = sys.argv[1]
   events = [json.loads(l) for l in open(path) if l.strip()]
   total = len(events)
   accepted = sum(1 for e in events if e["accepted"])
   interesting = sum(1 for e in events if e["interesting"])
   by_cat = collections.Counter(e["category"] for e in events)
   print(f"Total: {total}  Accepted: {accepted}  Interesting: {interesting}")
   print("\nBy category:")
   for cat, n in by_cat.most_common():
       print(f"  {cat}: {n}")
   if interesting:
       print("\nInteresting events:")
       for e in events:
           if e["interesting"]:
               print(f"  [{e['subcategory']}] accepted={e['accepted']} reason={e['rejection_reason']!r}")
   EOF
   ```
   Pass the located path as the argument.

3. Display the output as a formatted markdown report.
   Flag any `accepted=True` events prominently — these represent unexpected node behaviour.
