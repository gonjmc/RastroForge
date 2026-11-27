# Architecture — v0.1

```text
CSV input
   |
   v
reader.py   -> strict field, IP and timezone validation
   |
   v
detector.py -> deduplicate -> sort -> group by username and IP -> sliding window
   |
   v
Alert model -> terminal summary / optional JSON report
```

The detection engine works independently of the CLI so it can later be called from FastAPI without rewriting it.

## AUTH-001 rule

**Condition:** >= 5 `login_failed` records for the same (username, source IP) within 300 seconds, inclusive. The threshold/window can be configured.

**Evidence:** The five triggering event IDs, timestamps of the oldest/newest triggering evidence, username and source IP.

**Limitations:** A series of failures alone does not establish malicious intent. A successful login does not currently reset the window. Username casing is preserved. The engine is batch-based, not streaming. These choices must be revisited before production use.
