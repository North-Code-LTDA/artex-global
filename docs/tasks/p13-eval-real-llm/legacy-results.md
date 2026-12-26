# P13 real-LLM eval — arm legacy

- generated_at: 2026-12-26T22:26:42Z
- provider: OpenCode Go - DeepSeek V4.1 Flash (Max) / deepseek-v4.1-flash
- calibration: campaign=1000000000 task=100000000/10800s deep=50000000/7200s timeout_override=480
- totals: tasks=3 tokens=30545442 calls=247 findings=21 verified=6 wall_ms=1697891

| lab | seed | task | status | stop | tokens | calls | wall_s | findings | verified |
|---|---:|---:|---|---|---:|---:|---:|---:|---:|
| juice | 1 | 8 | timeout | - | 9287684 | 73 | 571.5 | 9 | 0 |
| dvwa | 1 | 9 | timeout | - | 3555109 | 53 | 525.6 | 6 | 6 |
| webgoat | 1 | 10 | timeout | - | 17702649 | 121 | 600.7 | 6 | 0 |

## Role totals

| role | calls | tokens | latency_ms_sum |
|---|---:|---:|---:|
| worker | 226 | 29787225 | 1260787 |
| planner | 12 | 697166 | 310904 |
| goals | 9 | 61051 | 32527 |
