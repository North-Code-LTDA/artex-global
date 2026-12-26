# P13 real-LLM eval — arm new-smoke

- generated_at: 2026-12-26T21:40:26Z
- provider: OpenCode Go - DeepSeek V4.1 Flash (Max) / deepseek-v4.1-flash
- calibration: campaign=1000000000 task=100000000/10800s deep=50000000/7200s timeout_override=480
- totals: tasks=3 tokens=37419867 calls=406 findings=16 verified=0 wall_ms=1757472

| lab | seed | task | status | stop | tokens | calls | wall_s | findings | verified |
|---|---:|---:|---|---|---:|---:|---:|---:|---:|
| juice | 1 | 5 | timeout | - | 7757686 | 68 | 615.8 | 5 | 0 |
| dvwa | 1 | 6 | timeout | - | 10385574 | 157 | 570.9 | 8 | 0 |
| webgoat | 1 | 7 | timeout | - | 19276607 | 181 | 570.8 | 3 | 0 |

## Role totals

| role | calls | tokens | latency_ms_sum |
|---|---:|---:|---:|
| worker | 362 | 35621593 | 2232345 |
| planner | 35 | 1714131 | 583909 |
| goals | 9 | 84143 | 67277 |
