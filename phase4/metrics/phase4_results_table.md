# Phase 4 Result Summary

| Stage | Detected / expected | Coverage | 95% Wilson interval | Median delay | P95 delay |
|---|---:|---:|---:|---:|---:|
| zeek | 90 / 90 | 100.00% | 95.91-100.00% | 0.003 s | 0.005 s |
| suricata | 90 / 90 | 100.00% | 95.91-100.00% | 0.007 s | 0.009 s |
| wazuh | 90 / 90 | 100.00% | 95.91-100.00% | 0.962 s | 1.855 s |
| shuffle | 90 / 90 | 100.00% | 95.91-100.00% | 25.075 s | 54.525 s |
| response_add | 30 / 30 | 100.00% | 88.65-100.00% | 321.263 s | 372.889 s |
| response_remove | 30 / 30 | 100.00% | 88.65-100.00% | 324.281 s | 375.906 s |

| Negative-control stage | False positives / controls | Rate | 95% Wilson upper bound |
|---|---:|---:|---:|
| suricata | 0 / 30 | 0.00% | 11.35% |
| wazuh | 0 / 30 | 0.00% | 11.35% |
| shuffle | 0 / 30 | 0.00% | 11.35% |
| response_add | 0 / 30 | 0.00% | 11.35% |
