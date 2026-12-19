| Detector | Precision | Recall | F1 | PR-AUC | False alerts/day | discovery | evasion | exfiltration | hijack | low-and-slow | persistence |
|---|---|---|---|---|---|---|---|---|---|---|---|
| rules | 1.0 | 0.875 | 0.933 | - | 0.0 | yes | yes | yes | yes | yes | yes |
| isolation forest | 0.6 | 0.375 | 0.462 | 0.472 | 0.29 | yes | no | yes | no | no | no |
| per-identity baseline | 0.7 | 0.875 | 0.778 | 0.854 | 0.43 | yes | yes | yes | yes | no | yes |
| ensemble (forest + baseline) | 0.5 | 0.875 | 0.636 | 0.821 | 1.0 | yes | yes | yes | yes | no | yes |
| rules + ensemble | 0.533 | 1.0 | 0.696 | - | 1.0 | yes | yes | yes | yes | yes | yes |
