# Detector evaluation (M06-05)

**SYNTHETIC data only. These numbers say nothing about real traffic.** The test scenarios are new, but they come from the same story generators as the training data, so the results are optimistic.

300 scenarios, 120 of them attacks. Training seed 42, test seed 2027. A scenario counts as flagged if anything in it raises an alert. To repeat: `python -m blue.evaluation`.

## Detectors at the default settings

| Detector | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy | False alarms |
|---|---|---|---|---|---|---|---|---|---|
| Rules | 60 | 167 | 13 | 60 | 0.822 | 0.500 | 0.622 | 0.757 | 0.072 |
| Model | 79 | 169 | 11 | 41 | 0.878 | 0.658 | 0.752 | 0.827 | 0.061 |
| Rules or model | 119 | 156 | 24 | 1 | 0.832 | 0.992 | 0.905 | 0.917 | 0.133 |
| Rules and model | 20 | 180 | 0 | 100 | 1.000 | 0.167 | 0.286 | 0.667 | 0.000 |

## By operating system (rules or model)

| Logins from | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy | False alarms |
|---|---|---|---|---|---|---|---|---|---|
| linux | 60 | 76 | 14 | 0 | 0.811 | 1.000 | 0.896 | 0.907 | 0.156 |
| windows | 59 | 80 | 10 | 1 | 0.855 | 0.983 | 0.915 | 0.927 | 0.111 |

## By story: scenarios flagged

| Story | Label | Rules | Model | Either | Of |
|---|---|---|---|---|---|
| office_work | Benign | 0 | 0 | 0 | 20 |
| cdn_lookups | Benign | 0 | 7 | 7 | 20 |
| forgotten_password | Benign | 0 | 0 | 0 | 20 |
| broken_job | Benign | 0 | 0 | 0 | 20 |
| shared_gateway | Benign | 13 | 0 | 13 | 20 |
| admin_maintenance | Benign | 0 | 4 | 4 | 20 |
| monitoring | Benign | 0 | 0 | 0 | 20 |
| dns_tunnel | Malicious | 0 | 19 | 19 | 20 |
| password_guessing | Malicious | 0 | 20 | 20 | 20 |
| password_spraying | Malicious | 20 | 20 | 20 | 20 |
| lateral_movement | Malicious | 0 | 20 | 20 | 20 |
| kerberoasting | Malicious | 20 | 0 | 20 | 20 |
| normal_tickets | Benign | 0 | 0 | 0 | 20 |
| arp_spoofing | Malicious | 20 | 0 | 20 | 20 |
| replaced_network_card | Benign | 0 | 0 | 0 | 20 |

## Trade-off: model threshold

| Threshold | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy | False alarms |
|---|---|---|---|---|---|---|---|---|---|
| 0.2 | 80 | 140 | 40 | 40 | 0.667 | 0.667 | 0.667 | 0.733 | 0.222 |
| 0.3 | 80 | 153 | 27 | 40 | 0.748 | 0.667 | 0.705 | 0.777 | 0.150 |
| 0.4 | 80 | 164 | 16 | 40 | 0.833 | 0.667 | 0.741 | 0.813 | 0.089 |
| 0.5 | 79 | 169 | 11 | 41 | 0.878 | 0.658 | 0.752 | 0.827 | 0.061 |
| 0.6 | 78 | 173 | 7 | 42 | 0.918 | 0.650 | 0.761 | 0.837 | 0.039 |
| 0.7 | 76 | 175 | 5 | 44 | 0.938 | 0.633 | 0.756 | 0.837 | 0.028 |
| 0.8 | 76 | 178 | 2 | 44 | 0.974 | 0.633 | 0.768 | 0.847 | 0.011 |
| 0.9 | 69 | 180 | 0 | 51 | 1.000 | 0.575 | 0.730 | 0.830 | 0.000 |

## Trade-off: different users before the spraying rule fires (rules only)

| Users | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy | False alarms |
|---|---|---|---|---|---|---|---|---|---|
| 2 | 60 | 162 | 18 | 60 | 0.769 | 0.500 | 0.606 | 0.740 | 0.100 |
| 3 | 60 | 167 | 13 | 60 | 0.822 | 0.500 | 0.622 | 0.757 | 0.072 |
| 4 | 60 | 173 | 7 | 60 | 0.896 | 0.500 | 0.642 | 0.777 | 0.039 |
| 5 | 60 | 176 | 4 | 60 | 0.938 | 0.500 | 0.652 | 0.787 | 0.022 |
| 6 | 59 | 178 | 2 | 61 | 0.967 | 0.492 | 0.652 | 0.790 | 0.011 |
| 8 | 58 | 179 | 1 | 62 | 0.983 | 0.483 | 0.648 | 0.790 | 0.006 |
| 10 | 56 | 180 | 0 | 64 | 1.000 | 0.467 | 0.636 | 0.787 | 0.000 |

A lower threshold finds more attacks and raises more false alarms. The defaults were chosen before this test and were not tuned on it.
