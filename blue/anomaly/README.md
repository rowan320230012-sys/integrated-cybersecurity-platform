# Behavioural model (M06-02), Member 3

A Random Forest that calls what one address did in five minutes `Benign` or `Malicious`, with a confidence score.
**Everything here was trained and tested on synthetic data. The results say nothing about real traffic.**

| File | Purpose |
|---|---|
| `features.py` | events to 14 numbers per address and time window |
| `dataset.py` | synthetic labelled scenarios, and the split into training and testing |
| `model.py` | `train()` and `predict()` |

## Run (from the repository root)
`python -m pip install -r blue/requirements-dev.txt`, then:
```
python -m blue.anomaly             # train, then test on scenarios the model has not seen
python -m blue.anomaly --save blue_output/model      # train, validate, test and save
python -m blue.soc run --auth blue/samples/auth.log --provenance synthetic --model blue_output/model
python -m pytest -q blue
```
```python
from blue.anomaly import extract_features
from blue.anomaly.dataset import build_dataset, split_scenarios
from blue.anomaly.model import predict, train

training, testing = split_scenarios(build_dataset())
model = train(training)
predictions = predict(model, extract_features(events))   # Prediction(label="Malicious", confidence=0.93)
```
`pipeline.py` saves the model (`model.joblib`) with its results (`model.json`) and loads it again:
```python
from blue.anomaly.pipeline import load, malicious_scores, run, save
```
It refuses a file that was changed, or one from other features or another scikit-learn version. Loading a joblib file can
run code, so load only models you trained yourself.

| Set | Scenarios | Used for |
|---|---|---|
| Training | 231 (70% of seed 42) | learning |
| Validation | 99 (the other 30%) | suggesting the threshold: 0.35 has the best F1. The default stays 0.5, which raises fewer false alarms |
| Test | 220 new ones (seed 2027, half with Windows logins) | the final numbers, never for choosing anything |

Results of single five-minute windows at 0.5: validation precision 0.909, recall 0.879, F1 0.894; test precision 0.908, recall 0.945,
F1 0.926 (188 found, 11 missed, 19 false alarms, 385 correct). Kerberoasting and ARP are not in these numbers, because the model has no
feature for them. The [evaluation](../evaluation/RESULTS.md) counts whole cases and includes them, so its recall is lower.
`check_data` stops the training if a value is not a number, a label is missing or a scenario is in two sets.

## Dataset
For training and validation: 30 scenarios of each story, 330 in total. They are written as log lines and read by the real collectors.

| Attack | Stories labelled Malicious | Benign lookalikes |
|---|---|---|
| DNS tunnelling | `dns_tunnel` | `cdn_lookups` |
| Authentication bursts | `password_guessing`, `password_spraying` | `forgotten_password`, `broken_job`, `shared_gateway` |
| Lateral movement | `lateral_movement` | `admin_maintenance`, `monitoring` |

`office_work` is ordinary benign activity. 70% of the scenarios of every story are for training and 30% for validation.
A scenario is never divided. The seed is 42 for the data, the split and the model.

The model gets only `FeatureRow.vector()`: no address, user, time, provenance, run ID or scenario name.

## Limitations
- **It recognises the stories it was trained on, not new attacks.** When we left a whole story out of training, the model
  missed all of `dns_tunnel`, `password_guessing` and `lateral_movement`, and most of `password_spraying`. It also
  called most `cdn_lookups` malicious. Testing uses other scenarios of the *same* stories, so its results are optimistic.
- Small attacks can be missed: the spray in the bundled Windows sample (3 users, 3 failures) is called Benign here.
  The M06-01 rule does find it, so use both.
- DNS tunnels and content-delivery lookups are the hardest to tell apart.
- The confidence is the average vote of the trees. It is not calibrated: 0.9 does not mean "right 9 times out of 10".
- Every scenario starts without history, so the first window sees every host as new (`lat_new_targets`).
- All logins in the dataset are written as Linux SSH lines. Windows logins give the same features but were not used.
- Precision and recall on new synthetic scenarios are in [evaluation](../evaluation/RESULTS.md) (M06-05). Real lab data
  is still needed.
- The rows are not one to one (601 benign, 289 malicious in all scenarios). Training uses `class_weight="balanced"`, so both
  classes count the same.
