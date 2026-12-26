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
The model is trained when needed (a few seconds) and not saved to a file.

## Dataset
30 scenarios of each story, 330 in total. They are written as log lines and read by the real collectors.

| Attack | Stories labelled Malicious | Benign lookalikes |
|---|---|---|
| DNS tunnelling | `dns_tunnel` | `cdn_lookups` |
| Authentication bursts | `password_guessing`, `password_spraying` | `forgotten_password`, `broken_job`, `shared_gateway` |
| Lateral movement | `lateral_movement` | `admin_maintenance`, `monitoring` |

`office_work` is ordinary benign activity. 70% of the scenarios of every story are for training and 30% for testing.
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
