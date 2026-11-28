# Before / after metrics

All numbers come from the synthetic lab (`python -m itk.metrics`), scored against
`synthetic/output/ground_truth.json`. Never paste numbers from real client environments.

## How it's measured

- **Alert volume:** rows returned by the naive vs tuned rule over the 7-day synthetic window,
  per tenant.
- **Precision / recall:** each alert is matched to a labelled scenario. Alerts matching
  nothing count as false positives (unlabelled noise).
- **Analyst time (estimate):** volume × minutes per alert. The minutes are *assumptions* in
  `itk/metrics.py`, labelled as such. Replace them with your own timings from manual dry-runs
  during the live trial.

## Results

<!-- generated: paste the output of `python -m itk.metrics --markdown` here -->
*Not generated yet (Phase 1).*
