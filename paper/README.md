# Dataset-critique paper: reproduction
1. `python paper/census.py <rba-dataset.zip> paper/census.json`  (full 31.3M-row audit, ~4 min)
2. Run `ml/preprocess.py` (sample with full histories), then
   `REPEATS=3 python paper/models.py <work dir> paper/models.json`  (~25 min on 4 vCPU)
Outputs: `census.json` (Section 3), `models.json` (Sections 4-5).
