This adapter repository is Apache-2.0 for Securenetes' own driver (`sigma_convert.py`) and Dockerfile.
It installs and runs the following unmodified tools, each under its own licence:

- sigma-cli 3.1.0 — LGPL-2.1-or-later — https://github.com/SigmaHQ/sigma-cli
- pySigma 1.5.1 — LGPL-2.1-or-later — https://github.com/SigmaHQ/pySigma
- pysigma-backend-splunk 2.1.0 — LGPL-2.1-or-later — https://github.com/SigmaHQ/pySigma-backend-splunk
- pysigma-backend-elasticsearch 2.1.1 — LGPL-3.0-only — https://github.com/SigmaHQ/pySigma-backend-elasticsearch
- pysigma-backend-kusto 1.0.1 — LGPL-3.0-only — https://github.com/AttackIQ/pySigma-backend-kusto
- python:3.12-slim-bookworm base image — PSF-2.0
