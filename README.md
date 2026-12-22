# securenetes-sigma-cli

Securenetes' detection-as-code adapter: [sigma-cli](https://github.com/SigmaHQ/sigma-cli) 3.1.0 with the
Splunk, Elasticsearch and Microsoft Sentinel backends, and a thin bounded driver that reads a folder of
Sigma rules and writes one JSON record per (rule, backend).

Built and used by Securenetes only as an unmodified, pinned container (no code is linked into the Go
binary). Versions are exact:

- sigma-cli 3.1.0 (LGPL-2.1-or-later)
- pysigma 1.5.1 (LGPL-2.1-or-later)
- pysigma-backend-splunk 2.1.0 (LGPL-2.1-or-later)
- pysigma-backend-elasticsearch 2.1.1 (LGPL-3.0-only)
- pysigma-backend-kusto 1.0.1 (LGPL-3.0-only)
- python:3.12-slim-bookworm base (PSF-2.0)

Usage:

```
docker run --rm -v "$PWD/rules:/rules:ro" -v "$PWD/out:/out:rw" \
  ghcr.io/mzpworkspace/securenetes-sigma-cli:<pinned> \
  --rules /rules --out /out/conversions.jsonl --backends splunk,elastic,sentinel
```

The driver is `sigma_convert.py`. It converts with sigma-cli itself; it never re-implements a query.
