# securenetes-sigma-cli

**Securenetes' detection-as-code adapter: Sigma rules converted into Splunk, Elastic and Microsoft Sentinel queries
by the real [sigma-cli](https://github.com/SigmaHQ/sigma-cli), in one pinned container.**

> [!TIP]
> **SOLUTION:** mount a folder of Sigma rules, run the container, and get one JSON record per rule and backend with
> the ready-to-use query for each SIEM.

Securenetes is one product built to face every attack and to prove its defences catch it. This adapter gives it the
detection side of the world's shared rule language: every Sigma rule becomes a working query for the SIEM a company
already runs.

## Why it exists

Detection teams write rules once in Sigma and run them in many SIEMs. Securenetes needs those queries to check that a
detection fires when an attack is replayed on the mirror. This adapter gives it every query exactly as sigma-cli
writes it, so Securenetes never re-implements a query language.

## How it works

```mermaid
flowchart LR
  R["/rules<br/>Sigma YAML, read-only"] --> D["sigma_convert.py<br/>bounded driver"]
  D --> S["sigma-cli + pySigma backends<br/>unmodified"]
  S --> O["/out/conversions.jsonl<br/>one record per rule × backend"]
```

The driver walks the rules folder, keeps only real Sigma rules (a mapping with `title`, `logsource` and
`detection`), and asks sigma-cli to convert each one for the backends you choose:

| Backend | Query language |
|---|---|
| `splunk` | Splunk SPL |
| `elastic` | Elasticsearch Lucene |
| `sentinel` | Microsoft Sentinel KQL |

Each output record carries `backend`, `rule`, `title`, `level`, the ATT&CK `techniques`, the `query` and the `source`
file. The driver is bounded: at most 2,000 candidate files, 500 rules, 1 MiB per rule, 8 MiB of output and 20 seconds
per conversion.

Securenetes runs this image as an unmodified, digest-pinned adapter. No code from it is linked into the Securenetes
binary.

## Quick start

```sh
docker build -t securenetes-sigma-cli .
docker run --rm --network none \
  -v "$PWD/rules:/rules:ro" -v "$PWD/out:/out:rw" \
  securenetes-sigma-cli \
  --rules /rules --out /out/conversions.jsonl --backends splunk,elastic,sentinel
```

## Configuration

| Flag | What it sets |
|---|---|
| `--rules DIR` | the folder of Sigma rules (required) |
| `--out FILE` | where the JSON Lines output is written (required) |
| `--backends LIST` | any of `splunk`, `elastic`, `sentinel`, comma-separated (default: all three) |

## Project layout

```
Dockerfile          the image: a pinned Python base, sigma-cli and the three pySigma backends at exact versions
sigma_convert.py    the bounded driver and the container's entry point
LICENSES.md         every bundled tool, its licence and its source
```

## Licence and contact

Securenetes' own files here (`sigma_convert.py` and the `Dockerfile`) are Apache-2.0. sigma-cli, pySigma and the
backends run unmodified under their own LGPL licences, listed with their sources in [LICENSES.md](LICENSES.md).

Part of [Securenetes](https://github.com/Ideolect/Securenetes) by [Ideolect](https://github.com/Ideolect) ·
[mhdali@storive.in](mailto:mhdali@storive.in)
