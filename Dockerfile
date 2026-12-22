# Securenetes' sigma-cli adapter: Sigma rules converted for Splunk, Elastic and Microsoft Sentinel.
# Built from this pinned recipe; the scanner catalog pins the commit of this file (internal/scanners/catalog/47-t55.yaml).
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

# sigma-cli (LGPL-2.1-or-later), pySigma and the three backends, every version exact.
# Licences are read in internal/detect/rules/SOURCES.md (in the Securenetes repository); each tool runs unmodified in this container.
RUN pip install --no-cache-dir \
        sigma-cli==3.1.0 \
        pysigma==1.5.1 \
        pysigma-backend-splunk==2.1.0 \
        pysigma-backend-elasticsearch==2.1.1 \
        pysigma-backend-kusto==1.0.1 \
    && rm -rf /root/.cache/pip

COPY sigma_convert.py /opt/securenetes/sigma_convert.py
ENTRYPOINT ["python3", "/opt/securenetes/sigma_convert.py"]
