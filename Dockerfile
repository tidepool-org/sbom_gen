FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates gh \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/sbom_gen

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY sbom_common.py unified_sbom.py tidepool_loop_sbom.py ipa_sbom.py vuln_coverage.py lifecycle.py validate_bundle.py lifecycle_export.py ./
COPY docker/entrypoint.sh /usr/local/bin/sbom-run

RUN chmod +x /usr/local/bin/sbom-run \
    && chmod +x /opt/sbom_gen/tidepool_loop_sbom.py /opt/sbom_gen/unified_sbom.py /opt/sbom_gen/ipa_sbom.py

ENTRYPOINT ["/usr/local/bin/sbom-run"]
