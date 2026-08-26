# Archived legacy tooling

Contents here are **preserved but not part of the active product SBOM path** described in `skill.md` and the repo root `README.md`.

| File | Notes |
|------|--------|
| **`sbom_gen.py`** | Per-submodule SPDX generator using `spdx-tools` and the GitHub API. Different artifact shape than `tidepool_loop_sbom.py` / `ipa_sbom.py`. |
| **`requirements.txt`** | Python dependencies for `sbom_gen.py` only (`spdx-tools`, etc.). |

Install and run from the **repository root**:

```shell
pip3 install -r archive/requirements.txt
python3 archive/sbom_gen.py --help
```

Use a virtual environment if you prefer not to install into the system Python.
