"""Library inventory from lock files, manifests and jars (feature 0110, design §5.3).

Each ecosystem module is a pure parser; `shared.sbom.registry` maps file names to them in one
table. Standard library plus `pyyaml` only, so the offline runner can import it under
`python -I`.
"""
