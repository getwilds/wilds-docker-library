# MultiSuSiE

This directory contains Docker images for [MultiSuSiE](https://github.com/jordanero/MultiSuSiE), a multi-ancestry extension of the Sum of Single Effects (SuSiE) model for statistical fine-mapping of GWAS data across populations.

## Available Versions

- `latest` ( [Dockerfile](https://github.com/getwilds/wilds-docker-library/blob/main/multisusie/Dockerfile_latest) | [Vulnerability Report](https://github.com/getwilds/wilds-docker-library/blob/main/multisusie/CVEs_latest.md) )
- `1.0` ( [Dockerfile](https://github.com/getwilds/wilds-docker-library/blob/main/multisusie/Dockerfile_1.0) | [Vulnerability Report](https://github.com/getwilds/wilds-docker-library/blob/main/multisusie/CVEs_1.0.md) )

Upstream does not publish releases or tags. Version `1.0` is the version declared in its `pyproject.toml`, built from commit [`a89e091`](https://github.com/jordanero/MultiSuSiE/commit/a89e091d45297d983118438f116c3eb5bc1219ed).

## Platform Availability

Images are available for `linux/amd64` and `linux/arm64`.

## Image Details

These Docker images are built from the Python 3.11 slim image and include:

- MultiSuSiE v1.0: Multi-ancestry fine-mapping from summary statistics and LD matrices, or from individual-level data
- NumPy v1.26.4: Array operations (kept below 2.0, following upstream's note that it uses less memory)
- SciPy v1.17.1: Optimization and statistics routines
- Numba v0.68.1: Just-in-time compilation
- tqdm v4.70.1: Progress bars
- curl: Downloading scripts at runtime, as done in WILDS WDL Library workflows

The images are designed to be minimal and focused on MultiSuSiE with its essential dependencies. MultiSuSiE is a Python library with no command-line interface, so you use it from your own Python scripts. pandas and Jupyter, which upstream uses for its example notebook, are not included.

## Citation

If you use MultiSuSiE in your research, please cite the original authors:

```
Rossen, J., Shi, H., Strober, B.J. et al. (2026). MultiSuSiE improves multi-ancestry
fine-mapping in All of Us whole-genome sequencing data. Nature Genetics, 58, 67-76.
https://doi.org/10.1038/s41588-025-02450-5
```

**Tool homepage:** https://github.com/jordanero/MultiSuSiE

MultiSuSiE itself is distributed under the [GPL-3.0 license](https://github.com/jordanero/MultiSuSiE/blob/main/LICENSE).

## Usage

### Docker

```bash
# Pull the latest version
docker pull getwilds/multisusie:latest

# Or pull a specific version
docker pull getwilds/multisusie:1.0

# Alternatively, pull from GitHub Container Registry
docker pull ghcr.io/getwilds/multisusie:latest
```

### Singularity/Apptainer

```bash
# Pull the latest version
apptainer pull docker://getwilds/multisusie:latest

# Or pull a specific version
apptainer pull docker://getwilds/multisusie:1.0

# Alternatively, pull from GitHub Container Registry
apptainer pull docker://ghcr.io/getwilds/multisusie:latest
```

### Example Commands

Save a script such as `finemap.py` alongside your inputs. This one expects, for each of two populations, a tab-delimited file of effect sizes and standard errors (two columns, no header) and an LD correlation matrix with variants in the same order:

```python
import numpy as np
import MultiSuSiE

populations = ["EUR", "AFR"]
sample_sizes = [50000, 20000]

stats = [np.loadtxt(f"{pop}.sumstats.tsv") for pop in populations]
ld = [np.loadtxt(f"{pop}.ld.tsv") for pop in populations]

fit = MultiSuSiE.multisusie_rss(
    b_list=[s[:, 0] for s in stats],
    s_list=[s[:, 1] for s in stats],
    R_list=ld,
    varY_list=[1.0, 1.0],  # phenotypic variance in each population
    population_sizes=sample_sizes,
)

np.savetxt("pip.tsv", fit.pip)
```

```bash
# Run the script with Docker
docker run --rm -v /path/to/data:/data getwilds/multisusie:latest \
  python finemap.py

# Show the full documentation of the main function
docker run --rm getwilds/multisusie:latest \
  python -c "import MultiSuSiE; help(MultiSuSiE.multisusie_rss)"

# Alternatively using Apptainer
apptainer run --bind /path/to/data:/data --pwd /data docker://getwilds/multisusie:latest \
  python finemap.py

# ... or a local SIF file via Apptainer
apptainer run --bind /path/to/data:/data --pwd /data multisusie_latest.sif \
  python finemap.py
```

## Important Notes

### Numba cache directory

Numba writes compiled functions to a cache on disk. If the container has no writable location for it, for example with `docker run --user` and no writable home directory, `import MultiSuSiE` fails with `RuntimeError: cannot cache function ... no locator available`. Point `NUMBA_CACHE_DIR` at a writable directory:

```bash
docker run --rm --user "$(id -u):$(id -g)" -e NUMBA_CACHE_DIR=/tmp/numba_cache \
  -v /path/to/data:/data getwilds/multisusie:latest python finemap.py
```

### Memory usage

Setting `low_memory_mode=True` in `multisusie_rss` substantially reduces runtime and memory use, but it modifies your input arrays in place.

## Dockerfile Structure

The Dockerfile follows these main steps:

1. Uses Python 3.11 slim as the base image
2. Adds metadata labels for documentation and attribution
3. Installs curl with a pinned version
4. Downloads the MultiSuSiE source at a pinned commit
5. Installs MultiSuSiE and pinned dependencies via pip with `--no-cache-dir`
6. Runs the upstream example script as a smoke test
7. Removes the downloaded source and sets `/data` as the working directory

## Security Scanning and CVEs

These images are regularly scanned for vulnerabilities using Docker Scout. However, due to the nature of bioinformatics software and their dependencies, some Docker images may contain components with known vulnerabilities (CVEs).

**Use at your own risk**: While we strive to minimize security issues, these images are primarily designed for research and analytical workflows in controlled environments.

For the latest security information about this image, please check the `CVEs_*.md` files in [this directory](https://github.com/getwilds/wilds-docker-library/blob/main/multisusie), which are automatically updated through our GitHub Actions workflow. If a particular vulnerability is of concern, please file an [issue](https://github.com/getwilds/wilds-docker-library/issues) in the GitHub repo citing which CVE you would like to be addressed.

## Source Repository

These Dockerfiles are maintained in the [WILDS Docker Library](https://github.com/getwilds/wilds-docker-library) repository.
