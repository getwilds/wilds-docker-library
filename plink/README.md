# PLINK

This directory contains Docker images for [PLINK 2](https://www.cog-genomics.org/plink/2.0/), a comprehensive, high-performance toolset for whole-genome association analysis and population genetics. It handles genotype QC, filtering, format conversion (PLINK 1 binary, PGEN, VCF, BGEN), relatedness and PCA, and GWAS regression. Official documentation: https://www.cog-genomics.org/plink/2.0/

## Available Versions

- `latest` ( [Dockerfile](https://github.com/getwilds/wilds-docker-library/blob/main/plink/Dockerfile_latest) | [Vulnerability Report](https://github.com/getwilds/wilds-docker-library/blob/main/plink/CVEs_latest.md) )
- `2.0.0-b.1.6` ( [Dockerfile](https://github.com/getwilds/wilds-docker-library/blob/main/plink/Dockerfile_2.0.0-b.1.6) | [Vulnerability Report](https://github.com/getwilds/wilds-docker-library/blob/main/plink/CVEs_2.0.0-b.1.6.md) )

## Image Details

These Docker images are built from Ubuntu 24.04 and include:

- PLINK v2.0.0-b.1.6 (stable build, 8 Dec 2026): installed as `plink2`.

The image installs the official pre-built Linux binaries from the upstream GitHub release, verified against pinned SHA-256 checksums. Both the AVX2-optimized build and the baseline x86_64 build are included. The `plink2` command is a small wrapper that uses the AVX2 build when the CPU supports it and falls back to the baseline build otherwise (e.g., older CPUs or emulated environments).

> **Platform note:** Upstream only distributes x86_64 Linux binaries, so these images are built for `linux/amd64` only. ARM64 builds are skipped via `amd64_only_tools.txt`.

> **PLINK 1.9:** This image contains PLINK 2 only. The `plink` (1.9) command is not included.

## Citation

If you use PLINK 2 in your research, please cite the original authors:

```
Chang CC, Chow CC, Tellier LCAM, Vattikuti S, Purcell SM, Lee JJ.
Second-generation PLINK: rising to the challenge of larger and richer datasets.
GigaScience. 2015 Feb 25;4:7. doi:10.1186/s13742-015-0047-8
```

**Tool homepage:** https://www.cog-genomics.org/plink/2.0/

**Publication:** https://doi.org/10.1186/s13742-015-0047-8

## Usage

### Docker

```bash
# Pull the latest version
docker pull getwilds/plink:latest

# Or pull a specific version
docker pull getwilds/plink:2.0.0-b.1.6

# Alternatively, pull from GitHub Container Registry
docker pull ghcr.io/getwilds/plink:latest
```

### Singularity/Apptainer

```bash
# Pull the latest version
apptainer pull docker://getwilds/plink:latest

# Or pull a specific version
apptainer pull docker://getwilds/plink:2.0.0-b.1.6

# Alternatively, pull from GitHub Container Registry
apptainer pull docker://ghcr.io/getwilds/plink:latest
```

### Example Commands

```bash
# Convert a VCF to PLINK 2 binary format (PGEN/PVAR/PSAM)
docker run --rm -v /path/to/data:/data getwilds/plink:latest \
  plink2 --vcf /data/cohort.vcf.gz --make-pgen --out /data/cohort

# Basic variant QC: drop low-call-rate, rare, or HWE-failing variants and low-call-rate samples
docker run --rm -v /path/to/data:/data getwilds/plink:latest \
  plink2 --pfile /data/cohort --geno 0.05 --mind 0.05 --maf 0.01 --hwe 1e-6 \
  --make-pgen --out /data/cohort_qc

# Principal components for population stratification
docker run --rm -v /path/to/data:/data getwilds/plink:latest \
  plink2 --pfile /data/cohort_qc --pca 10 --threads 4 --out /data/cohort_pca

# Logistic GWAS with covariates (e.g., age, sex, and PCs)
docker run --rm -v /path/to/data:/data getwilds/plink:latest \
  plink2 --pfile /data/cohort_qc --pheno /data/pheno.txt --pheno-name case_status \
  --covar /data/cohort_pca.eigenvec --covar-name PC1-PC5 \
  --glm hide-covar --out /data/gwas

# Alternatively using Apptainer
apptainer run --bind /path/to/data:/data docker://getwilds/plink:latest \
  plink2 --pfile /data/cohort_qc --freq --out /data/cohort_freq

# ... or a local SIF file via Apptainer
apptainer run --bind /path/to/data:/data plink_latest.sif \
  plink2 --pfile /data/cohort_qc --freq --out /data/cohort_freq
```

## Dockerfile Structure

The Dockerfile follows these main steps:

1. Uses Ubuntu 24.04 as the base image
2. Adds metadata labels for documentation and attribution
3. Installs download and extraction utilities (`wget`, `ca-certificates`, `unzip`) with pinned versions
4. Downloads the official PLINK 2 AVX2 and baseline x86_64 Linux binaries from the upstream GitHub release, verifies their SHA-256 checksums, and installs them under `/usr/local/lib/plink2/`
5. Installs a `plink2` wrapper in `/usr/local/bin` that selects the AVX2 or baseline binary at runtime
6. Removes the downloaded archives and sets `/data` as the default working directory
7. Runs `plink2 --version` as a smoke test to verify the install

## Security Scanning and CVEs

These images are regularly scanned for vulnerabilities using Docker Scout. However, due to the nature of bioinformatics software and their dependencies, some Docker images may contain components with known vulnerabilities (CVEs).

**Use at your own risk**: While we strive to minimize security issues, these images are primarily designed for research and analytical workflows in controlled environments.

For the latest security information about this image, please check the `CVEs_*.md` files in [this directory](https://github.com/getwilds/wilds-docker-library/blob/main/plink), which are automatically updated through our GitHub Actions workflow. If a particular vulnerability is of concern, please file an [issue](https://github.com/getwilds/wilds-docker-library/issues) in the GitHub repo citing which CVE you would like to be addressed.

## Source Repository

These Dockerfiles are maintained in the [WILDS Docker Library](https://github.com/getwilds/wilds-docker-library) repository.
