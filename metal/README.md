# METAL

This directory contains Docker images for METAL, a tool for fast and efficient meta-analysis of genome-wide association study (GWAS) summary statistics. Official documentation is available on the [METAL wiki](https://genome.sph.umich.edu/wiki/METAL_Documentation).

## Available Versions

- `latest` ( [Dockerfile](https://github.com/getwilds/wilds-docker-library/blob/main/metal/Dockerfile_latest) | [Vulnerability Report](https://github.com/getwilds/wilds-docker-library/blob/main/metal/CVEs_latest.md) )
- `2020-05-05` ( [Dockerfile](https://github.com/getwilds/wilds-docker-library/blob/main/metal/Dockerfile_2020-05-05) | [Vulnerability Report](https://github.com/getwilds/wilds-docker-library/blob/main/metal/CVEs_2020-05-05.md) )

METAL uses date-based release versions rather than semantic version numbers.

## Platform Availability

These images are built for both `linux/amd64` and `linux/arm64`.

## Image Details

These Docker images are built from `ubuntu:24.04` using a multi-stage build and include:

- METAL (release 2020-05-05): Meta-analysis of GWAS summary statistics using sample-size-weighted or inverse-variance-weighted (standard error) schemes, with optional genomic control, heterogeneity testing, and sample overlap correction
- zlib: Runtime library required to read gzipped input files

The images are designed to be minimal and focused on METAL with its essential dependencies. Build tools are kept in the builder stage and are not present in the final image.

## Citation

If you use METAL in your research, please cite the original authors:

```
Willer, C.J., Li, Y., and Abecasis, G.R. (2010). METAL: fast and efficient
meta-analysis of genomewide association scans. Bioinformatics, 26(17), 2190-2191.
https://doi.org/10.1093/bioinformatics/btq340
```

**Tool homepage:** https://csg.sph.umich.edu/abecasis/metal/

**Source code:** https://github.com/statgen/METAL

## Usage

### Docker

```bash
# Pull the latest version
docker pull getwilds/metal:latest

# Or pull a specific version
docker pull getwilds/metal:2020-05-05

# Alternatively, pull from GitHub Container Registry
docker pull ghcr.io/getwilds/metal:latest
```

### Singularity/Apptainer

```bash
# Pull the latest version
apptainer pull docker://getwilds/metal:latest

# Or pull a specific version
apptainer pull docker://getwilds/metal:2020-05-05

# Alternatively, pull from GitHub Container Registry
apptainer pull docker://ghcr.io/getwilds/metal:latest
```

### Example Commands

METAL is driven by a script of commands, either passed as a file on stdin or via the `metal` command line.

```bash
# Example 1: Run a meta-analysis from a script file
docker run --rm -v /path/to/data:/data -w /data getwilds/metal:latest \
  metal /data/metal_script.txt

# Example 2: Pipe a script in via stdin (inverse-variance weighted analysis of two cohorts)
docker run --rm -i -v /path/to/data:/data -w /data getwilds/metal:latest metal <<'EOF'
SCHEME STDERR
MARKER SNP
ALLELE A1 A2
EFFECT BETA
STDERR SE
PVALUE P
PROCESS /data/cohort1_gwas.txt.gz
PROCESS /data/cohort2_gwas.txt.gz
OUTFILE /data/meta_analysis_ .tbl
ANALYZE HETEROGENEITY
QUIT
EOF

# Alternatively using Apptainer
apptainer exec --bind /path/to/data:/data docker://getwilds/metal:latest \
  metal /data/metal_script.txt

# ... or a local SIF file via Apptainer
apptainer exec --bind /path/to/data:/data metal_latest.sif \
  metal /data/metal_script.txt
```

## Important Notes

### Output location

METAL writes output files (`OUTFILE` prefix) and a `.info` file relative to the working directory unless an absolute path is given. Use `-w /data` with Docker, or an absolute path in `OUTFILE`, so results land in a mounted directory.

## Dockerfile Structure

The Dockerfile follows these main steps:

1. Uses `ubuntu:24.04` as the build stage base image
2. Installs build dependencies (build-essential, cmake, zlib1g-dev) with pinned versions
3. Downloads the tagged METAL source release from GitHub and compiles it with CMake
4. Starts a fresh `ubuntu:24.04` stage and adds metadata labels for documentation and attribution
5. Installs only the zlib runtime library with a pinned version
6. Copies the compiled `metal` binary into `/usr/local/bin`
7. Runs a smoke test to verify the binary executes

## Security Scanning and CVEs

These images are regularly scanned for vulnerabilities using Docker Scout. However, due to the nature of bioinformatics software and their dependencies, some Docker images may contain components with known vulnerabilities (CVEs).

**Use at your own risk**: While we strive to minimize security issues, these images are primarily designed for research and analytical workflows in controlled environments.

For the latest security information about this image, please check the `CVEs_*.md` files in [this directory](https://github.com/getwilds/wilds-docker-library/blob/main/metal), which are automatically updated through our GitHub Actions workflow. If a particular vulnerability is of concern, please file an [issue](https://github.com/getwilds/wilds-docker-library/issues) in the GitHub repo citing which CVE you would like to be addressed.

## Source Repository

These Dockerfiles are maintained in the [WILDS Docker Library](https://github.com/getwilds/wilds-docker-library) repository.
