# AlphaFold 3

This directory contains Docker images for [AlphaFold 3](https://github.com/google-deepmind/alphafold3), Google DeepMind's biomolecular structure prediction system, which predicts the joint 3D structure of proteins, nucleic acids, small molecules, ions, and modified residues from sequence and ligand inputs. Official documentation is in the [upstream repository](https://github.com/google-deepmind/alphafold3/tree/main/docs).

## Distribution Notice

**Pre-built AlphaFold 3 images are not publicly available.** Because of AlphaFold 3's license restrictions, we handle this image like [Cell Ranger](https://github.com/getwilds/wilds-docker-library/tree/main/cellranger): it is not publicly distributed through DockerHub or GitHub Container Registry (GHCR), and it is excluded from this repository's automated builds. WILDS keeps its copy in a private GHCR package. If you don't have access to that package, you can [build the image yourself](#building-the-image) from the Dockerfiles here.

## Available Versions

- `latest` ( [Dockerfile](https://github.com/getwilds/wilds-docker-library/blob/main/alphafold3/Dockerfile_latest) )
- `3.0.5` ( [Dockerfile](https://github.com/getwilds/wilds-docker-library/blob/main/alphafold3/Dockerfile_3.0.5) )

## Platform Availability

AlphaFold 3 images are available for **AMD64 (x86_64) only** due to CUDA/GPU dependencies.

## Image Details

These Docker images are built from `nvidia/cuda:12.9.2-base-ubuntu24.04` and follow the reference recipe in the upstream [`docker/Dockerfile`](https://github.com/google-deepmind/alphafold3/blob/v3.0.5/docker/Dockerfile). They include:

- AlphaFold 3 v3.0.5: Cloned from the upstream release tag into `/app/alphafold`
- Python 3.12 with a [uv](https://docs.astral.sh/uv/) (v0.13.6) managed virtual environment at `/alphafold3_venv`, installed with `uv sync --frozen` so the dependency tree matches upstream's lockfile (JAX with CUDA 12 support, Haiku, RDKit, etc.)
- HMMER 3.4 built from source (sha256-verified) with the upstream speedup patches (`jackhmmer_seq_limit`, `easel_fast_fasta_parsing`, `jackhmmer_parallel_fasta`), installed at `/hmmer`
- The chemical components database, generated at build time with `build_data`
- The XLA settings recommended upstream (`XLA_FLAGS`, `XLA_PYTHON_CLIENT_PREALLOCATE`, `XLA_CLIENT_MEM_FRACTION`), tuned for folding up to 5,120 tokens on an A100 80 GB

The image is large (roughly 8 GB uncompressed, mostly JAX and its CUDA libraries), which is an exception to this repository's usual size target.

The virtual environment and HMMER are on `PATH`, so `python` and `jackhmmer` work without `uv run`. The working directory is `/app/alphafold`, so `python /app/alphafold/run_alphafold.py` (the path used by WILDS WDL modules) is valid. A `run_alphafold` launcher is also on `PATH`.

## Important Notes

### Model Weights and Databases Are Not Included

**These images contain neither the AlphaFold 3 model parameters nor the genetic databases.** The weights are access-restricted, and you must request them from Google DeepMind yourself (see the [upstream instructions](https://github.com/google-deepmind/alphafold3#obtaining-model-parameters)). We cannot and do not distribute them. The databases (UniRef90, MGnify, BFD, PDB, etc., roughly 630 GB when unpacked) must be downloaded separately with upstream's `fetch_databases.sh` script and should live on fast (ideally SSD) storage.

Mount both at runtime. The examples below use the same container paths as upstream:

| Host content | Container path |
|--------------|----------------|
| Model parameters | `/root/models` |
| Genetic databases | `/root/public_databases` |
| Input JSON files | `/root/af_input` |
| Output directory | `/root/af_output` |

### GPU Requirements

AlphaFold 3 requires an NVIDIA GPU with CUDA support (compute capability 8.0 or higher is recommended; the default `XLA_FLAGS` in this image are for such GPUs, and upstream documents an alternate setting for capability 7.x). Upstream recommends an A100 80 GB or H100 80 GB for large inputs. The data pipeline (MSA and template search) is CPU-only and can be run separately with `--norun_inference`, and inference can be run separately with `--norun_data_pipeline`.

### License and Terms of Use

- **Source code:** AlphaFold 3 source code is Copyright 2024 DeepMind Technologies Limited and licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0). This image installs it unmodified from the upstream release tag (only the HMMER patches provided by upstream are applied).
- **Dockerfile:** Adapted from upstream's Apache 2.0 licensed [`docker/Dockerfile`](https://github.com/google-deepmind/alphafold3/blob/v3.0.5/docker/Dockerfile). WILDS changes include cloning the source at a pinned tag instead of copying a local checkout, pinning apt package versions, adding metadata labels, a `run_alphafold` launcher and a smoke test, and running AlphaFold 3 without `uv run` by default.
- **Model weights:** The weights are **not** covered by the Apache license. You may only use them if received directly from Google, and use is subject to the [Weights Terms of Use](https://github.com/google-deepmind/alphafold3/blob/main/WEIGHTS_TERMS_OF_USE.md) and [Prohibited Use Policy](https://github.com/google-deepmind/alphafold3/blob/main/WEIGHTS_PROHIBITED_USE_POLICY.md). Among other things, the weights and their output are only available for non-commercial use by, or on behalf of, non-commercial organizations; the weights must not be shared outside your organization; and output must not be used to train similar structure prediction models. Output is also subject to the [Output Terms of Use](https://github.com/google-deepmind/alphafold3/blob/main/OUTPUT_TERMS_OF_USE.md) and is not intended for clinical use. This summary is not complete, so read the terms before use. Building or using this image does not grant any rights to the weights.
- WILDS contributions to the Dockerfiles are MIT licensed, as for the rest of this repository.

## Citation

If you use AlphaFold 3 in your research, please cite the original authors:

```
Abramson, J., Adler, J., Dunger, J., Evans, R., Green, T., Pritzel, A., ... & Jumper, J. M. (2024).
Accurate structure prediction of biomolecular interactions with AlphaFold 3.
Nature, 630, 493-500.
DOI: 10.1038/s41586-024-07487-w
```

**Tool homepage:** https://github.com/google-deepmind/alphafold3

**Publication:** https://doi.org/10.1038/s41586-024-07487-w

## Building the Image

The build needs no weights, databases, or build arguments. It downloads several GB of dependencies. Run it on an x86_64 machine if possible (building under emulation on Apple Silicon works but is slower).

```bash
# From the root of this repository
docker build --platform linux/amd64 \
  -t ghcr.io/<your-org>/alphafold3:3.0.5 \
  -f alphafold3/Dockerfile_3.0.5 alphafold3/
```

### Hosting a Private Image

To avoid rebuilding every time, push the image to a **private** container registry. WILDS maintainers use `getwilds` as the organization. Since CI skips this image, builds and pushes are manual.

```bash
# Authenticate with GHCR using the GitHub CLI
gh auth refresh --scopes write:packages
gh auth token | docker login ghcr.io -u USERNAME --password-stdin

# Push the image
docker push ghcr.io/<your-org>/alphafold3:3.0.5
```

> **Important:** After the first push, confirm that the package visibility is set to **private**.

## Usage

The commands below use the private WILDS package, which requires authentication and access to the package. If you built your own image, substitute its name.

### Docker

```bash
# Authenticate with GHCR (one-time setup)
gh auth refresh --scopes read:packages
gh auth token | docker login ghcr.io -u USERNAME --password-stdin

# Pull the latest version
docker pull ghcr.io/getwilds/alphafold3:latest

# Or pull a specific version
docker pull ghcr.io/getwilds/alphafold3:3.0.5
```

### Singularity/Apptainer

```bash
# Store GHCR credentials (one-time setup per machine, requires Apptainer v1.1.0+)
gh auth refresh --scopes read:packages
apptainer remote login --username <your-github-username> docker://ghcr.io
# When prompted for a password, paste the output of: gh auth token

# Pull the latest version
apptainer pull docker://ghcr.io/getwilds/alphafold3:latest

# Or pull a specific version
apptainer pull docker://ghcr.io/getwilds/alphafold3:3.0.5
```

Storing credentials with `apptainer remote login` also lets WDL engines such as Sprocket and Cromwell pull the private image, since credential environment variables may not reach their execution environment.

### Example Commands

```bash
# Check that the image works (no GPU, weights, or databases needed)
# Note: this prints the help text but exits with status 1
docker run --rm ghcr.io/getwilds/alphafold3:3.0.5 python /app/alphafold/run_alphafold.py --help

# Run a full prediction with Docker (GPU)
docker run --rm --gpus all \
  --volume $HOME/af_input:/root/af_input \
  --volume $HOME/af_output:/root/af_output \
  --volume /path/to/model_parameters:/root/models \
  --volume /path/to/public_databases:/root/public_databases \
  ghcr.io/getwilds/alphafold3:3.0.5 \
  python /app/alphafold/run_alphafold.py \
  --json_path=/root/af_input/fold_input.json \
  --model_dir=/root/models \
  --db_dir=/root/public_databases \
  --output_dir=/root/af_output

# Run a full prediction with Apptainer (GPU)
apptainer exec --nv \
  --bind $HOME/af_input:/root/af_input \
  --bind $HOME/af_output:/root/af_output \
  --bind /path/to/model_parameters:/root/models \
  --bind /path/to/public_databases:/root/public_databases \
  docker://ghcr.io/getwilds/alphafold3:3.0.5 \
  python /app/alphafold/run_alphafold.py \
  --json_path=/root/af_input/fold_input.json \
  --model_dir=/root/models \
  --db_dir=/root/public_databases \
  --output_dir=/root/af_output

# Data pipeline only (CPU, no GPU or weights needed)
docker run --rm \
  --volume $HOME/af_input:/root/af_input \
  --volume $HOME/af_output:/root/af_output \
  --volume /path/to/public_databases:/root/public_databases \
  ghcr.io/getwilds/alphafold3:3.0.5 \
  python /app/alphafold/run_alphafold.py \
  --json_path=/root/af_input/fold_input.json \
  --db_dir=/root/public_databases \
  --output_dir=/root/af_output \
  --norun_inference
```

Note that the commands above use `/root/...` paths inside the container, so Apptainer runs that bind mounts to those paths may need a writable `/root` or `--no-home` depending on site configuration. See the upstream [input documentation](https://github.com/google-deepmind/alphafold3/blob/main/docs/input.md) for the `fold_input.json` format.

## Dockerfile Structure

The Dockerfile follows these main steps:

1. Uses `nvidia/cuda:12.9.2-base-ubuntu24.04` as the base image and adds metadata labels
2. Installs Python 3.12, git, compilers, and zlib (versions pinned with `apt-cache policy`)
3. Installs uv v0.13.6 and creates the virtual environment at `/alphafold3_venv`
4. Clones the AlphaFold 3 `v3.0.5` tag into `/app/alphafold` (instead of copying a local checkout as upstream does)
5. Downloads HMMER 3.4, verifies its sha256, applies the three upstream patches taken from the clone, builds, and installs it
6. Runs `uv sync --frozen --all-groups --no-editable`, then `uv run --no-sync build_data` (`--no-sync` keeps the install non-editable)
7. Sets the XLA environment variables recommended upstream
8. Smoke tests the install (`jackhmmer -h` and importing AlphaFold 3 and JAX)

## Source Repository

These Dockerfiles are maintained in the [WILDS Docker Library](https://github.com/getwilds/wilds-docker-library) repository.

---
