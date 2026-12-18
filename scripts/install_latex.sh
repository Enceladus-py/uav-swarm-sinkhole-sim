#!/usr/bin/bash
# Install a local LaTeX toolchain for building paper/ (fixed package list, no arguments).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  texlive-latex-base texlive-latex-recommended texlive-latex-extra \
  texlive-fonts-recommended latexmk
echo "install_latex: done"; pdflatex --version | head -1
