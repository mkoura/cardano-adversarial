# Minimal makefile for Sphinx documentation

SPHINXOPTS    ?=
SPHINXBUILD   ?= ../$(VENV)/bin/sphinx-build
SPHINXAPIDOC  ?= ../$(VENV)/bin/sphinx-apidoc
SOURCEDIR     = .
BUILDDIR      = _build
MODDIR        ?= ../cardano_adversarial
VENV          ?= .venv

# put it first so that "make" without argument is like "make help"
help:
	@$(SPHINXBUILD) -M help "$(SOURCEDIR)" "$(BUILDDIR)" $(SPHINXOPTS) $(O)

apidoc:
	@$(SPHINXAPIDOC) -f -H "API Reference" -o "$(SOURCEDIR)/api" -d 4 --ext-githubpages "$(MODDIR)"

clean:
	rm -rf "$(BUILDDIR)"/*

.PHONY: help apidoc clean Makefile

# Catch-all target: route all unknown targets to Sphinx using the new
# "make mode" option.  $(O) is meant as a shortcut for $(SPHINXOPTS).
%: Makefile apidoc
	@$(SPHINXBUILD) -M $@ "$(SOURCEDIR)" "$(BUILDDIR)" $(SPHINXOPTS) $(O)
