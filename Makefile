# cardano-adversarial — main Makefile

VENV    ?= .venv
PYTHON  ?= $(VENV)/bin/python
PIP     ?= $(VENV)/bin/pip
PYTEST  ?= $(VENV)/bin/pytest
RUFF    ?= $(VENV)/bin/ruff
MYPY    ?= $(VENV)/bin/mypy

# put it first so that "make" without argument shows help
.PHONY: help
help:
	@echo "Usage: make <target>"
	@echo ""
	@echo "Setup"
	@echo "  install          Create .venv and install all dependencies (dev + docs + lint)"
	@echo ""
	@echo "Testing"
	@echo "  test             Run offline unit tests (no node required)"
	@echo "  test-v           Same, with -v output"
	@echo ""
	@echo "Linting"
	@echo "  lint             Run all linters via pre-commit"
	@echo "  lint-ruff        Run ruff check + ruff format --check"
	@echo "  lint-mypy        Run mypy type checker"
	@echo "  fmt              Auto-format code with ruff format"
	@echo "  init-lint        (Re)install pre-commit hooks"
	@echo ""
	@echo "Documentation"
	@echo "  build-doc        Build Sphinx HTML documentation"
	@echo "  clean-doc        Remove docs/_build"
	@echo ""
	@echo "Maintenance"
	@echo "  clean            Remove __pycache__, .pytest_cache, build artifacts"
	@echo "  clean-all        clean + clean-doc + remove .venv"

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

.PHONY: install
install:
	python3 -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install -e ".[dev,docs,lint]"
	@echo ""
	@echo "Virtual environment ready. Activate with: source $(VENV)/bin/activate"

# ---------------------------------------------------------------------------
# Testing
# ---------------------------------------------------------------------------

.PHONY: test
test:
	$(PYTEST) tests/

.PHONY: test-v
test-v:
	$(PYTEST) tests/ -v

# ---------------------------------------------------------------------------
# Linting
# ---------------------------------------------------------------------------

.PHONY: init-lint
init-lint:
	$(VENV)/bin/pre-commit clean
	$(VENV)/bin/pre-commit gc
	find . -path '*/.mypy_cache/*' -delete
	$(VENV)/bin/pre-commit uninstall
	$(VENV)/bin/pre-commit install --install-hooks

.PHONY: lint
lint:
	$(VENV)/bin/pre-commit run -a --show-diff-on-failure --color=always

.PHONY: lint-ruff
lint-ruff:
	$(RUFF) check cardano_adversarial/ tests/
	$(RUFF) format --check cardano_adversarial/ tests/

.PHONY: lint-mypy
lint-mypy:
	$(MYPY) cardano_adversarial/

.PHONY: fmt
fmt:
	$(RUFF) format cardano_adversarial/ tests/
	$(RUFF) check --fix cardano_adversarial/ tests/

# ---------------------------------------------------------------------------
# Documentation
# ---------------------------------------------------------------------------

.PHONY: build-doc
build-doc:
	mkdir -p docs/_build
	$(MAKE) -C docs clean
	$(MAKE) -C docs html

.PHONY: clean-doc
clean-doc:
	rm -rf docs/_build

# ---------------------------------------------------------------------------
# Maintenance
# ---------------------------------------------------------------------------

.PHONY: clean
clean:
	find . -type d -name __pycache__ -not -path './.venv/*' -exec rm -rf {} +
	find . -type d -name .pytest_cache -not -path './.venv/*' -exec rm -rf {} +
	find . -type d -name .mypy_cache -not -path './.venv/*' -exec rm -rf {} +
	find . -type d -name '*.egg-info' -not -path './.venv/*' -exec rm -rf {} +
	find . -name '*.pyc' -not -path './.venv/*' -delete

.PHONY: clean-all
clean-all: clean clean-doc
	rm -rf $(VENV)
