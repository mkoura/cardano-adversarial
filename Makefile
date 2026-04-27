# cardano-adversarial — main Makefile

.DEFAULT_GOAL := help

VENV := .venv

.PHONY: .check-venv-exists
.check-venv-exists:
	@if [ ! -d "$(VENV)" ]; then \
		echo "Error: Virtual environment not found. Please run 'make install' first."; \
		exit 1; \
	fi

.PHONY: .check-venv-activated
.check-venv-activated:
	@if [ -z "${VIRTUAL_ENV}" ] || [ "${VIRTUAL_ENV}" != "$(abspath $(VENV))" ]; then \
		echo "Error: Virtual environment not activated. Please run 'source $(VENV)/bin/activate' first."; \
		exit 1; \
	fi

## ---------------------------------------------------------------------------
## Setup
## ---------------------------------------------------------------------------

.PHONY: install
install: ## Create .venv and install all dependencies (dev + docs + lint)
	@if [ -n "${VIRTUAL_ENV}" ] && [ "${VIRTUAL_ENV}" != "$(abspath $(VENV))" ]; then \
		echo "Error: Another virtual environment is currently activated. Please deactivate it before running 'make install'."; \
		exit 1; \
	fi
	@if [ ! -x "$(VENV)/bin/python3" ]; then \
		python3 -m venv $(VENV); \
	fi
	$(VENV)/bin/pip install --upgrade pip
	$(VENV)/bin/pip install -e ".[dev,docs,lint]"
	@echo ""
	@echo "Virtual environment ready. Activate with: source $(VENV)/bin/activate"

## ---------------------------------------------------------------------------
## Testing
## ---------------------------------------------------------------------------

.PHONY: test
test: .check-venv-exists ## Run unit tests
	$(VENV)/bin/pytest tests/

.PHONY: test-v
test-v: .check-venv-exists ## Run unit tests with -v output
	$(VENV)/bin/pytest tests/ -v

## ---------------------------------------------------------------------------
## Linting
## ---------------------------------------------------------------------------

.PHONY: init-lint
init-lint: .check-venv-exists ## (Re)install pre-commit hooks
	$(VENV)/bin/pre-commit clean
	$(VENV)/bin/pre-commit gc
	find . -path '*/.mypy_cache/*' -delete
	$(VENV)/bin/pre-commit uninstall
	$(VENV)/bin/pre-commit install --install-hooks

.PHONY: lint
lint: .check-venv-exists ## Run all linters via pre-commit
	$(VENV)/bin/pre-commit run -a --show-diff-on-failure --color=always

.PHONY: fmt
fmt: .check-venv-exists ## Auto-format code with ruff format
	$(VENV)/bin/pre-commit run ruff-check -a
	$(VENV)/bin/pre-commit run ruff-format -a

## ---------------------------------------------------------------------------
## Documentation
## ---------------------------------------------------------------------------

.PHONY: build-doc
build-doc: .check-venv-activated ## Build Sphinx HTML documentation
	mkdir -p docs/_build
	$(MAKE) -C docs clean
	$(MAKE) -C docs html

.PHONY: clean-doc
clean-doc: ## Remove docs/_build
	rm -rf docs/_build

## ---------------------------------------------------------------------------
## Maintenance
## ---------------------------------------------------------------------------

.PHONY: clean
clean: ## Remove __pycache__, .pytest_cache, build artifacts
	find . -type d -name __pycache__ -not -path './$(VENV)/*' -exec rm -rf {} +
	find . -type d -name .pytest_cache -not -path './$(VENV)/*' -exec rm -rf {} +
	find . -type d -name .mypy_cache -not -path './$(VENV)/*' -exec rm -rf {} +
	find . -type d -name '*.egg-info' -not -path './$(VENV)/*' -exec rm -rf {} +
	find . -name '*.pyc' -not -path './$(VENV)/*' -delete

.PHONY: clean-all ## Remove all build artifacts and the virtual environment
clean-all: clean clean-doc ## clean + clean-doc + remove .venv
	@echo "Removing virtual environment: $(VENV)"
	rm -rf -- "$(VENV)"

## ---------------------------------------------------------------------------
## Help
## ---------------------------------------------------------------------------

.PHONY: help
help: ## Show this help message
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} \
		/^## [A-Z][a-zA-Z]*$$/ { section = substr($$0, 4); next } \
		/^[a-zA-Z_-]+:.*##/ { \
			if (section != last_section) { \
				printf "\n\033[1m%s\033[0m\n", section; \
				last_section = section; \
			} \
			printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2; \
		}' \
		$(MAKEFILE_LIST)
