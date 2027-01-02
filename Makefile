# Home SOC — common tasks. `make help` lists them.
#
# Everything runs in a local virtualenv (.venv) so a clone needs only
# Python 3.9+ and make.

VENV := .venv
PY := $(VENV)/bin/python
HOMESOC := $(PY) -m homesoc.cli

.DEFAULT_GOAL := help

.PHONY: help install check lint test replay coverage-report demo web clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

$(VENV): pyproject.toml
	python3 -m venv $(VENV)
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -e ".[dev]"
	@touch $(VENV)

install: $(VENV) ## Create the virtualenv and install the package

lint: install ## Run the linter
	$(PY) -m ruff check .

test: install ## Run the test suite with coverage
	$(PY) -m coverage run -m unittest discover -s tests
	$(PY) -m coverage report

check: install ## Everything CI runs: lint, rule check, tests
	bash scripts/check.sh

replay: install ## Replay the detection scenarios
	$(HOMESOC) replay tests/scenarios

coverage-report: install ## Regenerate docs/coverage.md
	$(HOMESOC) coverage --report docs/coverage.md

demo: install ## Build a populated demo and open the dashboard
	$(PY) scripts/demo.py
	@echo
	@echo "Starting the demo dashboard on http://127.0.0.1:8788  (Ctrl-C to stop)"
	$(HOMESOC) -c demo/config.yaml web

web: install ## Serve the dashboard for your own data
	$(HOMESOC) web

clean: ## Remove the virtualenv and generated demo files
	rm -rf $(VENV) demo/run demo/config.yaml
