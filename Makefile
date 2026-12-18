PY ?= python3

.PHONY: setup setup-dev data test selftest demo serve bench report zip all clean

setup:            ## install runtime dependencies
	$(PY) -m pip install -r requirements.txt

setup-dev:        ## install runtime + test + coverage dependencies
	$(PY) -m pip install -r requirements-dev.txt

data:             ## regenerate data/sample/*.csv (deterministic, seed 42)
	$(PY) scripts/generate_dataset.py

test:             ## run the full pytest suite
	$(PY) -m pytest -q

selftest:         ## 26 end-to-end checks: masking, guard, audit, integrity
	$(PY) cli.py selftest

demo:             ## one query, four roles, side by side
	$(PY) cli.py demo

serve:            ## run the API + web UI on http://127.0.0.1:8000
	$(PY) -m uvicorn b1gate.app:app --host 0.0.0.0 --port 8000

bench:            ## measure masking latency on the 129k-row dump -> reports/PERFORMANCE.md
	$(PY) scripts/benchmark.py --iterations 15

report:           ## run pytest and regenerate reports/
	./scripts/run_reports.sh

zip:              ## build dist/b1gate-zenith26-*.zip for Drive
	$(PY) scripts/package_submission.py

all: selftest test report zip

clean:            ## remove caches and build output (keeps the database)
	rm -rf .pytest_cache dist
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
