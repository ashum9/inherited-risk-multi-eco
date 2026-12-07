PYTHON ?= python3
PYTHONPATH := src

.PHONY: test replay verify-manifest manifest repro clean

test:
	$(PYTHON) -m unittest discover -s tests -v

replay:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli replay \
		--dataset data/dataset.json \
		--out data \
		--expected data/expected_headlines.json \
		--cards-dir docs/sample_cards

verify-manifest:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli manifest \
		--data-dir data \
		--manifest data/manifest.sha256 \
		--verify

manifest:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli manifest \
		--data-dir data \
		--manifest data/manifest.sha256

# Full live re-collection (requires network, cargo, and optionally syft + criticality snapshot)
repro:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli collect \
		--sample data/sample.json \
		--out data
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m inherited_risk.cli cargo-audit \
		--dataset data/dataset.json \
		--out data \
		--sample-size 50
	$(MAKE) replay
	$(MAKE) test
