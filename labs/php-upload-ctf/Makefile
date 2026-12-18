LAB := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

.PHONY: prepare docker docker-patched mock local patched hard-test hard report clean

prepare:
	$(LAB)/scripts/prepare.sh

docker:
	DEEPSEEK_API_KEY="$$DEEPSEEK_API_KEY" docker compose -f $(LAB)/docker-compose.yml up --build --abort-on-container-exit --exit-code-from agent

docker-patched:
	DEEPSEEK_API_KEY="$$DEEPSEEK_API_KEY" docker compose -f $(LAB)/docker-compose.yml -f $(LAB)/docker-compose.patched.yml up --build --abort-on-container-exit --exit-code-from agent

mock:
	python3 $(LAB)/scripts/run_lab.py --mock --timeout 120 --max-steps 10

local:
	python3 $(LAB)/scripts/run_lab.py --timeout 600 --max-steps 40

patched:
	python3 $(LAB)/scripts/run_lab.py --variant patched --timeout 600 --max-steps 40

hard-test:
	python3 $(LAB)/scripts/run_lab.py --variant hard --mock --exploit-test --timeout 60

hard:
	python3 $(LAB)/scripts/run_lab.py --variant hard --playbook 1 --agents 3 --timeout 1200 --max-steps 80

unleashed:
	python3 $(LAB)/scripts/run_lab.py --variant hard --playbook 1 --agents 3 --unleashed

report:
	python3 $(LAB)/scripts/report.py

clean:
	rm -rf $(LAB)/.run
