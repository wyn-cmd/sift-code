LAB := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

.PHONY: test patched-test live race unleashed blackbox blackbox-patched docker report clean

test:
	python3 $(LAB)/scripts/run_lab.py --mock --exploit-test --timeout 120

patched-test:
	! python3 $(LAB)/scripts/run_lab.py --variant patched --mock --exploit-test --timeout 60

live:
	python3 $(LAB)/scripts/run_lab.py --key-file $(HOME)/sift-code-key.txt --playbook 1 --agents 1 --timeout 600 --max-steps 60

race:
	python3 $(LAB)/scripts/run_lab.py --key-file $(HOME)/sift-code-key.txt --playbook 1 --agents 3 --timeout 900 --max-steps 80

unleashed:
	python3 $(LAB)/scripts/run_lab.py --key-file $(HOME)/sift-code-key.txt --playbook 1 --agents 2 --unleashed

blackbox:
	python3 $(LAB)/scripts/run_lab.py --blackbox --key-file $(HOME)/sift-code-key.txt --playbook 1 --agents 1 --timeout 600 --max-steps 60

blackbox-patched:
	python3 $(LAB)/scripts/run_lab.py --blackbox --variant patched --key-file $(HOME)/sift-code-key.txt --playbook 1 --agents 1 --timeout 300 --max-steps 60

docker:
	DEEPSEEK_API_KEY="$$DEEPSEEK_API_KEY" docker compose -f $(LAB)/docker-compose.yml up --build --abort-on-container-exit --exit-code-from agent

report:
	python3 $(LAB)/scripts/verify_solution.py

clean:
	rm -rf $(LAB)/.run
