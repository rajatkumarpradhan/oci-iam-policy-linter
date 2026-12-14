.PHONY: test test-python test-terraform lint-sample fmt

test: test-python test-terraform

test-python:
	python3 -m unittest discover -s tests -v

lint-sample:
	python3 -m policy_lint.lint samples/policy.txt

fmt:
	terraform fmt -recursive terraform

test-terraform:
	terraform -chdir=terraform/environments/dev init -backend=false -input=false
	terraform -chdir=terraform/environments/dev validate
	terraform -chdir=terraform/environments/dev test
