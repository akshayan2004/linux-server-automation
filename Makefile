# Run from WSL / Linux in the repo folder.
#   make key     create the lab SSH keys (once)
#   make up      build and start the 3 lab servers
#   make ping    check Ansible can reach them
#   make apply   run the full playbook (LIMIT=web1 for one host or group)
#   make check   dry run: show what would change, change nothing
#   make lint    ansible-lint
#   make test    shellcheck + pytest for scripts/
#   make verify  check the end state on every server (changes nothing)
#   make idempotence  apply again and fail if anything changed
#   make reset   destroy and recreate the lab (fresh servers)

SHELL := /bin/bash
VENV ?= $(HOME)/.venvs/ansible
ANSIBLE_BIN := $(VENV)/bin
# Plain `docker` in WSL needs Docker Desktop's WSL integration; fall back to the Windows CLI.
DOCKER ?= $(shell docker info >/dev/null 2>&1 && echo docker || echo docker.exe)
# lsa_dev: the image's default `ubuntu` user (Ansible connects with it).
# lsa_admin: the admin account the users role creates (inventory/group_vars/all.yml).
KEY := $(HOME)/.ssh/lsa_dev
ADMIN_KEY := $(HOME)/.ssh/lsa_admin

# Explicit config path: on /mnt/c the folder is world-writable, so Ansible would
# otherwise ignore ansible.cfg in the current directory.
export ANSIBLE_CONFIG := $(CURDIR)/ansible.cfg
export PATH := $(ANSIBLE_BIN):$(PATH)

.PHONY: key up down reset ping apply check lint test verify idempotence

key:
	@test -f $(KEY) || ssh-keygen -t ed25519 -N '' -C lsa-lab -f $(KEY)
	@test -f $(ADMIN_KEY) || ssh-keygen -t ed25519 -N '' -C lsa-admin -f $(ADMIN_KEY)
	@cp $(KEY).pub targets/dev_key.pub

up: key
	$(DOCKER) compose up -d --build --wait

down:
	$(DOCKER) compose down -v

reset: down up

ping:
	ansible all -m ansible.builtin.ping

LIMIT ?= all

apply:
	ansible-playbook playbooks/site.yml --limit '$(LIMIT)'

check:
	ansible-playbook playbooks/site.yml --limit '$(LIMIT)' --check --diff

lint:
	ansible-lint

test:
	shellcheck scripts/*.sh tests/*.sh
	pytest -q tests/

verify:
	ansible-playbook playbooks/verify.yml --limit '$(LIMIT)'

idempotence:
	tests/idempotence.sh --limit '$(LIMIT)'
