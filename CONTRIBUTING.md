# Contributing to NetGuard

Thanks for helping. This page explains how every change reaches `main`.

## The rule: `main` only changes through reviewed pull requests

- Nobody pushes to `main` directly. GitHub blocks it.
- Every change goes on its own branch and is opened as a **pull request (PR)**.
- A PR can be merged only when **both automated test jobs pass** and the maintainer
  (@arslantariq364) **has approved it**. The maintainer merges.

```text
your branch ──► push ──► open PR ──► CI runs tests ──► review & approval ──► maintainer merges to main
                              ▲                                 │
                              └──────── push fixes ◄────────────┘ (changes requested)
```

## Step by step

### 1. Get the code

Teammates (added as collaborators) clone the repo directly:

```bash
git clone https://github.com/arslantariq364/netguard-nidps.git
cd netguard-nidps
```

Anyone else: click **Fork** on GitHub, then clone your fork.

### 2. Set up and check that everything passes before you change anything

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q          # all tests must pass
./run_demo.sh                # optional: see the dashboard at http://127.0.0.1:8000/
```

### 3. Create a branch from the latest `main`

```bash
git checkout main
git pull
git checkout -b <your-name>/<short-topic>      # e.g. hamza/acl-sequence-numbers
```

Branch names: `<name>/<topic>`, lowercase, hyphens. One topic per branch.

### 4. Make your change

- Keep PRs small (ideally under ~300 changed lines) and focused on one thing.
- Work in the folder you own (see the table below). For changes outside it, ask the owner first.
- **Do not change `netguard/models.py`** (the shared contracts) without agreeing it with the team: every module depends on it.
- New detection rule? Add `netguard/detect/rules/<name>.py`, register it in `rules/__init__.py`,
  add its settings under `rules:` in `config.yaml`, add tests in `tests/unit/test_rules.py`, and
  explain the networking idea in the file's top comment.
- Changed a threshold? Normal traffic must still raise zero alerts:
  `python -m netguard replay -q tests/pcaps/normal.pcap`

### 5. Test locally

```bash
.venv/bin/ruff check netguard tests tools lab
.venv/bin/pytest -q
```

### 6. Commit

Write messages in the imperative, saying what and why:

```text
Add sequence numbers to generated ACL

Re-creating the whole list dropped the hit counters in Packet Tracer...
```

- One logical change per commit.
- Never commit `.venv/`, database files (`*.db`), captures of real (non-lab) networks, or passwords/keys.

### 7. Push and open a pull request

```bash
git push -u origin <your-name>/<short-topic>
```

GitHub prints a link: open it and fill in the PR template (what changed, how you tested it,
which checkpoint it belongs to). The maintainer is requested as reviewer automatically.

### 8. Review

- CI (`test` and `test-postgres`) must be green. If it fails, click **Details**, fix it and push again
  to the same branch; the PR updates itself.
- Answer every review comment and resolve the conversation. Pushing new commits after an approval
  resets the approval, so the final version is always the one reviewed.
- When everything is green and approved, the maintainer merges. The branch is deleted automatically.

### 9. Keep your branch up to date

If `main` moved on while you worked:

```bash
git checkout main && git pull
git checkout <your-branch> && git merge main      # fix any conflicts, test, push
```

## Who owns what

| Path | Area | Owner |
| --- | --- | --- |
| `netguard/capture/`, `netguard/detect/` | capture, decoding, detection rules | Arslan Tariq |
| `packet-tracer/` | Packet Tracer network and ACL verification | Mohammad Hashir |
| `netguard/respond/`, `netguard/api/` | risk score, firewall, ACL generator, API | Hamza Rana |
| `netguard/db/`, `dashboard/` | database and dashboard | Ahmad Mughal |
| `lab/`, `tests/integration/`, `results/` | Docker lab, attacks, test matrix | Sardar Umair Nawaz Khan |

## Reporting bugs and ideas

Open an **Issue** using the *Bug report* or *Feature / task* template.

## Rules for attack tools

Run attack scripts only against the project's own Docker lab or Packet Tracer. Never point them at
the university network or any network you do not own. PRs that add attacks against real targets
will be closed.
