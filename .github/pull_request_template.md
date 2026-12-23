## What changed and why

## How I tested it
- [ ] `ruff check netguard tests tools lab` is clean
- [ ] `pytest -q` passes locally
- [ ] New rule? It has unit tests, a comment explaining the networking idea, and settings in `config.yaml`
- [ ] Changed a threshold? `python -m netguard replay -q tests/pcaps/normal.pcap` still shows 0 alerts
- [ ] I did not change `netguard/models.py`, or the team agreed to the change

## Checkpoint
C1 / C2 / C3 / Final

Closes #
