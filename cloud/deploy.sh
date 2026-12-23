#!/usr/bin/env bash
# Deploy the attack lab to Vercel.
# Vercel only uploads this folder, so the NetGuard code the lab runs (rules, risk score,
# responder, ACL generator) and config.yaml are copied in first. They are never edited here.
#   ./deploy.sh          production
#   ./deploy.sh preview  preview deployment
set -euo pipefail
cd "$(dirname "$0")"
rm -rf netguard
mkdir -p netguard/detect netguard/respond
cp ../netguard/__init__.py ../netguard/models.py ../netguard/config.py netguard/
cp -r ../netguard/detect/. netguard/detect/
cp ../netguard/respond/__init__.py ../netguard/respond/risk.py ../netguard/respond/acl.py \
   ../netguard/respond/firewall.py ../netguard/respond/responder.py netguard/respond/
cp ../config.yaml config.yaml
find netguard -name __pycache__ -prune -exec rm -rf {} +
if [ "${1:-prod}" = "preview" ]; then vercel deploy --yes; else vercel deploy --prod --yes; fi
