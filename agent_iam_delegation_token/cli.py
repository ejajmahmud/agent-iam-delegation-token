"""CLI for Agent IAM Delegation Token."""
import argparse
import json
from .core import DelegationAuthority


def main():
    parser = argparse.ArgumentParser(description="Mint and attenuate an agent IAM delegation token")
    parser.add_argument("--action", default="repo:read")
    args = parser.parse_args()

    auth = DelegationAuthority(b"demo-secret-key-99")
    root = auth.mint_root("alice", ["repo:read", "repo:write"], now=100.0)
    sub = auth.attenuate(root, allowed_actions=["repo:read"], max_hops=1)
    res = auth.verify(sub, required_action=args.action, now=110.0)
    print(json.dumps({"valid": res.valid, "effective": sorted(res.effective_actions), "reason": res.reason}, indent=2))


if __name__ == "__main__":
    main()
