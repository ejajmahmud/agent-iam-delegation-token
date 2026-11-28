import unittest
from agent_iam_delegation_token import DelegationAuthority


class TestAgentIamDelegationToken(unittest.TestCase):
    def test_attenuation_cannot_escalate_and_revocation_blocks(self):
        auth = DelegationAuthority(b"super-secret-key")
        root = auth.mint_root("ejaj", ["read", "write"], ttl_seconds=60.0, now=10.0)
        child = auth.attenuate(root, allowed_actions=["read"], max_hops=2)
        # Child trying to re-grant "write" still intersects with ["read"] -> denied!
        grandchild = auth.attenuate(child, allowed_actions=["read", "write"])
        self.assertTrue(auth.verify(grandchild, "read", now=20.0).valid)
        self.assertFalse(auth.verify(grandchild, "write", now=20.0).valid)

        # Forged signature fails
        grandchild.signature = "00" * 32
        self.assertFalse(auth.verify(grandchild, "read", now=20.0).valid)

        # Revocation blocks root too
        auth.revoke(root.token_id)
        self.assertFalse(auth.verify(root, "read", now=20.0).valid)


if __name__ == "__main__":
    unittest.main()
