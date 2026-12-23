"""P51 oracle: the P50 oracle (../datastores/oracle.py) with the one rule docs/compute-roles.md adds.

- `codeFrom: [C, ...]` on a component: it runs what those components hold, so whoever reaches the
  damage `write` on one of them reaches it on this one (Decision 7).
"""
import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("p50_oracle", os.path.join(HERE, "..", "datastores", "oracle.py"))
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)
MUTANTS = ["code-from-ignored", "code-from-by-read"]


class Semantics(D.Semantics):
    def can(self, held, action, c, positions, state, seen=()):
        if super().can(held, action, c, positions, state, seen):
            return True
        if action != "write" or self.x == "code-from-ignored":
            return False
        deed = "read" if self.x == "code-from-by-read" else "write"
        return any(self.can(held, deed, s, positions, state, seen + (c,))
                   for s in self.m.components[c].get("code_from", ()) if s not in seen)
