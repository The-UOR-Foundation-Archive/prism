#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
uor-prism.py
Deterministic certificate generator for UOR/PRISM closure invariants
aligned with ATLAS ⇄ GG 2.2 ⇄ DTBC integration requirements.
"""
from __future__ import annotations

import json
import hashlib
import random
import argparse
from dataclasses import dataclass
from typing import Callable, Dict, List, Any, Tuple, Optional

# ============================================================
# Canonical JSON + Cryptographic Hashing
# ============================================================
def canonical_json(obj: Any) -> str:
    """Canonical JSON serialization: stable key ordering, no whitespace"""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()

# ============================================================
# Modular Arithmetic Domain
# ============================================================
@dataclass(frozen=True)
class ModDomain:
    bits: int
    
    @property
    def modulus(self) -> int:
        return 1 << self.bits
    
    @property
    def mask(self) -> int:
        return self.modulus - 1
    
    def normalize(self, x: int) -> int:
        return x & self.mask
    
    def succ(self, x: int) -> int:
        return self.normalize(x + 1)
    
    def pred(self, x: int) -> int:
        return self.normalize(x - 1)
    
    def neg(self, x: int) -> int:
        return self.normalize(-x)
    
    def bnot(self, x: int) -> int:
        return self.mask ^ self.normalize(x)
    
    def stratum(self, x: int) -> int:
        """Hamming weight = DTBC discrete energy proxy"""
        return int(bin(self.normalize(x)).count("1"))

# ============================================================
# Operator Registry
# ============================================================
Operator = Callable[[int], int]

def build_operator_registry(domain: ModDomain) -> Dict[str, Operator]:
    return {
        "succ": lambda x: domain.succ(x),
        "pred": lambda x: domain.pred(x),
        "neg": lambda x: domain.neg(x),
        "bnot": lambda x: domain.bnot(x),
    }

# ============================================================
# Closure Computation
# ============================================================
def compute_closure(
    domain: ModDomain,
    operators: Dict[str, Operator],
    operator_set: List[str],
    seeds: List[int],
    max_steps: int = 100000
) -> List[int]:
    """Compute closure under the operator set starting from seed elements."""
    op_funcs = [operators[name] for name in operator_set]
    visited = set()
    frontier = list(seeds)
    
    while frontier and len(visited) < domain.modulus:
        x = frontier.pop()
        x = domain.normalize(x)
        if x in visited:
            continue
        visited.add(x)
        
        for f in op_funcs:
            y = domain.normalize(f(x))
            if y not in visited:
                frontier.append(y)
        
        if len(visited) > max_steps:
            break
    
    return sorted(visited)

# ============================================================
# Identity Verification
# ============================================================
def verify_identity_exhaustive(
    domain: ModDomain,
    lhs: Callable[[int], int],
    rhs: Callable[[int], int]
) -> Tuple[bool, Optional[int], Optional[int], Optional[int]]:
    """Verify identity for all x in Z/(2^bits)Z."""
    for x in range(domain.modulus):
        lv = domain.normalize(lhs(x))
        rv = domain.normalize(rhs(x))
        if lv != rv:
            return False, x, lv, rv
    return True, None, None, None

def verify_identity_sampled(
    domain: ModDomain,
    lhs: Callable[[int], int],
    rhs: Callable[[int], int],
    sample_size: int,
    seed: int
) -> Tuple[bool, Optional[int], Optional[int], Optional[int]]:
    rng = random.Random(seed)
    for _ in range(sample_size):
        x = rng.randrange(0, domain.modulus)
        lv = domain.normalize(lhs(x))
        rv = domain.normalize(rhs(x))
        if lv != rv:
            return False, x, lv, rv
    return True, None, None, None

# ============================================================
# Dissipation / DTBC Monotonicity Checks
# ============================================================
def check_stratum_monotonicity(
    domain: ModDomain,
    operator: Operator,
    mode: str,
    sample_size: int,
    seed: int
) -> Dict[str, Any]:
    """Checks whether stratum(operator(x)) <= stratum(x) holds."""
    if mode == "exhaustive":
        violations = []
        for x in range(domain.modulus):
            y = domain.normalize(operator(x))
            if domain.stratum(y) > domain.stratum(x):
                violations.append({
                    "x": x, "y": y,
                    "stratum_x": domain.stratum(x),
                    "stratum_y": domain.stratum(y)
                })
        return {
            "mode": "exhaustive",
            "ok": len(violations) == 0,
            "violations": violations[:10],
            "violation_count": len(violations)
        }
    elif mode == "sampled":
        rng = random.Random(seed)
        violations = []
        for _ in range(sample_size):
            x = rng.randrange(0, domain.modulus)
            y = domain.normalize(operator(x))
            if domain.stratum(y) > domain.stratum(x):
                violations.append({
                    "x": x, "y": y,
                    "stratum_x": domain.stratum(x),
                    "stratum_y": domain.stratum(y)
                })
        return {
            "mode": "sampled",
            "seed": seed,
            "sample_size": sample_size,
            "ok": len(violations) == 0,
            "violations": violations[:10],
            "violation_count": len(violations)
        }
    else:
        raise ValueError("Invalid mode")

# ============================================================
# Certificate Schema
# ============================================================
def build_certificate(
    domain: ModDomain,
    operator_set: List[str],
    closure: List[int],
    verification_mode: str,
    sample_seed: Optional[int],
    sample_size: Optional[int],
    identity_results: Dict[str, Any],
    dissipation_results: Dict[str, Any],
    lean_metadata: Dict[str, Any]
) -> Dict[str, Any]:
    """Construct a JSON-LD-like certificate structure."""
    certificate = {
        "@context": {
            "uor": "https://uor.foundation/ns#",
            "atlas": "https://uor.foundation/atlas/ns#",
            "gg22": "https://uor.foundation/gg22/ns#",
            "dtbc": "https://uor.foundation/dtbc/ns#",
        },
        "@type": "uor:ClosureCertificate",
        "domain": {
            "type": "Zmod",
            "bits": domain.bits,
            "modulus": domain.modulus
        },
        "operator_set": operator_set,
        "verification": {
            "mode": verification_mode,
            "sample_seed": sample_seed,
            "sample_size": sample_size
        },
        "closure": {
            "cardinality": len(closure),
            "coverage_ratio": len(closure) / domain.modulus,
            "elements_preview": closure[:32],
        },
        "identity_results": identity_results,
        "dissipation_results": dissipation_results,
        "lean_interoperability": lean_metadata,
        "certificate_version": "2.0.0",
    }
    
    canon = canonical_json(certificate)
    certificate["certificate_hash_sha256"] = sha256_hex(canon)
    return certificate

# ============================================================
# Main Execution
# ============================================================
def main():
    parser = argparse.ArgumentParser(description="UOR/PRISM deterministic certificate generator.")
    parser.add_argument("--bits", type=int, default=8)
    parser.add_argument("--mode", type=str, default="exhaustive", choices=["exhaustive", "sampled"])
    parser.add_argument("--sample-size", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=12345)
    parser.add_argument("--ops", type=str, default="succ,neg,bnot")
    parser.add_argument("--out", type=str, default="certificate.json")
    args = parser.parse_args()
    
    domain = ModDomain(bits=args.bits)
    registry = build_operator_registry(domain)
    operator_set = [op.strip() for op in args.ops.split(",") if op.strip()]
    
    for op in operator_set:
        if op not in registry:
            raise ValueError(f"Unknown operator: {op}")
    
    seeds = [0]
    closure = compute_closure(
        domain=domain,
        operators=registry,
        operator_set=operator_set,
        seeds=seeds
    )
    
    # Identity: neg(bnot(x)) = succ(x)
    lhs = lambda x: registry["neg"](registry["bnot"](x))
    rhs = lambda x: registry["succ"](x)
    
    if args.mode == "exhaustive":
        ok, cx, lv, rv = verify_identity_exhaustive(domain, lhs, rhs)
        identity_results = {
            "identity": "neg(bnot(x)) = succ(x)",
            "mode": "exhaustive",
            "ok": ok,
            "counterexample": None if ok else {"x": cx, "lhs": lv, "rhs": rv}
        }
    else:
        ok, cx, lv, rv = verify_identity_sampled(domain, lhs, rhs, args.sample_size, args.seed)
        identity_results = {
            "identity": "neg(bnot(x)) = succ(x)",
            "mode": "sampled",
            "seed": args.seed,
            "sample_size": args.sample_size,
            "ok": ok,
            "counterexample": None if ok else {"x": cx, "lhs": lv, "rhs": rv}
        }
    
    dissipation_results = {
        "stratum_energy_definition": "HammingWeight(x)",
        "checks": {
            "bnot_monotone": check_stratum_monotonicity(
                domain=domain,
                operator=registry["bnot"],
                mode=args.mode,
                sample_size=args.sample_size,
                seed=args.seed
            ),
            "succ_monotone": check_stratum_monotonicity(
                domain=domain,
                operator=registry["succ"],
                mode=args.mode,
                sample_size=args.sample_size,
                seed=args.seed
            )
        }
    }
    
    lean_metadata = {
        "lean_module": "GG22.DTBC.Dissipation",
        "lean_theorem": "dissipation_step_preserves",
        "lean_kernel_version": "Lean4",
        "proof_hash": None,
        "semantic_alignment": "DTBC monotonic energy constraint bound to GG22Level admissibility"
    }
    
    cert = build_certificate(
        domain=domain,
        operator_set=operator_set,
        closure=closure,
        verification_mode=args.mode,
        sample_seed=args.seed if args.mode == "sampled" else None,
        sample_size=args.sample_size if args.mode == "sampled" else None,
        identity_results=identity_results,
        dissipation_results=dissipation_results,
        lean_metadata=lean_metadata
    )
    
    out_text = canonical_json(cert)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(out_text)
    
    print("Certificate generated successfully.")
    print(f"Output file: {args.out}")
    print(f"SHA256: {cert['certificate_hash_sha256']}")
    print(f"Closure cardinality: {cert['closure']['cardinality']} / {domain.modulus}")

if __name__ == "__main__":
    main()
