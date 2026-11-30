"""Hash identification, generation, and local wordlist cracking toolkit for XNONAME."""

import hashlib
from pathlib import Path
import re
from typing import Any, List, Optional, Tuple

from xnoname.core.base import BaseModule, Finding, ScanResult, Severity
from xnoname.core.smart import detect_hash_algo


class HashToolkit(BaseModule):
    """Offline-first hash identifier, generator, and wordlist cracker."""

    name = "hash_tools"
    description = "Identify hash algorithms, generate digests, or crack hashes using a wordlist"

    HASH_SIGNATURES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
        ("MD5", re.compile(r"^[a-fA-F0-9]{32}$")),
        ("SHA-1 / MySQL5", re.compile(r"^[a-fA-F0-9]{40}$")),
        ("MySQL 4.1+ (*HASH)", re.compile(r"^\*[a-fA-F0-9]{40}$")),
        ("SHA-256", re.compile(r"^[a-fA-F0-9]{64}$")),
        ("SHA-512", re.compile(r"^[a-fA-F0-9]{128}$")),
        ("bcrypt", re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$")),
        ("MD5-Crypt ($1$)", re.compile(r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$")),
        ("SHA-512-Crypt ($6$)", re.compile(r"^\$6\$.+")),
    )

    SUPPORTED_ALGOS = {
        "md5": hashlib.md5,
        "sha1": hashlib.sha1,
        "sha256": hashlib.sha256,
        "sha512": hashlib.sha512,
    }

    @classmethod
    def identify_hash(cls, digest: str) -> List[str]:
        """Return matching hash algorithm names for a given digest string."""
        cleaned = digest.strip()
        return [label for label, pattern in cls.HASH_SIGNATURES if pattern.match(cleaned)]

    @classmethod
    def compute_hash(cls, plaintext: str, algorithm: str = "sha256") -> str:
        algo = algorithm.lower()
        if algo not in cls.SUPPORTED_ALGOS:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        return cls.SUPPORTED_ALGOS[algo](plaintext.encode("utf-8")).hexdigest()

    def crack_with_wordlist(
        self,
        target_hash: str,
        wordlist_path: str,
        algorithm: str = "md5",
    ) -> Optional[str]:
        algo = algorithm.lower()
        if algo not in self.SUPPORTED_ALGOS:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        wl = Path(wordlist_path)
        if not wl.is_file():
            raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")

        target_norm = target_hash.strip().lower()
        hash_fn = self.SUPPORTED_ALGOS[algo]
        with wl.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                candidate = line.rstrip("\r\n")
                if hash_fn(candidate.encode("utf-8")).hexdigest() == target_norm:
                    return candidate
        return None

    def run(
        self,
        action: str = "auto",
        value: str = "",
        algorithm: str = "auto",
        wordlist_path: Optional[str] = None,
        **kwargs: Any,
    ) -> ScanResult:
        cleaned = value.strip()
        resolved_action = action.lower().strip() if action else "auto"
        if resolved_action == "auto":
            matches = self.identify_hash(cleaned) if cleaned else []
            if matches:
                resolved_action = "crack" if wordlist_path and detect_hash_algo(cleaned) else "identify"
            else:
                resolved_action = "generate"

        result = ScanResult(module_name=f"{self.name}_{resolved_action}", target=cleaned or "hash")
        if not cleaned:
            result.errors.append("Input hash or text value is required.")
            self.reporter.save_scan_result(result)
            return result

        if resolved_action == "identify":
            matches = self.identify_hash(cleaned)
            detail = ", ".join(matches) if matches else "Unknown hash format"
            result.add_finding(
                Finding(
                    category="hash_identify",
                    target=cleaned,
                    detail=detail,
                    severity=Severity.INFO,
                )
            )
        elif resolved_action == "generate":
            algos = list(self.SUPPORTED_ALGOS.keys()) if algorithm in ("auto", "all", "") else [algorithm]
            for algo in algos:
                try:
                    digest = self.compute_hash(cleaned, algorithm=algo)
                    result.add_finding(
                        Finding(
                            category="hash_generate",
                            target=cleaned,
                            detail=f"{algo.upper()}: {digest}",
                            severity=Severity.INFO,
                        )
                    )
                except ValueError as exc:
                    result.errors.append(str(exc))
        elif resolved_action == "crack":
            if not wordlist_path:
                result.errors.append("Wordlist path is required for cracking.")
                self.reporter.save_scan_result(result)
                return result
            resolved_algo = (
                detect_hash_algo(cleaned) or "md5"
                if algorithm in ("auto", "")
                else algorithm
            )
            try:
                cracked = self.crack_with_wordlist(cleaned, wordlist_path, algorithm=resolved_algo)
                if cracked is not None:
                    result.add_finding(
                        Finding(
                            category="hash_cracked",
                            target=cleaned,
                            detail=f"Plaintext match ({resolved_algo.upper()}): {cracked}",
                            severity=Severity.HIGH,
                        )
                    )
                else:
                    result.errors.append(f"Hash not found in wordlist ({resolved_algo.upper()}).")
            except (ValueError, FileNotFoundError) as exc:
                result.errors.append(str(exc))
        else:
            result.errors.append(f"Unknown hash action: {action}")

        self.reporter.save_scan_result(result)
        return result
