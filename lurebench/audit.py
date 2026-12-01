"""Cross-split leakage audit using dependency-free word-shingle similarity."""

from __future__ import annotations

import re
import stat
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Sequence, Set, Tuple

from .lineage import LINEAGE_FIELDS, lineage_components
from .probability import validate_threshold
from .schema import Lure, iter_jsonl

_WORD = re.compile(r"[\w']+", re.UNICODE)
MAX_AUDIT_SPLITS = 16
MAX_AUDIT_RECORDS = 50_000
MAX_AUDIT_TEXT_CHARS = 8 * 1024 * 1024
MAX_AUDIT_SHINGLES = 500_000
MAX_AUDIT_SHINGLE_CHARS = 32 * 1024 * 1024
MAX_AUDIT_POSTINGS = 5_000_000
MAX_AUDIT_COMPARISONS = 250_000
MAX_AUDIT_SET_ITEMS = 20_000_000
MAX_AUDIT_FINDINGS = 20_000
MAX_AUDIT_INPUT_BYTES = 32 * 1024 * 1024
MAX_AUDIT_FILE_BYTES = 8 * 1024 * 1024
MAX_AUDIT_RECORD_BYTES = 1024 * 1024


class AuditLimitExceeded(ValueError):
    """No complete result exists; a resource stop must never become a pass."""


@dataclass
class SimilarityBudget:
    """Shared bounded work for lexical auditing and core-v2 clustering.

    These counters are not an OS memory limit or a wall-clock deadline.
    """

    records: int = 0
    text_chars: int = 0
    shingle_count: int = 0
    shingle_chars: int = 0
    postings: int = 0
    comparisons: int = 0
    set_items: int = 0
    findings: int = 0

    def admit_records(self, records: Sequence[Lure]) -> None:
        self.records += len(records)
        if self.records > MAX_AUDIT_RECORDS:
            raise AuditLimitExceeded("audit record limit exceeded")
        for record in records:
            if not isinstance(record, Lure) or not isinstance(record.text, str):
                raise ValueError("audit requires Lure records with string text")
            self.text_chars += len(record.text)
            if self.text_chars > MAX_AUDIT_TEXT_CHARS:
                raise AuditLimitExceeded("audit text-character limit exceeded")

    def prepare(self, text: str, size: int) -> Set[str]:
        tokens: Set[str] = set()
        for token in _iter_shingles(text, size):
            if token in tokens:
                continue
            self.shingle_count += 1
            self.shingle_chars += len(token)
            if (self.shingle_count > MAX_AUDIT_SHINGLES
                    or self.shingle_chars > MAX_AUDIT_SHINGLE_CHARS):
                raise AuditLimitExceeded("audit retained-shingle limit exceeded")
            tokens.add(token)
        return tokens

    def visit(self, count: int) -> None:
        self.postings += count
        if self.postings > MAX_AUDIT_POSTINGS:
            raise AuditLimitExceeded("audit inverted-index work limit exceeded")

    def compare(self, left: Set[str], right: Set[str]) -> float:
        self.comparisons += 1
        self.set_items += len(left) + len(right)
        if (self.comparisons > MAX_AUDIT_COMPARISONS
                or self.set_items > MAX_AUDIT_SET_ITEMS):
            raise AuditLimitExceeded("audit similarity-work limit exceeded")
        return jaccard(left, right)

    def finding(self) -> None:
        self.findings += 1
        if self.findings > MAX_AUDIT_FINDINGS:
            raise AuditLimitExceeded("audit finding limit exceeded")


def _validate_split_names(splits) -> None:
    if len(splits) < 2:
        raise ValueError("audit requires at least two named splits")
    if len(splits) > MAX_AUDIT_SPLITS:
        raise AuditLimitExceeded("audit split-count limit exceeded")
    if any(not isinstance(name, str) or not name.strip() or len(name) > 128
           or any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in name)
           for name in splits):
        raise ValueError("audit requires bounded split names without controls")


def load_audit_inputs(paths: Dict[str, str]) -> Dict[str, List[Lure]]:
    """Admit all bounded CLI inputs before auditing; never truncate a dataset.

    Hub-compatible dataset symlinks remain supported. This does not authenticate
    files or make multiple input paths an atomic snapshot.
    """
    _validate_split_names(paths)
    sizes = {}
    for name, path in paths.items():
        info = Path(path).stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_AUDIT_FILE_BYTES:
            raise AuditLimitExceeded("audit input must be a regular file within its byte limit")
        # The streaming reader requires a positive limit, including empty files.
        sizes[name] = max(1, info.st_size)
    if sum(sizes.values()) > MAX_AUDIT_INPUT_BYTES:
        raise AuditLimitExceeded("audit aggregate input-byte limit exceeded")
    admitted = {}
    budget = SimilarityBudget()
    for name, path in paths.items():
        records = []
        for record in iter_jsonl(path, max_bytes=sizes[name], max_record_bytes=MAX_AUDIT_RECORD_BYTES):
            budget.admit_records([record])
            records.append(record)
        admitted[name] = records
    return admitted


def _iter_shingles(text: str, size: int):
    words: deque[str] = deque(maxlen=size)
    count = 0
    for match in _WORD.finditer(text.casefold()):
        words.append(match.group())
        count += 1
        if count >= size:
            yield " ".join(words)
    if 0 < count < size:
        yield " ".join(words)


def shingles(text: str, size: int = 5) -> Set[str]:
    if type(size) is not int or not 1 <= size <= 20:
        raise ValueError("shingle size must be an integer between 1 and 20")
    return set(_iter_shingles(text, size))


def jaccard(left: Set[str], right: Set[str]) -> float:
    intersection = len(left & right)
    union_size = len(left) + len(right) - intersection
    return intersection / union_size if union_size else 1.0


def family_id(record: Lure) -> str:
    """Return an explicit lineage id when a shard supplies one, else the record id."""
    for key in LINEAGE_FIELDS:
        value = record.meta.get(key)
        if value:
            return str(value)
    return record.id


@dataclass(frozen=True)
class LeakagePair:
    left_split: str
    left_id: str
    right_split: str
    right_id: str
    similarity: float


@dataclass
class LeakageAudit:
    threshold: float
    shingle_size: int
    split_sizes: Dict[str, int]
    family_overlaps: List[Tuple[str, str, str]]
    near_duplicates: List[LeakagePair]

    @property
    def passed(self) -> bool:
        return not self.family_overlaps and not self.near_duplicates

    def as_dict(self) -> dict:
        value = asdict(self)
        value["passed"] = self.passed
        return value


def audit_splits(
    splits: Dict[str, Sequence[Lure]], threshold: float = 0.8, shingle_size: int = 5
) -> LeakageAudit:
    """Find explicit-family overlap and near-duplicate text across split boundaries.

    An inverted shingle index limits comparisons to pairs sharing at least one
    shingle, avoiding a full quadratic scan for ordinary corpora.
    """
    threshold = validate_threshold(threshold)
    # Validate even for empty splits, before the per-record shingling loop.
    shingles("", shingle_size)
    _validate_split_names(splits)
    budget = SimilarityBudget()
    for records in splits.values():
        budget.admit_records(records)
    prepared: Dict[str, List[Tuple[Lure, Set[str]]]] = {
        name: [(record, budget.prepare(record.text, shingle_size)) for record in records]
        for name, records in splits.items()
    }
    owners: Dict[str, Set[str]] = {}
    overlaps: Set[Tuple[str, str, str]] = set()
    # A repeated ID across splits is itself leakage; retain one representative
    # only for component construction, while checking all declarations below.
    unique = {}
    for records in splits.values():
        for record in records:
            previous = unique.get(record.id)
            if previous is not None and any(previous.meta.get(key) != record.meta.get(key)
                                            for key in LINEAGE_FIELDS):
                raise ValueError("repeated record ID has conflicting lineage annotations")
            unique.setdefault(record.id, record)
    components = lineage_components(list(unique.values()))
    for split, records in splits.items():
        for record in records:
            fid = components[record.id]
            previous = owners.setdefault(fid, set())
            for other in previous:
                if other != split:
                    overlap = (fid, other, split)
                    if overlap not in overlaps:
                        budget.finding()
                        overlaps.add(overlap)
            previous.add(split)

    pairs: List[LeakagePair] = []
    names = list(splits)
    for i, left_name in enumerate(names):
        for right_name in names[i + 1:]:
            index: Dict[str, Set[int]] = {}
            empty: Set[int] = set()
            for idx, (_, tokens) in enumerate(prepared[right_name]):
                if not tokens:
                    empty.add(idx)
                for token in tokens:
                    index.setdefault(token, set()).add(idx)
            for left, left_tokens in prepared[left_name]:
                # At zero even disjoint pairs qualify. Empty/empty has Jaccard
                # one by the public metric's convention and has no index term.
                candidates = (set(range(len(prepared[right_name]))) if threshold == 0
                              else set(empty) if not left_tokens else set())
                budget.visit(len(candidates))
                for token in left_tokens:
                    postings = index.get(token, ())
                    budget.visit(len(postings))
                    candidates.update(postings)
                for right_idx in candidates:
                    right, right_tokens = prepared[right_name][right_idx]
                    similarity = budget.compare(left_tokens, right_tokens)
                    if similarity >= threshold:
                        budget.finding()
                        pairs.append(LeakagePair(
                            left_name, left.id, right_name, right.id, round(similarity, 6)
                        ))
    pairs.sort(key=lambda pair: (-pair.similarity, pair.left_split, pair.right_split,
                                 pair.left_id, pair.right_id))
    return LeakageAudit(
        threshold=threshold,
        shingle_size=shingle_size,
        split_sizes={name: len(records) for name, records in splits.items()},
        family_overlaps=sorted(overlaps),
        near_duplicates=pairs,
    )
