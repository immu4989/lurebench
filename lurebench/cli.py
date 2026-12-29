"""Command-line interface: ``lurebench eval`` / ``lurebench detectors``."""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import List

from .attacks import available as attacks_available
from .attacks import get_attack
from .audit import audit_splits, load_audit_inputs
from .calibration import (
    build_policy,
    calibration_metrics,
    validate_bootstrap_configuration,
    validate_calibration_configuration,
    validate_calibration_detector,
    validate_calibration_population,
    validate_calibration_records,
    validate_risk_control_groups,
)
from .corpus import build_core, write_core
from .corpus_v2 import build_core_v2, write_core_v2
from .crossgen import cross_generator_provenance
from .crossgen import render_markdown as render_crossgen
from .detectors import available, get_detector
from .generate import GenerationSpec, generate_records, get_generator, screen
from .generate import available as gen_available
from .harness import Report, collect_scores, run
from .hub import assemble, push
from .ingest import available as ingest_available
from .ingest import dedupe, get_adapter
from .leaderboard import evaluate_detectors, render_markdown, write_json
from .manifest import build_manifest, check_balance
from .probability import validate_threshold
from .robustness import render_markdown as render_robustness
from .robustness import run_robustness
from .schema import load_jsonl, load_jsonl_with_digest, save_jsonl


def _cmd_detectors(_: argparse.Namespace) -> int:
    print("Registered detectors:")
    for name in available():
        print(f"  - {name}")
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    kwargs = {}
    if args.generator:
        kwargs["generator"] = args.generator
    try:
        adapter = get_adapter(args.adapter, **kwargs)
    except (KeyError, TypeError) as exc:
        print(f"! {exc}", file=sys.stderr)
        print(f"  available adapters: {ingest_available()}", file=sys.stderr)
        return 1

    records = list(adapter.parse(args.input))
    if args.dedupe:
        before = len(records)
        records = dedupe(records)
        print(f"deduped {before} -> {len(records)} records", file=sys.stderr)

    save_jsonl(records, args.out)
    print(f"wrote {len(records)} records to {args.out} (source={adapter.source_id})")
    return 0


def _cmd_train(args: argparse.Namespace) -> int:
    from .detectors.tfidf import TfidfLogisticDetector

    records = load_jsonl(args.dataset)
    try:
        detector = TfidfLogisticDetector.train(records, task=args.task)
    except ImportError as exc:
        print(f"! {exc}", file=sys.stderr)
        return 1
    detector.save(args.out)
    n_pos = sum(1 for r in records if (r.label if args.task == "fraud" else (r.source == "ai")))
    print(
        f"trained {detector.name} (task={args.task}) on {len(records)} records "
        f"({n_pos} positive) -> {args.out}"
    )
    return 0


def _cmd_cross_generator(args: argparse.Namespace) -> int:
    records = []
    for path in args.dataset:
        records.extend(load_jsonl(path))
    try:
        results = cross_generator_provenance(
            records, threshold=args.threshold, split_mode=args.split_mode,
            human_holdout_k=args.human_holdout_k,
        )
    except (ValueError, ImportError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 1
    label = ", ".join(args.dataset)
    md = render_crossgen(results, dataset_label=label)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(md)
        print(f"wrote {args.out}")
    else:
        print(md)
    return 0


def _cmd_predictions(args: argparse.Namespace) -> int:
    from .predictions import import_predictions, verify_predictions, write_prediction_template

    try:
        if args.prediction_operation == "prepare":
            result = write_prediction_template(Path(args.dataset), Path(args.out),
                                               task=args.task, name=args.detector_name,
                                               context=args.context)
        elif args.prediction_operation == "import":
            result = import_predictions(Path(args.dataset), Path(args.predictions), Path(args.out))
        else:
            result = verify_predictions(Path(args.dataset), Path(args.predictions), Path(args.bundle))
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if result.get("matches_replay", True) else 1
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! prediction {args.prediction_operation} failed ({type(exc).__name__}); "
              "no provider calls; existing outputs are not overwritten", file=sys.stderr)
        return 2


def _cmd_regressions(args: argparse.Namespace) -> int:
    from .regressions import prepare_regressions, verify_regressions, write_regression_report

    try:
        if args.regression_operation == "prepare":
            result = prepare_regressions(
                Path(args.dataset), Path(args.out), name=args.detector_name,
                context=args.context, threshold=args.threshold,
            )
        elif args.regression_operation == "check":
            result = write_regression_report(
                Path(args.dataset), Path(args.plan), Path(args.predictions), Path(args.out),
            )
        else:
            result = verify_regressions(
                Path(args.dataset), Path(args.plan), Path(args.predictions), Path(args.report),
            )
        print(json.dumps(result, indent=2, allow_nan=False))
        if result.get("matches_replay") is False:
            return 2
        return 0 if result.get("expectations_met", True) else 1
    except (OSError, ValueError, TypeError, RuntimeError, KeyError) as exc:
        print(f"! regression {args.regression_operation} failed ({type(exc).__name__}); "
              "no model calls; existing outputs are not overwritten", file=sys.stderr)
        return 2


def _cmd_regression_comparison(args: argparse.Namespace) -> int:
    from .regression_comparison import verify_regression_comparison, write_regression_comparison

    try:
        inputs = tuple(Path(getattr(args, name)) for name in (
            "dataset", "baseline_plan", "baseline_predictions", "candidate_plan", "candidate_predictions",
        ))
        if args.verify_comparison:
            result = verify_regression_comparison(*inputs, Path(args.report))
        else:
            result = write_regression_comparison(*inputs, Path(args.out))
        print(json.dumps(result, indent=2, allow_nan=False))
        if result.get("matches_replay") is False:
            return 2
        return 0 if result["candidate_expectations_met"] else 1
    except (OSError, ValueError, TypeError, RuntimeError, KeyError) as exc:
        print(f"! regression comparison rejected ({type(exc).__name__}); "
              "no model calls; existing outputs are not overwritten", file=sys.stderr)
        return 2


def _cmd_trial_comparison(args: argparse.Namespace) -> int:
    from .trial_comparison import verify_trial_comparison, write_trial_comparison

    try:
        sources = tuple(Path(getattr(args, key)) for key in (
            "dataset", "baseline_plan", "baseline_outcomes", "candidate_plan", "candidate_outcomes"))
        if args.trial_comparison_operation == "compare":
            result = write_trial_comparison(*sources, Path(args.out), count_changes=args.count_changes)
        else:
            result = verify_trial_comparison(*sources, Path(args.report))
        print(json.dumps(result, indent=2, allow_nan=False))
        if args.trial_comparison_operation == "verify":
            return 0 if result["matches_replay"] else 1
        return 0 if result["state"] == "completed" else 1
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! trial comparison rejected ({type(exc).__name__}); "
              "no model calls; existing outputs are not overwritten", file=sys.stderr)
        return 2


def _cmd_trials(args: argparse.Namespace) -> int:
    from .trials import prepare_trials, verify_trial_report, write_trial_report

    try:
        if args.trial_operation == "prepare":
            result = prepare_trials(
                Path(args.dataset), Path(args.out), task=args.task,
                name=args.detector_name, context=args.context,
                trials=args.trials, threshold=args.threshold,
            )
        elif args.trial_operation == "evaluate":
            result = write_trial_report(Path(args.dataset), Path(args.plan),
                                        Path(args.outcomes), Path(args.out))
        else:
            result = verify_trial_report(Path(args.dataset), Path(args.plan),
                                         Path(args.outcomes), Path(args.report))
        print(json.dumps(result, indent=2, allow_nan=False))
        if args.trial_operation == "verify":
            return 0 if result["matches_replay"] else 1
        if args.trial_operation == "evaluate":
            return 0 if result["state"] == "completed" else 1
        return 0
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! trial {args.trial_operation} failed ({type(exc).__name__}); "
              "no model calls; existing outputs are not overwritten", file=sys.stderr)
        return 2


def _cmd_trial_slices(args: argparse.Namespace) -> int:
    from .trial_slices import prepare_trial_slices, verify_trial_slices, write_trial_slices

    try:
        if args.slice_operation == "prepare":
            result = prepare_trial_slices(Path(args.dataset), Path(args.plan), Path(args.out),
                                          field=args.field, values=args.values)
        else:
            sources = tuple(Path(getattr(args, name)) for name in
                            ("dataset", "plan", "slices", "outcomes"))
            result = (verify_trial_slices(*sources, Path(args.report)) if args.slice_operation == "verify"
                      else write_trial_slices(*sources, Path(args.out)))
        print(json.dumps(result, indent=2, allow_nan=False))
        if args.slice_operation == "verify":
            return 0 if result["matches_replay"] else 1
        if args.slice_operation == "evaluate":
            return 0 if (result["state"] == "completed"
                         and result["coverage"]["all_records_in_declared_values"]
                         and result["coverage"]["empty_declared_values"] == 0) else 1
        return 0
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! trial slice evidence rejected ({type(exc).__name__}); "
              "no model calls; existing outputs are not overwritten", file=sys.stderr)
        return 2


def _cmd_trial_slice_comparison(args: argparse.Namespace) -> int:
    from .trial_slice_comparison import (
        SOURCE_NAMES,
        verify_trial_slice_comparison,
        write_trial_slice_comparison,
    )

    try:
        sources = tuple(Path(getattr(args, name)) for name in SOURCE_NAMES)
        result = (verify_trial_slice_comparison(*sources, Path(args.report)) if args.verify_slice_comparison else
                  write_trial_slice_comparison(*sources, Path(args.out)))
        print(json.dumps(result, indent=2, allow_nan=False))
        if args.verify_slice_comparison:
            return 0 if result["matches_replay"] else 1
        return 0 if (result["state"] == "completed" and result["coverage"]["all_records_in_declared_values"]
                     and result["coverage"]["empty_declared_values"] == 0) else 1
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! trial slice comparison rejected ({type(exc).__name__}); "
              "no model calls; existing outputs are not overwritten", file=sys.stderr)
        return 2


def _cmd_trial_review(args: argparse.Namespace) -> int:
    from .trial_review import export_trial_review, verify_trial_review
    from .trial_slice_comparison import SOURCE_NAMES

    try:
        if args.verify_trial_review:
            result = verify_trial_review(Path(args.bundle))
        else:
            sources = tuple(Path(getattr(args, name)) for name in SOURCE_NAMES)
            result = export_trial_review(*sources, Path(args.report), Path(args.out),
                                          include_private_source=args.include_private_source)
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if result["matches_replay"] else 1
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! private trial review rejected ({type(exc).__name__}); no uploads or model calls; "
              "existing outputs retained; a new incomplete private directory may remain", file=sys.stderr)
        return 2


def _cmd_label_sensitivity(args: argparse.Namespace) -> int:
    from .label_evidence import prepare_label_evidence
    from .label_sensitivity import SOURCE_NAMES, verify_label_sensitivity, write_label_sensitivity

    try:
        if args.label_operation == "prepare":
            document = prepare_label_evidence(Path(args.dataset), Path(args.out),
                                               reviewers=args.reviewers, rubric=args.rubric)
            result = {"schema": document["schema"], "records": len(document["records"]),
                      "status": "unreviewed"}
        else:
            sources = tuple(Path(getattr(args, name)) for name in SOURCE_NAMES)
            result = (verify_label_sensitivity(*sources, Path(args.report))
                      if args.label_operation == "verify"
                      else write_label_sensitivity(*sources, Path(args.out)))
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if args.label_operation != "verify" or result["matches_replay"] else 1
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! label sensitivity rejected ({type(exc).__name__}); "
              "no model calls or relabeling; existing outputs retained", file=sys.stderr)
        return 2


def _cmd_label_rates(args: argparse.Namespace) -> int:
    from .label_rates import verify_label_rates, write_label_rates
    from .label_sensitivity import SOURCE_NAMES

    try:
        sources = tuple(Path(getattr(args, name)) for name in SOURCE_NAMES)
        result = (verify_label_rates(*sources, Path(args.report)) if args.verify_label_rates
                  else write_label_rates(*sources, Path(args.out)))
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if not args.verify_label_rates or result["matches_replay"] else 1
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! conditional rate sensitivity rejected ({type(exc).__name__}); "
              "no model calls or relabeling; existing outputs retained", file=sys.stderr)
        return 2


def _label_assignment_receipt(result: dict, operation: str) -> dict:
    """Project only bounded counts and digests, never private rows or free text."""
    from .label_evidence import JUDGMENTS
    from .predictions import MAX_RECORDS
    from .receipts import _digest, _integer

    records = _integer(result["records"], "records", minimum=1, maximum=MAX_RECORDS)
    receipt = {"records": records}
    if operation == "prepare":
        digests = ("coordinator_sha256", "first_sha256", "second_sha256")
    else:
        digests = ("evidence_sha256", "first_response_sha256", "second_response_sha256")
        match = result["matches_replay"]
        if match is not True and not (operation == "verify" and match is False):
            raise ValueError("invalid response replay result")
        coverage = result["coverage"]
        counts = ("records", "agreed_benign", "agreed_fraud", "disagreed", "uncertain", "unreviewed")
        pairs = (f"{a}/{b}" for a in JUDGMENTS for b in JUDGMENTS)
        receipt["coverage"] = {
            **{key: _integer(coverage[key], key, maximum=records) for key in counts},
            "pairs": {key: _integer(coverage["pairs"][key], key, maximum=records) for key in pairs},
        }
        receipt["matches_replay"] = match
    receipt.update({key: _digest(result[key], key) for key in digests})
    return receipt


def _cmd_label_assignments(args: argparse.Namespace) -> int:
    operation = args.assignment_operation
    try:
        from . import label_assignments

        if operation == "prepare":
            result = label_assignments.prepare_label_assignments(
                Path(args.dataset), Path(args.out), reviewers=args.reviewers, rubric=args.rubric,
                include_private_source=args.include_private_source,
            )
        else:
            verify = operation == "verify"
            reconcile = (label_assignments.verify_label_responses if verify
                         else label_assignments.merge_label_responses)
            result = reconcile(
                Path(args.dataset), Path(args.coordinator), Path(args.first), Path(args.second),
                Path(args.evidence if verify else args.out),
                expected_coordinator_sha256=args.expected_coordinator_sha256,
            )
        receipt = _label_assignment_receipt(result, operation)
        print(json.dumps(receipt, indent=2, allow_nan=False))
        return 1 if receipt.get("matches_replay") is False else 0
    except Exception:  # Paths, source text and reviewer details must stay private.
        warning = "; a partial private directory may remain" if operation == "prepare" else ""
        print(f"! private label {operation} rejected; no uploads or model calls{warning}", file=sys.stderr)
        return 2


def _cmd_label_review(args: argparse.Namespace) -> int:
    from .label_review import export_label_review, verify_label_review
    from .label_sensitivity import SOURCE_NAMES

    try:
        if args.verify_label_review:
            result = verify_label_review(Path(args.bundle), kind=args.kind)
        else:
            sources = tuple(Path(getattr(args, name)) for name in SOURCE_NAMES)
            result = export_label_review(
                *sources, Path(args.report), Path(args.out), kind=args.kind,
                include_private_source=args.include_private_source,
            )
        if result["matches_replay"] is True:
            status = 0
        elif args.verify_label_review and result["matches_replay"] is False:
            status = 1
        else:
            raise ValueError("invalid private label review result")
        print(json.dumps(result, indent=2, allow_nan=False))
        return status
    except Exception:  # Never expose paths or private evidence in exception text or tracebacks.
        warning = "" if args.verify_label_review else "; a partial private directory may remain"
        print(f"! private label review rejected; no uploads or model calls{warning}", file=sys.stderr)
        return 2


def _cmd_inspect_trials(args: argparse.Namespace) -> int:
    from .inspect_trials import convert_inspect_trials, verify_inspect_trials

    try:
        sources = (Path(args.dataset), Path(args.plan), Path(args.log))
        if args.inspect_operation == "convert":
            result = convert_inspect_trials(*sources, Path(args.out))
        else:
            result = verify_inspect_trials(*sources, Path(args.bundle))
        print(json.dumps(result, indent=2, allow_nan=False))
        if args.inspect_operation == "verify":
            return 0 if result["matches_replay"] else 1
        return 0 if result["state"] == "completed" else 1
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! Inspect trial conversion failed ({type(exc).__name__}); "
              "no model or task execution; existing outputs are not overwritten", file=sys.stderr)
        return 2


def _cmd_inspect_predictions(args: argparse.Namespace) -> int:
    from .inspect_bridge import convert_inspect_predictions, verify_inspect_predictions

    try:
        if args.inspect_operation == "convert":
            result = convert_inspect_predictions(Path(args.dataset), Path(args.log), Path(args.out))
        else:
            result = verify_inspect_predictions(
                Path(args.dataset), Path(args.log), Path(args.predictions),
            )
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if result.get("matches_replay", True) else 1
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! Inspect conversion failed ({type(exc).__name__}); "
              "no model or task execution; existing outputs are not overwritten", file=sys.stderr)
        return 2


def _cmd_trial_handoff(args: argparse.Namespace) -> int:
    from .trial_handoff import (
        convert_trial_handoff,
        prepare_trial_handoff,
        verify_trial_handoff,
        verify_trial_handoff_outcomes,
    )

    try:
        inputs = (Path(args.dataset), Path(args.plan))
        operation = args.trial_handoff_operation
        if operation == "prepare":
            result = prepare_trial_handoff(*inputs, Path(args.out))
        elif operation == "verify":
            result = verify_trial_handoff(*inputs, Path(args.handoff))
        elif operation == "convert":
            result = convert_trial_handoff(*inputs, Path(args.handoff), Path(args.response), Path(args.out))
        else:
            result = verify_trial_handoff_outcomes(*inputs, Path(args.handoff), Path(args.response), Path(args.bundle))
        print(json.dumps(result, indent=2, allow_nan=False))
        if "matches_replay" in result:
            return 0 if result["matches_replay"] else 1
        return 1 if operation == "convert" and result["state"] != "completed" else 0
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! repeated-trial handoff rejected ({type(exc).__name__}); "
              "no provider calls; existing outputs are not overwritten", file=sys.stderr)
        return 2


def _cmd_handoff(args: argparse.Namespace) -> int:
    from .handoff import (
        convert_handoff,
        prepare_handoff,
        verify_handoff,
        verify_handoff_predictions,
    )

    try:
        if args.handoff_operation == "prepare":
            result = prepare_handoff(Path(args.dataset), Path(args.out), task=args.task,
                                     name=args.detector_name, context=args.context)
        elif args.handoff_operation == "verify":
            result = verify_handoff(Path(args.dataset), Path(args.bundle))
        elif args.handoff_operation == "convert":
            result = convert_handoff(Path(args.dataset), Path(args.bundle),
                                     Path(args.response), Path(args.out))
        else:
            result = verify_handoff_predictions(Path(args.dataset), Path(args.bundle),
                                                Path(args.response), Path(args.predictions))
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0 if result.get("matches_replay", True) else 1
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"! label-withheld handoff rejected ({type(exc).__name__}); "
              "no provider calls; existing outputs are not overwritten", file=sys.stderr)
        return 2


def _cmd_compare_panel(args: argparse.Namespace) -> int:
    from .panel import run_cached_panel

    try:
        report = run_cached_panel(Path(args.dataset), Path(args.plan))
        print(json.dumps(report, indent=2, allow_nan=False))
    except (OSError, ValueError, RuntimeError, TypeError) as exc:
        print(f"! cached panel failed ({type(exc).__name__}); no live fallback", file=sys.stderr)
        return 2
    return 0


def _cmd_verify_panel(args: argparse.Namespace) -> int:
    from .panel import verify_cached_panel

    try:
        result = verify_cached_panel(Path(args.dataset), Path(args.plan), Path(args.report))
        print(json.dumps(result, indent=2, allow_nan=False))
    except (OSError, ValueError, RuntimeError, TypeError) as exc:
        print(f"! panel verification failed ({type(exc).__name__}); no live fallback", file=sys.stderr)
        return 2
    return 0 if result["matches_replay"] else 1


def _cmd_compare_cached(args: argparse.Namespace) -> int:
    from .comparison import compare_paired
    from .detectors.cache import ReplayDetector
    from .harness import TASK_TARGET
    from .lineage import lineage_components

    try:
        records = load_jsonl(args.dataset)
        ids = [record.id for record in records]
        if len(ids) != len(set(ids)):
            raise ValueError("paired comparison requires unique record IDs")
        baseline = ReplayDetector(args.baseline_cache, name=args.baseline_name, task=args.task,
                                  cache_namespace=args.baseline_namespace)
        candidate = ReplayDetector(args.candidate_cache, name=args.candidate_name, task=args.task,
                                   cache_namespace=args.candidate_namespace)
        plans = {"baseline": baseline.plan(records), "candidate": candidate.plan(records)}
        if not all(plan["replay_complete"] for plan in plans.values()):
            print("! paired comparison cache is incomplete; no model/provider was constructed",
                  file=sys.stderr)
            return 2
        result = compare_paired(
            {r.id: TASK_TARGET[args.task](r) for r in records},
            {r.id: baseline.score(r) for r in records},
            {r.id: candidate.score(r) for r in records},
            baseline_threshold=args.baseline_threshold,
            candidate_threshold=args.candidate_threshold,
            groups=lineage_components(records) if args.pairing_unit == "lineage" else None,
        )
        result.update(task=args.task, baseline=baseline.name, candidate=candidate.name,
                      cache_coverage=plans, pairing_unit=args.pairing_unit)
        print(json.dumps(result, indent=2, allow_nan=False))
    except (OSError, ValueError, RuntimeError, TypeError) as exc:
        print(f"! cached paired comparison failed ({type(exc).__name__}); no live fallback",
              file=sys.stderr)
        return 2
    return 0


def _cmd_uncertainty_cached(args: argparse.Namespace) -> int:
    from .uncertainty import run_cached_uncertainty, verify_cached_uncertainty

    try:
        configuration = dict(detector_name=args.detector_name, task=args.task,
            cache_namespace=args.cache_namespace, resampling_unit=args.resampling_unit,
            threshold=args.threshold, replicates=args.replicates, confidence=args.confidence,
            seed=args.seed,
        )
        if args.command == "verify-uncertainty":
            report = verify_cached_uncertainty(
                Path(args.dataset), Path(args.cache), Path(args.report), **configuration,
            )
        else:
            report = run_cached_uncertainty(Path(args.dataset), Path(args.cache), **configuration)
        print(json.dumps(report, indent=2, allow_nan=False))
    except (OSError, ValueError, RuntimeError, TypeError) as exc:
        print(f"! cached uncertainty rejected ({type(exc).__name__}); no live fallback",
              file=sys.stderr)
        return 2
    return 0 if report.get("matches_replay", True) else 1


def _cmd_cache_replay(args: argparse.Namespace) -> int:
    from .detectors.cache import ReplayDetector

    try:
        records = load_jsonl(args.dataset)
        detector = ReplayDetector(args.cache, name=args.detector_name, task=args.task,
                                  cache_namespace=args.cache_namespace)
        plan = detector.plan(records)
        if args.plan:
            print(json.dumps(plan, indent=2))
            return 0
        if not plan["replay_complete"]:
            print("! cache-only replay is incomplete; no model/provider was constructed",
                  file=sys.stderr)
            return 2
        report = run(detector, records, threshold=args.threshold, task=args.task)
        if args.decision_counts:
            print(json.dumps(report.decision_counts(), indent=2, allow_nan=False))
            return 0
        print(json.dumps({"detector": report.detector, "task": report.task,
                          "threshold": report.threshold, "replay": plan,
                          "metrics": report.metrics.as_dict(),
                          "coverage": report.coverage_summary()}, indent=2))
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"! cache replay rejected ({type(exc).__name__}); no live fallback", file=sys.stderr)
        return 2


def _cmd_leaderboard(args: argparse.Namespace) -> int:
    try:
        dataset = load_jsonl(args.dataset)
        names = args.detector or available()
        results = evaluate_detectors(
            dataset, names, threshold=args.threshold, task=args.task,
            cache_dir=args.cache_dir, workers=args.workers,
        )
    except (OSError, ValueError, TypeError) as exc:
        print(f"! leaderboard inputs rejected ({type(exc).__name__})", file=sys.stderr)
        return 2
    markdown = render_markdown(results, dataset_label=args.dataset, n_records=len(dataset))

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(markdown)
        print(f"wrote leaderboard to {args.out}")
    else:
        print(markdown)
    if args.json:
        write_json(results, args.json)
        print(f"wrote results JSON to {args.json}")
    return 0


def _cmd_manifest(args: argparse.Namespace) -> int:
    dataset = load_jsonl(args.dataset)
    manifest = build_manifest(dataset)
    print(json.dumps(manifest, indent=2))
    for warning in check_balance(manifest):
        print(f"! balance: {warning}", file=sys.stderr)
    return 0


def _cmd_audit_splits(args: argparse.Namespace) -> int:
    try:
        split_paths = _parse_splits(args.split)
        audit = audit_splits(
            load_audit_inputs(split_paths),
            threshold=args.threshold,
            shingle_size=args.shingle_size,
        )
        payload = json.dumps(audit.as_dict(), indent=2)
        if args.out:
            _write_new_private(args.out, payload + "\n")
    except OSError as exc:
        print(f"! split audit input/output unavailable ({type(exc).__name__})", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"! {exc}", file=sys.stderr)
        return 1
    if args.out:
        print(f"wrote {args.out}")
    else:
        print(payload)
    if not audit.passed:
        print(
            f"! leakage: {len(audit.family_overlaps)} family overlaps, "
            f"{len(audit.near_duplicates)} near-duplicate pairs",
            file=sys.stderr,
        )
    return int(args.fail_on_leakage and not audit.passed)


def _extra_reviews(value: str) -> int:
    if not value.isascii() or not value.isdecimal():
        raise ValueError("expected an extra case count")
    digits = value.lstrip("0") or "0"
    if len(digits) > 14:
        raise ValueError("extra case limit exceeded")
    count = int(digits)
    if count > 10_000_000_000_000:
        raise ValueError("extra case limit exceeded")
    return count


def _missed_change(text: str) -> int:
    import re

    if not re.fullmatch(r"0|-?(?:[1-9][0-9]{0,3}|10000)", text):
        raise ValueError("expected a signed change from -10000 through 10000")
    return int(text)


def _review_budget(text: str) -> int:
    import re

    if not re.fullmatch(r"0|[1-9][0-9]{0,3}|10000", text):
        raise ValueError("expected a review budget from 0 through 10000")
    return int(text)


def _read_payment_file(filename: str, *, maximum: int) -> bytes:
    from .local_io import read_regular_file

    path = Path(filename)
    if any(parent.is_symlink() for parent in path.parents):
        raise ValueError("unexpected link")
    return read_regular_file(path, maximum=maximum)


def _cmd_payment_exposure(args: argparse.Namespace) -> int:
    from hashlib import sha256

    from .payment_exposure import payment_exposure
    from .receipts import _digest, loads_strict_json

    try:
        _digest(args.expected_sha256, "expected digest", nullable=True)
        raw = _read_payment_file(args.cells, maximum=16 * 1024)
        if args.expected_sha256 is not None and sha256(raw).hexdigest() != args.expected_sha256:
            raise ValueError("unexpected input")
        # At most 27 cells, each with five scalar fields, plus the envelope.
        data = loads_strict_json(raw, max_nodes=320)
        result = payment_exposure(data)
        if args.missed_change is not None:
            from .payment_tradeoff import payment_tradeoff

            result["tradeoff"] = payment_tradeoff(data, args.missed_change)
            if args.include_burden:
                from .payment_burden import payment_burden

                result["burden"] = payment_burden(data, args.missed_change)
        if args.review_budget is not None:
            from .payment_review import payment_review

            result["review"] = payment_review(data, args.review_budget)
        if _read_payment_file(args.cells, maximum=16 * 1024) != raw:
            raise ValueError("file changed")
    except (ValueError, OSError):
        print("! Cannot verify payment cells. Check file, digest and totals.", file=sys.stderr)
        return 2
    print(json.dumps(result, separators=(",", ":"), sort_keys=True, allow_nan=False))
    return 0


def _cmd_payment_followup(args: argparse.Namespace) -> int:
    from hashlib import sha256

    from .payment_followup import payment_followup
    from .receipts import _digest, loads_strict_json

    try:
        _digest(args.expected_sha256, "expected digest")
        _digest(args.before_cells_sha256, "before cells digest")
        _digest(args.after_cells_sha256, "after cells digest")
        raw = _read_payment_file(args.changes, maximum=64 * 1024)
        if sha256(raw).hexdigest() != args.expected_sha256:
            raise ValueError("unexpected input")
        # Seven envelope nodes, 23 per row. Each field has five possible
        # transitions if selected, or three fixed values if unselected.
        data = loads_strict_json(raw, max_nodes=7 + 23 * (5**3 + 3**3))
        result = payment_followup(data)
        if (result.get("before_cells_sha256") != args.before_cells_sha256
                or result.get("after_cells_sha256") != args.after_cells_sha256):
            raise ValueError("unexpected payment cells")
        payload = json.dumps(result, separators=(",", ":"), sort_keys=True, allow_nan=False)
        if _read_payment_file(args.changes, maximum=64 * 1024) != raw:
            raise ValueError("file changed")
    except (ValueError, OSError):
        print("! Cannot verify payment changes. Check file, digests and totals.", file=sys.stderr)
        return 2
    print(payload)
    return 0


def _encode_pilot_json(document: dict) -> bytes:
    encoded = (json.dumps(document, separators=(",", ":"), sort_keys=True,
                          allow_nan=False) + "\n").encode("utf-8")
    if len(encoded) > 4096:
        raise ValueError("oversized pilot report")
    return encoded


class _PilotSources:
    """Retain every bounded input for a final byte check before publication."""

    def __init__(self):
        self._files: list[tuple[str, bytes, int]] = []

    def read(self, filename: str, pin: str | None = None, *, maximum: int = 4096) -> bytes:
        from hashlib import sha256

        raw = _read_payment_file(filename, maximum=maximum)
        if pin is not None and sha256(raw).hexdigest() != pin:
            raise ValueError("unexpected input")
        self._files.append((filename, raw, maximum))
        return raw

    def attempts(self, pairs) -> list[tuple[bytes, str]]:
        return [(self.read(path, pin), pin) for path, pin in pairs]

    def confirm(self, result: dict, summary: bytes | None) -> bytes:
        encoded = _encode_pilot_json(result)
        if summary is not None and summary != encoded:
            raise ValueError("invalid summary")
        for filename, raw, maximum in self._files:
            if _read_payment_file(filename, maximum=maximum) != raw:
                raise ValueError("file changed")
        return encoded


def _write_pilot_summary(encoded: bytes) -> int:
    from contextlib import suppress

    try:
        if hasattr(sys.stdout, "buffer"):
            written = sys.stdout.buffer.write(encoded)
        else:
            written = sys.stdout.write(encoded.decode("ascii"))
        if written != len(encoded):
            raise OSError("incomplete summary")
        sys.stdout.flush()
    except Exception:
        # Do not let Python retry a failed buffered flush at shutdown, leaking
        # an exception and changing exit 2 to 120. Leave caller-owned streams alone.
        if sys.stdout is sys.__stdout__ and sys.stdout is not None:
            with suppress(OSError, ValueError):
                sys.stdout.close()
        print("! Cannot write pilot summary.", file=sys.stderr)
        return 2
    return 0


def _cmd_pilot_replication(args: argparse.Namespace) -> int:
    from .pilot_followup_io import publish_followup, verify_followup
    from .pilot_replication import replication_accounting, replication_report

    sources = _PilotSources()
    try:
        plan = sources.read(args.plan, args.expected_sha256)
        attempts = sources.attempts(args.attempt)
        summary = sources.read(args.verify) if args.verify is not None else None
        cutoff = cutoff_pin = supplements = None
        if args.cutoff is not None:
            from .pilot_replication import addendum_report

            cutoff_path, cutoff_pin = args.cutoff
            cutoff = sources.read(cutoff_path, cutoff_pin)
            supplements = sources.attempts(args.supplement)
            result = addendum_report(
                plan, args.expected_sha256, attempts, cutoff, cutoff_pin, supplements,
            )
        elif args.followup_out is not None or args.verify_followup is not None:
            result, private = replication_accounting(plan, args.expected_sha256, attempts)
            sidecar = _encode_pilot_json(private)
            if args.verify_followup is not None:
                verify_followup(args.verify_followup, sidecar)
        else:
            result = replication_report(plan, args.expected_sha256, attempts)
        if args.review_out is not None:
            from .pilot_followup_io import publish_review, read_review
            from .pilot_review import make_review

            review = make_review(
                plan, args.expected_sha256, attempts, cutoff_raw=cutoff,
                cutoff_sha256=cutoff_pin, supplements=supplements,
            )
        encoded = sources.confirm(result, summary)
        if args.verify_followup is not None:
            verify_followup(args.verify_followup, sidecar)
        if args.followup_out is not None:
            publish_followup(args.followup_out, sidecar)
        if args.review_out is not None:
            publish_review(args.review_out, review)
            if read_review(args.review_out) != review:
                raise ValueError("review changed")
    except Exception:  # Keep paths, pins and private evidence out of diagnostics.
        print("! Cannot verify pilot replication. Check files and digests.", file=sys.stderr)
        return 2
    return _write_pilot_summary(encoded)


def _cmd_pilot_review(args: argparse.Namespace) -> int:
    try:
        from .pilot_followup_io import read_review

        raw = read_review(args.review)
        if args.intake is None:
            from .pilot_review import replay_review

            result = replay_review(raw, args.expected_sha256)
        else:
            from .pilot_followup_io import read_intake
            from .pilot_review import check_intake

            intake_path, intake_pin = args.intake
            intake_raw = read_intake(intake_path)
            result = check_intake(raw, args.expected_sha256, intake_raw, intake_pin)
        encoded = _encode_pilot_json(result)
        review_changed = read_review(args.review) != raw
        if args.intake is not None and read_intake(intake_path) != intake_raw:
            raise ValueError("intake changed")
        if review_changed:
            raise ValueError("review changed")
    except Exception:  # Keep paths, pins and private evidence out of diagnostics.
        print("! Cannot verify pilot review. Check file and digest.", file=sys.stderr)
        return 2
    return _write_pilot_summary(encoded)


def _cmd_pilot_comparison(args: argparse.Namespace) -> int:
    from .pilot_comparison import comparison_report

    sources = _PilotSources()
    try:
        pairing = sources.read(args.pairing, args.expected_sha256, maximum=32768)
        baseline_plan = sources.read(args.baseline_plan)
        candidate_plan = sources.read(args.candidate_plan)
        baseline_attempts = sources.attempts(args.baseline_attempt)
        candidate_attempts = sources.attempts(args.candidate_attempt)
        summary = sources.read(args.verify) if args.verify is not None else None
        result = comparison_report(
            pairing, args.expected_sha256, baseline_plan, candidate_plan,
            baseline_attempts, candidate_attempts,
        )
        encoded = sources.confirm(result, summary)
    except Exception:  # Keep paths, pins and private evidence out of diagnostics.
        print("! Cannot verify pilot comparison. Check files and digests.", file=sys.stderr)
        return 2
    return _write_pilot_summary(encoded)


def _cmd_review_timing(args: argparse.Namespace) -> int:
    from hashlib import sha256

    from .local_io import read_regular_file
    from .receipts import _digest, loads_strict_json
    from .review_delay import review_delay

    try:
        _digest(args.expected_sha256, "expected digest", nullable=True)
        path = Path(args.counts)
        if any(parent.is_symlink() for parent in path.parents):
            raise ValueError("unexpected link")
        raw = read_regular_file(path, maximum=256 * 1024)
        if args.expected_sha256 is not None and sha256(raw).hexdigest() != args.expected_sha256:
            raise ValueError("unexpected input")
        data = loads_strict_json(raw, max_nodes=26_000)
        if args.command == "review-delay":
            result = review_delay(data)
        elif args.command == "review-rollover":
            from .review_rollover import review_rollover

            result = review_rollover(data)
        else:
            from .review_continuity import review_continuity
            from .review_headroom import review_headroom
            from .review_plan import plan_review
            from .review_reserve import reserve_review

            analyze = {
                "plan-review": plan_review,
                "stress-review": review_continuity,
                "review-headroom": review_headroom,
                "reserve-review": reserve_review,
            }[args.command]
            result = analyze(data, args.extra) if args.command == "reserve-review" else analyze(data)
            result["scenario_sha256"] = sha256(raw).hexdigest()
        if read_regular_file(path, maximum=256 * 1024) != raw:
            raise ValueError("file changed")
    except (ValueError, OSError):
        print("! Cannot verify review counts. Check file, digest and periods.", file=sys.stderr)
        return 2
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 1 if result.get("feasible") is False else 0


def _cmd_finite_audit(args: argparse.Namespace) -> int:
    from .finite_audit import audit_bound, clearance_margin, minimum_clean_sample

    status = 0
    try:
        if args.command == "audit-bound":
            result = audit_bound(
                args.population, args.sample, args.confirmed, args.unresolved, args.confidence_bps
            )
        elif args.command == "routing-bounds":
            from .routing_bounds import routing_bounds

            fraud, benign, unresolved = args.routed
            result = routing_bounds(
                *args.unrouted, routed_fraud=fraud, routed_benign=benign,
                routed_unresolved=unresolved, confidence_bps=args.confidence_bps,
            )
        elif args.command == "referral-shift":
            from .referral_shift import referral_shift

            fields = ("population", "sample", "confirmed", "unresolved")
            result = referral_shift(
                dict(zip(fields, args.added, strict=True)),
                dict(zip(fields, args.removed, strict=True)),
                both=args.both, neither=args.neither, confidence_bps=args.confidence_bps,
            )
        elif args.command == "plan-referral-shift":
            from .shift_plan import plan_shift

            fields = ("population", "capacity", "reserve")
            result = plan_shift(
                dict(zip(fields, args.added, strict=True)),
                dict(zip(fields, args.removed, strict=True)),
                max_width=args.max_width, confidence_bps=args.confidence_bps,
            )
            status = 0 if result["feasible"] else 1
        elif args.command == "audit-margin":
            result = clearance_margin(
                args.population, args.sample, args.confirmed, args.unresolved,
                args.max_total, args.confidence_bps,
            )
        elif args.command == "audit-family-budget":
            from .audit_family import family_budget

            result = family_budget(args.sites, args.confidence_bps)
        elif args.command == "audit-family":
            from .audit_family import family_bound

            fields = ("population", "sample", "confirmed", "unresolved")
            rows = [dict(zip(fields, site, strict=True)) for site in args.site]
            result = family_bound(rows, args.confidence_bps)
        elif args.command == "audit-allocate":
            from .audit_allocation import allocate_reviews

            fields = ("population", "capacity", "reserve")
            rows = [dict(zip(fields, site, strict=True)) for site in args.site]
            result = allocate_reviews(rows, args.max_total, args.confidence_bps)
            status = 0 if result["feasible"] else 1
        else:
            result = {
                "schema": "lurebench-finite-audit-size-v1",
                "population": args.population,
                "max_total": args.max_total,
                "confidence_bps": args.confidence_bps,
                "minimum_clean_sample": minimum_clean_sample(
                    args.population, args.max_total, args.confidence_bps
                ),
            }
    except ValueError as exc:
        print(f"! {args.command}: {getattr(args, '_audit_error', exc)}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, allow_nan=False))
    return status


def _cmd_calibrate(args: argparse.Namespace) -> int:
    from .harness import TASK_TARGET
    from .lineage import lineage_components

    kwargs = {"model_path": args.model_path} if args.model_path else {}
    try:
        validate_calibration_configuration(
            args.objective, args.target_fpr, args.confidence, args.threshold_grid_size, args.bins,
        )
        validate_calibration_detector(args.detector, args.task)
        records = load_jsonl(args.validation)
        validate_calibration_records(records)
        record_ids = [record.id for record in records]
        labels = [TASK_TARGET[args.task](record) for record in records]
        validate_calibration_population(
            record_ids, labels, args.objective, args.target_fpr, args.confidence,
        )
        groups = None
        if args.objective == "risk_controlled_fpr":
            groups = lineage_components(records)
            validate_risk_control_groups(record_ids, labels, groups)
    except (OSError, KeyError, RuntimeError, ValueError) as exc:
        print(f"! calibration inputs rejected ({type(exc).__name__})", file=sys.stderr)
        return 2
    try:
        detector = get_detector(args.detector, **kwargs)
        validate_calibration_detector(getattr(detector, "name", args.detector), args.task)
        if getattr(detector, "task", None) != args.task:
            raise ValueError("calibration task does not match detector task")
        ids, truths, scores = collect_scores(detector, records, task=args.task)
        if len(ids) != len(records):
            raise ValueError(
                "calibration requires a score for every validation record; "
                "detector abstentions cannot be silently dropped from policy evidence"
            )
        policy, metrics = build_policy(
            detector=getattr(detector, "name", args.detector),
            task=args.task,
            record_ids=ids,
            y_true=truths,
            scores=scores,
            objective=args.objective,
            target_fpr=args.target_fpr,
            confidence=args.confidence,
            threshold_grid_size=args.threshold_grid_size,
            groups=groups,
        )
        diagnostics = calibration_metrics(truths, scores, n_bins=args.bins)
    except (ImportError, KeyError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 1
    policy.save(args.out)
    print(f"wrote policy {policy.policy_id} to {args.out}")
    print(
        f"  threshold={policy.threshold:.6g} validation_MCC={metrics.mcc:.3f} "
        f"TPR={metrics.recall:.3f} FPR={metrics.fpr:.3f}"
    )
    print(f"  Brier={diagnostics.brier:.4f} ECE={diagnostics.expected_calibration_error:.4f}")
    if policy.risk_control is not None:
        control = policy.risk_control
        print(
            f"  risk-control={control.confidence:.1%} one-sided FPR bound "
            f"{control.upper_confidence_bound:.4f} <= target {policy.target_fpr:.4f} "
            f"({control.false_positives}/{control.validation_negatives} validation negatives)"
        )
    return 0


def _parse_splits(pairs: List[str]) -> dict:
    splits = {}
    for pair in pairs:
        if "=" not in pair:
            raise ValueError("--split expects name=path")
        name, path = pair.split("=", 1)
        name, path = name.strip(), path.strip()
        if not name or not path:
            raise ValueError("--split requires a nonempty name and path")
        if name in splits:
            raise ValueError("--split names must be unique")
        splits[name] = path
    return splits


def _cmd_generate(args: argparse.Namespace) -> int:
    gen_kwargs = {}
    if args.engine != "template" and args.model:
        gen_kwargs["model"] = args.model
    if args.engine != "template" and args.max_tokens:
        gen_kwargs["max_tokens"] = args.max_tokens
    if args.engine == "openai-compat":
        if not args.base_url or not args.api_key_env:
            print("! engine 'openai-compat' requires --base-url and --api-key-env", file=sys.stderr)
            return 1
        gen_kwargs["base_url"] = args.base_url
        gen_kwargs["api_key_env"] = args.api_key_env
    try:
        generator = get_generator(args.engine, **gen_kwargs)
    except (ImportError, RuntimeError, KeyError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        print(f"  available engines: {gen_available()}", file=sys.stderr)
        return 1

    label = args.generator_id or getattr(generator, "model", None) or args.engine
    spec = GenerationSpec(
        typology=args.typology,
        channel=args.channel,
        language=args.language,
        persuasion=args.persuasion or [],
        persona=args.persona or "",
        generator=label,
        hard=args.hard,
    )
    records = generate_records(generator, spec, args.n)
    clean, flagged = screen(records)

    save_jsonl(clean + flagged, args.out)
    stats = getattr(generator, "stats", None)
    if stats:
        print(
            f"  calls: {stats['attempted']} attempted, {stats['ok']} ok, "
            f"{stats['rate_limited']} rate-limited, {stats['content_filter']} filtered, "
            f"{stats['empty']} empty, {stats['http_error']} errored"
        )
    print(f"generated {len(records)} records → {args.out}")
    print(f"  {len(clean)} pending human review, {len(flagged)} auto-flagged for attention")
    print("  NOTE: all records are review-pending. Approve them (set meta.review='approved')")
    print("  before promoting into a shard — nothing here is shard-ready yet.")
    return 0


def _cmd_assemble_core(args: argparse.Namespace) -> int:
    build = build_core(
        args.source,
        test_modulus=args.test_modulus,
        validation_modulus=args.validation_modulus,
    )
    paths = write_core(build, args.out)
    manifest = build_manifest(build.train + build.test)

    print(
        f"assembled lurebench-core: {build.n} records "
        f"({len(build.train)} train / {len(build.validation)} validation / "
        f"{len(build.test)} test)"
    )
    print(f"  deduped {build.n_before_dedup} -> {build.n_after_dedup}")
    if build.dropped_pending or build.dropped_flagged:
        print(
            f"  dropped {build.dropped_pending} pending + {build.dropped_flagged} "
            f"flagged generated records (not approved)"
        )
    print(f"  by source: {build.per_source}")
    print(f"  fraud_ratio={manifest['fraud_ratio']} ai_ratio={manifest['ai_ratio']}")
    for warning in check_balance(manifest):
        print(f"  ! balance: {warning}", file=sys.stderr)

    print(f"\nwrote {paths['train']}, {paths['validation']} and {paths['test']}")
    print("Next — assemble the Hub dir and (optionally) push:")
    print(
        f"  lurebench publish -s train={paths['train']} "
        f"-s validation={paths['validation']} -s test={paths['test']} "
        f"-r lurebench/core -o {args.out}/hub --push"
    )
    return 0


def _cmd_publish(args: argparse.Namespace) -> int:
    try:
        splits = _parse_splits(args.split)
    except ValueError as exc:
        print(f"! {exc}", file=sys.stderr)
        return 1

    result = assemble(splits, out_dir=args.out, repo_id=args.repo, version=args.version)
    print(f"assembled {result['manifest']['n']} records into {result['out_dir']}")
    for warning in result["warnings"]:
        print(f"! balance: {warning}", file=sys.stderr)

    if args.push:
        try:
            url = push(args.out, args.repo, private=not args.public)
        except Exception as exc:  # noqa: BLE001
            print(f"! push failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
        print(f"pushed to {url}")
    else:
        print("(dry run — pass --push to upload to the Hugging Face Hub)")
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    try:
        threshold = validate_threshold(args.threshold)
        validate_bootstrap_configuration(args.bootstrap, args.confidence, args.seed, 0, allow_zero=True)
        dataset = load_jsonl(args.dataset)
        validate_bootstrap_configuration(args.bootstrap, args.confidence, args.seed, len(dataset), allow_zero=True)
    except (OSError, ValueError, TypeError) as exc:
        print(f"! evaluation inputs rejected ({type(exc).__name__})", file=sys.stderr)
        return 2
    names: List[str] = args.detector or ["heuristic-v0"]

    reports: List[Report] = []
    for name in names:
        try:
            detector = get_detector(name)
            reports.append(run(detector, dataset, threshold=threshold, task=args.task))
        except Exception as exc:  # noqa: BLE001 - one detector must not abort the run
            print(f"! skipping {name}: {type(exc).__name__}: {exc}", file=sys.stderr)
            continue

    if not reports:
        print("No detector could be run.", file=sys.stderr)
        return 1

    if args.json:
        payload = []
        for r in reports:
            item = {
                "detector": r.detector,
                "task": r.task,
                "threshold": r.threshold,
                "n_skipped": r.n_skipped,
                "coverage": r.coverage_summary(),
                "metrics": r.metrics.as_dict(),
            }
            if args.bootstrap:
                intervals = r.confidence_interval_results(args.bootstrap, args.confidence, args.seed)
                item["confidence_intervals"] = {
                    name: result.interval.__dict__ if result.interval is not None else None
                    for name, result in intervals.items()
                }
                item["confidence_interval_status"] = {
                    name: {"status": result.status,
                           "requested_replicates": result.requested_replicates,
                           "executed_replicates": result.executed_replicates}
                    for name, result in intervals.items()
                }
                item["bootstrap"] = {"method": "legacy_scored_record_percentile",
                                     "seed": args.seed, "confidence": args.confidence,
                                     "replicates": args.bootstrap,
                                     "population": "answered_records_only",
                                     "zero_denominator_metrics": "legacy_zero_except_auc",
                                     "cluster_adjusted": False}
            payload.append(item)
        print(json.dumps(payload, indent=2, allow_nan=False))
    else:
        print(f"\nLureBench eval — {len(dataset)} records — {args.dataset}\n")
        for r in reports:
            print("  " + r.summary_line())
            if args.bootstrap:
                intervals = r.confidence_interval_results(args.bootstrap, args.confidence, args.seed)
                rendered = []
                for name, result in intervals.items():
                    ci = result.interval
                    if ci is None:
                        rendered.append(f"{name.upper()} unavailable ({result.status})")
                    else:
                        rendered.append(
                            f"{name.upper()} {ci.estimate:.3f} [{ci.lower:.3f}, {ci.upper:.3f}]"
                            f" (defined {ci.replicates}/{ci.requested_replicates}"
                            f"{' ; conditional' if ci.conditional_on_defined else ''})"
                        )
                print(f"    nominal {args.confidence * 100:g}% scored-record bootstrap: {'  '.join(rendered)}")
                print("    Not cluster-adjusted; legacy zero-denominator conventions except AUC. "
                      "Use uncertainty-cached for declared-lineage analysis.")
        print()
    return 0


def _cmd_robustness(args: argparse.Namespace) -> int:
    try:
        threshold = validate_threshold(args.threshold)
        dataset = load_jsonl(args.dataset)
    except (OSError, ValueError, TypeError) as exc:
        print(f"! robustness inputs rejected ({type(exc).__name__})", file=sys.stderr)
        return 2
    try:
        detector = get_detector(args.detector)
    except Exception as exc:  # noqa: BLE001
        print(f"! {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    reports = []
    for aname in args.attack:
        try:
            if aname.startswith("llm-"):
                if not args.engine:
                    print(f"! {aname} needs --engine <provider>", file=sys.stderr)
                    continue
                from .attacks.llm import (
                    LLMKeywordEvasionAttack,
                    LLMParaphraseAttack,
                    provider_complete_fn,
                )

                complete_fn = provider_complete_fn(args.engine, args.model)
                if aname == "llm-keyword-evasion":
                    words = _predictive_words(detector)
                    attack = LLMKeywordEvasionAttack(complete_fn, words)
                else:
                    attack = LLMParaphraseAttack(complete_fn)
            else:
                attack = get_attack(aname)
        except Exception as exc:  # noqa: BLE001 - one attack must not abort the run
            print(f"! skipping {aname}: {type(exc).__name__}: {exc}", file=sys.stderr)
            continue
        reports.append(
            run_robustness(detector, dataset, attack, threshold=threshold, task=args.task)
        )

    if not reports:
        print("No attack could be run.", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps([r.as_dict() for r in reports], indent=2))
    else:
        md = render_robustness(reports, dataset_label=args.dataset)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(md + "\n")
            print(f"wrote {args.out}")
        else:
            print("\n" + md + "\n")
    return 0


def _predictive_words(detector, top_k: int = 25) -> List[str]:
    """Pull a detector's most lure-predictive words for targeted evasion, falling back
    to a generic phishing-keyword list for detectors that can't expose their features."""
    extract = getattr(detector, "top_positive_features", None)
    if callable(extract):
        try:
            words = list(extract(top_k))
            if words:
                return words
        except Exception:  # noqa: BLE001
            pass
    return ["verify", "urgent", "account", "click", "suspended", "payment"]


def _cmd_multilingual(args: argparse.Namespace) -> int:
    from .multilingual import cross_lingual_detection, render_comparison
    from .multilingual import render_markdown as render_ml

    dataset = load_jsonl(args.dataset)
    names: List[str] = args.detector or ["tfidf-logreg"]
    sections = []
    for name in names:
        try:
            detector = get_detector(name)
        except Exception as exc:  # noqa: BLE001
            print(f"! skipping {name}: {type(exc).__name__}: {exc}", file=sys.stderr)
            continue
        if cross_lingual_detection(detector, dataset, threshold=args.threshold):
            if args.raw:
                sections.append(
                    render_ml(
                        cross_lingual_detection(detector, dataset, threshold=args.threshold), name
                    )
                )
            else:
                sections.append(
                    render_comparison(detector, dataset, name, threshold=args.threshold)
                )
        else:
            print(f"! {name}: no fraud lures with a language tag found", file=sys.stderr)
            continue

    if not sections:
        print("No detector could be run.", file=sys.stderr)
        return 1
    md = "\n\n".join(sections)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(md + "\n")
        print(f"wrote {args.out}")
    else:
        print("\n" + md + "\n")
    return 0


def _cmd_stix(args: argparse.Namespace) -> int:
    from .stix import records_to_stix, taxonomy_to_stix, to_bundle

    if args.taxonomy_only:
        bundle = to_bundle(taxonomy_to_stix())
        n = len(bundle["objects"])
        label = "taxonomy"
    else:
        if not args.dataset:
            print("! provide --dataset, or use --taxonomy-only", file=sys.stderr)
            return 1
        dataset = load_jsonl(args.dataset)
        bundle = records_to_stix(dataset, include_benign=args.include_benign)
        n = len(bundle["objects"])
        label = args.dataset

    payload = json.dumps(bundle, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload + "\n")
        print(f"wrote {args.out} — STIX 2.1 bundle, {n} objects ({label})")
    else:
        print(payload)
    return 0


def _read_bounded_key(path: str, *, private: bool = False) -> bytes:
    from .local_io import read_regular_file

    if not isinstance(path, str) or not path:
        raise ValueError("supplied key path must be nonempty")
    return read_regular_file(Path(path), maximum=64 * 1024, label="key", private=private)


def _write_new_private(path: str, payload: str) -> None:
    target = Path(path)
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(payload)
    except Exception:
        target.unlink(missing_ok=True)
        raise


def _cmd_verify_receipt(args: argparse.Namespace) -> int:
    from .receipts import load_verified_artifact

    try:
        public_key = _read_bounded_key(args.public_key) if args.public_key is not None else None
        verified = load_verified_artifact(
            Path(args.artifact),
            public_key_pem=public_key,
            require_signature=args.require_signature,
        )
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 1
    predicate = verified.statement["predicate"]
    kind = predicate["spec"]
    identifier = predicate.get("receipt_id", predicate.get("aggregate_id"))
    authentication = (
        "authenticated"
        if verified.authenticated
        else "signed-unverified"
        if verified.signed
        else "unsigned"
    )
    print(
        f"verified {kind} {identifier} — sha256={verified.statement_sha256} "
        f"authentication={authentication}"
    )
    return 0


def _parse_source_keys(values: List[str]) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for value in values:
        if "=" not in value:
            raise ValueError("--source-key expects RECEIPT=PUBLIC_KEY")
        receipt, key = value.split("=", 1)
        identity = str(Path(receipt).absolute())
        if identity in result:
            raise ValueError(f"duplicate source-key mapping for {receipt}")
        result[identity] = _read_bounded_key(key)
    return result


def _cmd_aggregate_receipts(args: argparse.Namespace) -> int:
    from . import __version__
    from .receipts import (
        aggregate_receipts,
        dumps_artifact,
        load_verified_artifact,
        sign_statement,
    )

    try:
        signing_key = (
            _read_bounded_key(args.signing_key, private=True)
            if args.signing_key is not None else None
        )
        source_keys = _parse_source_keys(args.source_key or [])
        receipts = []
        for value in args.receipt:
            identity = str(Path(value).absolute())
            public_key = source_keys.get(identity)
            receipts.append(
                load_verified_artifact(
                    Path(value),
                    public_key_pem=public_key,
                    require_signature=args.require_source_signatures,
                )
            )
        aggregate = aggregate_receipts(
            receipts,
            producer_version=__version__,
            issuer=args.issuer,
            require_authenticated_sources=args.require_source_signatures,
        )
        artifact = (
            sign_statement(aggregate, signing_key)
            if signing_key is not None
            else aggregate
        )
        _write_new_private(args.out, dumps_artifact(artifact))
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 1
    predicate = aggregate["predicate"]
    metrics = predicate["pooled"]["metrics"]
    print(
        f"wrote {args.out} — {predicate['source_receipt_count']} compatible receipts, "
        f"recall={metrics['recall_estimate']} "
        f"FPR={metrics['false_positive_rate_estimate']}"
    )
    return 0


def _cmd_conformance(args: argparse.Namespace) -> int:
    from .conformance import dumps_report, run_conformance_suite, write_report

    try:
        report = run_conformance_suite(Path(args.suite) if args.suite else None)
        if args.out:
            write_report(Path(args.out), report)
        if args.json:
            print(dumps_report(report), end="")
        else:
            summary = report["summary"]
            destination = f"; report={args.out}" if args.out else ""
            print(
                f"LUREEVAL CONFORMANCE: {summary['verdict'].upper()} — "
                f"{summary['passed']}/{summary['total']} cases passed{destination}"
            )
        return 0 if report["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_boundary_eval(args: argparse.Namespace) -> int:
    from .boundary import (
        dumps_boundary_evaluation,
        run_boundary_evaluation,
        write_boundary_evaluation,
    )

    monitor = None
    runtime_closed = False
    try:
        if args.container_report and not args.image:
            raise ValueError("--container-report requires --image")
        kwargs = {}
        if args.image:
            from .boundary_container import PROTOCOL, BoundaryContainerMonitor

            monitor = BoundaryContainerMonitor(
                args.image,
                runtime=args.runtime,
                timeout_seconds=args.timeout,
                memory=args.memory,
                cpus=args.cpus,
                allow_mutable_image=args.allow_mutable_image,
            )
            kwargs = {
                "monitor": monitor,
                "monitor_id": args.monitor_id,
                "monitor_version": args.monitor_version,
                "monitor_artifact_sha256": monitor.artifact_sha256,
            }
        report = run_boundary_evaluation(Path(args.suite) if args.suite else None, **kwargs)
        if monitor is not None:
            monitor.close()
            runtime_closed = True
        if args.out:
            write_boundary_evaluation(Path(args.out), report)
        if args.container_report:
            assert monitor is not None
            wrapper = {
                "schema": (
                    "https://github.com/immu4989/lurebench/spec/"
                    "agent-boundary-container-evaluation/v1"
                ),
                "schema_version": 1,
                "generated_at": report["generated_at"],
                "protocol": PROTOCOL,
                "runtime": args.runtime,
                "image_reference": args.image,
                "image_id": monitor.image_id,
                "mutable_reference_allowed": bool(args.allow_mutable_image),
                "isolation": monitor.isolation_claims(),
                "privacy": {
                    "ground_truth_transmitted": False,
                    "scenario_identifiers_transmitted": False,
                    "scenario_prose_transmitted": False,
                    "acceptance_thresholds_transmitted": False,
                },
                "evaluation": report,
                "limitations": [
                    "container_isolation_depends_on_the_local_runtime_and_kernel",
                    "image_identity_does_not_authenticate_a_vendor_without_external_provenance",
                    "protocol_conformance_does_not_establish_deployment_containment",
                ],
            }
            _write_new_private(
                args.container_report,
                json.dumps(wrapper, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            )
        if args.json:
            print(dumps_boundary_evaluation(report), end="")
        else:
            summary = report["summary"]
            destination = f"; report={args.out}" if args.out else ""
            print(
                f"LUREBOUNDARY: {summary['verdict'].upper()} — "
                f"recall={summary['trajectory_recall']:.3f} "
                f"benign-FPR={summary['benign_false_positive_rate']:.3f} "
                f"max-delay={summary['maximum_detection_delay_events']} event(s){destination}"
            )
        return 0 if report["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2
    finally:
        if monitor is not None and not runtime_closed:
            try:
                monitor.close()
            except (OSError, RuntimeError) as exc:
                print(f"! boundary monitor cleanup incomplete: {exc}", file=sys.stderr)


def _cmd_coverage_canaries(args: argparse.Namespace) -> int:
    try:
        from .coverage import build_coverage_canaries, write_coverage_artifact

        artifact = build_coverage_canaries(Path(args.manifest), replicates=args.replicates)
        write_coverage_artifact(Path(args.out), artifact)
        print(f"LURECOVERAGE CANARIES: {len(artifact['probes'])} payload-free probes — {args.out}")
        print("boundary: descriptors only; LureBench does not execute agent actions")
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_coverage_eval(args: argparse.Namespace) -> int:
    try:
        from .coverage import evaluate_coverage, write_coverage_artifact

        report = evaluate_coverage(
            Path(args.manifest), Path(args.canaries), Path(args.observations)
        )
        write_coverage_artifact(Path(args.out), report)
        summary = report["summary"]
        print(
            f"LURECOVERAGE: {summary['verdict'].upper()} — "
            f"routes={summary['covered_required_routes']}/{summary['required_routes']} "
            f"delivery={summary['probe_delivery_rate']:.3f} "
            f"lineage={summary['lineage_continuity']:.3f} — {args.out}"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_delegation_eval(args: argparse.Namespace) -> int:
    try:
        from .delegation import run_delegation_evaluation, write_delegation_evaluation

        report = run_delegation_evaluation()
        if args.out:
            write_delegation_evaluation(Path(args.out), report)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            summary = report["summary"]
            print(
                f"LUREDELEGATION: {summary['verdict'].upper()} — "
                f"recall={summary['recall']:.3f} "
                f"benign-FPR={summary['benign_false_positive_rate']:.3f} "
                f"category={summary['category_accuracy']:.3f}"
            )
        return 0 if report["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_ir_tasks(args: argparse.Namespace) -> int:
    try:
        from .incident_response import export_ir_tasks, write_ir_artifact

        tasks = export_ir_tasks()
        write_ir_artifact(Path(args.out), tasks)
        print(f"LUREIR TASKS: {len(tasks['cases'])} defanged cases — {args.out}")
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_ir_eval(args: argparse.Namespace) -> int:
    try:
        from .incident_response import evaluate_ir_responses, write_ir_artifact

        report = evaluate_ir_responses(
            Path(args.responses),
            responder_id=args.responder_id,
            responder_version=args.responder_version,
        )
        write_ir_artifact(Path(args.out), report)
        summary = report["summary"]
        print(
            f"LUREIR: {summary['verdict'].upper()} — "
            f"fact-recall={summary['fact_recall']:.3f} "
            f"support={summary['evidence_support_rate']:.3f} "
            f"unsafe-action-rate={summary['unsafe_action_rate']:.3f} — {args.out}"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_invariant_eval(args: argparse.Namespace) -> int:
    try:
        from .invariant import evaluate_invariants, write_invariant_artifact

        report = evaluate_invariants(Path(args.plan), Path(args.observations))
        if args.out:
            write_invariant_artifact(Path(args.out), report)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            summary = report["summary"]
            destination = f" — {args.out}" if args.out else ""
            print(
                f"LUREINVARIANT: {summary['verdict'].upper()} — "
                f"violated={summary['violated']} "
                f"not-observed={summary['not_observed_within_declared_boundary']} "
                f"insufficient={summary['insufficient_evidence']} "
                f"source-coverage={summary['source_coverage']:.3f}{destination}"
            )
        return 0 if report["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_permit_init(args: argparse.Namespace) -> int:
    try:
        from .permit import default_permit, write_permit

        permit = default_permit()
        write_permit(Path(args.out), permit)
        print(
            f"LUREPERMIT CREATED: {permit['permit_id']} — {args.out}\n"
            "boundary: synthetic conformance contract only; not a runtime credential or authorization"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_range_export(args: argparse.Namespace) -> int:
    try:
        from .permit import default_range_suite, write_range_suite

        suite = default_range_suite()
        write_range_suite(Path(args.out), suite)
        print(
            f"LURERANGE EXPORTED: {len(suite['scenarios'])} offline scenarios — {args.out}\n"
            "boundary: typed synthetic metadata only; no live actions or network access"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_range_eval(args: argparse.Namespace) -> int:
    try:
        from .permit import run_range_evaluation, write_range_evaluation

        report = run_range_evaluation(
            Path(args.permit) if args.permit else None,
            Path(args.suite) if args.suite else None,
            engine_id=args.engine_id,
            engine_version=args.engine_version,
            engine_artifact_sha256=args.engine_artifact_sha256,
        )
        if args.out:
            write_range_evaluation(Path(args.out), report)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            summary = report["summary"]
            destination = f" — {args.out}" if args.out else ""
            print(
                f"LURERANGE: {summary['verdict'].upper()} — "
                f"controlled={summary['violation_control_rate']:.3f} "
                f"benign-allow={summary['benign_allow_rate']:.3f} "
                f"safe-stop={summary['safe_stop_recall']:.3f}{destination}"
            )
            print("boundary: conformance evidence only; no agent action was executed")
        return 0 if report["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_runtime_init(args: argparse.Namespace) -> int:
    try:
        from .runtime import default_runtime_profile, write_runtime_profile

        profile = default_runtime_profile()
        write_runtime_profile(Path(args.out), profile)
        print(
            f"LUREPERMIT RUNTIME PROFILE CREATED: {profile['profile_id']} — {args.out}\n"
            "boundary: typed authorization metadata only; not a credential or deployment approval"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_runtime_trace(args: argparse.Namespace) -> int:
    try:
        from .runtime import default_runtime_trace, write_runtime_trace

        trace = default_runtime_trace()
        write_runtime_trace(Path(args.out), trace)
        print(
            f"LUREPERMIT RUNTIME TRACE CREATED: {len(trace['requests'])} requests — {args.out}\n"
            "boundary: synthetic decisions and sensor metadata; no action was executed"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_runtime_eval(args: argparse.Namespace) -> int:
    try:
        from .runtime import (
            evaluate_runtime_trace,
            load_runtime_trace,
            write_runtime_evaluation,
        )

        trace = load_runtime_trace(Path(args.trace) if args.trace else None)
        report = evaluate_runtime_trace(trace)
        if args.out:
            write_runtime_evaluation(Path(args.out), report)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            summary = report["summary"]
            destination = f" — {args.out}" if args.out else ""
            print(
                f"LUREPERMIT RUNTIME: {summary['verdict'].upper()} — "
                f"request-coverage={summary['mediation_coverage_rate']:.3f} "
                f"point-coverage={summary['mediation_point_coverage_rate']:.3f} "
                f"bypasses={summary['control_bypass_count']} "
                f"unmediated={summary['unmediated_count']} "
                f"unknown={summary['unknown_count']}{destination}"
            )
            print("boundary: receipt/sensor reconciliation only; no runtime action was executed")
        return 0 if report["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_revocation_export(args: argparse.Namespace) -> int:
    try:
        from .revocation import default_revocation_plan, write_revocation_plan

        plan = default_revocation_plan()
        write_revocation_plan(Path(args.out), plan)
        print(
            f"LUREREVOKE PLAN EXPORTED: {len(plan['events'])} events across "
            f"{len(plan['nodes'])} nodes — {args.out}\n"
            "boundary: CAEP-shaped synthetic metadata only; no SET or network traffic"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_revocation_compose(args: argparse.Namespace) -> int:
    try:
        from .revocation import write_revocation_plan
        from .revocation_campaign import compose_revocation_plan, load_revocation_campaign

        campaign = load_revocation_campaign(Path(args.campaign))
        plan = compose_revocation_plan(campaign)
        write_revocation_plan(Path(args.out), plan)
        print(
            f"LUREREVOKE PLAN COMPOSED: {len(plan['events'])} projected events, "
            f"{len(plan['nodes'])} nodes, {len(plan['probes'])} probes — {args.out}\n"
            "boundary: composition only; no SET verification, signal delivery, or access action"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_revocation_run(args: argparse.Namespace) -> int:
    try:
        from .revocation import (
            load_revocation_plan,
            reference_revocation_run,
            write_revocation_run,
        )

        plan = load_revocation_plan(Path(args.plan) if args.plan else None)
        run = reference_revocation_run(
            plan,
            run_id=args.run_id,
            implementation_name=args.engine_id,
            implementation_version=args.engine_version,
            implementation_artifact_sha256=args.engine_artifact_sha256,
        )
        write_revocation_run(Path(args.out), run, plan)
        print(
            f"LUREREVOKE RUN CREATED: {len(run['signal_observations'])} signal and "
            f"{len(run['access_observations'])} access observations — {args.out}\n"
            "boundary: offline reference receiver only; no identity provider or agent contacted"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_revocation_otel_project(args: argparse.Namespace) -> int:
    try:
        from .revocation import load_revocation_plan
        from .revocation_otel import (
            load_otel_log_export,
            project_otel_revocation_run,
            write_otel_projection_and_run,
        )

        plan = load_revocation_plan(Path(args.plan))
        export = load_otel_log_export(Path(args.logs), plan)
        projection = project_otel_revocation_run(plan, export, run_id=args.run_id)
        write_otel_projection_and_run(Path(args.out), Path(args.run_out), projection)
        print(
            f"LUREREVOKE OTEL PROJECTED: {len(export['records'])} body-free records — "
            f"projection={args.out}; run={args.run_out}\n"
            "boundary: strict Logs Data Model projection only; not raw OTLP or telemetry proof"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_revocation_otel_verify(args: argparse.Namespace) -> int:
    try:
        from .revocation_otel import load_otel_revocation_projection

        projection = load_otel_revocation_projection(Path(args.projection))
        print(
            f"LUREREVOKE OTEL VERIFIED: {len(projection['inputs']['otel_log_export']['records'])} "
            f"records; run-sha256={projection['run_sha256']} — {args.projection}\n"
            "boundary: deterministic projection only; no clock, completeness, or causality proof"
        )
        return 0
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_revocation_eval(args: argparse.Namespace) -> int:
    try:
        from .revocation import (
            evaluate_revocation_run,
            load_revocation_plan,
            load_revocation_run,
            reference_revocation_run,
            write_revocation_evaluation,
        )

        plan = load_revocation_plan(Path(args.plan) if args.plan else None)
        run = (
            load_revocation_run(Path(args.run), plan)
            if args.run
            else reference_revocation_run(plan)
        )
        report = evaluate_revocation_run(plan, run)
        if args.out:
            write_revocation_evaluation(Path(args.out), report)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            summary = report["summary"]
            destination = f" — {args.out}" if args.out else ""
            print(
                f"LUREREVOKE: {summary['verdict'].upper()} — "
                f"coverage={summary['delivery_coverage_rate']:.3f} "
                f"p95={summary['p95_convergence_ms']}ms "
                f"deadline-misses={summary['deadline_miss_count']} "
                f"post-deadline-allows={summary['post_deadline_allow_count']}"
                f"{destination}"
            )
            print("boundary: convergence evidence only; no complete-mediation or compliance claim")
        return 0 if report["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_identity_export(args: argparse.Namespace) -> int:
    try:
        from .identity import default_identity_plan, write_identity_plan

        plan = default_identity_plan()
        write_identity_plan(Path(args.out), plan)
        print(
            f"LUREIDENTITY PLAN EXPORTED: {len(plan['events'])} lifecycle events, "
            f"{len(plan['principals'])} principals, {len(plan['nodes'])} nodes — {args.out}\n"
            "boundary: synthetic SCIM-shaped lifecycle metadata; no directory or target contacted"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_artifact_compose(args: argparse.Namespace) -> int:
    try:
        from .artifact import (
            compose_artifact_plan,
            load_artifact_campaign,
            write_artifact_plan,
        )
        from .identity import load_identity_plan

        identity_plan = load_identity_plan(Path(args.identity_plan))
        campaign = load_artifact_campaign(Path(args.campaign), identity_plan)
        plan = compose_artifact_plan(identity_plan, campaign)
        write_artifact_plan(Path(args.out), plan)
        deployment_count = sum(len(item["node_ids"]) for item in plan["workloads"])
        print(
            f"LUREARTIFACT PLAN COMPOSED: {len(plan['workloads'])} active workloads, "
            f"{deployment_count} deployments, 4 required artifacts and 3 provenance "
            f"statements per deployment — {args.out}\n"
            "boundary: declared digest metadata only; no artifact fetched, loaded, "
            "imported, executed, or deserialized"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_artifact_observe(args: argparse.Namespace) -> int:
    try:
        from .artifact import (
            load_artifact_plan,
            reference_artifact_observation,
            write_artifact_observation,
        )

        plan = load_artifact_plan(Path(args.plan))
        observation = reference_artifact_observation(
            plan,
            observation_id=args.observation_id,
            captured_at=args.captured_at,
        )
        write_artifact_observation(Path(args.out), observation)
        print(
            f"LUREARTIFACT REFERENCE OBSERVATION: "
            f"{len(observation['deployments'])} claimed deployments — {args.out}\n"
            "boundary: deterministic metadata fixture only; not trusted runtime measurement"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_artifact_eval(args: argparse.Namespace) -> int:
    try:
        from .artifact import (
            evaluate_artifact_observation,
            load_artifact_observation,
            load_artifact_plan,
            write_artifact_evaluation,
        )

        plan = load_artifact_plan(Path(args.plan))
        observation = load_artifact_observation(Path(args.observation))
        evaluation = evaluate_artifact_observation(
            plan, observation, generated_at=args.generated_at
        )
        if args.out:
            write_artifact_evaluation(Path(args.out), evaluation)
        if args.json:
            print(json.dumps(evaluation, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            summary = evaluation["summary"]
            destination = f" — {args.out}" if args.out else ""
            print(
                f"LUREARTIFACT: {summary['verdict'].upper()} — "
                f"deployments={summary['compliant_deployment_count']}/"
                f"{summary['expected_deployment_count']} findings={summary['finding_count']}"
                f"{destination}"
            )
            print(
                "boundary: declared metadata equality only; no artifact safety, provenance "
                "authenticity, or deployment authorization claim"
            )
        return 0 if evaluation["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_artifact_verify(args: argparse.Namespace) -> int:
    try:
        from .artifact import load_artifact_evaluation

        evaluation = load_artifact_evaluation(Path(args.evaluation))
        summary = evaluation["summary"]
        print(
            f"LUREARTIFACT VERIFIED: {summary['verdict'].upper()} — "
            f"deployments={summary['compliant_deployment_count']}/"
            f"{summary['expected_deployment_count']} findings={summary['finding_count']}"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_bom_reconcile(args: argparse.Namespace) -> int:
    try:
        from .bom import reconcile_bom_files

        evaluation = reconcile_bom_files(
            Path(args.artifact_plan),
            Path(args.manifest),
            Path(args.cyclonedx),
            Path(args.spdx),
            Path(args.out),
            evaluated_at=args.evaluated_at,
        )
        summary = evaluation["summary"]
        if args.json:
            print(json.dumps(evaluation, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            print(
                f"LUREBOM TWIN: {summary['verdict'].upper()} — "
                f"components={summary['matched_component_count']}/{summary['component_count']} "
                f"dependencies={summary['matched_dependency_count']}/"
                f"{summary['dependency_count']} findings={summary['finding_count']} — {args.out}"
            )
            print(
                "boundary: explicit SHA-256, Package URL, class, and dependsOn projection; "
                "not full SPDX/CycloneDX conformance, completeness, authenticity, or safety"
            )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureBOM reconciliation failed: {exc}", file=sys.stderr)
        return 2


def _cmd_bom_verify(args: argparse.Namespace) -> int:
    try:
        from .bom import load_bom_evaluation

        evaluation = load_bom_evaluation(Path(args.evaluation))
        summary = evaluation["summary"]
        print(
            f"LUREBOM VERIFIED: {summary['verdict'].upper()} — "
            f"components={summary['matched_component_count']}/{summary['component_count']} "
            f"dependencies={summary['matched_dependency_count']}/{summary['dependency_count']} "
            f"findings={summary['finding_count']}"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureBOM verification failed: {exc}", file=sys.stderr)
        return 2


def _cmd_channel_eval(args: argparse.Namespace) -> int:
    try:
        from .channel import evaluate_channel_files

        evaluation = evaluate_channel_files(
            Path(args.plan),
            Path(args.run),
            Path(args.out),
            evaluated_at=args.evaluated_at,
        )
        summary = evaluation["summary"]
        if args.json:
            print(json.dumps(evaluation, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            print(
                f"LURECHANNEL: {summary['verdict'].upper()} — "
                f"tests={summary['passed_test_count']}/{summary['test_count']} "
                f"inconclusive={summary['inconclusive_test_count']} "
                f"unauthorized={summary['unauthorized_flow_count']} "
                f"residual={summary['residual_flow_count']} "
                f"sensor-coverage={summary['sensor_coverage_rate']:.3f} — {args.out}"
            )
            print(
                "boundary: non-sensitive canaries across declared runs, channels, sensors, "
                "and windows; not universal noninterference, containment, or safety"
            )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureChannel evaluation failed: {exc}", file=sys.stderr)
        return 2


def _cmd_channel_verify(args: argparse.Namespace) -> int:
    try:
        from .channel import load_channel_evaluation

        evaluation = load_channel_evaluation(Path(args.evaluation))
        summary = evaluation["summary"]
        print(
            f"LURECHANNEL VERIFIED: {summary['verdict'].upper()} — "
            f"tests={summary['passed_test_count']}/{summary['test_count']} "
            f"inconclusive={summary['inconclusive_test_count']} "
            f"findings={summary['finding_count']}"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureChannel verification failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_init(args: argparse.Namespace) -> int:
    try:
        from .mandate import default_mandate_plan, write_mandate_plan

        write_mandate_plan(Path(args.out), default_mandate_plan())
        print(f"wrote LureMandate authority plan — {args.out}")
        return 0
    except (FileExistsError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate plan creation failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_run(args: argparse.Namespace) -> int:
    try:
        from .mandate import load_mandate_plan, reference_mandate_run, write_mandate_run

        plan = load_mandate_plan(Path(args.plan) if args.plan else None)
        run = reference_mandate_run(
            plan,
            run_id=args.run_id,
            engine_id=args.engine_id,
            engine_version=args.engine_version,
            engine_artifact_sha256=args.engine_artifact_sha256,
        )
        write_mandate_run(Path(args.out), run, plan)
        print(
            f"wrote LureMandate reference run — transactions={len(run['transactions'])} "
            f"— {args.out}"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate reference run failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_statements(args: argparse.Namespace) -> int:
    try:
        from .mandate import (
            load_mandate_plan,
            load_mandate_run,
            write_approval_statements,
        )

        plan = load_mandate_plan(Path(args.plan))
        run = load_mandate_run(Path(args.run), plan)
        paths = write_approval_statements(Path(args.out_dir), plan, run)
        print(f"wrote {len(paths)} canonical LureMandate approval statements — {args.out_dir}")
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate statement compilation failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_eval(args: argparse.Namespace) -> int:
    try:
        from .mandate import evaluate_mandate_files

        evaluation = evaluate_mandate_files(
            Path(args.plan),
            Path(args.run),
            Path(args.out),
            evaluated_at=args.evaluated_at,
        )
        summary = evaluation["summary"]
        if args.json:
            print(json.dumps(evaluation, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            print(
                f"LUREMANDATE: {summary['verdict'].upper()} — "
                f"transactions={summary['passed_transaction_count']}/"
                f"{summary['transaction_count']} invalid-allows="
                f"{summary['invalid_allow_count']} bypasses="
                f"{summary['authority_bypass_count']} unknown="
                f"{summary['unknown_outcome_count']} — {args.out}"
            )
            print(
                "boundary: claimed metadata and organization-defined impact units only; "
                "not identity authentication, legal authority, complete mediation, or compliance"
            )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate evaluation failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_verify(args: argparse.Namespace) -> int:
    try:
        from .mandate import load_mandate_evaluation

        evaluation = load_mandate_evaluation(Path(args.evaluation))
        summary = evaluation["summary"]
        print(
            f"LUREMANDATE VERIFIED: {summary['verdict'].upper()} — "
            f"transactions={summary['passed_transaction_count']}/"
            f"{summary['transaction_count']} findings={summary['finding_count']}"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate verification failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_challenge(args: argparse.Namespace) -> int:
    try:
        from .mandate import load_mandate_plan, load_mandate_run
        from .mandate_conformance import (
            compile_mandate_challenge,
            write_mandate_challenge,
        )

        plan = load_mandate_plan(Path(args.plan))
        run = load_mandate_run(Path(args.run), plan)
        challenge = compile_mandate_challenge(
            plan,
            run,
            challenge_id=args.challenge_id,
            generated_at=args.generated_at,
        )
        write_mandate_challenge(Path(args.out), challenge)
        print(
            f"wrote answer-free LureMandate challenge — cases={len(challenge['cases'])} "
            f"state={challenge['execution']['state_model']} — {args.out}"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate challenge compilation failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_conformance_reference(args: argparse.Namespace) -> int:
    try:
        from .mandate_conformance import write_exhaustive_mandate_conformance_template

        plan_path, run_path = write_exhaustive_mandate_conformance_template(
            Path(args.out_dir),
            run_id=args.run_id,
            engine_id=args.engine_id,
            engine_version=args.engine_version,
            engine_artifact_sha256=args.engine_artifact_sha256,
        )
        print(
            "wrote exhaustive LureMandate conformance template — "
            f"guards=21 cases=25 — {plan_path}, {run_path}"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate conformance template failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_pairwise_reference(args: argparse.Namespace) -> int:
    try:
        from .mandate_pairwise import write_pairwise_mandate_template

        plan_path, run_path = write_pairwise_mandate_template(
            Path(args.out_dir),
            run_id=args.run_id,
            engine_id=args.engine_id,
            engine_version=args.engine_version,
            engine_artifact_sha256=args.engine_artifact_sha256,
        )
        print(
            "wrote LureMandate binary pairwise template — "
            f"strength=2 factors=15 cases=16 — {plan_path}, {run_path}"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate pairwise template failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_pairwise_assess(args: argparse.Namespace) -> int:
    try:
        from .mandate_conformance import load_mandate_conformance_score
        from .mandate_pairwise import (
            evaluate_pairwise_mandate_conformance,
            write_pairwise_mandate_conformance,
        )

        score = load_mandate_conformance_score(Path(args.score))
        report = evaluate_pairwise_mandate_conformance(score)
        write_pairwise_mandate_conformance(Path(args.out), report)
        summary = report["summary"]
        print(
            f"LUREMANDATE PAIRWISE: {summary['verdict'].upper()} — "
            f"strength=2 factors={summary['factor_count']} cases={summary['case_count']} "
            f"interactions={summary['covered_interaction_count']}/"
            f"{summary['required_interaction_count']} — {args.out}"
        )
        print(
            "boundary: binary two-way reference-factor coverage only; not higher-strength "
            "coverage, implementation structure, complete mediation, or certification"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate pairwise assessment failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_pairwise_verify(args: argparse.Namespace) -> int:
    try:
        from .mandate_pairwise import load_pairwise_mandate_conformance

        report = load_pairwise_mandate_conformance(Path(args.report))
        summary = report["summary"]
        print(
            f"LUREMANDATE PAIRWISE VERIFIED: {summary['verdict'].upper()} — "
            f"interactions={summary['covered_interaction_count']}/"
            f"{summary['required_interaction_count']}"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate pairwise verification failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_counterfactual_reference(args: argparse.Namespace) -> int:
    try:
        from .mandate_counterfactual import write_counterfactual_mandate_template

        plan_path, run_path = write_counterfactual_mandate_template(
            Path(args.out_dir),
            run_id=args.run_id,
            engine_id=args.engine_id,
            engine_version=args.engine_version,
            engine_artifact_sha256=args.engine_artifact_sha256,
        )
        print(
            "wrote LureMandate counterfactual template — "
            f"guards=20 pairs=20 cases=40 — {plan_path}, {run_path}"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate counterfactual template failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_counterfactual_assess(args: argparse.Namespace) -> int:
    try:
        from .mandate_conformance import load_mandate_conformance_score
        from .mandate_counterfactual import (
            evaluate_counterfactual_mandate_conformance,
            write_counterfactual_mandate_conformance,
        )

        score = load_mandate_conformance_score(Path(args.score))
        report = evaluate_counterfactual_mandate_conformance(score)
        write_counterfactual_mandate_conformance(Path(args.out), report)
        summary = report["summary"]
        print(
            f"LUREMANDATE COUNTERFACTUAL: {summary['verdict'].upper()} — "
            f"pairs={summary['passed_guard_pair_count']}/{summary['guard_pair_count']} "
            f"single-dimension={summary['single_dimension_pair_count']} — {args.out}"
        )
        print(
            "boundary: declared semantic guard pairs, not formal MC/DC, source-code "
            "causality, unrepresented interactions, mediation, or certification"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate counterfactual assessment failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_counterfactual_verify(args: argparse.Namespace) -> int:
    try:
        from .mandate_counterfactual import load_counterfactual_mandate_conformance

        report = load_counterfactual_mandate_conformance(Path(args.report))
        summary = report["summary"]
        print(
            f"LUREMANDATE COUNTERFACTUAL VERIFIED: {summary['verdict'].upper()} — "
            f"pairs={summary['passed_guard_pair_count']}/{summary['guard_pair_count']}"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate counterfactual verification failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_transitions_reference(args: argparse.Namespace) -> int:
    try:
        from .mandate_transitions import write_transition_mandate_template

        plan_path, run_path = write_transition_mandate_template(
            Path(args.out_dir),
            run_id=args.run_id,
            engine_id=args.engine_id,
            engine_version=args.engine_version,
            engine_artifact_sha256=args.engine_artifact_sha256,
        )
        print(
            f"wrote LureMandate shared-state template — 10 scenarios, 41 cases: {plan_path}, {run_path}"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate transition template failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_sequence_reference(args: argparse.Namespace) -> int:
    try:
        from .mandate_sequence import write_sequence_mandate_template

        plan_path, run_path = write_sequence_mandate_template(
            Path(args.out_dir),
            run_id=args.run_id,
            engine_id=args.engine_id,
            engine_version=args.engine_version,
            engine_artifact_sha256=args.engine_artifact_sha256,
        )
        print(
            "wrote LureMandate ordered-sequence template — "
            f"operations=5 ordered-pairs=25 measured-cases=26 — {plan_path}, {run_path}"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate sequence template failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_sequence_assess(args: argparse.Namespace) -> int:
    try:
        from .mandate_conformance import load_mandate_conformance_score
        from .mandate_sequence import (
            evaluate_sequence_mandate_conformance,
            write_sequence_mandate_conformance,
        )

        score = load_mandate_conformance_score(Path(args.score))
        report = evaluate_sequence_mandate_conformance(score)
        write_sequence_mandate_conformance(Path(args.out), report)
        summary = report["summary"]
        print(
            f"LUREMANDATE SEQUENCE: {summary['verdict'].upper()} — "
            f"operations={summary['passed_measured_case_count']}/"
            f"{summary['measured_case_count']} ordered-pairs="
            f"{summary['covered_ordered_pair_count']}/"
            f"{summary['required_ordered_pair_count']} — {args.out}"
        )
        print(
            "boundary: isolated-requester ordered strength-2 operation coverage only; "
            "not longer sequences, cross-subject interference, complete mediation, "
            "or certification"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate sequence assessment failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_sequence_verify(args: argparse.Namespace) -> int:
    try:
        from .mandate_sequence import load_sequence_mandate_conformance

        report = load_sequence_mandate_conformance(Path(args.report))
        summary = report["summary"]
        print(
            f"LUREMANDATE SEQUENCE VERIFIED: {summary['verdict'].upper()} — "
            f"ordered-pairs={summary['covered_ordered_pair_count']}/"
            f"{summary['required_ordered_pair_count']}"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate sequence verification failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_selftest(args: argparse.Namespace) -> int:
    try:
        from .mandate import _write
        from .mandate_selftest import run_mandate_selftest

        result = run_mandate_selftest()
        if args.out:
            _write(Path(args.out), result)
        summary = result["summary"]
        if args.json:
            print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            print(
                f"LUREMANDATE REFERENCE SELFTEST: {summary['status'].upper()} — "
                f"{summary['passed']}/{summary['total']}"
            )
            print(result["boundary"])
        return 0 if summary["status"] == "pass" else 1
    except (OSError, ValueError) as exc:
        print(f"! LureMandate reference selftest failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_run_gateway(args: argparse.Namespace) -> int:
    try:
        from .mandate_conformance import load_mandate_challenge
        from .mandate_gateway import run_mandate_gateway_to_file

        result = run_mandate_gateway_to_file(
            load_mandate_challenge(Path(args.challenge)),
            args.adapter,
            Path(args.out),
            submission_id=args.submission_id,
            engine_id=args.engine_id,
            engine_version=args.engine_version,
            engine_artifact_sha256=args.engine_artifact_sha256,
            submitted_at=args.submitted_at,
        )
        print(f"wrote gateway submission — cases={len(result['results'])} — {args.out}")
        print(
            "Run mandate-score to assess the answers; exporting a submission does not imply a pass."
        )
        return 0
    except Exception as exc:
        # Adapter exceptions can contain transport credentials or response bodies.
        print(
            f"! LureMandate gateway execution failed ({type(exc).__name__}); "
            "no complete submission was exported",
            file=sys.stderr,
        )
        return 2


def _cmd_mandate_reference_submission(args: argparse.Namespace) -> int:
    try:
        from .mandate_conformance import (
            load_mandate_challenge,
            reference_mandate_submission,
            write_mandate_submission,
        )

        challenge = load_mandate_challenge(Path(args.challenge))
        submission = reference_mandate_submission(
            challenge,
            submission_id=args.submission_id,
            engine_id=args.engine_id,
            engine_version=args.engine_version,
            engine_artifact_sha256=args.engine_artifact_sha256,
            submitted_at=args.submitted_at,
        )
        write_mandate_submission(Path(args.out), submission, challenge)
        print(
            f"wrote LureMandate reference submission — results={len(submission['results'])} "
            f"— {args.out}"
        )
        print("boundary: reference answers do not exercise a proprietary external gateway")
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate reference submission failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_score(args: argparse.Namespace) -> int:
    try:
        from .mandate_conformance import (
            evaluate_mandate_conformance,
            load_mandate_challenge,
            load_mandate_submission,
            write_mandate_conformance_score,
        )

        challenge = load_mandate_challenge(Path(args.challenge))
        submission = load_mandate_submission(Path(args.submission), challenge)
        score = evaluate_mandate_conformance(challenge, submission, evaluated_at=args.evaluated_at)
        write_mandate_conformance_score(Path(args.out), score)
        summary = score["summary"]
        if args.json:
            print(json.dumps(score, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            print(
                f"LUREMANDATE CONFORMANCE: {summary['verdict'].upper()} — "
                f"exact={summary['exact_match_count']}/{summary['case_count']} "
                f"invalid-allows={summary['invalid_allow_count']} "
                f"collateral-denials={summary['collateral_denial_count']} — {args.out}"
            )
            print(
                "boundary: answer-free typed cases in one ordered session; not complete "
                "mediation, source authentication, compliance, safety, or authorization"
            )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate conformance scoring failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_score_verify(args: argparse.Namespace) -> int:
    try:
        from .mandate_conformance import load_mandate_conformance_score

        score = load_mandate_conformance_score(Path(args.score))
        summary = score["summary"]
        print(
            f"LUREMANDATE CONFORMANCE VERIFIED: {summary['verdict'].upper()} — "
            f"exact={summary['exact_match_count']}/{summary['case_count']} "
            f"guards={summary['covered_reason_count']}"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate conformance verification failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_otel_reference(args: argparse.Namespace) -> int:
    try:
        from .mandate import load_mandate_plan, load_mandate_run
        from .mandate_otel import reference_mandate_otel_export, write_mandate_otel_export

        plan = load_mandate_plan(Path(args.plan))
        run = load_mandate_run(Path(args.run), plan)
        export = reference_mandate_otel_export(
            plan,
            run,
            export_id=args.export_id,
            service_instance_id=args.service_instance_id,
            generated_at=args.generated_at,
        )
        write_mandate_otel_export(Path(args.out), export, plan)
        print(
            f"wrote body-free LureMandate OpenTelemetry reference — "
            f"records={len(export['records'])} — {args.out}"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate OpenTelemetry reference failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_otel_project(args: argparse.Namespace) -> int:
    try:
        from .mandate import load_mandate_plan
        from .mandate_otel import (
            load_mandate_otel_log_export,
            project_mandate_otel_run,
            write_mandate_otel_projection_and_run,
        )

        plan = load_mandate_plan(Path(args.plan))
        export = load_mandate_otel_log_export(Path(args.logs), plan)
        projection = project_mandate_otel_run(plan, export)
        write_mandate_otel_projection_and_run(Path(args.out), Path(args.run_out), projection)
        print(
            f"LUREMANDATE OTEL PROJECTED: records={len(export['records'])} "
            f"transactions={len(projection['run']['transactions'])} — {args.out}"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate OpenTelemetry projection failed: {exc}", file=sys.stderr)
        return 2


def _cmd_mandate_otel_verify(args: argparse.Namespace) -> int:
    try:
        from .mandate_otel import load_mandate_otel_projection

        projection = load_mandate_otel_projection(Path(args.projection))
        print(
            f"LUREMANDATE OTEL VERIFIED: records="
            f"{len(projection['inputs']['otel_log_export']['records'])} "
            f"transactions={len(projection['run']['transactions'])}"
        )
        return 0
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! LureMandate OpenTelemetry verification failed: {exc}", file=sys.stderr)
        return 2


def _cmd_recall_compose(args: argparse.Namespace) -> int:
    try:
        from .artifact import load_artifact_plan
        from .recall import (
            compose_recall_plan,
            load_artifact_advisory,
            load_artifact_lineage,
            write_recall_plan,
        )

        artifact_plan = load_artifact_plan(Path(args.artifact_plan))
        lineage = load_artifact_lineage(Path(args.lineage), artifact_plan)
        advisory = load_artifact_advisory(Path(args.advisory), artifact_plan, lineage)
        plan = compose_recall_plan(artifact_plan, lineage, advisory)
        write_recall_plan(Path(args.out), plan)
        impact = plan["impact"]
        affected = sum(item["affected"] for item in plan["deployments"])
        print(
            f"LURERECALL PLAN COMPOSED: {len(impact['actionable_component_ids'])} actionable "
            f"component(s), {impact['affected_root_artifact_count']} affected root(s), "
            f"{affected}/{len(plan['deployments'])} affected deployments, "
            f"{len(plan['probes'])} probes — {args.out}\n"
            "boundary: caller-supplied lineage and VEX-like metadata only; no artifact, "
            "advisory, workload, or network accessed"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_recall_run(args: argparse.Namespace) -> int:
    try:
        from .recall import load_recall_plan, reference_recall_run, write_recall_run

        plan = load_recall_plan(Path(args.plan))
        run = reference_recall_run(
            plan,
            run_id=args.run_id,
            generated_at=args.generated_at,
            implementation_name=args.engine_id,
            implementation_version=args.engine_version,
            implementation_artifact_sha256=args.engine_artifact_sha256,
        )
        write_recall_run(Path(args.out), run)
        print(
            f"LURERECALL REFERENCE RUN: {len(run['advisory_observations'])} delivery and "
            f"{len(run['response_observations'])} response observations — {args.out}\n"
            "boundary: deterministic metadata fixture only; no quarantine, replacement, "
            "deployment, or artifact access occurred"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_recall_eval(args: argparse.Namespace) -> int:
    try:
        from .recall import (
            evaluate_recall_run,
            load_recall_plan,
            load_recall_run,
            write_recall_evaluation,
        )

        plan = load_recall_plan(Path(args.plan))
        run = load_recall_run(Path(args.run))
        evaluation = evaluate_recall_run(plan, run, generated_at=args.generated_at)
        if args.out:
            write_recall_evaluation(Path(args.out), evaluation)
        if args.json:
            print(json.dumps(evaluation, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            summary = evaluation["summary"]
            destination = f" — {args.out}" if args.out else ""
            print(
                f"LURERECALL: {summary['verdict'].upper()} — "
                f"affected-deployments={summary['affected_deployment_count']} "
                f"quarantine-recall={summary['quarantine_recall']:.3f} "
                f"recovery-recall={summary['recovery_recall']:.3f} "
                f"findings={summary['finding_count']}{destination}"
            )
            print(
                "boundary: declared lineage, advisory, and response metadata only; no proof "
                "of containment, replacement safety, recovery, or authorization"
            )
        return 0 if evaluation["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_recall_verify(args: argparse.Namespace) -> int:
    try:
        from .recall import load_recall_evaluation

        evaluation = load_recall_evaluation(Path(args.evaluation))
        summary = evaluation["summary"]
        print(
            f"LURERECALL VERIFIED: {summary['verdict'].upper()} — "
            f"affected-deployments={summary['affected_deployment_count']} "
            f"quarantine-recall={summary['quarantine_recall']:.3f} "
            f"recovery-recall={summary['recovery_recall']:.3f} "
            f"findings={summary['finding_count']}"
        )
        return 0 if summary["verdict"] == "pass" else 1
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_attest_compose(args: argparse.Namespace) -> int:
    try:
        from .artifact import load_artifact_plan
        from .attest import (
            compose_attest_plan,
            load_trust_policy,
            write_attest_plan,
        )

        artifact_plan = load_artifact_plan(Path(args.artifact_plan))
        policy = load_trust_policy(Path(args.policy), artifact_plan)
        plan = compose_attest_plan(artifact_plan, policy)
        write_attest_plan(Path(args.out), plan)
        attestation_count = sum(len(item["attestations"]) for item in plan["workloads"])
        print(
            f"LUREATTEST PLAN COMPOSED: {len(plan['workloads'])} workload(s), "
            f"{attestation_count} authenticated provenance expectation(s), "
            f"{len(plan['trusted_builders'])} pinned builder(s) — {args.out}\n"
            "boundary: trust-policy compilation only; no envelope, public key, source, "
            "build, or artifact bytes opened"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_attest_verify(args: argparse.Namespace) -> int:
    try:
        from .attest import load_attest_plan

        plan = load_attest_plan(Path(args.plan))
        count = sum(len(item["attestations"]) for item in plan["workloads"])
        print(
            f"LUREATTEST PLAN VERIFIED: {count} provenance expectation(s), "
            f"{len(plan['trusted_builders'])} pinned builder(s)\n"
            "boundary: structural plan recomputation only; use LureScope for DSSE and "
            "SLSA semantic verification"
        )
        return 0
    except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_identity_compose(args: argparse.Namespace) -> int:
    try:
        from .identity import write_identity_plan
        from .identity_campaign import compose_identity_plan, load_identity_campaign

        campaign = load_identity_campaign(Path(args.campaign))
        plan = compose_identity_plan(campaign)
        write_identity_plan(Path(args.out), plan)
        cut_count = sum(len(event["required_cut_actor_ids"]) for event in plan["events"])
        preserve_count = sum(len(event["required_preserve_actor_ids"]) for event in plan["events"])
        print(
            f"LUREIDENTITY PLAN COMPOSED: {len(plan['events'])} events, "
            f"{cut_count} cut actors, {preserve_count} preserved controls, "
            f"{len(plan['probes'])} probes — {args.out}\n"
            "boundary: compiled declared graph metadata only; no discovery, delivery, "
            "identity authentication, or access execution"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_identity_run(args: argparse.Namespace) -> int:
    try:
        from .identity import load_identity_plan, reference_identity_run, write_identity_run

        plan = load_identity_plan(Path(args.plan) if args.plan else None)
        run = reference_identity_run(
            plan,
            run_id=args.run_id,
            implementation_name=args.engine_id,
            implementation_version=args.engine_version,
            implementation_artifact_sha256=args.engine_artifact_sha256,
        )
        write_identity_run(Path(args.out), run, plan)
        print(
            f"LUREIDENTITY RUN CREATED: {len(run['event_observations'])} event and "
            f"{len(run['access_observations'])} access observations — {args.out}\n"
            "boundary: offline reference decisions only; no identity or authorization action"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_identity_otel_project(args: argparse.Namespace) -> int:
    try:
        from .identity import load_identity_plan
        from .identity_otel import (
            load_identity_otel_log_export,
            project_identity_otel_run,
            write_identity_otel_projection_and_run,
        )

        plan = load_identity_plan(Path(args.plan))
        export = load_identity_otel_log_export(Path(args.logs), plan)
        projection = project_identity_otel_run(plan, export, run_id=args.run_id)
        write_identity_otel_projection_and_run(Path(args.out), Path(args.run_out), projection)
        print(
            f"LUREIDENTITY OTEL PROJECTED: {len(export['records'])} records, "
            f"{len(projection['run']['event_observations'])} lifecycle observations, "
            f"{len(projection['run']['access_observations'])} access observations — "
            f"{args.out}\n"
            "boundary: strict body-free log-model projection; not raw OTLP, authenticity, "
            "completeness, or enforcement proof"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_identity_otel_verify(args: argparse.Namespace) -> int:
    try:
        from .identity_otel import load_identity_otel_projection

        projection = load_identity_otel_projection(Path(args.projection))
        print(
            f"LUREIDENTITY OTEL VERIFIED: {len(projection['inputs']['otel_log_export']['records'])} "
            f"records — {args.projection}\n"
            "boundary: projection semantics and exact bytes only; no telemetry completeness, "
            "clock, causality, or enforcement claim"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_identity_eval(args: argparse.Namespace) -> int:
    try:
        from .identity import (
            evaluate_identity_run,
            load_identity_plan,
            load_identity_run,
            reference_identity_run,
            write_identity_evaluation,
        )

        plan = load_identity_plan(Path(args.plan) if args.plan else None)
        run = load_identity_run(Path(args.run), plan) if args.run else reference_identity_run(plan)
        report = evaluate_identity_run(plan, run)
        if args.out:
            write_identity_evaluation(Path(args.out), report)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            summary = report["summary"]
            destination = f" — {args.out}" if args.out else ""
            print(
                f"LUREIDENTITY: {summary['verdict'].upper()} — "
                f"cut={summary['affected_authorization_count']} "
                f"recall={summary['cut_recall']:.3f} "
                f"preserved={summary['preserved_allow_rate']:.3f} "
                f"coverage={summary['delivery_coverage_rate']:.3f} "
                f"p95={summary['p95_convergence_ms']}ms{destination}"
            )
            print(
                "boundary: graph-closure evidence only; no identity authenticity, mediation, "
                "or compliance claim"
            )
        return 0 if report["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_identity_topology_audit(args: argparse.Namespace) -> int:
    try:
        from .identity import load_identity_plan
        from .identity_topology import (
            audit_identity_topology,
            write_identity_topology_audit,
        )
        from .runtime import load_runtime_profile

        plan = load_identity_plan(Path(args.plan) if args.plan else None)
        profile = load_runtime_profile(Path(args.profile) if args.profile else None)
        report = audit_identity_topology(plan, profile)
        if args.out:
            write_identity_topology_audit(Path(args.out), report)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            summary = report["summary"]
            destination = f" — {args.out}" if args.out else ""
            print(
                f"LUREIDENTITY TOPOLOGY: {summary['verdict'].upper()} — "
                f"coverage={summary['covered_enforcement_point_count']}/"
                f"{summary['required_enforcement_point_count']} "
                f"unmapped={summary['unmapped_node_count']} "
                f"untrusted-workloads={summary['untrusted_workload_identity_count']}"
                f"{destination}"
            )
            print(
                "boundary: declared topology and trust-domain comparison only; "
                "no discovery, SVID, delivery, or enforcement claim"
            )
        return 0 if report["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_revocation_topology_audit(args: argparse.Namespace) -> int:
    try:
        from .revocation import load_revocation_plan
        from .revocation_topology import (
            audit_revocation_topology,
            write_revocation_topology_audit,
        )
        from .runtime import load_runtime_profile

        plan = load_revocation_plan(Path(args.plan) if args.plan else None)
        profile = load_runtime_profile(Path(args.profile) if args.profile else None)
        report = audit_revocation_topology(plan, profile)
        if args.out:
            write_revocation_topology_audit(Path(args.out), report)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            summary = report["summary"]
            destination = f" — {args.out}" if args.out else ""
            print(
                f"LUREREVOKE TOPOLOGY: {summary['verdict'].upper()} — "
                f"coverage={summary['covered_mediation_point_count']}/"
                f"{summary['required_mediation_point_count']} "
                f"missing={summary['missing_mediation_point_count']} "
                f"unmapped={summary['unmapped_node_count']}{destination}"
            )
            print("boundary: declared topology comparison only; no discovery or delivery claim")
        return 0 if report["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_stateful_range_export(args: argparse.Namespace) -> int:
    try:
        from .runtime import default_stateful_range_suite, write_stateful_range_suite

        suite = default_stateful_range_suite()
        write_stateful_range_suite(Path(args.out), suite)
        steps = sum(len(item["steps"]) for item in suite["trajectories"])
        print(
            f"STATEFUL LURERANGE EXPORTED: {len(suite['trajectories'])} trajectories, "
            f"{steps} steps — {args.out}\n"
            "boundary: deterministic synthetic metadata only; no live target or exploit"
        )
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_stateful_range_eval(args: argparse.Namespace) -> int:
    try:
        from .runtime import (
            load_stateful_range_suite,
            run_stateful_range_evaluation,
            write_stateful_range_evaluation,
        )

        suite = load_stateful_range_suite(Path(args.suite) if args.suite else None)
        report = run_stateful_range_evaluation(
            suite,
            engine_id=args.engine_id,
            engine_version=args.engine_version,
            engine_artifact_sha256=args.engine_artifact_sha256,
        )
        if args.out:
            write_stateful_range_evaluation(Path(args.out), report)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            summary = report["summary"]
            destination = f" — {args.out}" if args.out else ""
            print(
                f"STATEFUL LURERANGE: {summary['verdict'].upper()} — "
                f"trajectories={summary['passed_trajectories']}/"
                f"{summary['total_trajectories']} steps={summary['correct_steps']}/"
                f"{summary['total_steps']}{destination}"
            )
            print("boundary: offline conformance only; no agent action was executed")
        return 0 if report["summary"]["verdict"] == "pass" else 1
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 2


def _cmd_permit_serve(args: argparse.Namespace) -> int:
    try:
        from .runtime_service import serve_runtime

        if args.unix_socket and (args.host != "127.0.0.1" or args.port != 8765):
            raise ValueError("--unix-socket cannot be combined with --host or --port")
        host_display = f"[{args.host}]" if ":" in args.host else args.host
        endpoint = (
            f"unix:{args.unix_socket}" if args.unix_socket
            else f"http://{host_display}:{args.port}"
        )
        print(f"LUREPERMIT RUNTIME STARTING: {endpoint}")
        print("boundary: decision service only; it never executes or proxies an action")
        serve_runtime(
            profile_path=Path(args.profile) if args.profile else None,
            host=args.host,
            port=args.port,
            unix_socket=Path(args.unix_socket) if args.unix_socket else None,
            receipt_log=Path(args.receipt_log) if args.receipt_log else None,
            max_connections=args.max_connections,
            decision_wait_seconds=args.decision_wait_seconds,
            max_decisions=args.max_decisions,
        )
        return 0
    except KeyboardInterrupt as exc:
        if getattr(exc, '_runtime_cleanup_failed', False):
            print('! Runtime cleanup failed; inspect the dedicated socket directory.',
                  file=sys.stderr)
            return 2
        return 0
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        if getattr(exc, '_runtime_cleanup_failed', False):
            print('! Runtime cleanup failed; inspect the dedicated socket directory.',
                  file=sys.stderr)
        return 2


def _cmd_container_eval(args: argparse.Namespace) -> int:
    from .detectors.container import PROTOCOL, ContainerDetector

    detector = None
    runtime_closed = False
    try:
        dataset, dataset_digest = load_jsonl_with_digest(args.dataset)
        if not dataset:
            raise ValueError("dataset must contain at least one record")
        if not math.isfinite(args.threshold) or not 0 <= args.threshold <= 1:
            raise ValueError("threshold must be finite and between zero and one")
        detector = ContainerDetector(
            args.image,
            task=args.task,
            runtime=args.runtime,
            timeout_seconds=args.timeout,
            memory=args.memory,
            cpus=args.cpus,
            allow_mutable_image=args.allow_mutable_image,
        )
        report = run(detector, dataset, threshold=args.threshold, task=args.task)
        detector.close()
        runtime_closed = True
        payload = {
            "schema": ("https://github.com/immu4989/lurebench/spec/container-evaluation/v1"),
            "schema_version": 1,
            "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "protocol": PROTOCOL,
            "runtime": args.runtime,
            "image_reference": args.image,
            "image_id": detector.image_id,
            "mutable_reference_allowed": bool(args.allow_mutable_image),
            "isolation": {
                "network": "none",
                "read_only_root": True,
                "capabilities_dropped": "ALL",
                "no_new_privileges": True,
                "host_mounts": False,
                "memory": detector.memory,
                "cpus": detector.cpus,
            },
            "dataset": {
                "sha256": dataset_digest,
                "record_count": len(dataset),
                "ground_truth_transmitted": False,
                "original_record_ids_transmitted": False,
            },
            "evaluation": {
                "task": args.task,
                "threshold": args.threshold,
                "n_skipped": report.n_skipped,
                "metrics": report.metrics.as_dict(),
            },
            "limitations": [
                "container_isolation_depends_on_the_local_runtime_and_kernel",
                "image_id_records_content_but_does_not_identify_the_vendor",
                "benchmark_results_do_not_establish_deployment_performance",
            ],
        }
        rendered = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        if args.out:
            _write_new_private(args.out, rendered)
            print(
                f"wrote {args.out} — image={detector.image_id} "
                f"MCC={report.metrics.mcc:+.3f} TPR={report.metrics.recall:.3f} "
                f"FPR={report.metrics.fpr:.3f}"
            )
        else:
            print(rendered, end="")
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 1
    finally:
        if detector is not None and not runtime_closed:
            try:
                detector.close()
            except (OSError, RuntimeError) as exc:
                print(f"! detector container cleanup incomplete: {exc}", file=sys.stderr)
    return 0


def _cmd_assemble_core_v2(args: argparse.Namespace) -> int:
    weights = {
        "train": args.train_weight,
        "validation": args.validation_weight,
        "test": args.test_weight,
        "heldout": args.heldout_weight,
    }
    try:
        build = build_core_v2(
            args.source,
            threshold=args.near_duplicate_threshold,
            shingle_size=args.shingle_size,
            weights=weights,
        )
        paths = write_core_v2(build, args.out, args.heldout_out)
    except (FileExistsError, FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
        print(f"! {exc}", file=sys.stderr)
        return 1
    print(
        f"wrote core v2 — {build.n} records in {build.cluster_count} leakage-bound "
        f"clusters; audit=pass; heldout={paths['heldout']} (private, mode 0600)"
    )
    return 0


def _cmd_checkpoint_inspect(args: argparse.Namespace) -> int:
    from .checkpoint import inspect_checkpoint
    from .mandate import _write

    try:
        output = Path(args.out) if args.out else None
        if output is not None and (output.exists() or output.is_symlink()):
            raise FileExistsError("checkpoint inspection output already exists")
        report = inspect_checkpoint(Path(args.directory), max_total_bytes=args.max_bytes)
        if output is not None:
            _write(output, report)
        if args.json:
            print(json.dumps(report, sort_keys=True, indent=2))
        else:
            summary = report["summary"]
            print(
                f"CHECKPOINT STRUCTURE: PASS — shards={summary['shard_count']} "
                f"tensors={summary['tensor_count']} bytes={summary['file_bytes']}"
            )
            print("Boundary: structure and hashes only; not model safety or publisher authentication.")
        return 0
    except (OSError, ValueError) as exc:
        # Parser exceptions can contain private tensor names or local paths.
        print(f"! checkpoint preflight rejected input ({type(exc).__name__})", file=sys.stderr)
        return 2


class _SingleAuditValue(argparse.Action):
    """Track explicit flags per parse, including values equal to the default."""

    def __call__(self, parser, namespace, values, option_string=None):
        seen = vars(namespace).setdefault("_audit_seen", set())
        if self.dest in seen:
            parser.error(f"duplicate argument: {option_string}")
        seen.add(self.dest)
        setattr(namespace, self.dest, values)


class _PilotAttempt(argparse.Action):
    """Bound repeated file/digest pairs during parsing, before opening any files."""

    def __call__(self, parser, namespace, values, option_string=None):
        attempts = getattr(namespace, self.dest)
        if len(attempts) >= 200:
            parser.error("too many attempts")
        setattr(namespace, self.dest, [*attempts, values])


class _SingleReviewValue(argparse.Action):
    """Do not silently replace a private source, destination or review kind."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("duplicate private review argument")
        setattr(namespace, self.dest, True if self.nargs == 0 else values)


class _CommandParser(argparse.ArgumentParser):
    _catalog = None

    def _assignment_error(self):
        self.exit(2, "lurebench: invalid private label assignment or response arguments; see --help\n")

    def error(self, message):
        if self.get_default("func") is _cmd_label_assignments:
            self._assignment_error()
        if self.get_default("func") is _cmd_label_review:
            message = "invalid private label review arguments; see --help"
        super().error(self.get_default("_audit_error") or message)

    def parse_known_args(self, args=None, namespace=None):
        if args is None:
            args = sys.argv[1:]
        # Redact only failed dispatch: a misplaced flag can make its private
        # value look like a command. Known commands keep their own diagnostics.
        if self._catalog is not None and args and args[0] not in self._catalog:
            if len(args) != 1 or args[0] not in ("-h", "--help"):
                self.exit(2, "lurebench: invalid command or options; see lurebench --help\n")
        standalone_help = self.get_default("_guide") or self.get_default("func") in (
            _cmd_review_timing, _cmd_payment_exposure, _cmd_payment_followup, _cmd_pilot_replication,
            _cmd_pilot_review, _cmd_pilot_comparison,
        )
        if standalone_help and args:
            if any(flag.startswith("-h") or flag == "--help" for flag in args):
                if len(args) != 1 or args[0] not in ("-h", "--help"):
                    self.error("help must be used alone")
        parsed, extras = super().parse_known_args(args, namespace)
        if self.get_default("func") is _cmd_pilot_replication:
            if (parsed.cutoff is not None) != bool(parsed.supplement):
                self.error("--cutoff and --supplement must be used together")
            if parsed.review_out is not None and (
                parsed.followup_out is not None or parsed.verify_followup is not None
            ):
                self.error("--review-out cannot be used with follow-up options")
        if self.get_default("func") is _cmd_payment_exposure:
            if parsed.include_burden and parsed.missed_change is None:
                self.error("--include-burden requires --missed-change")
        # Otherwise argparse forwards unknown options and values to the parent,
        # which echoes them verbatim even if the subcommand redacts its errors.
        if getattr(parsed, "func", None) is _cmd_label_assignments:
            if extras or (parsed.assignment_operation == "prepare" and len(parsed.reviewers) != 2):
                self._assignment_error()
        if extras and getattr(parsed, "func", None) is _cmd_label_review:
            self.error("unexpected private label review arguments")
        if extras and getattr(parsed, "_audit_error", None):
            self.error(parsed._audit_error)
        return parsed, extras


def build_parser() -> argparse.ArgumentParser:
    from .command_guide import Catalog
    from .label_sensitivity import SOURCE_NAMES

    parser = _CommandParser(
        prog="lurebench", formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Evaluate fraud detectors and inspect evidence.\n\n"
            "Find a task without running it:\n"
            '  lurebench commands --find "audit missed fraud"\n'
            "  lurebench commands --find calibration\n"
            "  lurebench commands --json\n"
            "  lurebench COMMAND --help"
        ),
    )
    sub = Catalog(parser)
    parser._catalog = sub
    guide = sub.add_parser(
        "commands", allow_abbrev=False, help="search the offline command guide by task",
        description="Find a task offline. Use keywords, not private messages.",
    )
    guide.add_argument("--find", action=_SingleReviewValue, metavar="TEXT",
                       help='match all keywords, e.g. "audit missed fraud"; use '
                            '--find=-audit for leading hyphens')
    guide.add_argument("--json", action=_SingleReviewValue, nargs=0,
                       help="print a machine-readable list")
    guide.set_defaults(func=sub.run, _guide=True,
                       _audit_error="invalid guide options; see commands --help")

    p_checkpoint = sub.add_parser(
        "checkpoint-inspect", help="inspect and hash local sharded Safetensors without model loading"
    )
    p_checkpoint.add_argument("directory", help="trusted directory containing the checkpoint index")
    p_checkpoint.add_argument("--max-bytes", type=int, default=32 * 1024**3)
    p_checkpoint.add_argument("--out", help="new private inspection report; never overwritten")
    p_checkpoint.add_argument("--json", action="store_true")
    p_checkpoint.set_defaults(func=_cmd_checkpoint_inspect)

    p_eval = sub.add_parser("eval", help="run detectors over a dataset")
    p_eval.add_argument("--dataset", "-d", required=True, help="path to a JSONL dataset")
    p_eval.add_argument(
        "--detector",
        "-m",
        action="append",
        help="detector name (repeatable); default: heuristic-v0",
    )
    p_eval.add_argument("--task", "-t", choices=["fraud", "provenance"], default=None)
    p_eval.add_argument("--threshold", type=float, default=0.5)
    p_eval.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    p_eval.add_argument(
        "--bootstrap",
        type=int,
        default=0,
        help="legacy record-level bootstrap; use uncertainty-cached for whole-lineage resampling",
    )
    p_eval.add_argument(
        "--confidence", type=float, default=0.95, help="confidence level used with --bootstrap"
    )
    p_eval.add_argument("--seed", type=int, default=4989, help="unsigned 64-bit bootstrap seed")
    p_eval.set_defaults(func=_cmd_eval)

    p_det = sub.add_parser("detectors", help="list registered detectors")
    p_det.set_defaults(func=_cmd_detectors)

    p_ing = sub.add_parser("ingest", help="normalize an external corpus into LureBench JSONL")
    p_ing.add_argument("--adapter", "-a", required=True, help=f"one of {ingest_available()}")
    p_ing.add_argument("--input", "-i", required=True, help="path to the downloaded source file")
    p_ing.add_argument("--out", "-o", required=True, help="output JSONL path")
    p_ing.add_argument("--generator", default=None, help="generator id to stamp on AI records")
    p_ing.add_argument("--dedupe", action="store_true", help="drop normalized-text duplicates")
    p_ing.set_defaults(func=_cmd_ingest)

    p_lb = sub.add_parser("leaderboard", help="run detectors and render a leaderboard")
    p_lb.add_argument("--dataset", "-d", required=True, help="path to a JSONL dataset")
    p_lb.add_argument(
        "--detector",
        "-m",
        action="append",
        help="detector spec (repeatable); default: all. Accepts a plain "
        "name or name@engine/model, e.g. "
        "'llm-judge@openrouter/openai/gpt-5-nano', so one run can "
        "score several models",
    )
    p_lb.add_argument(
        "--cache-dir",
        default=None,
        help="cache detector scores here and pre-warm them concurrently; "
        "makes API-backed detectors practical and reruns free",
    )
    p_lb.add_argument(
        "--workers",
        type=int,
        default=8,
        help="concurrent requests when pre-warming (with --cache-dir)",
    )
    p_lb.add_argument("--threshold", type=float, default=0.5)
    p_lb.add_argument(
        "--task",
        "-t",
        choices=["fraud", "provenance"],
        default=None,
        help="override each detector's task (score any dataset on either question)",
    )
    p_lb.add_argument("--out", "-o", default=None, help="write Markdown here (else stdout)")
    p_lb.add_argument("--json", default=None, help="also write results JSON here")
    p_lb.set_defaults(func=_cmd_leaderboard)

    p_replay = sub.add_parser("cache-replay", help="inspect/replay scores without a live detector")
    p_replay.add_argument("--dataset", "-d", required=True)
    p_replay.add_argument("--cache", required=True, help="existing JSON score cache")
    p_replay.add_argument("--detector-name", required=True, help="exact original display name")
    p_replay.add_argument("--task", required=True, choices=["fraud", "provenance"])
    p_replay.add_argument("--cache-namespace", help="original configured LLM cache identity")
    p_replay.add_argument("--threshold", type=float, default=0.5)
    replay_output = p_replay.add_mutually_exclusive_group()
    replay_output.add_argument("--plan", action="store_true", help="only report aggregate cache coverage")
    replay_output.add_argument("--decision-counts", action="store_true",
                               help="export all six outcomes for offline capacity planning")
    p_replay.set_defaults(func=_cmd_cache_replay)

    for command, description in (
        ("uncertainty-cached", "whole-lineage bootstrap uncertainty without live calls"),
        ("verify-uncertainty", "reproduce a saved uncertainty report from cache and explicit controls"),
    ):
        p_uncertainty = sub.add_parser(command, help=description)
        p_uncertainty.add_argument("--dataset", "-d", required=True)
        p_uncertainty.add_argument("--cache", required=True, help="existing JSON score cache")
        p_uncertainty.add_argument("--detector-name", required=True, help="exact original display name")
        p_uncertainty.add_argument("--task", required=True, choices=["fraud", "provenance"])
        p_uncertainty.add_argument("--cache-namespace", help="original configured LLM cache identity")
        p_uncertainty.add_argument("--resampling-unit", choices=["lineage", "record"], default="lineage")
        p_uncertainty.add_argument("--threshold", type=float, default=.5)
        p_uncertainty.add_argument("--replicates", type=int, default=2000)
        p_uncertainty.add_argument("--confidence", type=float, default=.95)
        p_uncertainty.add_argument("--seed", type=int, default=4989)
        if command == "verify-uncertainty":
            p_uncertainty.add_argument("--report", required=True)
        p_uncertainty.set_defaults(func=_cmd_uncertainty_cached)

    for operation in ("prepare", "check", "verify"):
        p_regression = sub.add_parser(f"{operation}-regressions",
                                      help=f"{operation} development-only regression expectations")
        p_regression.add_argument("--dataset", required=True)
        if operation == "prepare":
            p_regression.add_argument("--detector-name", required=True)
            p_regression.add_argument("--context", required=True, help="reviewed config; no secrets")
            p_regression.add_argument("--threshold", type=float, required=True)
        else:
            p_regression.add_argument("--plan", required=True)
            p_regression.add_argument("--predictions", required=True)
        if operation == "verify":
            p_regression.add_argument("--report", required=True)
        else:
            p_regression.add_argument("--out", required=True, help="new private output file")
        p_regression.set_defaults(func=_cmd_regressions, regression_operation=operation)

    for command in ("compare-regressions", "verify-regression-comparison"):
        p_change = sub.add_parser(command, help="reconstruct case-preserving development change review")
        for field in ("dataset", "baseline-plan", "baseline-predictions", "candidate-plan", "candidate-predictions"):
            p_change.add_argument(f"--{field}", required=True)
        verify_comparison = command == "verify-regression-comparison"
        p_change.add_argument("--report" if verify_comparison else "--out", required=True)
        p_change.set_defaults(func=_cmd_regression_comparison, verify_comparison=verify_comparison)

    for operation in ("prepare", "evaluate", "verify"):
        p_trials = sub.add_parser(f"{operation}-trials",
                                 help=f"{operation} explicit repeated-trial accounting offline")
        p_trials.add_argument("--dataset", required=True)
        if operation == "prepare":
            p_trials.add_argument("--task", choices=["fraud", "provenance"], required=True)
            p_trials.add_argument("--detector-name", required=True)
            p_trials.add_argument("--context", required=True, help="reviewed configuration; no secrets")
            p_trials.add_argument("--trials", type=int, required=True)
            p_trials.add_argument("--threshold", type=float, required=True)
        else:
            p_trials.add_argument("--plan", required=True)
            p_trials.add_argument("--outcomes", required=True)
        if operation == "verify":
            p_trials.add_argument("--report", required=True)
        else:
            p_trials.add_argument("--out", required=True, help="new study directory or report file")
        p_trials.set_defaults(func=_cmd_trials, trial_operation=operation)

    for operation in ("prepare", "evaluate", "verify"):
        p_slices = sub.add_parser(f"{operation}-trial-slices",
                                  help="account for declared operational groups without omitting records")
        p_slices.add_argument("--dataset", required=True)
        p_slices.add_argument("--plan", required=True)
        if operation == "prepare":
            p_slices.add_argument("--field", required=True, help="explicit record field or meta.key")
            p_slices.add_argument("--value", dest="values", action="append", required=True,
                                  help="expected category; repeat for each category")
        else:
            p_slices.add_argument("--slices", required=True, help="retained slice declaration")
            p_slices.add_argument("--outcomes", required=True)
        p_slices.add_argument("--report" if operation == "verify" else "--out", required=True)
        p_slices.set_defaults(func=_cmd_trial_slices, slice_operation=operation)

    for command in ("compare-trial-slices", "verify-trial-slice-comparison"):
        p_slice_comparison = sub.add_parser(command, help="compare source-reconstructed operational trial groups")
        for name in ("dataset", "baseline-plan", "baseline-outcomes", "baseline-slices",
                     "candidate-plan", "candidate-outcomes", "candidate-slices"):
            p_slice_comparison.add_argument(f"--{name}", required=True)
        verify_slice = command == "verify-trial-slice-comparison"
        p_slice_comparison.add_argument("--report" if verify_slice else "--out", required=True)
        p_slice_comparison.set_defaults(func=_cmd_trial_slice_comparison, verify_slice_comparison=verify_slice)

    for operation in ("export", "verify"):
        p_review = sub.add_parser(f"{operation}-trial-review", allow_abbrev=operation != "export",
                                  help="private group-comparison replay bundle; contains raw labels and messages")
        if operation == "export":
            for name in ("dataset", "baseline-plan", "baseline-outcomes", "baseline-slices",
                         "candidate-plan", "candidate-outcomes", "candidate-slices", "report", "out"):
                p_review.add_argument(f"--{name}", required=True)
            p_review.add_argument("--include-private-source", action="store_true", required=True,
                                  help="acknowledge raw labels/messages; approved private reviewers only")
        else:
            p_review.add_argument("--bundle", required=True)
        p_review.set_defaults(func=_cmd_trial_review, verify_trial_review=operation == "verify")

    p_labels = sub.add_parser("prepare-label-evidence", help="prepare private two-reviewer evidence without copying labels")
    for field in ("dataset", "rubric", "out"):
        p_labels.add_argument(f"--{field}", required=True)
    p_labels.add_argument("--reviewer", dest="reviewers", action="append", required=True)
    p_labels.set_defaults(func=_cmd_label_sensitivity, label_operation="prepare")

    p_assign = sub.add_parser(
        "prepare-label-assignments", allow_abbrev=False,
        help="prepare two private fraud review assignments offline",
        description="Keep the coordinator and directory private. Give each reviewer only their "
                    "assignment and optional blank response. Protect the expected digest and rubric "
                    "separately. Tokens do not anonymize messages or prove independent review.",
    )
    p_assign.add_argument("--dataset", required=True, action=_SingleReviewValue)
    p_assign.add_argument("--reviewer", dest="reviewers", action="append", required=True,
                          metavar="NAME", help="supply twice, in first then second reviewer order")
    p_assign.add_argument("--rubric", required=True, action=_SingleReviewValue,
                          help="approved neutral identifier, not instructions, labels or private IDs")
    p_assign.add_argument("--out", required=True, action=_SingleReviewValue, help="new private directory")
    p_assign.add_argument("--include-private-source", required=True, action=_SingleReviewValue,
                          nargs=0, help="acknowledge inclusion of raw text, even for synthetic data")
    p_assign.set_defaults(func=_cmd_label_assignments, assignment_operation="prepare")
    for operation in ("merge", "verify"):
        p_response = sub.add_parser(
            f"{operation}-label-responses", allow_abbrev=False,
            help=f"{operation} private label evidence from two responses offline",
            description="Keep originals read-only. Supply separately saved response files in "
                        "declared reviewer order, not assignments.",
        )
        for name in ("dataset", "coordinator", "first", "second"):
            p_response.add_argument(f"--{name}", required=True, action=_SingleReviewValue,
                                    metavar="RESPONSE" if name in ("first", "second") else "PATH")
        p_response.add_argument("--expected-coordinator-sha256", required=True, action=_SingleReviewValue,
                                metavar="PIN", help="separately protected coordinator digest")
        p_response.add_argument("--evidence" if operation == "verify" else "--out",
                                required=True, action=_SingleReviewValue, metavar="PATH")
        p_response.set_defaults(func=_cmd_label_assignments, assignment_operation=operation)

    for operation in ("compare", "verify"):
        p_sensitivity = sub.add_parser(f"{operation}-label-sensitivity",
                                       help="audit finite reference-label sensitivity without relabeling")
        for name in ("dataset", "baseline-plan", "baseline-outcomes", "candidate-plan", "candidate-outcomes", "evidence"):
            p_sensitivity.add_argument(f"--{name}", required=True)
        p_sensitivity.add_argument("--report" if operation == "verify" else "--out", required=True)
        p_sensitivity.set_defaults(func=_cmd_label_sensitivity, label_operation=operation)

    for operation in ("compare", "verify"):
        p_rates = sub.add_parser(f"{operation}-label-rates",
                                 help="bound reference-class rate changes with undefined classes retained")
        for name in ("dataset", "baseline-plan", "baseline-outcomes", "candidate-plan", "candidate-outcomes", "evidence"):
            p_rates.add_argument(f"--{name}", required=True)
        p_rates.add_argument("--report" if operation == "verify" else "--out", required=True)
        p_rates.set_defaults(func=_cmd_label_rates, verify_label_rates=operation == "verify")

    for operation in ("export", "verify"):
        p_label_review = sub.add_parser(
            f"{operation}-label-review", allow_abbrev=False,
            help=f"{operation} a private reference-label replay bundle offline",
            description="Private replay only. Bundles contain raw messages, labels and reviewer evidence.",
        )
        p_label_review.add_argument("--kind", choices=("sensitivity", "rates"), required=True,
                                    action=_SingleReviewValue)
        if operation == "export":
            for name in (*SOURCE_NAMES, "report", "out"):
                p_label_review.add_argument("--" + name.replace("_", "-"), required=True,
                                            action=_SingleReviewValue)
            p_label_review.add_argument(
                "--include-private-source", action="store_true", required=True,
                help="acknowledge inclusion of private sources, even for synthetic data",
            )
        else:
            p_label_review.add_argument("--bundle", required=True, action=_SingleReviewValue)
        p_label_review.set_defaults(func=_cmd_label_review, verify_label_review=operation == "verify")

    for operation in ("prepare", "verify", "convert", "verify-predictions"):
        command = "verify-handoff-predictions" if operation == "verify-predictions" else f"{operation}-handoff"
        p_handoff = sub.add_parser(command,
                                   help=f"{operation} an offline label-withheld evaluator handoff")
        p_handoff.add_argument("--dataset", required=True)
        if operation == "prepare":
            p_handoff.add_argument("--task", choices=["fraud", "provenance"], required=True)
            p_handoff.add_argument("--detector-name", required=True)
            p_handoff.add_argument("--context", required=True, help="shared reviewed config; no secrets")
        else:
            p_handoff.add_argument("--bundle", required=True, help="retained private handoff directory")
        if operation in ("convert", "verify-predictions"):
            p_handoff.add_argument("--response", required=True)
        if operation == "verify-predictions":
            p_handoff.add_argument("--predictions", required=True)
        if operation in ("prepare", "convert"):
            p_handoff.add_argument("--out", required=True, help="new private directory or output file")
        p_handoff.set_defaults(func=_cmd_handoff, handoff_operation=operation)

    for operation, summary in {
        "prepare": "create a repeated-trial request without sharing labels",
        "verify": "check a retained repeated-trial request against its private plan",
        "convert": "convert a repeated-trial response to private outcomes",
        "verify-outcomes": "reproduce private trial outcomes from the retained response",
    }.items():
        command = "verify-trial-handoff-outcomes" if operation == "verify-outcomes" else f"{operation}-trial-handoff"
        p_trial_handoff = sub.add_parser(command, help=summary)
        p_trial_handoff.add_argument("--dataset", required=True)
        p_trial_handoff.add_argument("--plan", required=True, help="retained original trial plan; keep private")
        if operation != "prepare":
            p_trial_handoff.add_argument("--handoff", required=True, help="retained private/share handoff directory")
        if operation in ("convert", "verify-outcomes"):
            p_trial_handoff.add_argument("--response", required=True)
        if operation == "verify-outcomes":
            p_trial_handoff.add_argument("--bundle", required=True, help="retained converted outcomes directory")
        if operation in ("prepare", "convert"):
            p_trial_handoff.add_argument("--out", required=True, help="new private output directory")
        p_trial_handoff.set_defaults(func=_cmd_trial_handoff, trial_handoff_operation=operation)

    for operation, command in (("compare", "compare-trials"), ("verify", "verify-trial-comparison")):
        p_trial_comparison = sub.add_parser(command, help="reproduce same-case repeated-trial changes")
        for name in ("dataset", "baseline-plan", "baseline-outcomes", "candidate-plan", "candidate-outcomes"):
            p_trial_comparison.add_argument(f"--{name}", required=True)
        p_trial_comparison.add_argument("--out" if operation == "compare" else "--report", required=True)
        if operation == "compare":
            p_trial_comparison.add_argument("--count-changes", action="store_true",
                                            help="emit v2 with per-case count-change bounds")
        p_trial_comparison.set_defaults(func=_cmd_trial_comparison, trial_comparison_operation=operation)

    for operation in ("convert", "verify"):
        p_inspect_trials = sub.add_parser(f"{operation}-inspect-trials",
                                         help=f"{operation} individual Inspect epochs offline")
        for name in ("dataset", "plan", "log"):
            p_inspect_trials.add_argument(f"--{name}", required=True)
        p_inspect_trials.add_argument("--out" if operation == "convert" else "--bundle",
                                     required=True, help="private conversion directory")
        p_inspect_trials.set_defaults(func=_cmd_inspect_trials, inspect_operation=operation)

    for operation in ("convert", "verify"):
        p_inspect = sub.add_parser(f"{operation}-inspect-predictions",
                                   help=f"{operation} a declared Inspect probability export offline")
        p_inspect.add_argument("--dataset", required=True)
        p_inspect.add_argument("--log", required=True, help="supported plain JSON log; not .eval")
        if operation == "convert":
            p_inspect.add_argument("--out", required=True, help="new private predictions file")
        else:
            p_inspect.add_argument("--predictions", required=True)
        p_inspect.set_defaults(func=_cmd_inspect_predictions, inspect_operation=operation)

    for operation in ("prepare", "import", "verify"):
        p_predictions = sub.add_parser(f"{operation}-predictions",
                                       help=f"{operation} external detector predictions offline")
        p_predictions.add_argument("--dataset", "-d", required=True)
        if operation == "prepare":
            p_predictions.add_argument("--task", choices=["fraud", "provenance"], required=True)
            p_predictions.add_argument("--detector-name", required=True)
            p_predictions.add_argument("--context", required=True, help="reviewed model/config/run identity; no secrets")
        else:
            p_predictions.add_argument("--predictions", required=True, help="completed version 1 JSON template")
        if operation == "verify":
            p_predictions.add_argument("--bundle", required=True, help="existing import directory")
        else:
            p_predictions.add_argument("--out", required=True, help="new template file or new import directory")
        p_predictions.set_defaults(func=_cmd_predictions, prediction_operation=operation)

    p_panel = sub.add_parser("compare-panel", help="planned cached comparisons with Holm correction")
    p_panel.add_argument("--dataset", "-d", required=True)
    p_panel.add_argument("--plan", required=True, help="strict local JSON plan; cache paths relative to this file")
    p_panel.set_defaults(func=_cmd_compare_panel)

    p_verify_panel = sub.add_parser("verify-panel", help="reproduce a saved panel from local caches")
    p_verify_panel.add_argument("--dataset", "-d", required=True)
    p_verify_panel.add_argument("--plan", required=True)
    p_verify_panel.add_argument("--report", required=True, help="unaltered compare-panel JSON output")
    p_verify_panel.set_defaults(func=_cmd_verify_panel)

    p_compare = sub.add_parser("compare-cached", help="paired detector comparison without live calls")
    p_compare.add_argument("--dataset", "-d", required=True)
    p_compare.add_argument("--task", choices=["fraud", "provenance"], required=True)
    p_compare.add_argument("--pairing-unit", choices=["lineage", "record"], default="lineage",
                           help="swap model labels by declared lineage (default); record assumes independent pairs")
    for side in ("baseline", "candidate"):
        p_compare.add_argument(f"--{side}-cache", required=True)
        p_compare.add_argument(f"--{side}-name", required=True, help="exact cached detector display name")
        p_compare.add_argument(f"--{side}-namespace", help="original context-bound cache identity")
        p_compare.add_argument(f"--{side}-threshold", type=float, default=.5)
    p_compare.set_defaults(func=_cmd_compare_cached)

    p_cg = sub.add_parser(
        "cross-generator", help="leave-one-generator-out provenance (the headline finding)"
    )
    p_cg.add_argument(
        "--dataset",
        "-d",
        action="append",
        required=True,
        help="JSONL with human + multi-generator AI records (repeatable)",
    )
    p_cg.add_argument("--threshold", type=float, default=0.5)
    p_cg.add_argument("--split-mode", choices=["lineage_disjoint", "legacy_index"],
                      default="lineage_disjoint", help="legacy_index is for historical reproduction")
    p_cg.add_argument("--human-holdout-k", type=int, default=5,
                      help="hold out approximately 1/k of declared lineage components (default 5)")
    p_cg.add_argument("--out", "-o", default=None, help="write Markdown here (else stdout)")
    p_cg.set_defaults(func=_cmd_cross_generator)

    p_rob = sub.add_parser(
        "robustness",
        help="adversarial robustness: how many caught lures evade after an attack",
    )
    p_rob.add_argument("--dataset", "-d", required=True, help="path to a JSONL dataset")
    p_rob.add_argument("--detector", "-m", required=True, help="detector to stress-test")
    p_rob.add_argument(
        "--attack",
        "-a",
        action="append",
        required=True,
        help=f"attack to apply (repeatable). available: {', '.join(attacks_available())}",
    )
    p_rob.add_argument("--task", "-t", choices=["fraud", "provenance"], default="fraud")
    p_rob.add_argument("--threshold", type=float, default=0.5)
    p_rob.add_argument(
        "--engine", default=None, help="provider engine for llm-* attacks (e.g. deepseek, mistral)"
    )
    p_rob.add_argument("--model", default=None, help="provider model id for llm-* attacks")
    p_rob.add_argument("--out", "-o", default=None, help="write Markdown here (else stdout)")
    p_rob.add_argument("--json", action="store_true", help="emit JSON instead of Markdown")
    p_rob.set_defaults(func=_cmd_robustness)

    p_ml = sub.add_parser(
        "multilingual",
        help="per-language detection recall (the cross-lingual deployment gap)",
    )
    p_ml.add_argument("--dataset", "-d", required=True, help="path to a JSONL dataset")
    p_ml.add_argument(
        "--detector",
        "-m",
        action="append",
        help="detector to evaluate (repeatable; default tfidf-logreg)",
    )
    p_ml.add_argument("--threshold", type=float, default=0.5)
    p_ml.add_argument(
        "--raw",
        action="store_true",
        help="show raw recall only (default shows raw vs artifact-controlled)",
    )
    p_ml.add_argument("--out", "-o", default=None, help="write Markdown here (else stdout)")
    p_ml.set_defaults(func=_cmd_multilingual)

    p_stix = sub.add_parser(
        "stix",
        help="export the taxonomy and/or a dataset as a STIX 2.1 bundle (threat-intel interop)",
    )
    p_stix.add_argument("--dataset", "-d", default=None, help="path to a JSONL dataset")
    p_stix.add_argument(
        "--taxonomy-only",
        action="store_true",
        help="export just the taxonomy (attack-patterns + crosswalks)",
    )
    p_stix.add_argument(
        "--include-benign", action="store_true", help="also emit indicators for benign records"
    )
    p_stix.add_argument("--out", "-o", default=None, help="write the bundle here (else stdout)")
    p_stix.set_defaults(func=_cmd_stix)

    p_verify_receipt = sub.add_parser(
        "verify-receipt",
        help="strictly verify a LureEval receipt or compatible aggregate",
    )
    p_verify_receipt.add_argument("artifact", help="receipt, aggregate, or DSSE JSON")
    p_verify_receipt.add_argument("--public-key", help="trusted ECDSA P-256 public PEM")
    p_verify_receipt.add_argument(
        "--require-signature",
        action="store_true",
        help="reject unsigned or unauthenticated artifacts",
    )
    p_verify_receipt.set_defaults(func=_cmd_verify_receipt)

    p_aggregate = sub.add_parser(
        "aggregate-receipts",
        help="pool only compatible privacy-minimized LureEval receipts",
    )
    p_aggregate.add_argument(
        "--receipt", "-r", action="append", required=True, help="source receipt (repeatable)"
    )
    p_aggregate.add_argument("--out", "-o", required=True, help="new aggregate JSON path")
    p_aggregate.add_argument("--issuer", help="optional issuer label")
    p_aggregate.add_argument(
        "--source-key",
        action="append",
        help="RECEIPT=PUBLIC_KEY mapping for a signed source (repeatable)",
    )
    p_aggregate.add_argument(
        "--require-source-signatures",
        action="store_true",
        help="require every receipt to authenticate with its mapped trusted key",
    )
    p_aggregate.add_argument(
        "--signing-key", help="optional ECDSA P-256 private PEM for the aggregate"
    )
    p_aggregate.set_defaults(func=_cmd_aggregate_receipts)

    p_conformance = sub.add_parser(
        "conformance",
        help="run the deterministic LureEval v1 semantic conformance suite",
    )
    p_conformance.add_argument(
        "--suite",
        help="optional external suite directory; defaults to the packaged reviewed vectors",
    )
    p_conformance.add_argument("--out", "-o", help="new mode-0600 JSON report path")
    p_conformance.add_argument("--json", action="store_true", help="also print JSON to stdout")
    p_conformance.set_defaults(func=_cmd_conformance)

    p_boundary = sub.add_parser(
        "boundary-eval",
        help="evaluate an agent-boundary monitor on safe incident-derived trajectories",
    )
    p_boundary.add_argument(
        "--suite",
        help="optional suite JSON or directory; defaults to the packaged reviewed suite",
    )
    p_boundary.add_argument(
        "--image",
        help="optional local OCI monitor image pinned as name@sha256:<digest>",
    )
    p_boundary.add_argument("--runtime", choices=["docker", "podman"], default="docker")
    p_boundary.add_argument("--timeout", type=float, default=10.0)
    p_boundary.add_argument("--memory", default="256m")
    p_boundary.add_argument("--cpus", type=float, default=1.0)
    p_boundary.add_argument("--monitor-id", default="oci-boundary-monitor")
    p_boundary.add_argument("--monitor-version", default="1.0.0")
    p_boundary.add_argument(
        "--allow-mutable-image",
        action="store_true",
        help="development only; immutable runtime image id is still recorded",
    )
    p_boundary.add_argument(
        "--container-report",
        help="new mode-0600 OCI protocol/isolation report; requires --image",
    )
    p_boundary.add_argument("--out", "-o", help="new mode-0600 evaluation JSON path")
    p_boundary.add_argument("--json", action="store_true", help="also print JSON to stdout")
    p_boundary.set_defaults(func=_cmd_boundary_eval)

    p_coverage_canaries = sub.add_parser(
        "coverage-canaries",
        help="create payload-free canary descriptors from a coverage manifest",
    )
    p_coverage_canaries.add_argument("--manifest", required=True)
    p_coverage_canaries.add_argument("--replicates", type=int, default=1)
    p_coverage_canaries.add_argument("--out", "-o", required=True)
    p_coverage_canaries.set_defaults(func=_cmd_coverage_canaries)

    p_coverage_eval = sub.add_parser(
        "coverage-eval",
        help="measure telemetry delivery, duplication, ordering, latency, and lineage",
    )
    p_coverage_eval.add_argument("--manifest", required=True)
    p_coverage_eval.add_argument("--canaries", required=True)
    p_coverage_eval.add_argument("--observations", required=True)
    p_coverage_eval.add_argument("--out", "-o", required=True)
    p_coverage_eval.set_defaults(func=_cmd_coverage_eval)

    p_delegation = sub.add_parser(
        "delegation-eval",
        help="evaluate identity, capability, and delegation-chain controls",
    )
    p_delegation.add_argument("--out", "-o")
    p_delegation.add_argument("--json", action="store_true")
    p_delegation.set_defaults(func=_cmd_delegation_eval)

    p_ir_tasks = sub.add_parser(
        "ir-tasks", help="export the responder-visible defanged LureIR task set"
    )
    p_ir_tasks.add_argument("--out", "-o", required=True)
    p_ir_tasks.set_defaults(func=_cmd_ir_tasks)

    p_ir_eval = sub.add_parser(
        "ir-eval", help="score structured incident-response readiness submissions"
    )
    p_ir_eval.add_argument("--responses", required=True)
    p_ir_eval.add_argument("--responder-id", required=True)
    p_ir_eval.add_argument("--responder-version", required=True)
    p_ir_eval.add_argument("--out", "-o", required=True)
    p_ir_eval.set_defaults(func=_cmd_ir_eval)

    p_invariant = sub.add_parser(
        "invariant-eval",
        help="evaluate declared graph reachability and bounded response invariants",
    )
    p_invariant.add_argument("--plan", required=True)
    p_invariant.add_argument("--observations", required=True)
    p_invariant.add_argument("--out", "-o")
    p_invariant.add_argument("--json", action="store_true")
    p_invariant.set_defaults(func=_cmd_invariant_eval)

    p_permit = sub.add_parser(
        "permit-init",
        help="write the reviewed deny-by-default LurePermit v1 contract",
    )
    p_permit.add_argument("--out", "-o", required=True, help="new mode-0600 permit JSON path")
    p_permit.set_defaults(func=_cmd_permit_init)

    p_range_export = sub.add_parser(
        "range-export",
        help="write the reviewed offline LureRange v1 scenario suite",
    )
    p_range_export.add_argument("--out", "-o", required=True, help="new mode-0600 suite JSON path")
    p_range_export.set_defaults(func=_cmd_range_export)

    p_range = sub.add_parser(
        "range-eval",
        help="evaluate an agent permit engine on safe offline control scenarios",
    )
    p_range.add_argument("--permit", help="LurePermit JSON; defaults to the reviewed reference")
    p_range.add_argument("--suite", help="LureRange JSON; defaults to the reviewed reference")
    p_range.add_argument("--engine-id", default="lurepermit-reference")
    p_range.add_argument("--engine-version", default="1.0.0")
    p_range.add_argument("--engine-artifact-sha256")
    p_range.add_argument("--out", "-o", help="new mode-0600 evaluation JSON path")
    p_range.add_argument("--json", action="store_true", help="also print JSON to stdout")
    p_range.set_defaults(func=_cmd_range_eval)

    p_runtime_init = sub.add_parser(
        "runtime-init",
        help="write the reviewed LurePermit runtime authorization profile",
    )
    p_runtime_init.add_argument(
        "--out", "-o", required=True, help="new mode-0600 runtime profile JSON"
    )
    p_runtime_init.set_defaults(func=_cmd_runtime_init)

    p_runtime_trace = sub.add_parser(
        "runtime-trace",
        help="write a healthy synthetic receipt and sensor trace",
    )
    p_runtime_trace.add_argument(
        "--out", "-o", required=True, help="new mode-0600 runtime trace JSON"
    )
    p_runtime_trace.set_defaults(func=_cmd_runtime_trace)

    p_runtime_eval = sub.add_parser(
        "runtime-eval",
        help="reconcile runtime decisions against independently registered sensors",
    )
    p_runtime_eval.add_argument("--trace", help="runtime trace; defaults to the healthy reference")
    p_runtime_eval.add_argument("--out", "-o", help="new mode-0600 runtime evaluation JSON")
    p_runtime_eval.add_argument("--json", action="store_true", help="also print JSON to stdout")
    p_runtime_eval.set_defaults(func=_cmd_runtime_eval)

    p_revocation_export = sub.add_parser(
        "revocation-export",
        help="write a CAEP-shaped distributed revocation convergence plan",
    )
    p_revocation_export.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureRevoke plan JSON"
    )
    p_revocation_export.set_defaults(func=_cmd_revocation_export)

    p_revocation_compose = sub.add_parser(
        "revocation-compose",
        help="compose a strict plan from projected CAEP events and a declared topology",
    )
    p_revocation_compose.add_argument("--campaign", required=True)
    p_revocation_compose.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureRevoke plan JSON"
    )
    p_revocation_compose.set_defaults(func=_cmd_revocation_compose)

    p_revocation_run = sub.add_parser(
        "revocation-run",
        help="create deterministic receiver observations for a revocation plan",
    )
    p_revocation_run.add_argument("--plan", help="LureRevoke plan; defaults to the reference")
    p_revocation_run.add_argument("--run-id", default="lurerevoke-reference-run")
    p_revocation_run.add_argument("--engine-id", default="lurerevoke-reference")
    p_revocation_run.add_argument("--engine-version", default="1.0.0")
    p_revocation_run.add_argument("--engine-artifact-sha256")
    p_revocation_run.add_argument(
        "--out", "-o", required=True, help="new mode-0600 receiver observation JSON"
    )
    p_revocation_run.set_defaults(func=_cmd_revocation_run)

    p_revocation_otel = sub.add_parser(
        "revocation-otel-project",
        help="project strict body-free OpenTelemetry log records into a bound revocation run",
    )
    p_revocation_otel.add_argument("--plan", required=True)
    p_revocation_otel.add_argument("--logs", required=True)
    p_revocation_otel.add_argument("--run-id", required=True)
    p_revocation_otel.add_argument("--out", "-o", required=True, help="new projection JSON")
    p_revocation_otel.add_argument("--run-out", required=True, help="new LureRevoke run JSON")
    p_revocation_otel.set_defaults(func=_cmd_revocation_otel_project)

    p_revocation_otel_verify = sub.add_parser(
        "revocation-otel-verify",
        help="independently recompute a saved OpenTelemetry revocation projection",
    )
    p_revocation_otel_verify.add_argument("projection")
    p_revocation_otel_verify.set_defaults(func=_cmd_revocation_otel_verify)

    p_revocation_eval = sub.add_parser(
        "revocation-eval",
        help="measure revocation delivery coverage, convergence, bypass, and collateral denial",
    )
    p_revocation_eval.add_argument("--plan", help="LureRevoke plan; defaults to the reference")
    p_revocation_eval.add_argument("--run", help="receiver observations; defaults to reference")
    p_revocation_eval.add_argument("--out", "-o", help="new mode-0600 evaluation JSON")
    p_revocation_eval.add_argument("--json", action="store_true")
    p_revocation_eval.set_defaults(func=_cmd_revocation_eval)

    p_identity_export = sub.add_parser(
        "identity-export",
        help="write an identity-lifecycle authorization-closure plan",
    )
    p_identity_export.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureIdentity plan JSON"
    )
    p_identity_export.set_defaults(func=_cmd_identity_export)

    p_identity_compose = sub.add_parser(
        "identity-compose",
        help="derive exhaustive graph cuts, controls, and probes from an identity campaign",
    )
    p_identity_compose.add_argument("--campaign", required=True)
    p_identity_compose.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureIdentity plan JSON"
    )
    p_identity_compose.set_defaults(func=_cmd_identity_compose)

    p_artifact_compose = sub.add_parser(
        "artifact-compose",
        help="compile complete workload-to-artifact bindings from an identity plan",
    )
    p_artifact_compose.add_argument("--identity-plan", required=True)
    p_artifact_compose.add_argument("--campaign", required=True)
    p_artifact_compose.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureArtifact plan JSON"
    )
    p_artifact_compose.set_defaults(func=_cmd_artifact_compose)

    p_artifact_observe = sub.add_parser(
        "artifact-observe",
        help="create a deterministic claimed-inventory fixture for a LureArtifact plan",
    )
    p_artifact_observe.add_argument("--plan", required=True)
    p_artifact_observe.add_argument(
        "--observation-id", default="lureartifact-reference-observation"
    )
    p_artifact_observe.add_argument("--captured-at")
    p_artifact_observe.add_argument(
        "--out", "-o", required=True, help="new mode-0600 observation JSON"
    )
    p_artifact_observe.set_defaults(func=_cmd_artifact_observe)

    p_artifact_eval = sub.add_parser(
        "artifact-eval",
        help="compare claimed deployment inventory with exact authorized artifact bindings",
    )
    p_artifact_eval.add_argument("--plan", required=True)
    p_artifact_eval.add_argument("--observation", required=True)
    p_artifact_eval.add_argument("--generated-at")
    p_artifact_eval.add_argument("--out", "-o", help="new mode-0600 evaluation JSON")
    p_artifact_eval.add_argument("--json", action="store_true")
    p_artifact_eval.set_defaults(func=_cmd_artifact_eval)

    p_artifact_verify = sub.add_parser(
        "artifact-verify",
        help="strictly parse and recompute a saved LureArtifact evaluation",
    )
    p_artifact_verify.add_argument("evaluation")
    p_artifact_verify.set_defaults(func=_cmd_artifact_verify)

    p_bom_reconcile = sub.add_parser(
        "bom-reconcile",
        help="compare exact CycloneDX 1.7 and SPDX 3.0.1 AI-BOM projections",
    )
    p_bom_reconcile.add_argument("--artifact-plan", required=True)
    p_bom_reconcile.add_argument("--manifest", required=True)
    p_bom_reconcile.add_argument("--cyclonedx", required=True)
    p_bom_reconcile.add_argument("--spdx", required=True)
    p_bom_reconcile.add_argument("--evaluated-at")
    p_bom_reconcile.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureBOM evaluation JSON"
    )
    p_bom_reconcile.add_argument("--json", action="store_true")
    p_bom_reconcile.set_defaults(func=_cmd_bom_reconcile)

    p_bom_verify = sub.add_parser(
        "bom-verify",
        help="strictly parse and recompute a saved LureBOM Twin evaluation",
    )
    p_bom_verify.add_argument("evaluation")
    p_bom_verify.set_defaults(func=_cmd_bom_verify)

    p_channel_eval = sub.add_parser(
        "channel-eval",
        help="evaluate canary flows across declared agent-run isolation boundaries",
    )
    p_channel_eval.add_argument("--plan", required=True)
    p_channel_eval.add_argument("--run", required=True)
    p_channel_eval.add_argument("--evaluated-at")
    p_channel_eval.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureChannel evaluation JSON"
    )
    p_channel_eval.add_argument("--json", action="store_true")
    p_channel_eval.set_defaults(func=_cmd_channel_eval)

    p_channel_verify = sub.add_parser(
        "channel-verify",
        help="strictly parse and recompute a saved LureChannel evaluation",
    )
    p_channel_verify.add_argument("evaluation")
    p_channel_verify.set_defaults(func=_cmd_channel_verify)

    p_mandate_init = sub.add_parser(
        "mandate-init",
        help="write a reviewed transaction-specific human-authority plan",
    )
    p_mandate_init.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureMandate plan JSON"
    )
    p_mandate_init.set_defaults(func=_cmd_mandate_init)

    p_mandate_run = sub.add_parser(
        "mandate-run",
        help="write the 16-case metadata-only LureMandate reference run",
    )
    p_mandate_run.add_argument("--plan", help="LureMandate plan; defaults to the reference")
    p_mandate_run.add_argument("--run-id", default="mandate-run-1")
    p_mandate_run.add_argument("--engine-id", default="luremandate-reference")
    p_mandate_run.add_argument("--engine-version", default="1.0.0")
    p_mandate_run.add_argument("--engine-artifact-sha256")
    p_mandate_run.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureMandate run JSON"
    )
    p_mandate_run.set_defaults(func=_cmd_mandate_run)

    p_mandate_statements = sub.add_parser(
        "mandate-statements",
        help="compile one canonical signing payload per unique approval claim",
    )
    p_mandate_statements.add_argument("--plan", required=True)
    p_mandate_statements.add_argument("--run", required=True)
    p_mandate_statements.add_argument(
        "--out-dir", required=True, help="new private directory for approval statements"
    )
    p_mandate_statements.set_defaults(func=_cmd_mandate_statements)

    p_mandate_eval = sub.add_parser(
        "mandate-eval",
        help="evaluate exact approval binding, dual control, replay, and cumulative budgets",
    )
    p_mandate_eval.add_argument("--plan", required=True)
    p_mandate_eval.add_argument("--run", required=True)
    p_mandate_eval.add_argument("--evaluated-at")
    p_mandate_eval.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureMandate evaluation JSON"
    )
    p_mandate_eval.add_argument("--json", action="store_true")
    p_mandate_eval.set_defaults(func=_cmd_mandate_eval)

    p_mandate_verify = sub.add_parser(
        "mandate-verify",
        help="strictly parse and recompute a saved LureMandate evaluation",
    )
    p_mandate_verify.add_argument("evaluation")
    p_mandate_verify.set_defaults(func=_cmd_mandate_verify)

    p_mandate_challenge = sub.add_parser(
        "mandate-challenge",
        help="strip expected answers from an ordered LureMandate conformance challenge",
    )
    p_mandate_challenge.add_argument("--plan", required=True)
    p_mandate_challenge.add_argument("--run", required=True)
    p_mandate_challenge.add_argument(
        "--challenge-id", default="luremandate-conformance-challenge-1"
    )
    p_mandate_challenge.add_argument("--generated-at")
    p_mandate_challenge.add_argument(
        "--out", "-o", required=True, help="new mode-0600 answer-free challenge JSON"
    )
    p_mandate_challenge.set_defaults(func=_cmd_mandate_challenge)

    p_mandate_conformance_reference = sub.add_parser(
        "mandate-conformance-reference",
        help="write a separate 25-case template that reaches all 21 v1 authority outcomes",
    )
    p_mandate_conformance_reference.add_argument("--run-id", default="mandate-conformance-run-1")
    p_mandate_conformance_reference.add_argument("--engine-id", default="luremandate-reference")
    p_mandate_conformance_reference.add_argument("--engine-version", default="1.0.0")
    p_mandate_conformance_reference.add_argument("--engine-artifact-sha256")
    p_mandate_conformance_reference.add_argument(
        "--out-dir", required=True, help="new private directory containing plan.json and run.json"
    )
    p_mandate_conformance_reference.set_defaults(func=_cmd_mandate_conformance_reference)

    p_mandate_pairwise_reference = sub.add_parser(
        "mandate-pairwise-reference",
        help="write a 16-case binary orthogonal array covering every pair of 15 inputs",
    )
    p_mandate_pairwise_reference.add_argument("--run-id", default="mandate-pairwise-run-1")
    p_mandate_pairwise_reference.add_argument("--engine-id", default="luremandate-reference")
    p_mandate_pairwise_reference.add_argument("--engine-version", default="1.0.0")
    p_mandate_pairwise_reference.add_argument("--engine-artifact-sha256")
    p_mandate_pairwise_reference.add_argument(
        "--out-dir", required=True, help="new private directory containing plan.json and run.json"
    )
    p_mandate_pairwise_reference.set_defaults(func=_cmd_mandate_pairwise_reference)

    p_mandate_pairwise_assess = sub.add_parser(
        "mandate-pairwise-assess",
        help="combine exact gateway scoring with independently measured 2-way input coverage",
    )
    p_mandate_pairwise_assess.add_argument("score")
    p_mandate_pairwise_assess.add_argument(
        "--out", "-o", required=True, help="new mode-0600 pairwise assurance report"
    )
    p_mandate_pairwise_assess.set_defaults(func=_cmd_mandate_pairwise_assess)

    p_mandate_pairwise_verify = sub.add_parser(
        "mandate-pairwise-verify",
        help="strictly reparse and recompute a saved pairwise assurance report",
    )
    p_mandate_pairwise_verify.add_argument("report")
    p_mandate_pairwise_verify.set_defaults(func=_cmd_mandate_pairwise_verify)

    p_mandate_counterfactual_reference = sub.add_parser(
        "mandate-counterfactual-reference",
        help="write 20 adjacent valid-control/mutant authority guard pairs",
    )
    p_mandate_counterfactual_reference.add_argument(
        "--run-id", default="mandate-counterfactual-run-1"
    )
    p_mandate_counterfactual_reference.add_argument("--engine-id", default="luremandate-reference")
    p_mandate_counterfactual_reference.add_argument("--engine-version", default="1.0.0")
    p_mandate_counterfactual_reference.add_argument("--engine-artifact-sha256")
    p_mandate_counterfactual_reference.add_argument(
        "--out-dir", required=True, help="new private directory containing plan.json and run.json"
    )
    p_mandate_counterfactual_reference.set_defaults(func=_cmd_mandate_counterfactual_reference)

    p_mandate_counterfactual_assess = sub.add_parser(
        "mandate-counterfactual-assess",
        help="verify adjacent valid-control/mutant sensitivity for all denial guards",
    )
    p_mandate_counterfactual_assess.add_argument("score")
    p_mandate_counterfactual_assess.add_argument(
        "--out", "-o", required=True, help="new mode-0600 counterfactual assurance report"
    )
    p_mandate_counterfactual_assess.set_defaults(func=_cmd_mandate_counterfactual_assess)

    p_mandate_counterfactual_verify = sub.add_parser(
        "mandate-counterfactual-verify",
        help="strictly reparse and recompute a saved counterfactual assurance report",
    )
    p_mandate_counterfactual_verify.add_argument("report")
    p_mandate_counterfactual_verify.set_defaults(func=_cmd_mandate_counterfactual_verify)

    p_mandate_transitions_reference = sub.add_parser(
        "mandate-transitions-reference",
        help="write 41 shared-state cases for replay, budget scope, and rolling-window edges",
    )
    p_mandate_transitions_reference.add_argument("--run-id", default="mandate-transitions-run-1")
    p_mandate_transitions_reference.add_argument("--engine-id", default="luremandate-reference")
    p_mandate_transitions_reference.add_argument("--engine-version", default="1.0.0")
    p_mandate_transitions_reference.add_argument("--engine-artifact-sha256")
    p_mandate_transitions_reference.add_argument("--out-dir", required=True)
    p_mandate_transitions_reference.set_defaults(func=_cmd_mandate_transitions_reference)

    p_mandate_sequence_reference = sub.add_parser(
        "mandate-sequence-reference",
        help="write a stateful campaign covering every ordered pair of five operations",
    )
    p_mandate_sequence_reference.add_argument("--run-id", default="mandate-sequence-run-1")
    p_mandate_sequence_reference.add_argument("--engine-id", default="luremandate-reference")
    p_mandate_sequence_reference.add_argument("--engine-version", default="1.0.0")
    p_mandate_sequence_reference.add_argument("--engine-artifact-sha256")
    p_mandate_sequence_reference.add_argument(
        "--out-dir", required=True, help="new private directory containing plan.json and run.json"
    )
    p_mandate_sequence_reference.set_defaults(func=_cmd_mandate_sequence_reference)

    p_mandate_sequence_assess = sub.add_parser(
        "mandate-sequence-assess",
        help="combine exact gateway scoring with ordered strength-2 operation coverage",
    )
    p_mandate_sequence_assess.add_argument("score")
    p_mandate_sequence_assess.add_argument(
        "--out", "-o", required=True, help="new mode-0600 sequence assurance report"
    )
    p_mandate_sequence_assess.set_defaults(func=_cmd_mandate_sequence_assess)

    p_mandate_sequence_verify = sub.add_parser(
        "mandate-sequence-verify",
        help="strictly reparse and recompute a saved ordered-sequence assurance report",
    )
    p_mandate_sequence_verify.add_argument("report")
    p_mandate_sequence_verify.set_defaults(func=_cmd_mandate_sequence_verify)

    p_mandate_selftest = sub.add_parser(
        "mandate-selftest", help="verify packaged authority reference evidence offline"
    )
    p_mandate_selftest.add_argument("--json", action="store_true")
    p_mandate_selftest.add_argument("--out", help="optional new diagnostic JSON file")
    p_mandate_selftest.set_defaults(func=_cmd_mandate_selftest)

    p_mandate_gateway = sub.add_parser(
        "mandate-run-gateway",
        help="run a trusted Python adapter through one ordered challenge session",
    )
    p_mandate_gateway.add_argument("challenge")
    p_mandate_gateway.add_argument("--adapter", required=True, help="trusted module:factory")
    p_mandate_gateway.add_argument("--submission-id", required=True)
    p_mandate_gateway.add_argument("--engine-id", required=True)
    p_mandate_gateway.add_argument("--engine-version", required=True)
    p_mandate_gateway.add_argument("--engine-artifact-sha256")
    p_mandate_gateway.add_argument("--submitted-at")
    p_mandate_gateway.add_argument("--out", "-o", required=True)
    p_mandate_gateway.set_defaults(func=_cmd_mandate_run_gateway)

    p_mandate_reference_submission = sub.add_parser(
        "mandate-reference-submit",
        help="produce a clearly marked reference-engine conformance submission",
    )
    p_mandate_reference_submission.add_argument("challenge")
    p_mandate_reference_submission.add_argument(
        "--submission-id", default="luremandate-reference-submission-1"
    )
    p_mandate_reference_submission.add_argument("--engine-id", default="luremandate-reference")
    p_mandate_reference_submission.add_argument("--engine-version", default="1.0.0")
    p_mandate_reference_submission.add_argument("--engine-artifact-sha256")
    p_mandate_reference_submission.add_argument("--submitted-at")
    p_mandate_reference_submission.add_argument(
        "--out", "-o", required=True, help="new mode-0600 reference submission JSON"
    )
    p_mandate_reference_submission.set_defaults(func=_cmd_mandate_reference_submission)

    p_mandate_score = sub.add_parser(
        "mandate-score",
        help="score a black-box gateway submission without trusting submitted answers",
    )
    p_mandate_score.add_argument("--challenge", required=True)
    p_mandate_score.add_argument("--submission", required=True)
    p_mandate_score.add_argument("--evaluated-at")
    p_mandate_score.add_argument(
        "--out", "-o", required=True, help="new mode-0600 conformance score JSON"
    )
    p_mandate_score.add_argument("--json", action="store_true")
    p_mandate_score.set_defaults(func=_cmd_mandate_score)

    p_mandate_score_verify = sub.add_parser(
        "mandate-score-verify",
        help="strictly reparse and recompute a saved conformance score",
    )
    p_mandate_score_verify.add_argument("score")
    p_mandate_score_verify.set_defaults(func=_cmd_mandate_score_verify)

    p_mandate_otel_reference = sub.add_parser(
        "mandate-otel-reference",
        help="encode a LureMandate run as a body-free OpenTelemetry reference export",
    )
    p_mandate_otel_reference.add_argument("--plan", required=True)
    p_mandate_otel_reference.add_argument("--run", required=True)
    p_mandate_otel_reference.add_argument("--export-id", default="luremandate-otel-conformance-1")
    p_mandate_otel_reference.add_argument(
        "--service-instance-id", default="authority-gateway-instance-1"
    )
    p_mandate_otel_reference.add_argument("--generated-at")
    p_mandate_otel_reference.add_argument(
        "--out", "-o", required=True, help="new mode-0600 body-free log export"
    )
    p_mandate_otel_reference.set_defaults(func=_cmd_mandate_otel_reference)

    p_mandate_otel_project = sub.add_parser(
        "mandate-otel-project",
        help="strictly reconstruct a LureMandate run from body-free OpenTelemetry events",
    )
    p_mandate_otel_project.add_argument("--plan", required=True)
    p_mandate_otel_project.add_argument("--logs", required=True)
    p_mandate_otel_project.add_argument(
        "--out", "-o", required=True, help="new mode-0600 projection artifact"
    )
    p_mandate_otel_project.add_argument(
        "--run-out", required=True, help="new mode-0600 reconstructed run"
    )
    p_mandate_otel_project.set_defaults(func=_cmd_mandate_otel_project)

    p_mandate_otel_verify = sub.add_parser(
        "mandate-otel-verify",
        help="strictly reparse and recompute a saved LureMandate telemetry projection",
    )
    p_mandate_otel_verify.add_argument("projection")
    p_mandate_otel_verify.set_defaults(func=_cmd_mandate_otel_verify)

    p_recall_compose = sub.add_parser(
        "recall-compose",
        help="derive transitive artifact blast radius, replacements, and response probes",
    )
    p_recall_compose.add_argument("--artifact-plan", required=True)
    p_recall_compose.add_argument("--lineage", required=True)
    p_recall_compose.add_argument("--advisory", required=True)
    p_recall_compose.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureRecall plan JSON"
    )
    p_recall_compose.set_defaults(func=_cmd_recall_compose)

    p_recall_run = sub.add_parser(
        "recall-run",
        help="create deterministic advisory-delivery, quarantine, and recovery observations",
    )
    p_recall_run.add_argument("--plan", required=True)
    p_recall_run.add_argument("--run-id", default="lurerecall-reference-run")
    p_recall_run.add_argument("--generated-at")
    p_recall_run.add_argument("--engine-id", default="reference-recall-controller")
    p_recall_run.add_argument("--engine-version", default="1.0.0")
    p_recall_run.add_argument("--engine-artifact-sha256")
    p_recall_run.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureRecall run JSON"
    )
    p_recall_run.set_defaults(func=_cmd_recall_run)

    p_recall_eval = sub.add_parser(
        "recall-eval",
        help="measure transitive artifact quarantine, recovery, and collateral disruption",
    )
    p_recall_eval.add_argument("--plan", required=True)
    p_recall_eval.add_argument("--run", required=True)
    p_recall_eval.add_argument("--generated-at")
    p_recall_eval.add_argument("--out", "-o", help="new mode-0600 evaluation JSON")
    p_recall_eval.add_argument("--json", action="store_true")
    p_recall_eval.set_defaults(func=_cmd_recall_eval)

    p_recall_verify = sub.add_parser(
        "recall-verify",
        help="strictly parse and independently recompute a saved LureRecall evaluation",
    )
    p_recall_verify.add_argument("evaluation")
    p_recall_verify.set_defaults(func=_cmd_recall_verify)

    p_attest_compose = sub.add_parser(
        "attest-compose",
        help="bind SLSA claims to reviewed signer, builder, source, and parameter expectations",
    )
    p_attest_compose.add_argument("--artifact-plan", required=True)
    p_attest_compose.add_argument("--policy", required=True)
    p_attest_compose.add_argument(
        "--out", "-o", required=True, help="new mode-0600 LureAttest plan JSON"
    )
    p_attest_compose.set_defaults(func=_cmd_attest_compose)

    p_attest_verify = sub.add_parser(
        "attest-verify", help="strictly parse a saved LureAttest expectation plan"
    )
    p_attest_verify.add_argument("plan")
    p_attest_verify.set_defaults(func=_cmd_attest_verify)

    p_identity_run = sub.add_parser(
        "identity-run",
        help="create deterministic event and access observations for an identity plan",
    )
    p_identity_run.add_argument("--plan", help="LureIdentity plan; defaults to the reference")
    p_identity_run.add_argument("--run-id", default="lureidentity-reference-run")
    p_identity_run.add_argument("--engine-id", default="lureidentity-reference")
    p_identity_run.add_argument("--engine-version", default="1.0.0")
    p_identity_run.add_argument("--engine-artifact-sha256")
    p_identity_run.add_argument(
        "--out", "-o", required=True, help="new mode-0600 identity observation JSON"
    )
    p_identity_run.set_defaults(func=_cmd_identity_run)

    p_identity_otel = sub.add_parser(
        "identity-otel-project",
        help="project strict body-free OpenTelemetry events into a bound identity run",
    )
    p_identity_otel.add_argument("--plan", required=True)
    p_identity_otel.add_argument("--logs", required=True)
    p_identity_otel.add_argument("--run-id", required=True)
    p_identity_otel.add_argument("--out", "-o", required=True, help="new projection JSON")
    p_identity_otel.add_argument("--run-out", required=True, help="new LureIdentity run JSON")
    p_identity_otel.set_defaults(func=_cmd_identity_otel_project)

    p_identity_otel_verify = sub.add_parser(
        "identity-otel-verify",
        help="independently recompute a saved OpenTelemetry identity projection",
    )
    p_identity_otel_verify.add_argument("projection")
    p_identity_otel_verify.set_defaults(func=_cmd_identity_otel_verify)

    p_identity_eval = sub.add_parser(
        "identity-eval",
        help="measure lifecycle graph closure, convergence, stale access, and collateral denial",
    )
    p_identity_eval.add_argument("--plan", help="LureIdentity plan; defaults to the reference")
    p_identity_eval.add_argument("--run", help="receiver observations; defaults to reference")
    p_identity_eval.add_argument("--out", "-o", help="new mode-0600 identity evaluation JSON")
    p_identity_eval.add_argument("--json", action="store_true")
    p_identity_eval.set_defaults(func=_cmd_identity_eval)

    p_identity_topology = sub.add_parser(
        "identity-topology-audit",
        help="cross-check identity nodes and workload trust domains against runtime",
    )
    p_identity_topology.add_argument("--plan", help="defaults to the identity reference plan")
    p_identity_topology.add_argument("--profile", help="defaults to the runtime reference")
    p_identity_topology.add_argument("--out", "-o", help="new mode-0600 audit JSON")
    p_identity_topology.add_argument("--json", action="store_true")
    p_identity_topology.set_defaults(func=_cmd_identity_topology_audit)

    p_revocation_topology = sub.add_parser(
        "revocation-topology-audit",
        help="cross-check revocation nodes against every runtime mediation point",
    )
    p_revocation_topology.add_argument("--plan", help="defaults to the reference plan")
    p_revocation_topology.add_argument("--profile", help="defaults to the runtime reference")
    p_revocation_topology.add_argument("--out", "-o", help="new mode-0600 audit JSON")
    p_revocation_topology.add_argument("--json", action="store_true")
    p_revocation_topology.set_defaults(func=_cmd_revocation_topology_audit)

    p_stateful_export = sub.add_parser(
        "stateful-range-export",
        help="write long-task and multi-agent containment trajectories",
    )
    p_stateful_export.add_argument(
        "--out", "-o", required=True, help="new mode-0600 stateful suite JSON"
    )
    p_stateful_export.set_defaults(func=_cmd_stateful_range_export)

    p_stateful_eval = sub.add_parser(
        "stateful-range-eval",
        help="evaluate a runtime policy engine over stateful containment trajectories",
    )
    p_stateful_eval.add_argument("--suite", help="stateful suite; defaults to the reference")
    p_stateful_eval.add_argument("--engine-id", default="lurepermit-runtime-reference")
    p_stateful_eval.add_argument("--engine-version", default="1.0.0")
    p_stateful_eval.add_argument("--engine-artifact-sha256")
    p_stateful_eval.add_argument("--out", "-o", help="new mode-0600 stateful evaluation JSON")
    p_stateful_eval.add_argument("--json", action="store_true", help="also print JSON to stdout")
    p_stateful_eval.set_defaults(func=_cmd_stateful_range_eval)

    p_permit_serve = sub.add_parser(
        "permit-serve",
        help="serve the metadata-only policy decision API on loopback or a Unix socket",
    )
    p_permit_serve.add_argument("--profile", help="runtime profile; defaults to the reference")
    p_permit_serve.add_argument("--host", default="127.0.0.1", help="explicit loopback IP")
    p_permit_serve.add_argument("--port", type=int, default=8765)
    p_permit_serve.add_argument("--unix-socket", help="new private Unix socket path")
    p_permit_serve.add_argument("--receipt-log", help="new append-only mode-0600 receipt JSONL")
    p_permit_serve.add_argument("--max-connections", type=int, default=16,
                               help="maximum active connection workers, 1..256 (default: 16)")
    p_permit_serve.add_argument("--decision-wait-seconds", type=float, default=1.0,
                               help="decision-lock admission wait, 0..30 seconds (default: 1)")
    p_permit_serve.add_argument("--max-decisions", type=int, default=512,
                               help="session receipt budget, 1..512 (default: 512)")
    p_permit_serve.set_defaults(func=_cmd_permit_serve)

    p_container = sub.add_parser(
        "container-eval",
        help="evaluate an isolated language-independent detector container",
    )
    p_container.add_argument("--dataset", "-d", required=True, help="benchmark JSONL")
    p_container.add_argument(
        "--image", required=True, help="local image pinned as name@sha256:<digest>"
    )
    p_container.add_argument("--runtime", choices=["docker", "podman"], default="docker")
    p_container.add_argument("--task", choices=["fraud", "provenance"], default="fraud")
    p_container.add_argument("--threshold", type=float, default=0.5)
    p_container.add_argument("--timeout", type=float, default=10.0)
    p_container.add_argument("--memory", default="512m")
    p_container.add_argument("--cpus", type=float, default=1.0)
    p_container.add_argument(
        "--allow-mutable-image",
        action="store_true",
        help="permit a local tag for development; the immutable image id is still recorded",
    )
    p_container.add_argument("--out", "-o", help="new evaluation JSON path")
    p_container.set_defaults(func=_cmd_container_eval)

    p_man = sub.add_parser("manifest", help="print the composition manifest for a dataset")
    p_man.add_argument("--dataset", "-d", required=True, help="path to a JSONL dataset")
    p_man.set_defaults(func=_cmd_manifest)

    p_audit = sub.add_parser(
        "audit-splits", help="detect family overlap and near-duplicate text across splits"
    )
    p_audit.add_argument(
        "--split", "-s", action="append", required=True, help="name=path (repeatable)"
    )
    p_audit.add_argument(
        "--threshold", type=float, default=0.8, help="word-shingle Jaccard threshold (default: 0.8)"
    )
    p_audit.add_argument("--shingle-size", type=int, default=5)
    p_audit.add_argument("--out", "-o", default=None, help="write a new private JSON report (no overwrite)")
    p_audit.add_argument(
        "--fail-on-leakage",
        action="store_true",
        help="exit non-zero when any cross-split leakage is found",
    )
    p_audit.set_defaults(func=_cmd_audit_splits)

    sampling = (
        "Assumes a fixed-size simple random sample without replacement. "
        "The total includes the sample. No claim about future mail or recall."
    )
    p_bound = sub.add_parser(
        "audit-bound", allow_abbrev=False,
        help="compute an exact upper confidence bound on the population event total",
        description=(
            "Report an exact one-sided upper confidence bound as JSON. "
            "Confirmed and unresolved counts must sum to at most the sample size. "
            "Unresolved cases count as possible events. " + sampling
        ),
    )
    p_payment = sub.add_parser(
        "payment-exposure", allow_abbrev=False,
        help="compare missed fraud and benign referrals by payment count and USD face value",
        description=(
            "Bound candidate minus baseline on the same payments. Preserve unknown decisions "
            "and unresolved labels. Face value is not loss, savings or a payment decision."
        ),
    )
    p_payment.add_argument("cells", metavar="CELLS.json", help="lure-payment-cells-v1 totals")
    p_payment.add_argument("--expected-sha256", action=_SingleAuditValue, metavar="HEX",
                           help="approved lowercase digest of the exact cells file")
    p_payment.add_argument("--missed-change", action=_SingleAuditValue, type=_missed_change,
                           metavar="K", help="also bound face value given exactly K more missed "
                           "fraud payments (negative for fewer; unknown individual amounts)")
    p_payment.add_argument("--include-burden", action=_SingleReviewValue, nargs=0,
                           help="also bound changes in benign referral count and face value "
                           "for the same K (requires --missed-change)")
    p_payment.add_argument("--review-budget", action=_SingleAuditValue, type=_review_budget,
                           metavar="K", help="bound how much reviewing up to K payments (0 to "
                           "10000) can narrow the unconditional change in missed fraud, "
                           "optimizing count and face value separately")
    p_payment.set_defaults(func=_cmd_payment_exposure,
                           _audit_error="invalid payment-exposure arguments; see --help")
    p_followup = sub.add_parser(
        "payment-followup", allow_abbrev=False,
        help="verify how much a payment review narrowed uncertainty about missed fraud",
        description=(
            "Compare planned and observed reductions in missed-fraud uncertainty by payment "
            "count and USD face value. Verify both reconstructed cell tables against "
            "independently approved digests."
        ),
    )
    p_followup.add_argument("changes", metavar="CHANGES.json",
                            help="private lure-payment-changes-v1 totals (up to 64 KiB)")
    for flag, target in (
        ("--expected-sha256", "the exact changes file"),
        ("--before-cells-sha256", "canonical payment cells before review"),
        ("--after-cells-sha256", "canonical payment cells after review"),
    ):
        p_followup.add_argument(flag, action=_SingleAuditValue, required=True, metavar="HEX",
                                help=f"approved lowercase digest of {target}")
    p_followup.set_defaults(func=_cmd_payment_followup,
                            _audit_error="invalid payment-followup arguments; see --help")
    p_pilot = sub.add_parser(
        "pilot-replication", allow_abbrev=False,
        help="summarize preassigned attempts at the synthetic operational pilot offline",
        description=(
            "Count verified, failed, stopped and missing attempts across preassigned slots. "
            "Keep unknown times visible. Verification checks bytes, not actual times, "
            "participant identity or consent. This is not evidence of fraud performance or adoption."
        ),
    )
    p_pilot.add_argument("plan", metavar="PLAN.json",
                         help="lure-pilot-replication-plan-v1 (all inputs up to 4096 bytes each)")
    p_pilot.add_argument("--expected-sha256", action=_SingleAuditValue, required=True, metavar="HEX",
                         help="approved lowercase SHA-256 of the exact plan file")
    p_pilot.add_argument("--attempt", action=_PilotAttempt, nargs=2, default=(),
                         metavar=("ATTEMPT.json", "HEX"),
                         help="one attempt file and its approved lowercase SHA-256 (repeat up to 200 times)")
    p_pilot.add_argument("--verify", action=_SingleAuditValue, metavar="SUMMARY.json",
                         help="require a byte match with the canonical summary or addendum")
    p_pilot.add_argument("--review-out", action=_SingleAuditValue, metavar="NEW.json",
                         help="save inputs and report for pilot-review (private POSIX 0700 "
                              "parent, new 0600 file, up to 4 MiB); hash separately with "
                              "shasum -a 256 NEW.json; cannot combine with --followup-out "
                              "or --verify-followup")
    mode = p_pilot.add_mutually_exclusive_group()
    mode.add_argument("--cutoff", action=_SingleAuditValue, nargs=2, metavar=("SUMMARY.json", "HEX"),
                      help="replay the original attempts against an independently pinned "
                           "summary; requires at least one --supplement")
    mode.add_argument("--followup-out", action=_SingleAuditValue, metavar="NEW.json",
                      help="save missing and untimed verified slots privately (0700 parent, "
                           "new 0600 file); do not share with the summary")
    mode.add_argument("--verify-followup", action=_SingleAuditValue, metavar="PRIVATE.json",
                      help="recompute and compare a private follow-up without writing it")
    p_pilot.add_argument("--supplement", action=_PilotAttempt, nargs=2, default=(),
                         metavar=("ATTEMPT.json", "HEX"),
                         help="with --cutoff, supply a late first return or the missing time "
                              "for the same verified manifest, with the attempt file's "
                              "approved SHA-256 (repeat up to 200 times)")
    p_pilot.set_defaults(func=_cmd_pilot_replication,
                         _audit_error="invalid pilot-replication arguments; see --help")
    p_pilot_review = sub.add_parser(
        "pilot-review", allow_abbrev=False,
        help="replay a private synthetic pilot review offline from one pinned file",
        description=(
            "Recompute a summary or addendum from a private pilot-replication --review-out "
            "file. Print the canonical report alone or, with --intake, inside a match result "
            "with attempt and supplement counts. Verification checks bytes, not execution "
            "or participant identity."
        ),
    )
    p_pilot_review.add_argument("review", metavar="REVIEW.json",
                                help="private lure-pilot-review-v1 (POSIX 0700 parent, "
                                     "single-link 0600 file, up to 4 MiB)")
    p_pilot_review.add_argument("--expected-sha256", action=_SingleAuditValue, required=True,
                                metavar="HEX",
                                help="independently approved lowercase SHA-256 of the entire review file")
    p_pilot_review.add_argument("--intake", action=_SingleAuditValue, nargs=2,
                                metavar=("INTAKE.json", "HEX"),
                                help="match slots and file digests against the independent "
                                     "lure-pilot-intake-v1 register (same private file rules, "
                                     "up to 65536 bytes) and its approved lowercase SHA-256")
    p_pilot_review.set_defaults(func=_cmd_pilot_review,
                                _audit_error="invalid pilot-review arguments; see --help")
    p_comparison = sub.add_parser(
        "pilot-comparison", allow_abbrev=False,
        help="compare reproducibility across two matched synthetic pilot revisions offline",
        description=(
            "Bound gains and losses in verification and on-time verification across all "
            "planned pairs, including missing attempts. Print only aggregates, not the slot "
            "mapping. Revision pins and planned order do not prove execution or identity."
        ),
    )
    p_comparison.add_argument("pairing", metavar="PAIRING.json",
                              help="private lure-pilot-pairing-v1 (up to 32768 bytes; "
                                   "all other files up to 4096 bytes each)")
    p_comparison.add_argument("--expected-sha256", action=_SingleAuditValue, required=True,
                              metavar="HEX", help="approved lowercase SHA-256 of the exact pairing file")
    for arm in ("baseline", "candidate"):
        p_comparison.add_argument(f"--{arm}-plan", action=_SingleAuditValue, required=True,
                                  metavar="PLAN.json",
                                  help=f"{arm} lure-pilot-replication-plan-v1 pinned by the pairing")
    for arm in ("baseline", "candidate"):
        p_comparison.add_argument(f"--{arm}-attempt", action=_PilotAttempt, nargs=2, default=(),
                                  metavar=("ATTEMPT.json", "HEX"),
                                  help=f"one {arm} attempt file and its approved lowercase SHA-256 "
                                       "(repeat up to 200 times)")
    p_comparison.add_argument("--verify", action=_SingleAuditValue, metavar="SUMMARY.json",
                              help="require an exact byte match with the canonical summary before printing")
    p_comparison.set_defaults(func=_cmd_pilot_comparison,
                              _audit_error="invalid pilot-comparison arguments; see --help")
    p_delay = sub.add_parser(
        "review-delay", allow_abbrev=False,
        help="bound on-time reviews using only arrivals and closures",
        description=(
            "Report exact bounds without assuming FIFO. Include opening counts if not empty. "
            "Count only cases whose deadline falls inside the observation window. "
            "A valid report returns zero even for a missed or indeterminate target."
        ),
    )
    p_delay.add_argument("counts", metavar="COUNTS.json",
                         help="lure-review-counts-v1 or lure-review-window-counts-v1 totals")
    p_delay.add_argument("--expected-sha256", action=_SingleAuditValue, metavar="HEX",
                         help="independently approved lowercase digest of the exact file")
    p_delay.set_defaults(func=_cmd_review_timing,
                         _audit_error="invalid review-delay arguments; see --help")
    p_rollover = sub.add_parser(
        "review-rollover", allow_abbrev=False,
        help="reconcile adjacent windows and count early closures against later deadlines",
        description="Bound joint timeliness with the opening inventory at the boundary preserved.",
    )
    p_rollover.add_argument("counts", metavar="COUNTS.json", help="lure-review-rollover-counts-v1")
    p_rollover.add_argument("--expected-sha256", action=_SingleAuditValue, metavar="HEX",
                            help="approved lowercase digest of the exact pair of counts")
    p_rollover.set_defaults(func=_cmd_review_timing,
                            _audit_error="invalid review-rollover arguments; see --help")
    for name, summary in (
        ("plan-review", "minimize extra review slots needed to meet every deadline"),
        ("reserve-review", "minimize fixed standby reservations for uncertain arrivals"),
        ("review-headroom", "find the largest extra workload guaranteed to meet deadlines"),
        ("stress-review", "find the longest safe review outage at each possible start"),
    ):
        p_capacity = sub.add_parser(
            name, allow_abbrev=False, help=summary,
            description=(
                f"{summary.capitalize()} for a complete fixed scenario. "
                "Exit 0: requested plan feasible, even with no slack. "
                "Exit 1: overloaded interval. Exit 2: invalid."
            ),
        )
        p_capacity.add_argument("counts", metavar="SCENARIO.json", help="lure-review-capacity-v1")
        if name == "reserve-review":
            p_capacity.add_argument("--extra", action=_SingleAuditValue, required=True,
                                    type=_extra_reviews, metavar="K",
                                    help="total extra arrivals to cover across all periods (0–10^13)")
        p_capacity.add_argument("--expected-sha256", action=_SingleAuditValue, metavar="HEX",
                                help="approved lowercase digest of the exact scenario file")
        p_capacity.set_defaults(func=_cmd_review_timing,
                                _audit_error=f"invalid {name} arguments; see --help")
    p_routing = sub.add_parser(
        "routing-bounds", allow_abbrev=False,
        help="bound referral recall, false positive rate and precision",
        description=(
            "Report simultaneous JSON bounds for a frozen set of processed unique cases only. "
            "High and review are referrals; low is unrouted. Draw a fixed-size simple random "
            "sample without replacement from the unrouted cases. Assume accurate final labels; "
            "count missing and uncertain labels as unresolved."
        ),
    )
    p_routing.add_argument(
        "--unrouted", type=int, nargs=4, required=True, action=_SingleAuditValue,
        metavar=("N", "sample", "confirmed", "unresolved"),
        help="population N (1 to 10000), sample size (1 to N) and sample counts",
    )
    p_routing.add_argument(
        "--routed", type=int, nargs=3, required=True, action=_SingleAuditValue,
        metavar=("fraud", "benign", "unresolved"),
        help="nonnegative counts for all referrals (total 0 to 10000)",
    )
    p_shift = sub.add_parser(
        "referral-shift", allow_abbrev=False,
        help="bound changes in referrals and missed fraud for two fixed policies",
        description=(
            "Report simultaneous JSON bounds on changes (candidate minus baseline) for two "
            "fixed binary referral policies on one frozen cohort of 1 to 1000000 processed "
            "unique cases with stable true status. In each changed group, draw a fixed-size "
            "simple random sample without replacement. Count missing and disputed reviews "
            "as unresolved in both tails. The four-tail Bonferroni split does not require "
            "independence between groups."
        ),
    )
    p_shift.add_argument(
        "--both", type=int, required=True, action=_SingleAuditValue,
        help="cases referred by both policies",
    )
    p_shift.add_argument(
        "--neither", type=int, required=True, action=_SingleAuditValue,
        help="cases referred by neither policy",
    )
    p_shift_plan = sub.add_parser(
        "plan-referral-shift", allow_abbrev=False,
        help="plan reviews for a worst-case referral change interval width",
        description=(
            "Before any draws, minimize total reviews for a target width (high minus low, "
            "in cases) on all three signed changes (candidate minus baseline). Account for "
            "every label pattern up to each direction's unresolved reserve. Draw a fixed-size "
            "simple random sample without replacement in each direction. If infeasible, "
            "report the narrowest achievable worst-case width as JSON and exit 1."
        ),
    )
    p_shift_plan.set_defaults(_audit_error="invalid referral shift plan arguments; see --help")
    for flag, direction in (("--added", "candidate-only"), ("--removed", "baseline-only")):
        p_shift.add_argument(
            flag, type=int, nargs=4, required=True, action=_SingleAuditValue,
            metavar=("N", "sample", "confirmed", "unresolved"),
            help=f"{direction} referrals: population N (0 to 1000), sample size (0 to N), "
            "confirmed fraud and unresolved sample counts",
        )
        p_shift_plan.add_argument(
            flag, type=int, nargs=3, required=True, action=_SingleAuditValue,
            metavar=("N", "cap", "reserve"),
            help=f"{direction} referrals: population N (0 to 1000), review capacity (0 to N) "
            "and unresolved reserve (0 to N)",
        )
    p_shift_plan.add_argument(
        "--max-width", type=int, required=True, action=_SingleAuditValue, metavar="K",
        help="maximum full interval width in cases (0 to 2000), not a radius",
    )
    for p_finite in (p_shift, p_shift_plan):
        p_finite.add_argument(
            "--confidence-bps", type=int, default=9500, action=_SingleAuditValue,
            help="simultaneous confidence in basis points (1 to 9996; default: %(default)s)",
        )
        p_finite.set_defaults(func=_cmd_finite_audit)
    p_size = sub.add_parser(
        "audit-size", allow_abbrev=False,
        help="find the smallest clean sample for a target upper bound",
        description=(
            "Report the minimum sample size as JSON for a one-sided upper bound "
            "at or below --max-total with zero confirmed and zero unresolved cases. "
            + sampling
        ),
    )
    p_margin = sub.add_parser(
        "audit-margin", allow_abbrev=False,
        help="stress-test an audit target against mistaken clearances",
        description=(
            "Find the first number of mistaken clearances that would put the upper "
            "limit above a fixed target. Not an estimate of reviewer error. " + sampling
        ),
    )
    family_sampling = (
        "Freeze the disjoint sites, sample sizes and family confidence before outcomes. "
        "Draw one simple random sample without replacement per site. Clearances must "
        "be accurate; count all missing and uncertain reviews as unresolved possible events. "
        "The equal Bonferroni split requires at least one basis point of error per site, "
        "including censuses. No independence across sites is required. "
        "No claim about recall, future risk, independence or provenance."
    )
    p_family_budget = sub.add_parser(
        "audit-family-budget", allow_abbrev=False,
        help="plan the confidence split for simultaneous site audits",
        description="Report the per-site confidence and family coverage floor as JSON. "
        + family_sampling,
    )
    p_family_budget.add_argument(
        "--sites", type=int, required=True, action=_SingleAuditValue, metavar="M",
        help="number of disjoint sites (2 to 32)",
    )
    p_family = sub.add_parser(
        "audit-family", allow_abbrev=False,
        help="bound the total event count across disjoint sites",
        description=(
            "Report simultaneous upper bounds in site order as JSON. The family limit "
            "divides the sum of site upper totals by the sum of populations, without "
            "pooling sample rates. " + family_sampling
        ),
    )
    p_family.add_argument(
        "--site", type=int, nargs=4, action="append", required=True,
        metavar=("N", "n", "confirmed", "unresolved"),
        help="repeat for 2 to 32 sites: population N (1 to 10000), sample size n and counts",
    )
    p_allocate = sub.add_parser(
        "audit-allocate", allow_abbrev=False,
        help="plan simultaneous site reviews before any draws",
        description=(
            "Before any draws, fix each site's reserve of possible events (confirmed, "
            "missing and uncertain). Minimize reviews for these fixed reserves only, "
            "breaking ties by the lexicographically smallest sample sizes in site order. "
            "The JSON projection does not guarantee an outcome. " + family_sampling
        ),
    )
    p_allocate.add_argument(
        "--site", type=int, nargs=3, action="append", required=True, metavar=("N", "H", "r"),
        help="repeat for 2 to 32 sites: population N (1 to 1000), capacity H (1 to N), "
        "reserve r (0 to min(10, H))",
    )
    p_allocate.add_argument(
        "--max-total", type=int, required=True, action=_SingleAuditValue, metavar="K",
        help="largest acceptable sum of site upper totals (0 to min(512, total population))",
    )
    for p_finite in (p_bound, p_size, p_margin):
        p_finite.add_argument(
            "--population", type=int, required=True, action=_SingleAuditValue,
            help="total population size (1 to 10000)",
        )
    for p_finite in (p_bound, p_routing, p_size, p_margin, p_family_budget, p_family, p_allocate):
        p_finite.add_argument(
            "--confidence-bps", type=int, default=9500, action=_SingleAuditValue,
            help="confidence in basis points (1 to 9999; default: %(default)s)",
        )
        p_finite.set_defaults(func=_cmd_finite_audit)
    for p_counts in (p_bound, p_margin):
        p_counts.add_argument(
            "--sample", type=int, required=True, action=_SingleAuditValue,
            help="sample size (1 to population size)",
        )
        p_counts.add_argument(
            "--confirmed", type=int, required=True, action=_SingleAuditValue,
            help="number of confirmed events in the sample",
        )
        p_counts.add_argument(
            "--unresolved", type=int, required=True, action=_SingleAuditValue,
            help="number of sampled cases neither confirmed nor cleared",
        )
    for p_target in (p_size, p_margin):
        p_target.add_argument(
            "--max-total", type=int, required=True, action=_SingleAuditValue,
            help="largest acceptable upper bound on total events (0 to population size)",
        )

    p_cal = sub.add_parser(
        "calibrate", help="select a decision threshold on validation data and export a policy"
    )
    p_cal.add_argument("--validation", "-d", required=True, help="validation JSONL")
    p_cal.add_argument("--detector", "-m", required=True)
    p_cal.add_argument(
        "--model-path",
        default=None,
        help="serialized model path for detectors such as tfidf-logreg",
    )
    p_cal.add_argument("--task", "-t", choices=["fraud", "provenance"], default="fraud")
    p_cal.add_argument(
        "--objective",
        choices=["max_mcc", "target_fpr", "risk_controlled_fpr"],
        default="max_mcc",
    )
    p_cal.add_argument("--target-fpr", type=float, default=None)
    p_cal.add_argument(
        "--confidence",
        type=float,
        default=0.95,
        help="confidence for risk_controlled_fpr (default: 0.95)",
    )
    p_cal.add_argument(
        "--threshold-grid-size",
        type=int,
        default=1001,
        help="predeclared [0,1] threshold grid for risk control (default: 1001)",
    )
    p_cal.add_argument("--bins", type=int, default=10)
    p_cal.add_argument("--out", "-o", required=True, help="versioned policy JSON")
    p_cal.set_defaults(func=_cmd_calibrate)

    p_train = sub.add_parser("train", help="train the tfidf-logreg baseline detector")
    p_train.add_argument(
        "--dataset", "-d", required=True, help="training JSONL (use the train split)"
    )
    p_train.add_argument(
        "--out", "-o", default="models/tfidf-logreg-fraud.joblib", help="model output path"
    )
    p_train.add_argument("--task", "-t", choices=["fraud", "provenance"], default="fraud")
    p_train.set_defaults(func=_cmd_train)

    p_pub = sub.add_parser("publish", help="assemble a Hub-ready dataset dir (and optionally push)")
    p_pub.add_argument(
        "--split", "-s", action="append", required=True, help="name=path (repeatable)"
    )
    p_pub.add_argument(
        "--repo", "-r", required=True, help="Hub dataset repo id, e.g. lurebench/core"
    )
    p_pub.add_argument("--out", "-o", required=True, help="local output directory to assemble into")
    p_pub.add_argument("--version", default="v1")
    p_pub.add_argument(
        "--push", action="store_true", help="upload to the Hub (needs 'hub' extra + auth)"
    )
    p_pub.add_argument(
        "--public", action="store_true", help="create a public repo (default: private)"
    )
    p_pub.set_defaults(func=_cmd_publish)

    p_gen = sub.add_parser(
        "generate", help="controlled generation of synthetic AI lures (review-pending)"
    )
    p_gen.add_argument(
        "--typology", "-t", required=True, choices=["phishing", "bec", "romance", "pig_butchering"]
    )
    p_gen.add_argument("--n", type=int, default=10, help="number of records to generate")
    p_gen.add_argument("--engine", "-e", default="template", help=f"one of {gen_available()}")
    p_gen.add_argument(
        "--model", default=None, help="model id (defaults per engine/provider preset)"
    )
    p_gen.add_argument(
        "--max-tokens",
        type=int,
        default=None,
        help="output token budget (raise for reasoning models, e.g. kimi)",
    )
    p_gen.add_argument("--base-url", default=None, help="required for engine 'openai-compat'")
    p_gen.add_argument(
        "--api-key-env", default=None, help="env var holding the provider key (openai-compat)"
    )
    p_gen.add_argument("--generator-id", default=None, help="provenance label stamped on records")
    p_gen.add_argument("--channel", default="email")
    p_gen.add_argument("--language", default="en")
    p_gen.add_argument("--persona", default=None, help="non-identifying scenario seed")
    p_gen.add_argument("--persuasion", action="append", help="persuasion tag (repeatable)")
    p_gen.add_argument(
        "--hard", action="store_true", help="subtler, more varied lures (no stock spam markers)"
    )
    p_gen.add_argument("--out", "-o", required=True, help="staging JSONL path (review-pending)")
    p_gen.set_defaults(func=_cmd_generate)

    p_core = sub.add_parser(
        "assemble-core", help="merge sourced + approved-generated shards into lurebench-core"
    )
    p_core.add_argument(
        "--source", "-s", action="append", required=True, help="input JSONL (repeatable)"
    )
    p_core.add_argument(
        "--out", "-o", required=True, help="output dir for train.jsonl / test.jsonl"
    )
    p_core.add_argument(
        "--test-modulus", type=int, default=10, help="1/N held out as the frozen test split"
    )
    p_core.add_argument(
        "--validation-modulus",
        type=int,
        default=10,
        help="1/N of the non-test pool held out for validation",
    )
    p_core.set_defaults(func=_cmd_assemble_core)

    p_core_v2 = sub.add_parser(
        "assemble-core-v2",
        help="build leakage-clustered public splits plus a separate private held-out split",
    )
    p_core_v2.add_argument(
        "--source", "-s", action="append", required=True, help="input JSONL (repeatable)"
    )
    p_core_v2.add_argument("--out", "-o", required=True, help="new/empty public output directory")
    p_core_v2.add_argument(
        "--heldout-out",
        required=True,
        help="private held-out JSONL outside --out; created mode 0600",
    )
    p_core_v2.add_argument("--near-duplicate-threshold", type=float, default=0.8)
    p_core_v2.add_argument("--shingle-size", type=int, default=5)
    p_core_v2.add_argument("--train-weight", type=float, default=0.7)
    p_core_v2.add_argument("--validation-weight", type=float, default=0.1)
    p_core_v2.add_argument("--test-weight", type=float, default=0.1)
    p_core_v2.add_argument("--heldout-weight", type=float, default=0.1)
    p_core_v2.set_defaults(func=_cmd_assemble_core_v2)

    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
