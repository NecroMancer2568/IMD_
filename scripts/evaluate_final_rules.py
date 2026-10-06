import argparse
import json
import sys
from pathlib import Path


# ------------------------------------------------------------
# Project imports
# ------------------------------------------------------------

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(
    0,
    str(ROOT / "src"),
)

from ids_agent.evaluator import evaluate_rule


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Evaluate the final IDS rule against "
            "the replayed CSIC traffic."
        )
    )

    parser.add_argument(
        "--rules",
        default="results/agent/final.rules",
        help="Final Suricata rule file.",
    )

    parser.add_argument(
        "--pcap",
        default="results/pcap/csic_replay.pcap",
        help="Replay PCAP.",
    )

    parser.add_argument(
        "--ground-truth",
        default="data/processed/replay_ground_truth.json",
        help="Request-level replay ground truth.",
    )

    parser.add_argument(
        "--suricata",
        default="suricata",
        help="Suricata executable.",
    )

    parser.add_argument(
        "--config",
        default=None,
        help="Optional Suricata configuration file.",
    )

    parser.add_argument(
        "--output",
        default="results/final_evaluation.json",
        help="Output metrics JSON.",
    )

    args = parser.parse_args()

    # --------------------------------------------------------
    # Validate files
    # --------------------------------------------------------

    for path in (
        args.rules,
        args.pcap,
        args.ground_truth,
    ):

        if not Path(path).exists():

            raise SystemExit(
                f"Required file not found: {path}"
            )

    # --------------------------------------------------------
    # Load final rule
    # --------------------------------------------------------

    rule = Path(
        args.rules
    ).read_text(
        encoding="utf-8"
    ).strip()

    if not rule:

        raise SystemExit(
            f"Rule file is empty: {args.rules}"
        )

    print()
    print("FINAL RULE EVALUATION")
    print("=" * 50)

    print(f"Rules       : {args.rules}")
    print(f"PCAP        : {args.pcap}")
    print(f"Ground truth: {args.ground_truth}")
    print()

    # --------------------------------------------------------
    # Evaluate
    # --------------------------------------------------------

    result = evaluate_rule(
        rule=rule,
        pcap=args.pcap,
        ground_truth=args.ground_truth,
        suricata=args.suricata,
        config=args.config,
    )

    # --------------------------------------------------------
    # Handle Suricata failure
    # --------------------------------------------------------

    if "error" in result:

        print(
            "[ERROR] Suricata evaluation failed."
        )

        print(
            json.dumps(
                result,
                indent=2,
            )
        )

        raise SystemExit(1)

    # --------------------------------------------------------
    # Add metadata
    # --------------------------------------------------------

    result.update(
        {
            "rules_file": args.rules,
            "pcap": args.pcap,
            "ground_truth": args.ground_truth,
        }
    )

    # --------------------------------------------------------
    # Save
    # --------------------------------------------------------

    output = Path(
        args.output
    )

    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    output.write_text(
        json.dumps(
            result,
            indent=2,
        ),
        encoding="utf-8",
    )

    # --------------------------------------------------------
    # Print
    # --------------------------------------------------------

    print(
        f"{'TP':12}: {result['tp']}"
    )

    print(
        f"{'FP':12}: {result['fp']}"
    )

    print(
        f"{'TN':12}: {result['tn']}"
    )

    print(
        f"{'FN':12}: {result['fn']}"
    )

    print(
        f"{'Accuracy':12}: {result['accuracy']:.6f}"
    )

    print(
        f"{'Precision':12}: {result['precision']:.6f}"
    )

    print(
        f"{'TPR':12}: {result['tpr']:.6f}"
    )

    print(
        f"{'FPR':12}: {result['fpr']:.6f}"
    )

    print(
        f"{'F1':12}: {result['f1']:.6f}"
    )

    print(
        f"{'Ground truth':12}: "
        f"{result['ground_truth_requests']}"
    )

    print(
        f"{'Alerts':12}: "
        f"{result['alerts']}"
    )

    print()
    print(
        f"Output: {args.output}"
    )


if __name__ == "__main__":
    main()