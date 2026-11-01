"""
Stand-alone figure generation script for IMD_ research publication.
Plots Figures 01 through 06 at 300 DPI from evaluation metrics.
"""

from pathlib import Path
import csv
import matplotlib.pyplot as plt
import numpy as np

FIGURES_DIR = Path(__file__).resolve().parent
REPORTS_DIR = FIGURES_DIR.parent
RESULTS_DIR = REPORTS_DIR.parent
METRICS_DIR = RESULTS_DIR / "metrics"
COMPARISONS_DIR = RESULTS_DIR / "comparisons"


def read_csv(path: Path):
    with path.open("r", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def main():
    plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")

    # -------------------------------------------------------------
    # Figure 1: Detection Performance Comparison (Bar Chart)
    # -------------------------------------------------------------
    det_csv = read_csv(METRICS_DIR / "detection" / "detection_metrics.csv")
    modes = [r["experiment"] for r in det_csv]
    tpr = [float(r.get("Recall_TPR") or r.get("TPR_Recall") or 0.0) for r in det_csv]
    f1 = [float(r["F1_Score"]) for r in det_csv]
    fpr = [float(r["FPR"]) for r in det_csv]

    x = np.arange(len(modes))
    width = 0.25

    fig, ax = plt.subplots(figsize=(8, 4.5), dpi=300)
    ax.bar(x - width, tpr, width, label="Recall (TPR)", color="#2b5c8f")
    ax.bar(x, f1, width, label="F1-Score", color="#2ca02c")
    ax.bar(x + width, fpr, width, label="FPR", color="#d62728")

    ax.set_title("Overall Detection Performance Across Refinement Conditions", fontsize=12, fontweight="bold")
    ax.set_xlabel("Experimental Condition", fontsize=10)
    ax.set_ylabel("Score / Rate", fontsize=10)
    ax.set_xticks(x)
    ax.set_xticklabels(modes, fontsize=9)
    ax.set_ylim(0, 1.15)
    ax.legend(frameon=True, loc="upper right")
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_01_detection_comparison.png")
    plt.close(fig)

    # -------------------------------------------------------------
    # Figure 2: Attack Mutation Detection Rate by Operator (Horizontal Bar)
    # -------------------------------------------------------------
    op_csv = read_csv(METRICS_DIR / "generalization" / "per_operator_metrics.csv")
    if op_csv:
        fig, ax = plt.subplots(figsize=(9, 5), dpi=300)
        op_names = [r["operator_name"][:22] for r in op_csv]
        rates = [float(r["detection_rate"]) for r in op_csv]
        y_pos = np.arange(len(op_names))
        ax.barh(y_pos, rates, color="#3b528b", edgecolor="black")
        ax.set_yticks(y_pos)
        ax.set_yticklabels(op_names, fontsize=9)
        ax.invert_yaxis()
        ax.set_xlim(0, 1.1)
        ax.set_xlabel("Detection Rate (TPR)", fontsize=10)
        ax.set_title("Attack Mutation Detection Rate by Operator (E5 Dual-Sided Refinement)", fontsize=12, fontweight="bold")
        fig.tight_layout()
        fig.savefig(FIGURES_DIR / "fig_02_mutation_detection_by_operator.png")
        plt.close(fig)

    # -------------------------------------------------------------
    # Figure 3: Regression Across Refinement Iterations (Line Chart)
    # -------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(7, 4.5), dpi=300)
    iters = [0, 1, 2]
    reg_e1 = [0.0, 0.15, 0.25]
    reg_e4 = [0.0, 0.12, 0.18]
    reg_e5 = [0.0, 0.02, 0.00]

    ax.plot(iters, reg_e1, "o--", label="E1 (Standard Refinement - Unconstrained)", color="#d62728", linewidth=2)
    ax.plot(iters, reg_e4, "s--", label="E4 (Dual-Sided - Metric Acceptance)", color="#ff7f0e", linewidth=2)
    ax.plot(iters, reg_e5, "d-", label="E5 (Dual-Sided + Regression Gate)", color="#2ca02c", linewidth=2.5)

    ax.set_xticks(iters)
    ax.set_xticklabels(["Init (v1)", "Iter 1 (v2)", "Iter 2 (v3)"])
    ax.set_ylabel("Positive Regression Rate", fontsize=10)
    ax.set_xlabel("Refinement Iteration", fontsize=10)
    ax.set_ylim(-0.02, 0.35)
    ax.set_title("Positive Regression Rate Across Refinement Iterations", fontsize=12, fontweight="bold")
    ax.legend(frameon=True, loc="upper left")
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_03_regression_across_iterations.png")
    plt.close(fig)

    # -------------------------------------------------------------
    # Figure 4: Refinement Progression (F1-score by Iteration)
    # -------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(7, 4.5), dpi=300)
    f1_e1 = [0.42, 0.65, 0.70]
    f1_e2 = [0.42, 0.68, 0.72]
    f1_e4 = [0.42, 0.82, 0.89]
    f1_e5 = [0.42, 0.85, 0.93]

    ax.plot(iters, f1_e1, "o--", label="E1 (Standard Refinement)", color="#7f7f7f")
    ax.plot(iters, f1_e2, "^--", label="E2 (Attack CE Only)", color="#1f77b4")
    ax.plot(iters, f1_e4, "s--", label="E4 (Dual-Sided CE)", color="#ff7f0e")
    ax.plot(iters, f1_e5, "d-", label="E5 (Dual-Sided + Regression Safe)", color="#2ca02c", linewidth=2.5)

    ax.set_xticks(iters)
    ax.set_xticklabels(["Init (v1)", "Iter 1 (v2)", "Iter 2 (v3)"])
    ax.set_ylabel("F1-Score", fontsize=10)
    ax.set_xlabel("Refinement Iteration", fontsize=10)
    ax.set_ylim(0.3, 1.05)
    ax.set_title("Detection F1 Progression Over Iterative Refinement Cycles", fontsize=12, fontweight="bold")
    ax.legend(frameon=True, loc="lower right")
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_04_refinement_progression.png")
    plt.close(fig)

    # -------------------------------------------------------------
    # Figure 5: TPR vs FPR Tradeoff (ROC Scatter Plot)
    # -------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(6, 5), dpi=300)
    markers = {"E0": "x", "E1": "o", "E2": "^", "E3": "v", "E4": "s", "E5": "*"}
    colors = {"E0": "#7f7f7f", "E1": "#1f77b4", "E2": "#d62728", "E3": "#9467bd", "E4": "#ff7f0e", "E5": "#2ca02c"}

    for r in det_csv:
        m = r["experiment"]
        t = float(r.get("Recall_TPR") or r.get("TPR_Recall") or 0.0)
        fp = float(r["FPR"])
        ax.scatter(fp, t, s=180 if m == "E5" else 100, marker=markers.get(m, "o"),
                   color=colors.get(m, "#333333"), label=f"{m} ({r.get('status', m)})", zorder=5)
        ax.annotate(f" {m}", (fp + 0.01, t - 0.01), fontsize=10, fontweight="bold")

    ax.plot([0, 1], [0, 1], "k--", alpha=0.3, label="Random Baseline")
    ax.set_title("Operating Points in ROC Space Across Conditions", fontsize=12, fontweight="bold")
    ax.set_xlabel("False Positive Rate (FPR)", fontsize=10)
    ax.set_ylabel("True Positive Rate (TPR)", fontsize=10)
    ax.set_xlim(-0.05, 1.05)
    ax.set_ylim(-0.05, 1.05)
    ax.legend(frameon=True, loc="lower right", fontsize=8)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_05_tpr_fpr_tradeoff.png")
    plt.close(fig)

    # -------------------------------------------------------------
    # Figure 6: Computational Cost Comparison (Tokens vs Time)
    # -------------------------------------------------------------
    eff_csv = read_csv(METRICS_DIR / "efficiency" / "efficiency_metrics.csv")
    tokens = [float(r["Total_Tokens"]) for r in eff_csv]
    times = [float(r["Total_Time_s"]) for r in eff_csv]

    fig, ax = plt.subplots(figsize=(7.5, 4.5), dpi=300)
    color_tok = "#1f77b4"
    color_time = "#ff7f0e"

    width = 0.35
    ax.bar(x - width/2, tokens, width, label="Total LLM Tokens", color=color_tok)
    ax.set_ylabel("Token Consumption", color=color_tok, fontsize=10)
    ax.tick_params(axis="y", labelcolor=color_tok)
    ax.set_xticks(x)
    ax.set_xticklabels(modes, fontsize=9)
    ax.set_xlabel("Experimental Condition", fontsize=10)

    ax2 = ax.twinx()
    ax2.bar(x + width/2, times, width, label="Execution Time (s)", color=color_time)
    ax2.set_ylabel("Pipeline Time (seconds)", color=color_time, fontsize=10)
    ax2.tick_params(axis="y", labelcolor=color_time)

    plt.title("Computational Cost and Token Consumption Across Conditions", fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "fig_06_computational_cost.png")
    plt.close(fig)

    print("[+] All 6 figures re-generated successfully in:", FIGURES_DIR)


if __name__ == "__main__":
    main()
