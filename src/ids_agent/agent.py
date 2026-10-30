import json
from pathlib import Path

from .evaluator import evaluate_rule, extract_sid_from_rule
from .llm import SYSTEM
from .prompts import (
    generation_prompt,
    refinement_prompt,
)
from .validator import (
    normalize_sid,
    validate_rule,
)


class IDSRuleAgent:

    def __init__(
        self,
        rag,
        llm,
        suricata="suricata",
        config=None,
        sid_start=9900000,
    ):
        self.rag = rag
        self.llm = llm
        self.suricata = suricata
        self.config = config
        self.sid = sid_start

    # ========================================================
    # SID GENERATION
    # ========================================================

    def _next_sid(self):
        self.sid += 1
        return self.sid

    # ========================================================
    # REQUEST → RAG QUERY
    # ========================================================

    @staticmethod
    def _query(request):
        return " ".join(
            [
                request.get("method", ""),
                request.get("path", ""),
                request.get("query", ""),
                request.get("body", ""),
            ]
        )

    # ========================================================
    # INITIAL RULE GENERATION
    # ========================================================

    def generate(self, request):
        sid = self._next_sid()
        retrieved = self.rag.retrieve(self._query(request))
        prompt = generation_prompt(request, retrieved, sid)
        response = self.llm.chat(SYSTEM, prompt)
        rule = self.llm.extract_rule(response)

        if rule:
            rule = normalize_sid(rule, sid)

        return (
            rule,
            retrieved,
            response,
        )

    # ========================================================
    # BASELINE AGENT LOOP (Preserved reference implementation)
    # ========================================================

    def run(
        self,
        requests,
        pcap,
        ground_truth,
        iterations=3,
        output_dir="results/agent",
        mode="baseline",
    ):
        """
        Main agent loop.
        
        mode:
          - "baseline": preserves original baseline algorithm stopping on any alert
          - "corrected": evaluates via TP/FP/TN/FN, attributes per SID, and guides refinement
        """
        if mode == "corrected":
            return self.run_corrected(
                requests=requests,
                pcap=pcap,
                ground_truth=ground_truth,
                iterations=iterations,
                output_dir=output_dir,
            )

        output = Path(output_dir)
        output.mkdir(parents=True, exist_ok=True)

        malicious = [r for r in requests if r["label"] == "malicious"]
        seeds = malicious

        if not seeds:
            raise RuntimeError(
                "No malicious seed requests were supplied to the IDS agent."
            )

        results = []

        for seed in seeds:
            print()
            print("=" * 70)
            print(f"[AGENT:BASELINE] Seed: {seed.get('dataset_id')}")
            print("=" * 70)

            current, retrieved, raw = self.generate(seed)
            history = []
            valid_rule_to_keep = None

            for iteration in range(iterations):
                print(f"[AGENT:BASELINE] Iteration: {iteration + 1}/{iterations}")

                parser_ok = current is not None
                status = None
                validation = {}
                evaluation = {}
                feedback = ""

                if not parser_ok:
                    status = "parser_failure"
                    validation = {"valid": False}
                    evaluation = {"error": "parser_failed"}
                    print("[AGENT] Parser: FAIL")
                    feedback = (
                        "The previous LLM response could not be parsed as a Suricata rule.\n\n"
                        f"Previous LLM response:\n{raw}\n\n"
                        "Return exactly one Suricata rule and nothing else."
                    )
                else:
                    print("[AGENT] Parser: PASS")
                    validation = validate_rule(current, self.suricata, self.config)

                    if not validation["valid"]:
                        if validation.get("error_type") == "unsupported_keyword":
                            status = "unsupported_keyword"
                        else:
                            status = "syntax_validation_failed"
                        evaluation = {"error": status}
                        print(f"[AGENT] Validation: FAIL ({status})")
                        feedback = (
                            f"Current rule:\n{current}\n\n"
                            f"Suricata validation error:\n{validation.get('stderr')}\n\n"
                            "Correct the rule according to the actual Suricata error."
                        )
                    else:
                        print("[AGENT] Validation: PASS")
                        valid_rule_to_keep = current
                        evaluation = evaluate_rule(
                            current, pcap, ground_truth, self.suricata, self.config
                        )
                        alerts_count = evaluation.get("alerts", 0)
                        print(f"[AGENT] Detection alerts: {alerts_count}")

                        if alerts_count == 0:
                            status = "zero_alerts"
                            feedback = (
                                "The rule is syntactically valid, but produced zero alerts against the replay PCAP.\n"
                                "Reconsider HTTP buffer selection, URL encoding, and malicious characteristics."
                            )
                        else:
                            status = "alerts_detected"
                            feedback = ""

                print(f"[AGENT:BASELINE] Status: {status}")

                history.append({
                    "iteration": iteration,
                    "rule": current,
                    "status": status,
                    "validation": validation,
                    "evaluation": evaluation,
                    "retrieved_rules": retrieved,
                })

                # Original baseline stopping condition: stops if alerts_detected or max iterations
                if iteration == (iterations - 1) or status == "alerts_detected":
                    break

                sid = self._next_sid()
                retrieved = self.rag.retrieve(self._query(seed))
                prompt = refinement_prompt(seed, current, feedback, retrieved, sid)

                try:
                    response = self.llm.chat(SYSTEM, prompt)
                except Exception as exc:
                    print(f"[WARN] Refinement LLM call failed: {exc}")
                    break

                next_rule = self.llm.extract_rule(response)
                if next_rule:
                    current = normalize_sid(next_rule, sid)
                else:
                    current = None
                    raw = response

            result = {
                "seed_request_id": seed["dataset_id"],
                "final_rule": valid_rule_to_keep,
                "history": history,
            }
            results.append(result)

            seed_file = output / f"seed_{seed['dataset_id']}.json"
            seed_file.write_text(json.dumps(result, indent=2), encoding="utf-8")

        final_rules = output / "final.rules"
        valid_rules = [x["final_rule"] for x in results if x.get("final_rule") is not None]
        final_rules.write_text(
            "\n".join(valid_rules) + "\n" if valid_rules else "",
            encoding="utf-8",
        )

        summary = {
            "mode": "baseline",
            "seed_count": len(results),
            "iterations": iterations,
            "rules_file": str(final_rules),
            "results": results,
        }
        experiment_file = output / "experiment.json"
        experiment_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")

        return summary

    # ========================================================
    # CORRECTED AGENT LOOP (Hardened evaluation & metric-driven)
    # ========================================================

    def run_corrected(
        self,
        requests,
        pcap,
        ground_truth,
        iterations=3,
        output_dir="results/agent_corrected",
    ):
        """
        Hardened agent loop.
        
        Guarantees:
        1. Correct per-SID alert attribution.
        2. Stopping decisions based on TP, FP, TN, FN metrics (not raw alert existence).
        3. Clear distinction between syntax failure, engine failure, zero alert, FP, and TP.
        4. Saves all iteration metrics and selects best F1 candidate.
        """
        output = Path(output_dir)
        output.mkdir(parents=True, exist_ok=True)

        malicious = [r for r in requests if r["label"] == "malicious"]
        seeds = malicious

        if not seeds:
            raise RuntimeError(
                "No malicious seed requests were supplied to the IDS agent."
            )

        results = []

        for seed in seeds:
            print()
            print("=" * 70)
            print(f"[AGENT:CORRECTED] Seed: {seed.get('dataset_id')}")
            print("=" * 70)

            current, retrieved, raw = self.generate(seed)
            history = []
            best_candidate = None
            best_f1 = -1.0
            best_fp = float("inf")

            for iteration in range(iterations):
                print(f"[AGENT:CORRECTED] Iteration: {iteration + 1}/{iterations}")

                parser_ok = current is not None
                status = None
                validation = {}
                evaluation = {}
                feedback = ""
                rule_sid = extract_sid_from_rule(current) if current else None

                if not parser_ok:
                    status = "parser_failure"
                    validation = {"valid": False}
                    evaluation = {"error": "parser_failed"}
                    print("[AGENT] Parser: FAIL")
                    feedback = (
                        "The previous LLM response could not be parsed as a Suricata rule.\n\n"
                        f"Previous LLM response:\n{raw}\n\n"
                        "Return exactly one valid Suricata rule on a single line."
                    )
                else:
                    validation = validate_rule(current, self.suricata, self.config)

                    if not validation["valid"]:
                        if validation.get("error_type") == "unsupported_keyword":
                            status = "unsupported_keyword"
                        else:
                            status = "syntax_validation_failed"
                        evaluation = {"error": status, "stderr": validation.get("stderr")}
                        print(f"[AGENT] Validation: FAIL ({status})")
                        feedback = (
                            f"Current candidate rule:\n{current}\n\n"
                            f"Suricata syntax error:\n{validation.get('stderr')}\n\n"
                            "Correct the syntax error. Supported buffers: http.uri, http.request_body, http.method, http.header."
                        )
                    else:
                        print("[AGENT] Validation: PASS")
                        # Evaluate candidate with explicit SID attribution
                        evaluation = evaluate_rule(
                            current,
                            pcap,
                            ground_truth,
                            self.suricata,
                            self.config,
                            target_sid=rule_sid,
                        )

                        if evaluation.get("error"):
                            status = "engine_failure"
                            feedback = f"Suricata execution failure: {evaluation.get('stderr', '')}"
                        else:
                            tp = evaluation["tp"]
                            fp = evaluation["fp"]
                            f1 = evaluation["f1"]
                            prec = evaluation["precision"]
                            rec = evaluation["recall"]

                            # Track best rule by F1 (tiebreak on lowest FP, then highest TP)
                            if (f1 > best_f1) or (f1 == best_f1 and fp < best_fp):
                                best_f1 = f1
                                best_fp = fp
                                best_candidate = current

                            if tp == 0 and fp == 0:
                                status = "zero_alerts"
                                feedback = (
                                    "The rule produced zero alerts (TP=0, FP=0) against evaluation traffic.\n"
                                    f"Malicious seed request method: {seed.get('method')}, path: {seed.get('path')}.\n"
                                    "Ensure the content pattern matches the actual HTTP traffic."
                                )
                            elif tp == 0 and fp > 0:
                                status = "pure_false_positives"
                                feedback = (
                                    f"WARNING: The rule triggered exclusively on BENIGN traffic: FP={fp}, TP=0.\n"
                                    "The pattern is overly broad and matches harmless traffic. Make it more specific."
                                )
                            elif tp > 0 and fp > 0:
                                status = "detection_with_false_positives"
                                feedback = (
                                    f"The rule detected {tp} attacks but caused {fp} false positives on benign requests "
                                    f"(Precision={prec:.3f}, Recall={rec:.3f}, F1={f1:.3f}).\n"
                                    "Refine the rule to eliminate the false positives while keeping malicious detection."
                                )
                            else:
                                status = "clean_detection"
                                feedback = (
                                    f"Excellent: Clean detection with TP={tp}, FP=0 (Precision=1.0, Recall={rec:.3f}, F1={f1:.3f})."
                                )

                            print(
                                f"[AGENT] Result: TP={tp}, FP={fp}, TN={evaluation['tn']}, FN={evaluation['fn']}, "
                                f"F1={f1:.3f}, Status={status}"
                            )

                history.append({
                    "iteration": iteration,
                    "rule": current,
                    "status": status,
                    "validation": validation,
                    "evaluation": evaluation,
                    "retrieved_rules": retrieved,
                })

                # Hardened stopping condition: stop early ONLY if perfect clean detection
                if status == "clean_detection" and evaluation.get("f1", 0) >= 0.95:
                    print("[AGENT] Target performance reached. Early stopping.")
                    break

                if iteration == (iterations - 1):
                    break

                sid = self._next_sid()
                retrieved = self.rag.retrieve(self._query(seed))
                prompt = refinement_prompt(seed, current, feedback, retrieved, sid)

                try:
                    response = self.llm.chat(SYSTEM, prompt)
                except Exception as exc:
                    print(f"[WARN] Refinement LLM call failed: {exc}")
                    break

                next_rule = self.llm.extract_rule(response)
                if next_rule:
                    current = normalize_sid(next_rule, sid)
                else:
                    current = None
                    raw = response

            result = {
                "seed_request_id": seed["dataset_id"],
                "final_rule": best_candidate or current,
                "best_f1": best_f1,
                "history": history,
            }
            results.append(result)

            seed_file = output / f"seed_{seed['dataset_id']}.json"
            seed_file.write_text(json.dumps(result, indent=2), encoding="utf-8")

        final_rules = output / "final.rules"
        valid_rules = [x["final_rule"] for x in results if x.get("final_rule") is not None]
        final_rules.write_text(
            "\n".join(valid_rules) + "\n" if valid_rules else "",
            encoding="utf-8",
        )

        summary = {
            "mode": "corrected",
            "seed_count": len(results),
            "iterations": iterations,
            "rules_file": str(final_rules),
            "results": results,
        }
        experiment_file = output / "experiment.json"
        experiment_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")

        return summary
