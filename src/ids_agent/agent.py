import json
from pathlib import Path

from .evaluator import evaluate_rule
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
                request.get(
                    "method",
                    "",
                ),

                request.get(
                    "path",
                    "",
                ),

                request.get(
                    "query",
                    "",
                ),

                request.get(
                    "body",
                    "",
                ),
            ]
        )


    # ========================================================
    # INITIAL RULE GENERATION
    # ========================================================

    def generate(self, request):

        sid = self._next_sid()

        retrieved = self.rag.retrieve(
            self._query(request)
        )

        prompt = generation_prompt(
            request,
            retrieved,
            sid,
        )

        response = self.llm.chat(
            SYSTEM,
            prompt,
        )

        rule = self.llm.extract_rule(
            response
        )

        if not rule:
            # We return None instead of crashing
            pass

        if rule:
            rule = normalize_sid(rule, sid)

        return (
            rule,
            retrieved,
            response,
        )


    # ========================================================
    # MAIN AGENT LOOP
    # ========================================================

    def run(
        self,
        requests,
        pcap,
        ground_truth,
        iterations=3,
        output_dir="results/agent",
    ):

        output = Path(
            output_dir
        )

        output.mkdir(
            parents=True,
            exist_ok=True,
        )


        malicious = [
            r
            for r in requests
            if r["label"] == "malicious"
        ]

        seeds = malicious

        if not seeds:
            raise RuntimeError(
                "No malicious seed requests "
                "were supplied to the IDS agent."
            )

        results = []

        for seed in seeds:

            print()
            print("=" * 70)
            print(f"[AGENT] Seed: {seed.get('dataset_id')}")
            print("=" * 70)

            current, retrieved, raw = self.generate(seed)
            history = []
            
            # Keep track of the best/latest valid rule
            valid_rule_to_keep = None

            for iteration in range(iterations):

                print(f"[AGENT] Iteration: {iteration + 1}/{iterations}")

                parser_ok = current is not None
                status = None
                validation = {}
                evaluation = {}
                feedback = ""

                if not parser_ok:
                    status = "parser_failure"
                    validation = {"valid": False}
                    evaluation = {"error": "parser_failed"}
                    
                    print(f"[AGENT] Parser: FAIL")
                    
                    feedback = (
                        "The previous LLM response could not be parsed as a Suricata rule.\n\n"
                        f"Previous LLM response:\n{raw}\n\n"
                        "The response did not contain one parseable Suricata rule.\n\n"
                        "Generate a completely new valid rule.\n"
                        "Do not repeat the malformed format.\n\n"
                        "Return exactly one Suricata rule and nothing else."
                    )
                else:
                    print(f"[AGENT] Parser: PASS")
                    validation = validate_rule(current, self.suricata, self.config)

                    if not validation["valid"]:
                        
                        if validation.get("error_type") == "unsupported_keyword":
                            status = "unsupported_keyword"
                            evaluation = {
                                "error": "unsupported_keyword"
                            }
                            print("[VALIDATOR] Unsupported HTTP keyword detected:")
                            print(validation.get("stderr", "Unsupported HTTP keyword"))
                        else:
                            status = "syntax_validation_failed"
                            evaluation = {
                                "error": "syntax_validation_failed"
                            }
                            print("[VALIDATOR] Suricata validation failed:")
                            print(validation.get("stderr", "Unknown validation error").strip())

                        print(f"[AGENT] Validation: FAIL")
                        
                        feedback = (
                            f"Current rule:\n{current}\n\n"
                            f"Suricata validation error:\n{validation.get('stderr')}\n\n"
                            "Correct the rule according to the actual Suricata error.\n"
                            "Do not merely repeat the same rule.\n"
                            "Never use http.query or http_query.\n"
                            "Use only:\n"
                            "http.uri\nhttp.request_body\nhttp.method\nhttp.header\n"
                        )
                    else:
                        print(f"[AGENT] Validation: PASS")
                        # We have a valid rule, save it as fallback
                        valid_rule_to_keep = current
                        
                        evaluation = evaluate_rule(current, pcap, ground_truth, self.suricata, self.config)
                        alerts_count = evaluation.get("alerts", 0)
                        
                        print(f"[AGENT] Detection alerts: {alerts_count}")

                        if alerts_count == 0:
                            status = "zero_alerts"
                            print("[EVALUATOR] Rule validated but produced 0 alerts.")
                            feedback = (
                                "The rule is syntactically valid, but produced zero alerts against the replay PCAP.\n\n"
                                "Reconsider:\n"
                                "- HTTP buffer selection\n"
                                "- URL/body/header representation\n"
                                "- URL encoding\n"
                                "- whether the selected content actually occurs in the replay traffic\n"
                                "- whether the selected malicious characteristic is represented correctly in the HTTP buffer\n\n"
                                "Generate a more appropriate generalized rule based on the supplied malicious request.\n"
                                "Do not simply copy the entire request."
                            )
                        else:
                            status = "alerts_detected"
                            print(f"[EVALUATOR] Rule produced {alerts_count} alerts.")
                            # We don't want to tell it that it failed.
                            feedback = ""

                print(f"[AGENT] Status: {status}")

                history.append({
                    "iteration": iteration,
                    "rule": current,
                    "status": status,
                    "validation": validation,
                    "evaluation": evaluation,
                    "retrieved_rules": retrieved,
                })

                if iteration == (iterations - 1) or status == "alerts_detected":
                    break

                sid = self._next_sid()

                retrieved = self.rag.retrieve(self._query(seed))

                prompt = refinement_prompt(
                    seed,
                    current,
                    feedback,
                    retrieved,
                    sid,
                )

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
            print(f"[AGENT] Saved: {seed_file}")


        final_rules = output / "final.rules"
        
        valid_rules = [
            x["final_rule"] for x in results
            if x.get("final_rule") is not None
        ]

        final_rules.write_text(
            "\n".join(valid_rules) + "\n" if valid_rules else "",
            encoding="utf-8",
        )

        summary = {
            "seed_count": len(results),
            "iterations": iterations,
            "rules_file": str(final_rules),
            "results": results,
        }

        experiment_file = output / "experiment.json"
        experiment_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")

        print()
        print("=" * 70)
        print("[AGENT] COMPLETE")
        print(f"[AGENT] Seeds processed: {len(results)}")
        print(f"[AGENT] Final rules: {final_rules}")
        print("=" * 70)

        return summary