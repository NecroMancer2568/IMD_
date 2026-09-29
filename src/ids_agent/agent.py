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


        # ----------------------------------------------------
        # Hybrid RAG
        # ----------------------------------------------------

        retrieved = self.rag.retrieve(
            self._query(request)
        )


        # ----------------------------------------------------
        # LLM generation
        # ----------------------------------------------------

        prompt = generation_prompt(
            request,
            retrieved,
            sid,
        )


        response = self.llm.chat(
            SYSTEM,
            prompt,
        )


        # ----------------------------------------------------
        # Extract rule
        # ----------------------------------------------------

        rule = self.llm.extract_rule(
            response
        )


        if not rule:

            raise RuntimeError(
                "LLM did not return a "
                "parseable Suricata rule.\n\n"
                "The raw model response was:\n"
                f"{response}"
            )


        return (
            normalize_sid(
                rule,
                sid,
            ),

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


        # ----------------------------------------------------
        # Select malicious seeds
        # ----------------------------------------------------

        malicious = [
            r
            for r in requests
            if r["label"] == "malicious"
        ]


        seeds = malicious[
            :min(
                10,
                len(malicious),
            )
        ]


        if not seeds:

            raise RuntimeError(
                "No malicious seed requests "
                "were supplied to the IDS agent."
            )


        results = []


        # ====================================================
        # PROCESS EACH ATTACK SEED
        # ====================================================

        for seed in seeds:

            print()
            print(
                "=" * 70
            )

            print(
                f"[AGENT] Processing seed: "
                f"{seed.get('dataset_id')}"
            )

            print(
                "=" * 70
            )


            # ------------------------------------------------
            # Initial generation
            # ------------------------------------------------

            current, retrieved, raw = (
                self.generate(seed)
            )


            history = []


            # =================================================
            # ITERATIVE REFINEMENT
            # =================================================

            for iteration in range(
                iterations
            ):

                print(
                    f"[AGENT] Iteration "
                    f"{iteration + 1}/"
                    f"{iterations}"
                )


                # ------------------------------------------------
                # Suricata syntax validation
                # ------------------------------------------------

                validation = validate_rule(
                    current,
                    self.suricata,
                    self.config,
                )


                # ------------------------------------------------
                # Evaluate against replay traffic
                # ------------------------------------------------

                if not validation["valid"]:

                    evaluation = {
                        "error":
                            "syntax_validation_failed",

                        "f1":
                            0.0,
                    }

                    feedback = json.dumps(
                        validation
                    )

                else:

                    evaluation = evaluate_rule(
                        current,
                        pcap,
                        ground_truth,
                        self.suricata,
                        self.config,
                    )

                    feedback = json.dumps(
                        evaluation
                    )


                # ------------------------------------------------
                # Save iteration history
                # ------------------------------------------------

                history.append(
                    {
                        "iteration":
                            iteration,

                        "rule":
                            current,

                        "validation":
                            validation,

                        "evaluation":
                            evaluation,

                        "retrieved_rules":
                            retrieved,
                    }
                )


                # ------------------------------------------------
                # Last iteration → stop
                # ------------------------------------------------

                if iteration == (
                    iterations - 1
                ):

                    break


                # ------------------------------------------------
                # New SID for refined rule
                # ------------------------------------------------

                sid = self._next_sid()


                # ------------------------------------------------
                # Re-run RAG
                # ------------------------------------------------

                retrieved = (
                    self.rag.retrieve(
                        self._query(seed)
                    )
                )


                # ------------------------------------------------
                # Refinement prompt
                # ------------------------------------------------

                prompt = refinement_prompt(
                    seed,
                    current,
                    feedback,
                    retrieved,
                    sid,
                )


                try:

                    response = self.llm.chat(
                        SYSTEM,
                        prompt,
                    )

                except Exception as exc:

                    print(
                        "[WARN] Refinement LLM "
                        f"call failed: {exc}"
                    )

                    print(
                        "[WARN] Keeping previous "
                        "valid rule."
                    )

                    break


                # ------------------------------------------------
                # Extract refined rule
                # ------------------------------------------------

                next_rule = (
                    self.llm.extract_rule(
                        response
                    )
                )


                if not next_rule:

                    print(
                        "[WARN] Refinement response "
                        "did not contain a "
                        "parseable Suricata rule."
                    )

                    print(
                        "[WARN] Keeping previous rule."
                    )

                    break


                # ------------------------------------------------
                # Normalize SID
                # ------------------------------------------------

                current = normalize_sid(
                    next_rule,
                    sid,
                )


            # =================================================
            # SAVE SEED RESULT
            # =================================================

            result = {
                "seed_request_id":
                    seed["dataset_id"],

                "final_rule":
                    current,

                "history":
                    history,
            }


            results.append(
                result
            )


            seed_file = (
                output
                / f"seed_{seed['dataset_id']}.json"
            )


            seed_file.write_text(
                json.dumps(
                    result,
                    indent=2,
                ),
                encoding="utf-8",
            )


            print(
                f"[AGENT] Saved: "
                f"{seed_file}"
            )


        # ====================================================
        # FINAL RULE FILE
        # ====================================================

        final_rules = (
            output / "final.rules"
        )


        final_rules.write_text(
            "\n".join(
                x["final_rule"]
                for x in results
            )
            + "\n",

            encoding="utf-8",
        )


        # ====================================================
        # EXPERIMENT SUMMARY
        # ====================================================

        summary = {
            "seed_count":
                len(results),

            "iterations":
                iterations,

            "rules_file":
                str(final_rules),

            "results":
                results,
        }


        experiment_file = (
            output / "experiment.json"
        )


        experiment_file.write_text(
            json.dumps(
                summary,
                indent=2,
            ),
            encoding="utf-8",
        )


        print()
        print(
            "=" * 70
        )

        print(
            "[AGENT] COMPLETE"
        )

        print(
            f"[AGENT] Seeds processed: "
            f"{len(results)}"
        )

        print(
            f"[AGENT] Final rules: "
            f"{final_rules}"
        )

        print(
            "=" * 70
        )


        return summary