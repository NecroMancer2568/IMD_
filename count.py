import json
data = json.load(open("results/agent/experiment.json"))
parser_failures = 0
unsupported = 0
syntax = 0
zero_alerts = 0
alerting = 0
total_refinements = 0

for res in data["results"]:
    for h in res["history"]:
        st = h["status"]
        if st == "parser_failure": parser_failures += 1
        elif st == "unsupported_keyword": unsupported += 1
        elif st == "syntax_validation_failed": syntax += 1
        elif st == "zero_alerts": zero_alerts += 1
        elif st == "alerts_detected": alerting += 1
        
        if h["iteration"] > 0:
            total_refinements += 1

print(f"Parser Failures: {parser_failures}")
print(f"Unsupported keyword failures: {unsupported}")
print(f"Syntax validation failures: {syntax}")
print(f"Zero alerts: {zero_alerts}")
print(f"Alerting rules: {alerting}")
print(f"Total refinement calls: {total_refinements}")
