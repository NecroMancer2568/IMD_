import json
data = json.load(open("results/semantic_debug/experiment.json"))
for r in data["results"]:
    if r["seed_request_id"] == 72002:
        with open("results/semantic_debug/72002_request.json", "w") as f:
            json.dump(r, f, indent=2)
