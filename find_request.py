import json

# read the first few items from the csic dataset to find the one we care about
# Wait, let's just find the one that has id=2%2F in the raw request
count = 0
found = None
with open("data/processed/csic2010_requests.jsonl") as f:
    for line in f:
        count += 1
        data = json.loads(line)
        if "id=2%2F" in data["raw"]:
            found = data
            break

if found:
    with open("results/semantic_debug/dataset_request.json", "w") as f:
        json.dump(found, f, indent=2)
    print("Found and saved!")
else:
    print("Not found.")
