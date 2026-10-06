import json

count = 0
with open("results/semantic_debug/eve.json") as f:
    for line in f:
        try:
            event = json.loads(line)
            if event.get("event_type") == "http" and event.get("http", {}).get("http_method") == "POST":
                print("POST to:", event.get("http", {}).get("url"))
                count += 1
        except Exception as e:
            pass

print(f"Total POSTs: {count}")
