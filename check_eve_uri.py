import json

with open("results/semantic_debug/eve.json") as f:
    for line in f:
        try:
            event = json.loads(line)
            if event.get("event_type") == "http":
                uri = event.get("http", {}).get("url", "")
                if "anadir.jsp" in uri:
                    print(f"FOUND URI: {uri}")
        except Exception as e:
            pass
