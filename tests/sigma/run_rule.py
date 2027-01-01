import json, sqlite3, sys
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

rule, *files = sys.argv[1:]
query = sqliteBackend().convert(SigmaCollection.from_yaml(open(rule).read()))[0]
query = query.replace("<TABLE_NAME>", "events")
print(query)
for path in files:
    events = [json.loads(line) for line in open(path)]
    fields = sorted({key for event in events for key in event})
    if not all(field.isidentifier() for field in fields):
        sys.exit(f"{path}: invalid field name")
    db = sqlite3.connect(":memory:")
    db.execute(f"CREATE TABLE logs ({', '.join(fields)})")
    rows = [[event.get(field) for field in fields] for event in events]
    db.executemany(f"INSERT INTO logs VALUES ({', '.join('?' * len(fields))})", rows)
    hits = db.execute(query).fetchall()
    print(f"{path}: {len(hits)}/{len(events)} matched")
    for hit in hits:
        print("   ", hit)
