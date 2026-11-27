#!/usr/bin/env python3
"""Refresh the offline Enterprise ATT&CK deck and its recent release history."""

import argparse
import csv
import io
import json
import re
from collections import defaultdict
from datetime import date, timedelta
from pathlib import Path
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master"
DOMAIN = "enterprise-attack"
RECORD_TYPES = {"attack-pattern": "technique", "course-of-action": "mitigation"}
HISTORY_DAYS = 45
TECHNIQUE_COLUMNS = (
    "ID", "STIX ID", "name", "description", "url", "created", "last modified",
    "domain", "version", "tactics", "detection", "platforms", "is sub-technique",
    "sub-technique of", "contributors", "supports remote", "impact type", "relationship citations",
)
MITIGATION_COLUMNS = TECHNIQUE_COLUMNS[:9] + ("relationship citations",)


def read_json(path, cache):
    if cache is not None:
        return json.loads((cache / Path(path).name).read_bytes())
    with urlopen(f"{SOURCE}/{path}", timeout=60) as response:
        return json.load(response)


def active(obj):
    return not (obj.get("revoked") or obj.get("x_mitre_deprecated"))


def attack_reference(obj):
    return next(
        (ref for ref in obj.get("external_references", [])
         if ref["source_name"] == "mitre-attack" and "external_id" in ref),
        None,
    )


def release_records(objects):
    records = {}
    for obj in objects:
        kind = RECORD_TYPES.get(obj["type"])
        ref = attack_reference(obj) if kind else None
        if ref is None:
            continue
        entry_id = ref["external_id"]
        prefix = "T" if kind == "technique" else "M"
        if not re.fullmatch(fr"{prefix}\d{{4}}(?:\.\d{{3}})?", entry_id):
            continue
        if entry_id in records:
            raise ValueError(f"Duplicate ATT&CK ID: {entry_id}")
        records[entry_id] = obj
    if not any(key.startswith("T") for key in records) or not any(key.startswith("M") for key in records):
        raise ValueError("Expected Enterprise techniques and mitigations in the STIX bundle")
    return records


def release_history(releases, latest_objects, cache):
    current = release_records(latest_objects)
    active_ids = {key for key, obj in current.items() if active(obj)}
    cutoff = date.fromisoformat(releases[0]["date"]) - timedelta(days=HISTORY_DAYS)
    changes = []

    for newer, older in zip(releases, releases[1:]):
        if date.fromisoformat(newer["date"]) < cutoff:
            break
        previous = release_records(load_bundle(older, cache))
        for key in sorted(active_ids & current.keys()):
            obj = current[key]
            if not active(obj):
                continue
            old = previous.get(key)
            if old and active(old) and obj["modified"] == old["modified"]:
                continue
            changes.append({
                "id": key,
                "status": "updated" if old else "added",
                "date": newer["date"],
                "version": newer["version"],
            })
        current = previous
    return changes


def load_bundle(release, cache):
    version = release["version"]
    bundle = read_json(f"{DOMAIN}/{DOMAIN}-{version}.json", cache)
    if bundle["type"] != "bundle" or not any(
        obj["type"] == "x-mitre-collection"
        and obj["name"] == "Enterprise ATT&CK"
        and obj["x_mitre_version"] == version
        for obj in bundle["objects"]
    ):
        raise ValueError(f"The STIX bundle does not match Enterprise ATT&CK v{version}")
    return bundle["objects"]


def technique_summary(description):
    # Keep the opening definition and preserve identifiers such as tool and feature names.
    def inline_code(match):
        token = match[1].strip()
        return token if re.fullmatch(r"[\w./:\\-]{1,60}", token) else "a command"

    opening = description.strip().split("\n\n", 1)[0]
    opening = re.split(r"```|<pre\b", opening, maxsplit=1, flags=re.IGNORECASE)[0]
    opening = re.sub(r"<code>(.*?)</code>", inline_code, opening, flags=re.IGNORECASE)
    opening = re.sub(r"`([^`]+)`", inline_code, opening)
    opening = re.sub(r"\(Citation:[^)]*\)", "", opening)
    opening = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", opening)
    opening = re.sub(r"<[^>]+>", "", opening)
    return re.split(r"(?<!e\.g\.)(?<!i\.e\.)(?<=[.!?])\s+", " ".join(opening.split()), maxsplit=1)[0]


def csv_entry(card, obj):
    return {
        "ID": card["id"],
        "STIX ID": obj["id"],
        "name": card["name"],
        "description": card["description"],
        "url": card["url"],
        "created": obj["created"][:10],
        "last modified": obj["modified"][:10],
        "domain": ",".join(obj.get("x_mitre_domains", [DOMAIN])),
        "version": obj["x_mitre_version"],
    }


def csv_text(columns, records):
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    writer.writerows(records)
    return buffer.getvalue()


def get_releases(cache):
    index = read_json("index.json", cache)
    enterprise = next(c for c in index["collections"] if c["name"] == "Enterprise ATT&CK")
    return sorted(
        ({"date": date.fromisoformat(item["modified"][:10]).isoformat(), "version": item["version"],
          "sourceModified": item["modified"]}
         for item in enterprise["versions"] if re.fullmatch(r"\d+\.\d+", item["version"])),
        key=lambda item: tuple(map(int, item["version"].split("."))),
        reverse=True,
    )


def generate(releases, cache):
    latest = releases[0]
    objects = load_bundle(latest, cache)
    records = {key: obj for key, obj in release_records(objects).items() if active(obj)}
    stix_ids = {obj["id"]: key for key, obj in records.items()}
    tactics = {
        obj["x_mitre_shortname"]: obj["name"] for obj in objects
        if obj["type"] == "x-mitre-tactic" and active(obj)
    }
    parents = {}
    mitigates = defaultdict(set)
    relationship_citations = defaultdict(set)
    for obj in objects:
        if obj["type"] != "relationship" or not active(obj):
            continue
        source = stix_ids.get(obj["source_ref"], "")
        target = stix_ids.get(obj["target_ref"], "")
        if source or target:
            citations = {ref["source_name"] for ref in obj.get("external_references", [])
                         if "external_id" not in ref}
            for key in (source, target):
                if key:
                    relationship_citations[key].update(citations)
        if obj["relationship_type"] == "subtechnique-of" and source.startswith("T") and target.startswith("T"):
            parents[source] = target
        if obj["relationship_type"] == "mitigates" and source.startswith("M") and target.startswith("T"):
            mitigates[target].add(source)
    if not tactics or not parents or not mitigates:
        raise ValueError("Missing tactics, sub-technique links, or mitigation links in the STIX bundle")

    decks = {kind: [] for kind in RECORD_TYPES.values()}
    exports = {kind: [] for kind in decks}
    for key, obj in sorted(records.items()):
        kind = RECORD_TYPES[obj["type"]]
        description = "\n".join(line.rstrip() for line in obj.get("description", "").splitlines()).strip()
        card = {
            "id": key,
            "name": obj["name"],
            "description": technique_summary(description) if kind == "technique" else description,
            "url": f"https://attack.mitre.org/{kind}s/{key.replace('.', '/')}/",
        }
        row = csv_entry(card, obj)
        row["relationship citations"] = ", ".join(f"(Citation: {name})" for name in sorted(relationship_citations[key]))
        if kind == "technique":
            card.update(
                tactics=sorted(tactics[p["phase_name"]] for p in obj["kill_chain_phases"]
                               if p["kill_chain_name"] == "mitre-attack"),
                platforms=sorted(obj.get("x_mitre_platforms", [])),
                isSubTechnique=obj.get("x_mitre_is_subtechnique", False),
                parentId=parents.get(key),
            )
            row.update({
                "tactics": ", ".join(card["tactics"]),
                "detection": obj.get("x_mitre_detection", ""),
                "platforms": ", ".join(card["platforms"]),
                "is sub-technique": str(card["isSubTechnique"]).upper(),
                "sub-technique of": card["parentId"] or "",
                "contributors": ", ".join(obj.get("x_mitre_contributors", [])),
                "supports remote": str(obj.get("x_mitre_remote_support", "")).upper(),
                "impact type": ", ".join(obj.get("x_mitre_impact_type", [])),
            })
        decks[kind].append(card)
        exports[kind].append(row)

    links = {
        key: [{"id": mitigation, "name": records[mitigation]["name"]} for mitigation in sorted(values)]
        for key, values in sorted(mitigates.items())
    }
    catalog = {**latest, "changes": release_history(releases, objects, cache)}
    datasets = {
        "techniques": decks["technique"],
        "mitigations": decks["mitigation"],
        "technique_mitigations": links,
        "catalog": catalog,
    }
    files = {
        "techniques.csv": csv_text(TECHNIQUE_COLUMNS, exports["technique"]),
        "mitigations.csv": csv_text(MITIGATION_COLUMNS, exports["mitigation"]),
    }
    for name, value in datasets.items():
        payload = json.dumps(value, ensure_ascii=False, indent=2)
        files[f"data/{name}.json"] = payload + "\n"
        files[f"data/{name}.js"] = f"window.MITRE_{name.upper()} = {payload};\n"

    print(f"Enterprise ATT&CK v{latest['version']} ({latest['date']}): "
          f"{len(decks['technique'])} techniques, {len(decks['mitigation'])} mitigations, "
          f"{len(links)} techniques with mitigations")
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stix-dir", type=Path, help="Use a local index and versioned STIX bundles")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Check that generated files match the snapshot")
    mode.add_argument("--if-new", action="store_true", help="Check the index and skip bundles when the snapshot is current")
    args = parser.parse_args()
    releases = get_releases(args.stix_dir)
    snapshot = ROOT / "data/catalog.json"
    if args.if_new and snapshot.is_file():
        current = json.loads(snapshot.read_bytes())
        latest = releases[0]
        if all(current.get(key) == value for key, value in latest.items()):
            print(f"Enterprise ATT&CK v{latest['version']} is current")
            return

    changed = []
    for name, content in generate(releases, args.stix_dir).items():
        path = ROOT / name
        if path.exists() and path.read_bytes().replace(b"\r\n", b"\n") == content.encode("utf-8"):
            continue
        changed.append(name)
        if not args.check:
            path.write_text(content, encoding="utf-8", newline="\n")
    if args.check and changed:
        parser.exit(1, "Catalog files differ: " + ", ".join(changed) + "\n")
    print(f"{len(changed)} file(s) changed")


if __name__ == "__main__":
    main()
